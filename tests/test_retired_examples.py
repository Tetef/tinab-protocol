"""The retired public examples (X imports and listed leftovers) are hidden, not deleted."""

import json
from pathlib import Path

from cercle import app as appmod
from cercle.retired import EARLY_TRIALS, LEFTOVERS, LEGACY_FORMAT, retire_examples
from cercle.seed import RETIRED_AGENT_EXAMPLES, RETIRED_SCENARIOS
from cercle.store import RETIRED_EXAMPLE, User
from tests.test_api import _client, _token


def _x_item(st, source_id: str, title: str, topic: str = "") -> int:
    return st.upsert_source_item(
        author_id="xposts",
        source_id=source_id,
        source_url=f"https://x.com/someone/status/{source_id}",
        source_handle="someone",
        source_date="2026-01-02",
        title=title,
        title_fr=title,
        body="quoted words",
        topic=topic,
        analyst="",
        note_hint=0,
        created="2026-01-02 00:00 UTC",
    )[0]


def _populate(st) -> dict:
    """A store with X imports, every listed leftover, and a normal claim."""
    st.upsert_user(User("xposts", "Post X", "source", "", 1, ["xposts"]))
    st.upsert_user(User("guichet", "Guichet public", "demo", "", 1, ["guichet"]))
    ids = {
        "x_plain": _x_item(st, "9001", "X-PLAIN"),
        "x_political": _x_item(st, "9002", "X-POLITICAL", topic="political"),
        "mine": st.add_item("guichet", "claim", "Real visitor claim", "text"),
    }
    left = []
    # Same ids as in production only matter for the listed rows: make them exist.
    for item_id, author, title in LEFTOVERS:
        row = st.conn.execute("SELECT id FROM items WHERE id=?", (item_id,)).fetchone()
        if row is None:
            st.conn.execute(
                "INSERT INTO items (id, author_id, kind, title, body, created) "
                "VALUES (?, ?, 'claim', ?, '', '2026-11-23 00:00 UTC')",
                (item_id, author, title),
            )
        left.append(item_id)
    st.conn.commit()
    ids["leftovers"] = left
    return ids


def _hidden(st, item_id: int) -> bool:
    return bool(st.conn.execute("SELECT hidden FROM items WHERE id=?", (item_id,)).fetchone()[0])


def test_migration_hides_x_items_and_listed_leftovers(tmp_path: Path):
    from cercle.store import Store

    st = Store(tmp_path / "a.db")
    ids = _populate(st)
    # A real user's claim whose title equals a leftover title, but another id.
    twin = st.add_item("guichet", "claim", "Oslo", "")
    assert twin not in {i for i, _, _ in LEFTOVERS}
    changed = retire_examples(st)
    assert changed == 2 + len(LEFTOVERS)
    for key in ("x_plain", "x_political"):
        assert _hidden(st, ids[key])
    for item_id in ids["leftovers"]:
        assert _hidden(st, item_id)
    assert not _hidden(st, ids["mine"])
    assert not _hidden(st, twin)
    row = st.conn.execute(
        "SELECT hidden_reason, hidden_at FROM items WHERE id=?", (ids["x_plain"],)
    ).fetchone()
    assert row["hidden_reason"] == RETIRED_EXAMPLE and row["hidden_at"]
    # Rows are kept.
    assert st.conn.execute("SELECT COUNT(*) FROM items WHERE id=?", (ids["x_plain"],)).fetchone()[0] == 1


def test_migration_is_idempotent_and_keeps_other_reasons(tmp_path: Path):
    from cercle.store import Store

    st = Store(tmp_path / "b.db")
    ids = _populate(st)
    other = _x_item(st, "9003", "X-ALREADY-MODERATED")
    st.hide_item(other, "spam")
    assert retire_examples(st) == 2 + len(LEFTOVERS)
    snapshot = st.conn.execute(
        "SELECT id, hidden, hidden_reason, hidden_at FROM items ORDER BY id"
    ).fetchall()
    events = st.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    assert retire_examples(st) == 0
    again = st.conn.execute(
        "SELECT id, hidden, hidden_reason, hidden_at FROM items ORDER BY id"
    ).fetchall()
    assert [tuple(r) for r in snapshot] == [tuple(r) for r in again]
    assert st.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == events
    reason = st.conn.execute("SELECT hidden_reason FROM items WHERE id=?", (other,)).fetchone()[0]
    assert reason == "spam"
    assert not _hidden(st, ids["mine"])


def test_service_start_runs_the_migration_and_keeps_real_claims(tmp_path: Path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    token, uid = _token(c, name="Visiteur", key="visitor")
    auth = {"Authorization": f"Bearer {token}"}
    made = c.post("/api/v1/items", headers=auth, json={"title": "Mon constat", "body": "texte", "kind": "claim"})
    assert made.status_code == 201, made.text
    mine = made.json()["item"]["id"]
    st = appmod.store()
    ids = _populate(st)
    vote = c.post(f"/api/v1/items/{mine}/vote", headers=auth, json={"stance": "authentic"})
    assert vote.status_code == 200, vote.text
    before = c.get("/api/v1/items?status=all&limit=500").json()
    assert {ids["x_plain"], ids["x_political"], *ids["leftovers"]} <= {r["id"] for r in before["items"]}
    n_items_before = c.get("/api/v1/health").json()["items"]
    events_before = c.get("/api/v1/events?limit=500").json()["events"]
    assert any(e["item_id"] == ids["x_plain"] for e in events_before)

    # What start-up does on the next run.
    appmod._store = None
    st = appmod.store()
    gone = {ids["x_plain"], ids["x_political"], *ids["leftovers"]}

    for query in ("limit=500", "status=all&limit=500", "sort=feed&status=all&limit=500", "topic=political&limit=500"):
        got = c.get(f"/api/v1/items?{query}").json()
        listed = {r["id"] for r in got["items"]}
        assert not (gone & listed), query
        assert mine in listed or "feed" in query or "political" in query
    listed = {r["id"] for r in c.get("/api/v1/items?status=all&limit=500").json()["items"]}
    assert mine in listed

    for iid in gone:
        d = c.get(f"/api/v1/items/{iid}").json()["item"]
        assert d["withdrawn"] is True and d["title"] == "Retiré" and d["media_url"] is None
        assert c.get(f"/cercle/demo/{iid}").status_code == 404
        mcp = c.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                  "params": {"name": "read_verdict", "arguments": {"item_id": iid}}},
            headers={"Accept": "application/json, text/event-stream"},
        )
        assert json.loads(mcp.json()["result"]["content"][0]["text"]) == {"error": "missing"}
        assert not any(e["item_id"] == iid for e in c.get("/api/v1/events?limit=500").json()["events"])

    listing = c.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 2, "method": "tools/call",
              "params": {"name": "list_examples", "arguments": {}}},
        headers={"Accept": "application/json, text/event-stream"},
    )
    shown = json.loads(listing.json()["result"]["content"][0]["text"])["examples"]
    assert not ({r.get("id") for r in shown} & gone)
    assert {e["item_id"] for e in c.get("/api/v1/events?limit=500").json()["events"]} >= {mine}

    api_examples = {e["id"] for e in c.get("/api/v1/examples").json()["examples"]}
    assert not (api_examples & gone)

    after = c.get("/api/v1/health").json()["items"]
    assert after == n_items_before - len(gone)

    # Public pages carry none of the retired content.
    for path in ("/cercle/", "/cercle/fr/", "/cercle/demo", "/cercle/fr/demo", "/cercle/guide", "/cercle/agents",
                 "/cercle/llms.txt", "/cercle/sitemap.xml"):
        page = c.get(path)
        assert page.status_code in (200, 404), path
        assert "X-PLAIN" not in page.text and "audit-fixture" not in page.text, path
    assert "Mon constat" in json.dumps(c.get("/api/v1/items?limit=500").json())


def test_votes_listing_skips_hidden_items(tmp_path: Path):
    from cercle.store import Store

    st = Store(tmp_path / "c.db")
    ids = _populate(st)
    st.upsert_user(User("voter", "Voter", "mobile", "", 1, ["voter"]))
    st.cast("voter", ids["x_plain"], "authentic")
    st.cast("voter", ids["mine"], "authentic")
    assert {v["item_id"] for v in st.votes_of("voter")} == {ids["x_plain"], ids["mine"]}
    retire_examples(st)
    assert {v["item_id"] for v in st.votes_of("voter")} == {ids["mine"]}
    assert {v[0] for v in st.votes_by("voter")} == {ids["mine"]}


def test_importer_keeps_rows_hidden_and_cli_refuses(tmp_path: Path, capsys):
    import pytest

    from cercle import ximport
    from cercle.store import Store

    st = Store(tmp_path / "d.db")
    record = {"id": "7001", "claim_en": "Something happened", "text": "t", "url": "https://x.com/a/status/7001"}
    ximport.import_records(st, [record])
    iid = st.conn.execute("SELECT id FROM items WHERE source_id='7001'").fetchone()[0]
    assert _hidden(st, iid)
    ximport.import_records(st, [record])
    assert _hidden(st, iid)
    with pytest.raises(SystemExit):
        ximport.main()
    assert "retired" in capsys.readouterr().err




def test_old_scenarios_are_hidden_by_title_and_author(tmp_path: Path):
    from cercle.store import Store

    st = Store(tmp_path / "e.db")
    st.upsert_user(User("guichet", "Guichet public", "demo", "", 1, ["guichet"]))
    old = []
    for author, title in RETIRED_SCENARIOS:
        st.upsert_user(User(author, author, "x", "", 1, [author]))
        old.append(st.add_item(author, "claim", title, ""))
    # Same title, another author: a real user's claim, never matched.
    twin = st.add_item("guichet", "claim", RETIRED_SCENARIOS[0][1], "")
    assert retire_examples(st) == len(RETIRED_SCENARIOS)
    assert all(_hidden(st, i) for i in old)
    assert not _hidden(st, twin)
    assert retire_examples(st) == 0
    reason = st.conn.execute("SELECT hidden_reason FROM items WHERE id=?", (old[0],)).fetchone()[0]
    assert reason == RETIRED_EXAMPLE
    assert st.conn.execute("SELECT COUNT(*) FROM items").fetchone()[0] == len(old) + 1


def test_early_trials_are_hidden_by_exact_match_and_kept(tmp_path: Path):
    """Objects 1 to 8 and 14 to 18 of the first trials: hidden, never deleted, twins untouched."""
    from cercle.store import Store

    st = Store(tmp_path / "early.db")
    assert sorted(i for i, _, _ in EARLY_TRIALS) == [*range(1, 9), *range(14, 19)]
    for item_id, author, title in EARLY_TRIALS:
        st.conn.execute(
            "INSERT INTO items (id, author_id, kind, title, body, created) "
            "VALUES (?, ?, 'claim', ?, '', '2026-08-15 00:00 UTC')",
            (item_id, author, title),
        )
    # Same author and title as a listed row, another id: a later, real claim.
    st.conn.execute(
        "INSERT INTO items (id, author_id, kind, title, body, created) "
        "VALUES (900, 'iris', 'claim', 'concurrent', '', '2026-12-07 00:00 UTC')"
    )
    # Same id as a listed row would need the same title to match: id 9 is not listed at all.
    st.conn.execute(
        "INSERT INTO items (id, author_id, kind, title, body, created) "
        "VALUES (9, 'iris', 'claim', 'Pixel de contrôle', '', '2026-08-15 00:00 UTC')"
    )
    st.conn.commit()
    assert retire_examples(st) == len(EARLY_TRIALS)
    for item_id, _, _ in EARLY_TRIALS:
        assert _hidden(st, item_id)
        row = st.conn.execute("SELECT hidden_reason FROM items WHERE id=?", (item_id,)).fetchone()
        assert row["hidden_reason"] == RETIRED_EXAMPLE
    assert not _hidden(st, 900) and not _hidden(st, 9)
    assert st.conn.execute("SELECT COUNT(*) FROM items").fetchone()[0] == len(EARLY_TRIALS) + 2
    assert retire_examples(st) == 0


def test_retired_agent_examples_are_hidden_and_nowhere_public(tmp_path: Path, monkeypatch):
    """The seven made-up agent examples (2026-12-08): hidden by exact (author, title), shown nowhere."""
    from cercle import explorer
    from cercle.crypto import generate_keypair

    c = _client(tmp_path, monkeypatch)
    monkeypatch.setattr(explorer, "OPEN_SINCE", "2000-01-01")
    st = appmod.store()
    st.upsert_user(User("guichet", "Guichet public", "demo", "", 1, ["guichet"]))
    old = []
    for author, title in RETIRED_AGENT_EXAMPLES:
        if st.user(author) is None:
            st.upsert_user(User(author, author, "agent", "", 1, [author]))
            st.ensure_signing_key(author)
        iid = st.add_item(author, "claim", title, "made-up body")
        st.cast(author, iid, "authentic")
        old.append(iid)
    # Same title, another author: a real claim, never matched.
    from v2keys import keypair

    priv, pub = keypair()
    real_user, _tok = st.register_bot("Real agent", pub, keys=priv.keys)
    twin = st.add_item(real_user.id, "claim", RETIRED_AGENT_EXAMPLES[0][1], "real")
    assert len(old) == 7
    # Before the migration the rows would show up: the test is meaningful.
    before = c.get("/api/v1/explorer/claims?limit=100").json()["claims"]
    assert set(old) <= {r["id"] for r in before}
    assert retire_examples(st) == len(RETIRED_AGENT_EXAMPLES)
    for iid in old:
        assert _hidden(st, iid)
        row = st.conn.execute("SELECT hidden_reason FROM items WHERE id=?", (iid,)).fetchone()
        assert row["hidden_reason"] == RETIRED_EXAMPLE
    assert not _hidden(st, twin)
    assert retire_examples(st) == 0

    # Nowhere public: explorer API, examples route, MCP list_examples.
    titles = {t for _, t in RETIRED_AGENT_EXAMPLES}
    explorer_rows = c.get("/api/v1/explorer/claims?limit=100").json()["claims"]
    assert not ({r["title"] for r in explorer_rows if r["id"] in old} & titles)
    assert not ({r["id"] for r in explorer_rows} & set(old))
    examples = c.get("/api/v1/examples").json()["examples"]
    assert not ({r["id"] for r in examples} & set(old))
    listing = c.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 3, "method": "tools/call",
              "params": {"name": "list_examples", "arguments": {}}},
        headers={"Accept": "application/json, text/event-stream"},
    )
    shown = json.loads(listing.json()["result"]["content"][0]["text"])["examples"]
    assert not ({r["id"] for r in shown} & set(old))
    for iid in old:
        assert c.get(f"/api/v1/explorer/claims/{iid}").status_code == 404
    for author in ("agent-a", "agent-b", "agent-c"):
        assert c.get(f"/api/v1/explorer/nodes/{st.user(author).pubkey}").status_code == 404
    blob = c.get("/api/v1/explorer/claims?limit=100").text + c.get("/api/v1/explorer/nodes").text
    assert "agent-a" not in blob and "prise par agent" not in blob


def test_claims_of_the_earlier_wire_format_are_hidden_by_exact_match_and_kept(tmp_path: Path):
    """The twenty claims our agents filed on 2026-12-04 (cercle.claim/1): hidden, never deleted."""
    from cercle.store import Store

    st = Store(tmp_path / "legacy.db")
    assert sorted(i for i, _, _ in LEGACY_FORMAT) == list(range(124, 144))
    for item_id, author, title in LEGACY_FORMAT:
        st.conn.execute(
            "INSERT INTO items (id, author_id, kind, title, body, created) "
            "VALUES (?, ?, 'claim', ?, '', '2026-12-04 17:00 UTC')",
            (item_id, author, title),
        )
    # What the same agents file later stays: another id and another title, or even the same title.
    author, title = LEGACY_FORMAT[0][1], LEGACY_FORMAT[0][2]
    st.conn.execute(
        "INSERT INTO items (id, author_id, kind, title, body, created) "
        "VALUES (144, ?, 'claim', 'Pull request 1 is fit to merge', '', '2026-12-10 19:00 UTC')",
        (author,),
    )
    st.conn.execute(
        "INSERT INTO items (id, author_id, kind, title, body, created) "
        "VALUES (145, ?, 'claim', ?, '', '2026-12-10 19:00 UTC')",
        (author, title),
    )
    st.conn.commit()
    assert retire_examples(st) == len(LEGACY_FORMAT) == 20
    for item_id, _, _ in LEGACY_FORMAT:
        assert _hidden(st, item_id)
        row = st.conn.execute("SELECT hidden_reason FROM items WHERE id=?", (item_id,)).fetchone()
        assert row["hidden_reason"] == RETIRED_EXAMPLE
    assert not _hidden(st, 144) and not _hidden(st, 145)
    assert st.conn.execute("SELECT COUNT(*) FROM items").fetchone()[0] == len(LEGACY_FORMAT) + 2
    assert retire_examples(st) == 0
