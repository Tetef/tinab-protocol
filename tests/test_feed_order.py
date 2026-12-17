"""Feed order, ignored filter, and the final Agree reply."""

from pathlib import Path

from cercle import app as appmod
from cercle.feed_rank import order_feed, stable_ids
from tests.test_api import _client, _token


def _heads():
    return [
        {"id": 1, "author_id": "pub", "created": "2020-01-02 00:00 UTC", "topic": ""},
        {"id": 2, "author_id": "pub", "created": "2024-06-01 00:00 UTC", "topic": ""},
        {"id": 3, "author_id": "pub", "created": "2024-07-01 00:00 UTC", "topic": "political"},
        {"id": 4, "author_id": "contact", "created": "2026-02-01 00:00 UTC", "topic": ""},
        {"id": 5, "author_id": "contact", "created": "2021-01-01 00:00 UTC", "topic": ""},
        {"id": 6, "author_id": "circle", "created": "2099-01-01 00:00 UTC", "topic": ""},
        {"id": 7, "author_id": "stranger", "created": "2026-08-01 00:00 UTC", "topic": ""},
        {"id": 8, "author_id": "stranger", "created": "2026-08-02 00:00 UTC", "topic": ""},
        {"id": 9, "author_id": "stranger", "created": "2026-08-03 00:00 UTC", "topic": ""},
    ]


def _order(**extra):
    base = dict(
        mode="open",
        seed="session-a",
        contacts={"contact"},
        circle={"circle"},
        publishers={"pub"},
        answered=set(),
        agreed={},
        ignored=[],
    )
    base.update(extra)
    return order_feed(_heads(), **base)


def test_tiers_oldest_waiting_first_and_no_duplicates():
    ids, waiting = _order()
    assert waiting == 2
    assert ids[:6] == [1, 2, 4, 5, 6] or ids[:5] == [1, 2, 4, 5, 6]
    assert ids[:5] == [1, 2, 4, 5, 6]
    assert 3 not in ids
    assert len(ids) == len(set(ids))
    assert set(ids) == {1, 2, 4, 5, 6, 7, 8, 9}


def test_tier_d_is_stable_for_one_seed_and_paginates_without_holes():
    first, _ = _order(seed="session-a")
    again, _ = _order(seed="session-a")
    assert first == again
    rest = first[5:]
    assert rest == stable_ids([7, 8, 9], "session-a")
    assert stable_ids([9, 7, 8], "session-a") == rest
    changed = False
    for n in range(40):
        if stable_ids([7, 8, 9], f"other-{n}") != rest:
            changed = True
            break
    assert changed
    page = first[2:5]
    assert page == [4, 5, 6]
    assert len(page) == len(set(page))
    assert set(page).isdisjoint(first[:2])


def test_ignored_keeps_client_order_and_replies_are_newest_agree():
    ignored, waiting = _order(mode="ignored", ignored=[8, 4, 8, 99])
    assert ignored == [8, 4]
    assert waiting == 2
    replies, _ = _order(
        mode="replies",
        agreed={4: "2026-03-01 00:00 UTC", 1: "2026-05-01 00:00 UTC"},
    )
    assert replies == [1, 4]
    open_ids, _ = _order(agreed={1: "2026-05-01 00:00 UTC"}, ignored=[4])
    assert 1 not in open_ids
    assert 4 not in open_ids
    assert open_ids[0] == 2


def test_all_includes_political_once():
    ids, waiting = _order(mode="all")
    assert 3 in ids
    assert waiting == 2
    assert ids.count(3) == 1
    assert ids.index(1) < ids.index(3)


def test_api_feed_filters_and_final_agree(tmp_path: Path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    token, me = _token(c, "Me", "me")
    token_pub, pub = _token(c, "Pub", "pub")
    _token_c, contact = _token(c, "Contact", "contact")
    _token_k, circle = _token(c, "Circle", "circle")
    auth = {"Authorization": f"Bearer {token}"}
    st = appmod.store()
    st.include_node(pub, me)
    st.sync_book(me, [contact])
    st.include_node(me, circle)

    def claim(author: str, title: str, created: str, topic: str = "") -> int:
        iid = st.add_item(author, "claim", title, "body")
        st.conn.execute(
            "UPDATE items SET created=?, topic=? WHERE id=?",
            (created, topic, iid),
        )
        st.conn.commit()
        return iid

    wait_old = claim(pub, "WAIT-OLD", "2020-01-02 00:00 UTC")
    wait_new = claim(pub, "WAIT-NEW", "2024-06-01 00:00 UTC")
    political = claim(pub, "POL-HIDDEN", "2024-07-01 00:00 UTC", "political")
    contact_new = claim(contact, "CONTACT-NEW", "2026-02-01 00:00 UTC")
    contact_old = claim(contact, "CONTACT-OLD", "2021-01-01 00:00 UTC")
    circle_one = claim(circle, "CIRCLE-ONE", "2099-01-01 00:00 UTC")
    agreed = claim(contact, "AGREED-ONE", "2026-04-01 00:00 UTC")
    stranger_a = st.upsert_source_item(
        author_id="xposts",
        source_id="stranger-a",
        source_url="https://x.com/a/status/1",
        source_handle="a",
        source_date="2026-08-01",
        title="STRANGER-A",
        title_fr="ÉTRANGER-A",
        body="alpha",
        topic="",
        analyst="contested",
        note_hint=0,
        created="2026-08-01 00:00 UTC",
    )[0]
    stranger_b = st.upsert_source_item(
        author_id="xposts",
        source_id="stranger-b",
        source_url="https://x.com/b/status/2",
        source_handle="b",
        source_date="2026-08-02",
        title="STRANGER-B",
        title_fr="ÉTRANGER-B",
        body="beta",
        topic="",
        analyst="",
        note_hint=0,
        created="2026-08-02 00:00 UTC",
    )[0]

    yes = c.post(
        f"/api/v1/items/{agreed}/vote",
        headers=auth,
        json={"stance": "authentic"},
    )
    assert yes.status_code == 200, yes.text
    assert yes.json()["ok"] is True

    def feed(status: str, **extra) -> dict:
        query = f"/api/v1/items?sort=feed&status={status}&seed=session-a&limit=200"
        for key, value in extra.items():
            query += f"&{key}={value}"
        got = c.get(query, headers=auth)
        assert got.status_code == 200, got.text
        return got.json()

    open_feed = feed("open", ignored=f"{stranger_b},{stranger_a}")
    titles = [row["title"] for row in open_feed["items"]]
    assert open_feed["waiting"] == 2
    assert open_feed["status"] == "open"
    assert titles.index("WAIT-OLD") < titles.index("WAIT-NEW")
    assert titles.index("WAIT-NEW") < titles.index("CONTACT-NEW")
    assert titles.index("CONTACT-NEW") < titles.index("CONTACT-OLD")
    assert titles.index("CONTACT-OLD") < titles.index("CIRCLE-ONE")
    assert "STRANGER-A" not in titles
    assert "STRANGER-B" not in titles
    assert "POL-HIDDEN" not in titles
    assert "AGREED-ONE" not in titles
    assert "ÉTRANGER-A" not in titles
    ids = [row["id"] for row in open_feed["items"]]
    assert len(ids) == len(set(ids))

    page = c.get(
        "/api/v1/items?sort=feed&status=open&seed=session-a&limit=2&offset=0"
        f"&ignored={stranger_b},{stranger_a}",
        headers=auth,
    ).json()
    page2 = c.get(
        "/api/v1/items?sort=feed&status=open&seed=session-a&limit=2&offset=2"
        f"&ignored={stranger_b},{stranger_a}",
        headers=auth,
    ).json()
    assert [row["id"] for row in page["items"]] == ids[:2]
    assert [row["id"] for row in page2["items"]] == ids[2:4]
    again = feed("open", ignored=f"{stranger_b},{stranger_a}")
    assert [row["id"] for row in again["items"]] == ids

    ignored = feed("ignored", ignored=f"{stranger_b},{stranger_a}")
    assert [row["id"] for row in ignored["items"]] == [stranger_b, stranger_a]
    replies = feed("replies")
    assert replies["items"][0]["id"] == agreed
    assert replies["items"][0]["viewer_reply"] == "authentic"

    everything = feed("all")
    assert any(row["title"] == "POL-HIDDEN" for row in everything["items"])
    bare = c.get("/api/v1/items?limit=200", headers=auth).json()
    assert "waiting" not in bare
    bare_titles = [row["title"] for row in bare["items"]]
    assert "POL-HIDDEN" not in bare_titles
    assert bare["items"][0]["id"] > bare["items"][1]["id"]

    detail = c.get(f"/api/v1/items/{agreed}", headers=auth).json()["item"]
    bulletin = next(row["bulletin"] for row in detail["voters"] if row["id"] == me)
    same = c.post(
        f"/api/v1/items/{agreed}/vote",
        headers=auth,
        json={"bulletin": bulletin},
    )
    assert same.status_code == 200, same.text
    assert same.json()["ok"] is True
    after = c.get(f"/api/v1/items/{agreed}", headers=auth).json()["item"]
    mine = next(row for row in after["voters"] if row["id"] == me)
    assert len(mine["bulletins"]) == 1

    contrary = c.post(
        f"/api/v1/items/{agreed}/vote",
        headers=auth,
        json={"stance": "fabricated"},
    )
    assert contrary.status_code == 400
    assert contrary.json()["error"] == "bad_stance"
    assert contrary.json()["hint"]

    withdraw = c.post(
        f"/api/v1/items/{agreed}/vote",
        headers=auth,
        json={"withdraw": True},
    )
    assert withdraw.status_code == 409
    assert withdraw.json()["error"] == "final"
    assert withdraw.json()["reason"] == "already_replied"

    fresh = c.post(
        "/api/v1/items",
        headers=auth,
        json={"title": "No reply yet", "body": "plain", "kind": "claim", "stance": ""},
    )
    assert fresh.status_code == 201, fresh.text
    fresh_id = fresh.json()["item"]["id"]
    missing = c.post(
        f"/api/v1/items/{fresh_id}/vote",
        headers=auth,
        json={"withdraw": True},
    )
    assert missing.status_code == 400
    assert missing.json()["error"] == "missing"
    assert wait_old and wait_new and contact_new and contact_old and circle_one and political
