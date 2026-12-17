"""The exact signed text is public: sha256(claim_text) == object."""

import hashlib
import json
from pathlib import Path

from cercle import app as appmod
from tests.test_api import _client, _token


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _verdict(c, item_id: int) -> dict:
    res = c.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "read_verdict", "arguments": {"item_id": item_id}},
        },
        headers={"Accept": "application/json, text/event-stream"},
    )
    assert res.status_code == 200, res.text
    return json.loads(res.json()["result"]["content"][0]["text"])


def test_claim_text_hashes_to_object(tmp_path: Path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    token, _uid = _token(c)
    auth = {"Authorization": f"Bearer {token}"}

    # A plain claim.
    made = c.post(
        "/api/v1/items",
        headers=auth,
        json={"title": "Scan du quai", "body": "trois témoins,\nmême heure", "kind": "claim"},
    )
    assert made.status_code == 201, made.text
    iid = made.json()["item"]["id"]
    item = c.get(f"/api/v1/items/{iid}").json()["item"]
    assert item["claim_text"] == "tinab.claim/1\nclaim\nScan du quai\ntrois témoins,\nmême heure"
    assert _sha(item["claim_text"]) == item["object"]
    row = _verdict(c, iid)
    assert row["claim_text"] == item["claim_text"] and _sha(row["claim_text"]) == row["object"]

    # A claim taken from an X post: body and title are dressed for display, claim_text is not.
    st = appmod.store()
    st.upsert_source_item(
        author_id="xposts",
        source_id="111",
        source_url="https://x.com/nasa/status/111",
        source_handle="nasa",
        source_date="2026-01-02",
        title="Webb photographed the Pillars of Creation",
        title_fr="Webb a photographié les Piliers de la création",
        body="The Pillars of Creation, seen by Webb.",
        topic="",
        analyst="true",
        note_hint=1,
        created="2026-01-02 00:00 UTC",
    )
    xid = int(st.conn.execute("SELECT id FROM items WHERE source_id='111'").fetchone()["id"])
    for lang in ("en", "fr"):
        post = c.get(f"/api/v1/items/{xid}?lang={lang}").json()["item"]
        assert _sha(post["claim_text"]) == post["object"]
        assert post["claim_text"].startswith("tinab.claim/1\n")
        assert post["claim_text"].endswith("\nThe Pillars of Creation, seen by Webb.")
        assert post["body"] != "The Pillars of Creation, seen by Webb."  # display form kept
    row = _verdict(c, xid)
    assert _sha(row["claim_text"]) == row["object"]

    # A file: the object is the hash of the bytes, there is no claim text.
    digest = "ab" * 32
    doc = c.post(
        "/api/v1/items",
        headers=auth,
        json={"title": "Scan horodaté", "body": "papier", "kind": "document", "sha256": digest},
    )
    assert doc.status_code == 201, doc.text
    did = doc.json()["item"]["id"]
    filed = c.get(f"/api/v1/items/{did}").json()["item"]
    assert filed["object"] == digest and filed["claim_text"] is None
    assert _verdict(c, did)["claim_text"] is None

    # The page shows the text under the fingerprint, in both languages, without inline style.
    for path, label in ((f"/demo/{xid}", "Exact signed text"), (f"/fr/demo/{xid}", "Texte exact signé")):
        page = c.get(path)
        assert page.status_code == 200
        assert label in page.text and '<details class="signed-text">' in page.text
        assert "tinab.claim/1\nclaim\n" in page.text
        assert "The Pillars of Creation, seen by Webb.</pre>" in page.text
    assert "signed-text" not in c.get(f"/demo/{did}").text


def test_template_is_silent_without_the_variable():
    """The template is read live, the code is not: before the restart nothing must show."""
    src = (Path(appmod.__file__).parent / "templates" / "demo_item.html").read_text(encoding="utf-8")
    start = src.index("{% if claim_text %}")
    end = "</details>\n{% endif %}"
    block = src[start : src.index(end, start) + len(end)]
    env = appmod.templates.env if hasattr(appmod, "templates") else None
    from jinja2 import Environment

    env = env or Environment(autoescape=True)
    assert env.from_string(block).render(lang="fr").strip() == ""
    shown = env.from_string(block).render(lang="fr", claim_text="a\n<b>")
    assert "Texte exact signé" in shown and "&lt;b&gt;" in shown and " style=" not in shown


def test_docs_announce_the_field_only_when_served(tmp_path: Path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    for path in ("/AGENTS.md", "/install.md", "/llms-full.txt"):
        r = c.get(path)
        assert r.status_code == 200 and "`claim_text`" in r.text, path
    for name in ("AGENTS.md", "install.md"):
        assert "claim_text" not in (appmod.PROJECT / name).read_text(encoding="utf-8")
    assert c.head("/install.md").status_code == 200
