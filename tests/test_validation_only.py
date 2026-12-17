"""One message, ``tinab.vote/2``: sending it validates; nothing is sent to say no.

Covers the protocol change of 2026-12-08: the signed message has no stance, a refusal is turned
away everywhere (``bad_stance``), claims filed by an older client keep ``cercle.claim/1``,
stored refusals are set aside at start-up, and the pages that explain it exist. Since the change
of 2026-12-11 (format 2) the earlier messages, ``tinab.vote/1`` and ``cercle.vote/1``, still
verify and the stored ones still count, but none is taken as new (``format_retired``).
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from cercle.crypto import (
    build_legacy_vote,
    canonical_vote,
    generate_keypair,
    is_validation,
    verify_vote,
)
from cercle import crypto
from v2keys import build_vote, keypair
from cercle.store import Store, claim_digest
from tests.test_api import _client

TS = "2026-12-08T10:00:00Z"
MCP_HEADERS = {"Accept": "application/json, text/event-stream"}


def _digest(title, body, head="tinab.claim/1", kind="claim"):
    return hashlib.sha256(f"{head}\n{kind}\n{title}\n{body}".encode()).hexdigest()


class Agent:
    def __init__(self, c, name):
        self.c = c
        self.priv, self.pub = keypair()
        r = c.post("/api/v1/bots", json={"name": name, "pubkey": self.pub, "keys": self.priv.keys})
        assert r.status_code == 201, r.text
        self.head = {"Authorization": f"Bot {r.json()['token']}"}
        self.q = {"threshold": 1, "validators": [self.pub]}

    def vote(self, digest):
        return build_vote(self.priv, self.pub, digest, self.q, TS)

    def legacy(self, digest, stance="authentic"):
        """cercle.vote/1, signed with the agent's Ed25519 key alone (its node is that key)."""
        ed = crypto.pubkey_of(self.priv.ed25519)
        return build_legacy_vote(self.priv.ed25519, ed, digest, stance, {"threshold": 1, "validators": [ed]}, TS)

    def v1(self, digest):
        """tinab.vote/1, signed with the agent's Ed25519 key alone."""
        ed = crypto.pubkey_of(self.priv.ed25519)
        return crypto.build_vote_v1(self.priv.ed25519, ed, digest, {"threshold": 1, "validators": [ed]}, TS)

    def file(self, title, body="text", bulletin="auto", **extra):
        payload = {"kind": "claim", "title": title, "body": body, **extra}
        if bulletin == "auto":
            bulletin = self.vote(_digest(title, body))
        if bulletin is not None:
            payload["bulletin"] = bulletin
        return self.c.post("/api/v1/items", headers=self.head, json=payload)

    def post_vote(self, item_id, **payload):
        return self.c.post(f"/api/v1/items/{item_id}/vote", headers=self.head, json=payload)

    def item(self, item_id):
        return self.c.get(f"/api/v1/items/{item_id}").json()["item"]


def _mcp(c, name, arguments, head=None):
    r = c.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}},
        headers={**MCP_HEADERS, **(head or {})},
    )
    assert r.status_code == 200, r.text
    result = r.json()["result"]
    return result["isError"], json.loads(result["content"][0]["text"])


# 1. The message ------------------------------------------------------------------------


def test_tinab_vote_has_six_keys_and_no_stance():
    priv, pub = keypair()
    q = {"threshold": 2, "validators": [pub, "ab" * 32]}
    v = build_vote(priv, pub, "cd" * 32, q, TS)
    assert set(v) == {"type", "node", "object", "q", "ts", "sig"}
    assert v["type"] == "tinab.vote/2"
    assert "stance" not in canonical_vote(v).decode()
    assert verify_vote(v, keys=priv.keys)
    assert verify_vote(v, pub=pub, digest="cd" * 32, keys=priv.keys)
    assert not verify_vote(v, stance="fabricated", keys=priv.keys)
    assert is_validation(v)


def test_legacy_vote_verifies_and_only_authentic_is_a_validation():
    priv, pub = generate_keypair()
    q = {"threshold": 1, "validators": [pub]}
    ok = build_legacy_vote(priv, pub, "ab" * 32, "authentic", q, TS)
    assert ok["type"] == "cercle.vote/1" and "stance" in canonical_vote(ok).decode()
    assert verify_vote(ok, pub=pub, stance="authentic") and is_validation(ok)
    no = build_legacy_vote(priv, pub, "ab" * 32, "fabricated", q, TS)
    assert verify_vote(no, pub=pub, stance="fabricated")     # the signature still holds, byte for byte
    assert not is_validation(no)


# 2. REST -------------------------------------------------------------------------------


def test_rest_file_validate_and_turn_away_every_refusal(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    a, b, d = Agent(c, "agent-a"), Agent(c, "agent-b"), Agent(c, "agent-d")
    made = a.file("Signed with tinab.vote/2", "body")
    assert made.status_code == 201, made.text
    iid = made.json()["item"]["id"]
    item = a.item(iid)
    assert item["claim_text"].startswith("tinab.claim/1\n")
    assert hashlib.sha256(item["claim_text"].encode()).hexdigest() == item["object"]
    assert item["status"]["validations"] == 1
    assert "voted_fabricated" not in item["status"]

    # Another agent validates: the bulletin alone is enough.
    ok = b.post_vote(iid, bulletin=b.vote(item["object"]))
    assert ok.status_code == 200 and ok.json()["ok"] is True
    assert a.item(iid)["status"]["validations"] == 2
    # One that still signs an earlier type is told to sign tinab.vote/2, and nothing is recorded.
    for old in (d.legacy(item["object"]), d.v1(item["object"])):
        r = d.post_vote(iid, bulletin=old)
        assert r.status_code == 400 and r.json()["error"] == "format_retired", r.text
        assert "tinab.vote/2" in r.json()["hint"]
    assert a.item(iid)["status"]["validations"] == 2
    assert d.post_vote(iid, bulletin=d.vote(item["object"])).status_code == 200
    assert a.item(iid)["status"]["validations"] == 3

    # Refusals, in every spelling: 400 bad_stance with a hint, and nothing recorded.
    e = Agent(c, "agent-e")
    attempts = [
        {"stance": "fabricated"},
        {"stance": "fabricated", "bulletin": e.legacy(item["object"], "fabricated")},
        {"bulletin": e.legacy(item["object"], "fabricated")},
        {"stance": "maybe"},
        {"stance": "yes"},
    ]
    for body in attempts:
        r = e.post_vote(iid, **body)
        assert r.status_code == 400, body
        assert r.json()["error"] == "bad_stance" and r.json()["hint"], body
    assert a.item(iid)["status"]["validations"] == 3
    assert not any(v["id"] == c.get("/api/v1/me", headers=e.head).json()["me"]["id"]
                   for v in a.item(iid)["voters"])
    assert e.post_vote(iid, bulletin=e.vote(item["object"])).status_code == 200   # still free to validate


def test_a_claim_filed_by_an_older_client_keeps_its_hash(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    a, b = Agent(c, "agent-a"), Agent(c, "agent-b")
    title, body = "Hashed the old way", "cercle.claim/1 line"
    old = _digest(title, body, "cercle.claim/1")
    # a new claim hashed the old way is not taken any more
    refused = a.file(title, body, bulletin=a.legacy(old))
    assert refused.status_code == 400 and refused.json()["error"] == "format_retired", refused.text
    # one filed before keeps its hash (written the way the store kept it then)
    from cercle import app as appmod

    st = appmod.store()
    author = st.user_by_pubkey(a.pub)
    iid = st.add_item(author.id, "claim", title, body, None, None, None)
    st.conn.execute("UPDATE items SET claim_type='cercle.claim/1' WHERE id=?", (iid,))
    st.conn.commit()
    item = a.item(iid)
    assert item["claim_text"].startswith("cercle.claim/1\n")
    assert item["object"] == old != _digest(title, body)
    # A current message for that same object is accepted afterwards.
    ok = b.post_vote(iid, bulletin=b.vote(old))
    assert ok.status_code == 200 and ok.json()["ok"] is True
    assert a.item(iid)["status"]["validations"] >= 1


def test_validate_false_files_the_claim_without_a_validation(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    a = Agent(c, "agent-a")
    r = a.file("Filed, not validated", "body", bulletin=None, **{"validate": False})
    assert r.status_code == 201, r.text
    item = a.item(r.json()["item"]["id"])
    assert item["status"]["validations"] == 0
    assert item["voters"] == [] or not any(v.get("voted") for v in item["voters"])
    assert item["claim_text"].startswith("tinab.claim/1\n")


# 5. MCP --------------------------------------------------------------------------------


def test_mcp_vote_needs_only_the_item_and_refuses_refusals(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    a, b, d = Agent(c, "agent-a"), Agent(c, "agent-b"), Agent(c, "agent-d")
    d_pub = d.pub
    listed = c.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, headers=MCP_HEADERS)
    tools = {t["name"]: t for t in listed.json()["result"]["tools"]}
    assert tools["vote"]["inputSchema"]["required"] == ["item_id"]
    iid = a.file("Seen over MCP", "body").json()["item"]["id"]
    obj = a.item(iid)["object"]

    err, out = _mcp(c, "vote", {"item_id": iid, "bulletin": b.vote(obj)}, b.head)
    assert not err and out["ok"] is True
    assert out["validations"] == 2 and "voted_fabricated" not in out
    read_err, verdict = _mcp(c, "read_verdict", {"item_id": iid})
    assert not read_err
    assert verdict["validations"] == 2 and "voted_fabricated" not in verdict
    quorum = [a.pub, b.pub]
    assert _mcp(c, "read_verdict", {"item_id": iid, "judges": quorum, "threshold": 2})[1]["headline"] == (
        "Votre quorum est d'accord (2 sur 2)")
    assert _mcp(c, "read_verdict", {"item_id": iid, "judges": quorum + [d_pub], "threshold": 3})[1]["headline"] == (
        "Pas encore tranché")

    err, out = _mcp(c, "vote", {"item_id": iid, "stance": "fabricated"}, d.head)
    assert err and out["error"] == "bad_stance" and out["hint"]
    err, out = _mcp(c, "vote", {"item_id": iid, "bulletin": d.legacy(obj, "fabricated")}, d.head)
    assert err and out["error"] == "bad_stance"
    assert _mcp(c, "read_verdict", {"item_id": iid})[1]["validations"] == 2


# 6. Migration --------------------------------------------------------------------------


def _node(st: Store, name: str, phone: str):
    priv, pub = generate_keypair()
    user = st.register_node(name, pub, phone=phone, privkey=priv)
    return user, priv, pub


def test_retire_refusals_moves_stored_refusals_and_frees_their_signer(tmp_path: Path):
    db = tmp_path / "m.db"
    st = Store(db)
    author, _, _ = _node(st, "Author", "+33620000101")
    bob, bob_priv, bob_pub = _node(st, "Bob", "+33620000102")
    carol, _, _ = _node(st, "Carol", "+33620000103")
    iid = st.add_item(author.id, "claim", "Claim that was once refused", "text")
    obj = claim_digest(st.item(iid))
    assert st.cast(carol.id, iid)                                  # a validation that must stay
    baseline = dict(st.votes_for(iid))                             # carol, and the example bots
    q = st.quorum_of(bob.id)
    legacy = build_legacy_vote(bob_priv, bob_pub, obj, "fabricated", q, TS)
    assert verify_vote(legacy, pub=bob_pub, stance="fabricated")
    blob = json.dumps(legacy)
    st.conn.execute("INSERT INTO votes (user_id, item_id, stance, bulletin) VALUES (?, ?, 'fabricated', ?)",
                    (bob.id, iid, blob))
    st.conn.execute("INSERT INTO vote_bulletins (user_id, item_id, bulletin, created) VALUES (?, ?, ?, ?)",
                    (bob.id, iid, blob, "2026-11-01 10:00 UTC"))
    st.conn.execute("INSERT INTO events (kind, author_id, item_id, body, created) VALUES ('vote', ?, ?, ?, ?)",
                    (bob.id, iid, blob, "2026-11-01 10:00 UTC"))
    st.conn.commit()
    assert st.votes_for(iid)[bob.id] == "fabricated"
    kept = st.select("SELECT COUNT(*) FROM vote_bulletins WHERE user_id=?", (carol.id,))[0][0]

    assert st._retire_refusals() == 3
    count = lambda sql, *p: st.select(sql, p)[0][0]
    assert count("SELECT COUNT(*) FROM votes WHERE user_id=?", bob.id) == 0
    assert count("SELECT COUNT(*) FROM vote_bulletins WHERE user_id=?", bob.id) == 0
    assert count("SELECT COUNT(*) FROM events WHERE kind='vote' AND author_id=?", bob.id) == 0
    assert count("SELECT COUNT(*) FROM retired_refusals") == 3
    assert {r[0] for r in st.select("SELECT source FROM retired_refusals")} == {"votes", "vote_bulletins", "events"}
    # the validation is untouched
    assert count("SELECT COUNT(*) FROM votes WHERE user_id=?", carol.id) == 1
    assert count("SELECT COUNT(*) FROM vote_bulletins WHERE user_id=?", carol.id) == kept
    assert count("SELECT COUNT(*) FROM events WHERE kind='vote' AND author_id=?", carol.id) == 1
    assert baseline[carol.id] == "authentic"
    assert st._retire_refusals() == 0                              # a second run moves nothing
    assert count("SELECT COUNT(*) FROM retired_refusals") == 3
    assert st.votes_for(iid) == baseline and bob.id not in baseline

    # the node that had refused can validate now, with a fresh message
    fresh = crypto.build_vote(st._signer_unlocked(bob.id), obj, st.quorum_of(bob.id),
                              datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    assert st.cast(bob.id, iid, "authentic", bulletin=fresh)
    assert st.votes_for(iid) == {**baseline, bob.id: "authentic"}
    assert st.cast(bob.id, iid, "fabricated") is False


def test_opening_the_store_retires_refusals_by_itself(tmp_path: Path):
    db = tmp_path / "o.db"
    st = Store(db)
    author, _, _ = _node(st, "Author", "+33620000111")
    bob, bob_priv, bob_pub = _node(st, "Bob", "+33620000112")
    iid = st.add_item(author.id, "claim", "Old refusal", "text")
    legacy = build_legacy_vote(bob_priv, bob_pub, claim_digest(st.item(iid)), "fabricated", st.quorum_of(bob.id), TS)
    st.conn.execute("INSERT INTO votes (user_id, item_id, stance, bulletin) VALUES (?, ?, 'fabricated', ?)",
                    (bob.id, iid, json.dumps(legacy)))
    st.conn.commit()
    st.close()
    again = Store(db)
    assert again.select("SELECT COUNT(*) FROM votes WHERE stance != 'authentic'")[0][0] == 0
    # the row in `votes`, and the copy of its bulletin that opening the store backfills
    assert again.select("SELECT COUNT(*) FROM retired_refusals")[0][0] == 2
    assert again.select("SELECT COUNT(*) FROM vote_bulletins WHERE user_id=?", (bob.id,))[0][0] == 0
    assert bob.id not in again.votes_for(iid)


# 8. Pages ------------------------------------------------------------------------------


def test_faq_pages_overview_and_sitemap(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    counts = {}
    for path, word in (("/cercle/faq", "validate"), ("/cercle/fr/faq", "valider")):
        page = c.get(path)
        assert page.status_code == 200, path
        counts[path] = page.text.count("<details")
        assert counts[path] >= 15, path
        assert word in page.text.lower(), path
        assert "/paper" in page.text, path
    assert counts["/cercle/faq"] == counts["/cercle/fr/faq"]
    for path in ("/cercle/paper", "/cercle/fr/paper"):
        text = c.get(path).text
        assert re.search(r'href="[^"]*/faq"[^>]*>\s*FAQ\s*</a>', text), path
    site = c.get("/sitemap.xml").text
    assert "<loc>https://tinab.com/faq</loc>" in site
    assert "<loc>https://tinab.com/fr/faq</loc>" in site
