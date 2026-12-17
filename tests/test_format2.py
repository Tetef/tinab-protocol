"""Format 2 (December 2026): tinab.vote/2, the start-up migration of the keys the relay holds,
the keys of an id (GET and POST /api/v1/keys) and the link from an id of format 1.

A database written before the change is simulated by writing its rows directly: no entry takes
a node of format 1 or a message of format 1 any more.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from cercle import app as appmod
from cercle import crypto
from cercle.api import limiter
from cercle.store import Store, User, claim_digest

from test_explorer import Bot, _client, _post
from test_public_surface import _mcp


def _old_database(path: Path):
    """A relay before format 2: a person whose key the relay holds (format 1), a claim, and the
    relay's own validation of it, signed tinab.vote/1 with that key."""
    st = Store(path)
    priv, pub = crypto.generate_keypair()
    uid = "k_" + pub[:12]
    with st._lock:
        st._upsert_user_unlocked(User(uid, "Held", "mobile", "", 1, [uid], pub, None, False))
        st.conn.execute("UPDATE users SET pubkey=? WHERE id=?", (pub, uid))
        st.conn.execute("INSERT INTO secrets(user_id, privkey, mldsa) VALUES (?,?,'')", (uid, priv))
        st.conn.commit()
    item = st.add_item(uid, "claim", "Signed before the change", "text", None, None, None)
    st.conn.execute("DELETE FROM votes WHERE item_id=?", (item,))
    st.conn.execute("DELETE FROM vote_bulletins WHERE item_id=?", (item,))
    v1 = crypto.build_vote_v1(priv, pub, claim_digest(st.item(item)), {"threshold": 1, "validators": [pub]},
                              "2026-12-05T10:00:00Z")
    blob = json.dumps(v1)
    st.conn.execute("INSERT INTO votes(user_id, item_id, stance, bulletin) VALUES (?,?,?,?)",
                    (uid, item, "authentic", blob))
    st.conn.execute("INSERT INTO vote_bulletins(user_id, item_id, bulletin, created) VALUES (?,?,?,?)",
                    (uid, item, blob, "2026-12-05 10:00 UTC"))
    # what the migration of this version undoes, to stand for a database written before it
    st.conn.execute("DELETE FROM node_keys")
    st.conn.execute("DELETE FROM id_links")
    st.conn.execute("UPDATE users SET pubkey=? WHERE id=?", (pub, uid))
    st.conn.execute("UPDATE secrets SET mldsa='' WHERE user_id=?", (uid,))
    st.conn.commit()
    st.close()
    return uid, priv, pub, item


def test_the_start_up_migration_moves_held_keys_once_and_keeps_their_validations(tmp_path):
    db = tmp_path / "old.db"
    uid, priv, old, item = _old_database(db)
    st = Store(db)
    assert st.upgraded_at_start >= 1
    me = st.user(uid)
    new = me.pubkey
    assert new != old and crypto.is_pubkey(new)
    held = st.export_keys(uid)
    assert held["format"] == 2 and held["keys"]["ed25519"] == old and held["privkey"] == priv   # same Ed25519 key
    assert crypto.node_id(held["keys"]) == new
    link = st.link_of(old)
    assert link["new"] == new and crypto.verify_rekey(link["record"], held["keys"])
    assert st.user_by_pubkey(old).id == uid                       # the old id still finds the node
    # the validation signed with the old id stays, verifies, and counts where the old id is named
    bull = st.bulletin(uid, item)
    assert bull["type"] == "tinab.vote/1" and bull["node"] == old
    assert st.verify_stored(uid, bull, digest=claim_digest(st.item(item)))
    assert st.votes_for(item).get(uid) == "authentic"
    st.close()
    again = Store(db)                                             # idempotent
    assert again.upgraded_at_start == 0 and again.user(uid).pubkey == new
    assert again.select("SELECT COUNT(*) FROM id_links")[0][0] == 1


def test_a_relay_without_ml_dsa_leaves_the_database_as_it_is(tmp_path, monkeypatch):
    db = tmp_path / "old.db"
    uid, _priv, old, _item = _old_database(db)
    monkeypatch.setattr("cercle.store.MLDSA_AVAILABLE", False)
    st = Store(db)
    assert st.upgraded_at_start == 0 and st.user(uid).pubkey == old
    st.close()
    raw = sqlite3.connect(db)
    assert raw.execute("SELECT COUNT(*) FROM id_links").fetchone()[0] == 0


def test_keys_of_an_id_are_public_and_checked(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    signer = crypto.new_signer()
    assert c.get(f"/api/v1/keys/{signer.id}").status_code == 404
    r = c.post("/api/v1/keys", json={"keys": signer.keys})
    assert r.status_code == 201 and r.json() == {"id": signer.id, "keys_url": f"/api/v1/keys/{signer.id}",
                                                 "linked": None}
    got = c.get(f"/api/v1/keys/{signer.id}").json()
    assert got["format"] == 2 and got["keys"] == signer.keys and crypto.node_id(got["keys"]) == signer.id
    for bad in ({"ed25519": signer.keys["ed25519"]},
                {**signer.keys, "ml-dsa-65": signer.keys["ml-dsa-65"] + "A"},
                {**signer.keys, "ml-dsa-65": signer.keys["ml-dsa-65"] + "="},          # padding: another spelling
                {**signer.keys, "ed25519": signer.keys["ed25519"].upper()}):
        limiter.reset()
        assert c.post("/api/v1/keys", json={"keys": bad}).json()["error"] == "bad_keys"


def test_a_link_needs_the_three_signatures_and_is_recorded_once(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    st = appmod.store()
    priv, old = crypto.generate_keypair()
    uid = "k_" + old[:12]
    with st._lock:
        st._upsert_user_unlocked(User(uid, "mover", "bot", "", 1, [uid], old, None, False))
        st.conn.execute("UPDATE users SET pubkey=?, role='bot' WHERE id=?", (old, uid))
        st.conn.commit()
    signer = crypto.new_signer()
    record = crypto.build_rekey(priv, signer, "2026-12-11T10:00:00Z")
    for name in ("old-ed25519", "ed25519", "ml-dsa-65"):
        other = crypto.new_signer()
        forged = crypto.build_rekey(other.ed25519, other, record["ts"])["sig"]
        wrong = {**record, "sig": {**record["sig"], name: forged[name]}}
        limiter.reset()
        r = c.post("/api/v1/keys", json={"keys": signer.keys, "rekey": wrong})
        assert r.status_code == 400 and r.json()["error"] == "bad_signature", name
    stranger_priv, _ = crypto.generate_keypair()
    unknown = crypto.build_rekey(stranger_priv, signer, record["ts"])
    assert c.post("/api/v1/keys", json={"keys": signer.keys, "rekey": unknown}).json()["error"] == "unknown_old_id"
    ok = c.post("/api/v1/keys", json={"keys": signer.keys, "rekey": record})
    assert ok.status_code == 201 and ok.json()["linked"]["old"] == old
    assert c.post("/api/v1/keys", json={"keys": signer.keys, "rekey": record}).status_code == 201   # same: idempotent
    second = crypto.new_signer()
    limiter.reset()
    again = c.post("/api/v1/keys", json={"keys": second.keys, "rekey": crypto.build_rekey(priv, second, record["ts"])})
    assert again.status_code == 409 and again.json()["error"] == "already_linked"      # the first link stays
    assert st.user(uid).pubkey == signer.id
    # registering the old id again: it moved, the answer names the new one
    limiter.reset()
    moved = c.post("/api/v1/bots", json={"name": "mover", "pubkey": old})
    assert moved.status_code == 409 and moved.json() == {**moved.json(), "error": "moved", "now": signer.id}


def test_every_entry_refuses_format_1_with_an_instructive_error(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    author = Bot("author")
    item_id, digest = _post(c, author, "Format 2 only", "for new messages", [author.pub], 1)
    priv, pub = crypto.generate_keypair()
    q = {"threshold": 1, "validators": [pub]}
    for msg in (crypto.build_vote_v1(priv, pub, digest, q, "2026-12-11T10:00:00Z"),
                crypto.build_legacy_vote(priv, pub, digest, "authentic", q, "2026-12-11T10:00:00Z")):
        r = c.post(f"/api/v1/items/{item_id}/vote", headers=author.head, json={"bulletin": msg})
        assert r.status_code == 400 and r.json()["error"] == "format_retired"
        assert "tinab.vote/2" in r.json()["hint"] and "AGENTS.md" in r.json()["hint"]
        res = _mcp(c, {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                       "params": {"name": "vote", "arguments": {"item_id": item_id, "bulletin": msg}}}, **author.head)
        out = json.loads(res.json()["result"]["content"][0]["text"])
        assert res.json()["result"]["isError"] and out["error"] == "format_retired"
    # an agent registered with an Ed25519 key alone is told what to do
    limiter.reset()
    r = c.post("/api/v1/bots", json={"name": "old style", "pubkey": pub})
    assert r.status_code == 400 and r.json()["error"] == "need_keys" and "tinab.rekey/2" in r.json()["hint"]


def test_the_explorer_shows_the_format_of_each_validation(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    author = Bot("author")
    item_id, digest = _post(c, author, "Two formats", "one claim", [author.pub], 1)
    st = appmod.store()
    priv, old = crypto.generate_keypair()
    uid = "k_" + old[:12]
    with st._lock:
        st._upsert_user_unlocked(User(uid, "earlier", "bot", "", 1, [uid], old, None, False))
        st.conn.execute("UPDATE users SET pubkey=?, role='bot' WHERE id=?", (old, uid))
        v1 = json.dumps(crypto.build_vote_v1(priv, old, digest, {"threshold": 1, "validators": [old]},
                                             "2026-12-05T10:00:00Z"))
        st.conn.execute("INSERT INTO votes(user_id, item_id, stance, bulletin) VALUES (?,?,?,?)",
                        (uid, item_id, "authentic", v1))
        st.conn.execute("INSERT INTO vote_bulletins(user_id, item_id, bulletin, created) VALUES (?,?,?,?)",
                        (uid, item_id, v1, "2026-12-05 10:00 UTC"))
        st.conn.commit()
    votes = {v["node"]["pubkey"]: v for v in c.get(f"/api/v1/explorer/claims/{digest}").json()["votes"]}
    assert (votes[author.pub]["format"], votes[author.pub]["algorithms"]) == (2, ["ed25519", "ml-dsa-65"])
    assert (votes[old]["format"], votes[old]["algorithms"]) == (1, ["ed25519"])
    assert all(v["verified"] for v in votes.values())
    page = c.get(f"/cercle/explorer/claim/{digest}").text
    assert "format 2, Ed25519 + ML-DSA-65" in page and "format 1, Ed25519 only" in page
    assert "format 1, Ed25519 seul" in c.get(f"/cercle/fr/explorer/claim/{digest}").text


def test_health_says_whether_format_2_can_be_checked_with_totals_only(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    signing = c.get("/api/v1/health").json()["signing"]
    assert signing["vote"] == "tinab.vote/2" and signing["ml_dsa_65"] is True
    assert set(signing) == {"vote", "ml_dsa_65", "held_keys_format_1", "linked_ids", "upgraded_at_start"}
    assert all(isinstance(signing[k], int) for k in ("held_keys_format_1", "linked_ids", "upgraded_at_start"))


def test_after_the_migration_health_counts_no_held_key_of_format_1(tmp_path, monkeypatch):
    db = tmp_path / "old.db"
    _old_database(db)
    st = Store(db)
    assert st.format_counts() == {"held_keys_format_1": 0, "linked_ids": 1, "upgraded_at_start": 1}


def test_a_rollback_puts_moved_nodes_back_on_their_old_id_and_the_next_start_restores_them(tmp_path, monkeypatch):
    db = tmp_path / "old.db"
    uid, priv, old, item = _old_database(db)
    st = Store(db)
    new = st.user(uid).pubkey
    st.close()
    flag = tmp_path / "format2-down"
    monkeypatch.setattr(Store, "DOWN_FLAG", flag)
    flag.write_text("")
    down = Store(db)
    assert down.moved_back_at_start == 1 and down.upgraded_at_start == 0
    down.close()
    raw = sqlite3.connect(db)
    raw.row_factory = sqlite3.Row
    # what the code of before format 2 reads: the node is its Ed25519 key again, the key still signs for it
    row = raw.execute("SELECT u.pubkey, s.privkey FROM users u JOIN secrets s ON s.user_id=u.id WHERE u.id=?",
                      (uid,)).fetchone()
    assert row["pubkey"] == old and crypto.pubkey_of(row["privkey"]) == old
    assert raw.execute("SELECT COUNT(*) FROM id_links").fetchone()[0] == 0
    raw.close()
    flag.unlink()
    up = Store(db)                                               # format 2 again: the same id comes back
    assert up.user(uid).pubkey == new and up.link_of(old)["new"] == new and up.upgraded_at_start == 0
    assert up.select("SELECT COUNT(*) FROM id_links_down")[0][0] == 0


def _changed_key_database(path: Path, held: bool):
    """A relay before format 2 where a node validated under one key, then took another one
    (POST /me with a public key): its stored validation is signed by the key it had that day."""
    st = Store(path)
    priv0, pub0 = crypto.generate_keypair()
    _priv1, pub1 = crypto.generate_keypair()
    uid = "k_" + pub0[:12]
    with st._lock:
        st._upsert_user_unlocked(User(uid, "Changed", "bot", "", 1, [uid], pub0, None, False))
        st.conn.execute("UPDATE users SET pubkey=?, role='bot' WHERE id=?", (pub0, uid))
        st.conn.commit()
    item = st.add_item(uid, "claim", "Signed under the key of that day", "text", None, None, None)
    v1 = crypto.build_vote_v1(priv0, pub0, claim_digest(st.item(item)), {"threshold": 1, "validators": [pub0]},
                              "2026-12-05T10:00:00Z")
    blob = json.dumps(v1)
    st.conn.execute("DELETE FROM votes WHERE item_id=?", (item,))
    st.conn.execute("DELETE FROM vote_bulletins WHERE item_id=?", (item,))
    st.conn.execute("INSERT INTO votes(user_id, item_id, stance, bulletin) VALUES (?,?,?,?)",
                    (uid, item, "authentic", blob))
    st.conn.execute("INSERT INTO vote_bulletins(user_id, item_id, bulletin, created) VALUES (?,?,?,?)",
                    (uid, item, blob, "2026-12-05 10:00 UTC"))
    st.conn.execute("DELETE FROM secrets WHERE user_id=?", (uid,))
    if held:   # the relay still holds the private key of the first key
        st.conn.execute("INSERT INTO secrets(user_id, privkey, mldsa) VALUES (?,?,'')", (uid, priv0))
    st.conn.execute("DELETE FROM node_keys")
    st.conn.execute("DELETE FROM id_links")
    st.conn.execute("UPDATE users SET pubkey=? WHERE id=?", (pub1, uid))     # the key changed since
    st.conn.commit()
    st.close()
    return uid, pub0, pub1, item, blob


def test_a_validation_of_format_1_still_counts_after_its_node_changed_key(tmp_path):
    """Found by the review of 2026-12-11: such a validation stopped counting, and at the next
    start the relay signed a new one, dated that day, in the place of a key it held."""
    for held in (False, True):
        db = tmp_path / f"changed-{held}.db"
        uid, pub0, pub1, item, blob = _changed_key_database(db, held)
        st = Store(db)
        assert st.user(uid).pubkey == pub1                      # not a key the migration moves
        status = st.status_for(item)
        assert status.ratified_authentic and status.voted_authentic == 1
        assert status.by_id[pub0].voted                          # under the id that signed it
        assert st.verify_stored(uid, json.loads(blob), digest=claim_digest(st.item(item)), stance="authentic")
        assert st.resign_votes() == 0                            # history is not signed again
        row = st.conn.execute("SELECT bulletin FROM votes WHERE user_id=? AND item_id=?", (uid, item)).fetchone()
        assert row["bulletin"] == blob
        assert [b["type"] for b in st.bulletins(uid, item)] == ["tinab.vote/1"]
        # and a message of format 2 is still tied to the ids of its node
        other = crypto.new_signer()
        st.register_keys(other.keys)
        foreign = crypto.build_vote(other, claim_digest(st.item(item)), {"threshold": 1, "validators": [other.id]},
                                    "2026-12-11T12:00:00Z")
        assert not st.verify_stored(uid, foreign, digest=claim_digest(st.item(item)), stance="authentic")
        st.close()


def test_an_id_names_one_node(tmp_path, monkeypatch):
    """Found by the review of 2026-12-11: POST /me took any public key, also the id of another
    node, or the id a node had moved from (its earlier validations then showed under the taker)."""
    c = _client(tmp_path, monkeypatch)
    st = appmod.store()
    ada, bo = Bot("ada"), Bot("bo")
    r = c.post("/api/v1/me", headers=bo.head, json={"pubkey": ada.pub})
    assert r.status_code == 409 and r.json()["error"] == "id_taken", r.text
    assert st.user(bo.uid).pubkey == bo.pub
    # a node of format 1 that moved: its old id is not free to take
    priv, old = crypto.generate_keypair()
    uid = "k_" + old[:12]
    with st._lock:
        st._upsert_user_unlocked(User(uid, "mover", "bot", "", 1, [uid], old, None, False))
        st.conn.execute("UPDATE users SET pubkey=?, role='bot' WHERE id=?", (old, uid))
        st.conn.commit()
    signer = crypto.new_signer(priv)
    limiter.reset()
    assert c.post("/api/v1/keys", json={"keys": signer.keys, "rekey": crypto.build_rekey(priv, signer, "2026-12-11T10:00:00Z")}).status_code == 201
    for taken in (old, signer.id):
        r = c.post("/api/v1/me", headers=bo.head, json={"pubkey": taken})
        assert r.status_code == 409 and r.json()["error"] == "id_taken", r.text
    assert st.user(bo.uid).pubkey == bo.pub and st.user_by_pubkey(old).id == uid
    # its own id, sent again, is no conflict
    assert c.post("/api/v1/me", headers=bo.head, json={"pubkey": bo.pub}).status_code == 200
