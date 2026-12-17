"""examples/minimal_relay.py (no `cercle` import) is byte-compatible with the full relay.

Checked here: same signed bytes (tinab.vote/2, and the format-1 messages tinab.vote/1 and
cercle.vote/1), same id for the same two keys, same claim digest (tinab.claim/1, and
cercle.claim/1 for claims filed before the change), messages that verify in both directions,
same headlines for the same validations, a refusal (`fabricated`) refused and never stored, a
message of format 1 refused as new, `pull_item` and `follow_once` fed by the full relay (also
with earlier claims), export/import between two minimal relays, and the HTTP layer. Not checked:
the full relay's extra rules (text filter, rate limits, refusal of links in claims, files), which
the minimal relay does not have.
"""

from __future__ import annotations

import importlib.util
import json
import sqlite3
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from cercle import crypto
from cercle.public_demo import localize_display
from cercle.store import Item, claim_digest as full_digest, claim_text as full_text

from tests import signing_agents as demo_mod
from tests.test_api import _client
from tests.test_multi_relay import _caller

MINIMAL = Path(__file__).resolve().parent.parent / "examples" / "minimal_relay.py"
spec = importlib.util.spec_from_file_location("minimal_relay", MINIMAL)
mr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mr)

FABRICATED = "fabricated"
NEUTRAL_FR = "Pas encore tranché"
TS = "2026-12-04T10:00:00Z"


def _keys():
    """A node of format 2: (signer, id)."""
    s = crypto.new_signer()
    return s, s.id


def _bulletin(signer, pub, obj, validators=None, threshold=1, attach=True):
    """tinab.vote/2 with its two public keys attached (the minimal relay keeps no registry)."""
    return crypto.build_vote(signer, obj, {"threshold": threshold, "validators": validators or [pub]}, TS,
                             attach_keys=attach)


def _legacy(signer, pub, obj, stance="authentic", validators=None, threshold=1):
    """cercle.vote/1 by the Ed25519 half of a signer (format 1: its node is that key)."""
    ed = crypto.pubkey_of(signer.ed25519)
    return crypto.build_legacy_vote(signer.ed25519, ed, obj, stance,
                                    {"threshold": threshold, "validators": validators or [ed]}, TS)


def _v1(signer, obj):
    ed = crypto.pubkey_of(signer.ed25519)
    return crypto.build_vote_v1(signer.ed25519, ed, obj, {"threshold": 1, "validators": [ed]}, TS)


def _legacy_digest(title, body):
    return mr.claim_digest("claim", title, body, "cercle.claim/1")


def test_canonical_vote_bytes_are_identical():
    priv, pub = crypto.generate_keypair()
    bodies = [
        {"type": "tinab.vote/2", "node": pub, "object": "ab" * 32, "ts": TS,
         "q": {"threshold": 2, "validators": ["zz", "aa", pub]}, "keys": {"x": 1}, "sig": {"ed25519": "00"}},
        {"node": pub, "object": "ab" * 32, "ts": TS, "q": {"threshold": 2, "validators": ["zz", "aa", pub]}},
        {"type": "tinab.vote/1", "node": pub, "object": "é" * 3, "ts": "x",
         "q": {"threshold": "3", "validators": []}, "hint": {"name": "ignored"}, "sig": "00"},
        {"type": "cercle.vote/1", "node": pub, "object": "ab" * 32, "stance": "authentic", "ts": TS,
         "q": {"threshold": 2, "validators": ["zz", "aa", pub]}},
        {"node": pub, "object": "ab" * 32, "stance": FABRICATED, "ts": TS, "q": {"threshold": 1, "validators": []}},
    ]
    for body in bodies:
        assert mr.canonical_vote(body) == crypto.canonical_vote(body)
    # the message has no stance field in its signed bytes, nor its keys, nor its signatures
    assert b"stance" not in mr.canonical_vote(bodies[0]) and b'"type":"tinab.vote/2"' in mr.canonical_vote(bodies[0])
    assert b"keys" not in mr.canonical_vote(bodies[0]) and b"sig" not in mr.canonical_vote(bodies[0])
    # an untyped message is of format 1
    assert b'"type":"tinab.vote/1"' in mr.canonical_vote(bodies[1])


def test_the_id_of_two_keys_is_the_same():
    signer, pub = _keys()
    assert mr.node_id(signer.keys) == crypto.node_id(signer.keys) == pub
    assert mr.node_id({**signer.keys, "ml-dsa-65": signer.keys["ml-dsa-65"] + "="}) is None   # one spelling only
    assert mr.node_id({"ed25519": signer.keys["ed25519"]}) is None


def test_messages_verify_in_both_directions():
    signer, pub = _keys()
    obj = mr.claim_digest("claim", "T", "B")
    ours = _bulletin(signer, pub, obj, validators=["b" * 64, pub], threshold=2)
    assert ours["type"] == "tinab.vote/2" and "stance" not in ours
    assert mr.verify_vote(ours)  # signed with cercle.crypto, verified by the minimal relay
    bare = {k: v for k, v in ours.items() if k != "keys"}
    assert not mr.verify_vote(bare) and mr.verify_vote(bare, keys=signer.keys)
    mine = {k: v for k, v in ours.items() if k not in ("sig", "keys")}
    mine["sig"] = signer.sign(mr.canonical_vote(mine), "tinab.vote/2")  # bytes from the minimal relay
    assert crypto.verify_vote(mine, pub=pub, digest=obj, keys=signer.keys)
    assert not mr.verify_vote({**ours, "ts": "2030-01-01T00:00:00Z"})
    assert not mr.verify_vote({**ours, "type": "other/1"})
    assert not mr.verify_vote({"node": pub})
    # each signature is needed: either alone does not verify
    for half in ("ed25519", "ml-dsa-65"):
        other = crypto.new_signer().sign(mr.canonical_vote(ours), "tinab.vote/2")
        assert not mr.verify_vote({**ours, "sig": {**ours["sig"], half: other[half]}})
    # the ML-DSA-65 signature is bound to its context: signed under another one, it fails
    wrong = signer.sign(mr.canonical_vote(ours), "tinab.vote/1")
    assert not mr.verify_vote({**ours, "sig": {**ours["sig"], "ml-dsa-65": wrong["ml-dsa-65"]}})


def test_format_1_still_verifies_but_is_not_taken_as_new():
    signer, _pub = _keys()
    obj = _legacy_digest("Old", "Text")
    old, v1 = _legacy(signer, None, obj), _v1(signer, obj)
    ed = crypto.pubkey_of(signer.ed25519)
    assert old["type"] == "cercle.vote/1" and old["stance"] == "authentic" and v1["type"] == "tinab.vote/1"
    assert mr.verify_vote(old) and crypto.verify_vote(old, pub=ed, digest=obj, stance="authentic")
    assert mr.verify_vote(v1) and crypto.verify_vote(v1, pub=ed, digest=obj)
    relay = mr.Relay()
    assert relay.add_claim_declared("claim", "Old", "Text", obj) == obj
    assert relay.claim(obj)["claim_type"] == "cercle.claim/1"
    for msg in (old, v1):
        with pytest.raises(mr.RelayError, match="format_retired") as err:
            relay.add_vote(msg)
        assert "tinab.vote/2" in err.value.hint
    assert relay.counts()["votes"] == 0
    # a stance word in the signed field is part of the bytes: changing it breaks the signature
    assert not mr.verify_vote({**old, "stance": FABRICATED})


@pytest.mark.parametrize("title,body", [("Simple", "text"), ("Accents é ü 日本", "line 1\nline 2"), ("No body", "")])
def test_claim_digest_is_identical(title, body):
    item = Item(0, "u", "claim", title, body, None, None, None, "")
    assert mr.claim_text("claim", title, body).startswith("tinab.claim/1\nclaim\n")
    assert mr.claim_text("claim", title, body) == full_text(item)
    assert mr.claim_digest("claim", title, body) == full_digest(item)
    old = Item(0, "u", "claim", title, body, None, None, None, "", claim_type="cercle.claim/1")
    assert mr.claim_text("claim", title, body, "cercle.claim/1") == full_text(old)
    assert mr.claim_digest("claim", title, body, "cercle.claim/1") == full_digest(old)
    assert mr.claim_digest("claim", title, body) != mr.claim_digest("claim", title, body, "cercle.claim/1")


def _full_scenario(tmp_path, monkeypatch, agents_n, claims):
    """Run `claims` on the full relay (TestClient) and on a fresh minimal relay.

    claims: list of (title, author_index, set of agent indexes that validate). The author
    files without validating when it is not in the set. Returns
    (demo, full ids, minimal relay, minimal objects, agents).
    """
    d = demo_mod.Client(_caller(_client(tmp_path, monkeypatch)), "min")
    agents = [d.register() for _ in range(agents_n)]
    relay, ids, objs = mr.Relay(), [], []
    for title, author, validators in claims:
        ids.append(d.deposit(agents[author], title, validate=author in validators))
        for i in sorted(validators):
            if i != author:
                d.validate(agents[i], ids[-1])
        obj = relay.add_claim("claim", title, demo_mod.BODY)
        objs.append(obj)
        for i in validators:
            relay.add_vote(agents[i].validation(obj), keys=agents[i].keys)
    return d, ids, relay, objs, agents


def _same_headline(d, item_id, relay, obj, judges, threshold, expected):
    full = d.read(item_id, judges, threshold)
    mini = relay.verdict(obj, judges, threshold)["headline"]
    assert full == mini
    assert full.startswith(expected)
    en = localize_display({"headline": full}, "en")["headline"]  # the full relay's English wording
    assert relay.verdict(obj, judges, threshold, lang="en")["headline"] == en


def test_quorum_or_not_settled_with_five_agents(tmp_path, monkeypatch):
    d, ids, relay, objs, ag = _full_scenario(tmp_path, monkeypatch, 5, [
        ("Result validated by 3", 0, {0, 1, 2}),
        ("Result validated by 2", 0, {0, 1}),
        ("Result validated by its author only", 3, {3}),
        ("Result nobody validated", 0, set()),
    ])
    judges = [a.pub for a in ag[:4]]
    _same_headline(d, ids[0], relay, objs[0], judges, 3, "Votre quorum est d'accord (3 sur 4)")
    _same_headline(d, ids[1], relay, objs[1], judges, 3, NEUTRAL_FR)
    _same_headline(d, ids[2], relay, objs[2], judges, 3, NEUTRAL_FR)
    _same_headline(d, ids[3], relay, objs[3], judges, 1, NEUTRAL_FR)
    _same_headline(d, ids[1], relay, objs[1], judges, 2, "Votre quorum est d'accord (2 sur 4)")
    # threshold above the quorum is clamped to its size; the fifth agent never validated
    _same_headline(d, ids[0], relay, objs[0], [a.pub for a in ag], 99, NEUTRAL_FR)
    _same_headline(d, ids[0], relay, objs[0], judges, 0, NEUTRAL_FR)  # threshold < 1 is never met
    assert mr.HEADLINES["fr"][1] == NEUTRAL_FR and len(mr.HEADLINES["fr"]) == 2  # two outcomes only
    assert relay.verdict(objs[0], judges, 3)["quorum"] == {"x": 3, "y": 4}  # no refuse counter


def test_two_readers_two_circles_with_seven_agents(tmp_path, monkeypatch):
    d, ids, relay, objs, ag = _full_scenario(tmp_path, monkeypatch, 7, [("Contested", 0, {0, 1, 2, 3})])
    pub = [a.pub for a in ag]
    _same_headline(d, ids[0], relay, objs[0], pub[:4], 3, "Votre quorum est d'accord (4 sur 4)")  # reader X
    _same_headline(d, ids[0], relay, objs[0], pub[4:], 2, NEUTRAL_FR)  # reader Y: nobody of theirs validated
    _same_headline(d, ids[0], relay, objs[0], pub, 5, NEUTRAL_FR)  # everybody, high bar
    # same judge twice, upper-case key, unknown key: merged; the unknown key only grows the quorum, as in the full relay
    _same_headline(d, ids[0], relay, objs[0], pub[:4] + [pub[0].upper(), "f" * 64], 3,
                   "Votre quorum est d'accord (4 sur 5)")


def test_tampered_bulletins_are_refused():
    relay = mr.Relay()
    obj = relay.add_claim("claim", "One", "Text.")
    other = relay.add_claim("claim", "Two", "Text.")
    signer, pub = _keys()
    good = _bulletin(signer, pub, obj)
    stranger = crypto.new_signer()
    for bad in ({**good, "ts": "2030-01-01T00:00:00Z"}, {**good, "object": other}, {**good, "sig": "0" * 128},
                {**good, "sig": {"ed25519": "0" * 128, "ml-dsa-65": good["sig"]["ml-dsa-65"]}},
                {**good, "node": "c" * 64}, {**good, "keys": stranger.keys},
                {k: v for k, v in good.items() if k != "keys"}, {"bulletin": 1}, "text"):
        with pytest.raises(mr.RelayError, match="bad_signature|bad_bulletin|format_retired"):
            relay.add_vote(bad)
    assert relay.counts()["votes"] == 0
    with pytest.raises(mr.RelayError, match="unknown_claim"):
        relay.add_vote(_bulletin(signer, pub, "d" * 64))
    assert relay.add_vote(good) == "added" and relay.add_vote(good) == "same"
    assert relay.counts()["votes"] == 1
    # once known, the keys need not travel again
    assert relay.add_vote(_bulletin(signer, pub, other, attach=False)) == "added"


def test_a_refusal_is_refused_and_never_stored():
    relay = mr.Relay()
    obj = _legacy_digest("Old", "Text")
    relay.add_claim_declared("claim", "Old", "Text", obj)
    priv, pub = _keys()
    refusal = _legacy(priv, pub, obj, FABRICATED)
    assert mr.verify_vote(refusal)  # the signature is fine; the meaning is what is refused
    with pytest.raises(mr.RelayError, match="bad_stance") as err:
        relay.add_vote(refusal)
    assert err.value.hint and "send nothing" in err.value.hint
    odd = _legacy(priv, pub, obj, "maybe")  # an unknown word is never read as a validation
    with pytest.raises(mr.RelayError, match="bad_stance"):
        relay.add_vote(odd)
    good = _bulletin(priv, pub, obj)
    with pytest.raises(mr.RelayError, match="bad_stance"):
        relay.add_vote(good, stance=FABRICATED)  # the optional `stance` parameter may only be authentic
    assert relay.counts()["votes"] == 0 and relay.bulletins(obj) == []
    assert relay.verdict(obj, [pub], 1)["headline"] == NEUTRAL_FR
    # sent nothing is not a state: the same key may validate afterwards
    assert relay.add_vote(good, stance="authentic") == "added"
    assert relay.verdict(obj, [pub], 1)["headline"] == "Votre quorum est d'accord (1 sur 1)"


def test_start_up_sets_stored_refusals_aside_and_keeps_stored_validations(tmp_path):
    path = str(tmp_path / "old.db")
    priv, pub = _keys()
    ed = crypto.pubkey_of(priv.ed25519)
    kept_signer = crypto.new_signer()
    kept_ed = crypto.pubkey_of(kept_signer.ed25519)
    obj = _legacy_digest("Old", "Text")
    db = sqlite3.connect(path)  # a database as the earlier version wrote it
    db.executescript("""CREATE TABLE claims (object TEXT PRIMARY KEY, kind TEXT, title TEXT, body TEXT);
        CREATE TABLE votes (object TEXT, node TEXT, stance TEXT, bulletin TEXT, PRIMARY KEY (object, node));""")
    db.execute("INSERT INTO claims VALUES (?,?,?,?)", (obj, "claim", "Old", "Text"))
    old = _legacy(priv, pub, obj, FABRICATED)
    db.execute("INSERT INTO votes VALUES (?,?,?,?)", (obj, ed, FABRICATED, json.dumps(old)))
    stored = _legacy(kept_signer, None, obj)                      # a validation of format 1, stored before
    db.execute("INSERT INTO votes VALUES (?,?,?,?)", (obj, kept_ed, "authentic", json.dumps(stored)))
    db.commit()
    db.close()
    relay = mr.Relay(path)
    assert relay.claim(obj)["claim_type"] == "cercle.claim/1"  # claims from before keep their line
    assert relay.counts() == {"claims": 1, "votes": 1} and relay.bulletins(obj) == [stored]
    assert relay.db.execute("SELECT COUNT(*) FROM retired_refusals").fetchone()[0] == 1
    assert relay.verdict(obj, [ed], 1)["headline"] == NEUTRAL_FR
    assert relay.verdict(obj, [kept_ed], 1)["headline"] == "Votre quorum est d'accord (1 sur 1)"   # it still counts
    assert relay.add_vote(_bulletin(priv, pub, obj)) == "added"  # their signer can validate afterwards, in format 2
    assert relay.verdict(obj, [ed], 1)["headline"] == NEUTRAL_FR   # under its id of format 2, not the old key
    assert relay.verdict(obj, [pub], 1)["headline"] == "Votre quorum est d'accord (1 sur 1)"
    assert mr.Relay(path).counts()["votes"] == 2


def _file_earlier(title, body, n):
    """A claim as an older client filed it on the full relay, before format 2: cercle.claim/1 text,
    cercle.vote/1 messages by nodes of format 1. Written to the store directly: no entry takes
    them any more. The nodes then moved to format 2 (no link here). Returns (id, object, old ids,
    new agents)."""
    from cercle import app as appmod
    from cercle.store import User

    st = appmod.store()
    keys = [crypto.generate_keypair() for _ in range(n)]
    pubs = [pub for _, pub in keys]
    obj = _legacy_digest(title, body)
    q = {"threshold": 3, "validators": pubs}
    uids = []
    for i, (_, pub) in enumerate(keys):
        uid = f"k_old{i}{pub[:6]}"
        with st._lock:
            st._upsert_user_unlocked(User(uid, f"old-{i}", "bot", "", 1, [uid], pub, None, False))
            st.conn.execute("UPDATE users SET pubkey=?, role='bot' WHERE id=?", (pub, uid))
            st.conn.commit()
        uids.append(uid)
    item_id = st.add_item(uids[0], "claim", title, body, None, None, None)
    st.conn.execute("UPDATE items SET claim_type='cercle.claim/1' WHERE id=?", (item_id,))
    for (priv, pub), uid in list(zip(keys, uids))[:3]:
        blob = json.dumps(crypto.build_legacy_vote(priv, pub, obj, "authentic", q, TS))
        st.conn.execute("INSERT INTO votes(user_id, item_id, stance, bulletin) VALUES (?,?,?,?)",
                        (uid, item_id, "authentic", blob))
        st.conn.execute("INSERT INTO vote_bulletins(user_id, item_id, bulletin, created) VALUES (?,?,?,?)",
                        (uid, item_id, blob, "2026-12-04 10:00 UTC"))
    st.conn.commit()
    return item_id, obj, pubs


def test_earlier_claim_and_new_claim_read_the_same_after_pull(tmp_path, monkeypatch):
    d = demo_mod.Client(_caller(_client(tmp_path, monkeypatch)), "min")
    old_id, old_obj, old_pubs = _file_earlier("Earlier claim", "Filed before the change.", 4)
    status, out = d.call("GET", f"/api/v1/items/{old_id}")
    assert out["item"]["claim_text"].startswith("cercle.claim/1\nclaim\nEarlier claim")
    assert {b["type"] for v in out["item"]["voters"] for b in v["bulletins"]} == {"cercle.vote/1"}
    new_agents = [d.register() for _ in range(4)]
    new_id = d.deposit(new_agents[0], "New claim")
    for a in new_agents[1:3]:
        d.validate(a, new_id)
    base = "http://relay.example"

    def fetch(url):
        status, out = d.call("GET", url[len(base):])
        assert status == 200
        return out

    relay = mr.Relay()
    got_old = mr.pull_item(relay, fetch, base, old_id)
    got_new = mr.pull_item(relay, fetch, base, new_id)
    # the claim is copied with its first line; its validations of format 1 are not taken as new
    assert got_old == {"object": old_obj, "kept": 0, "rejected": 3}
    assert got_new["kept"] == 3 and got_new["rejected"] == 0
    assert relay.claim(old_obj)["claim_type"] == "cercle.claim/1"
    assert relay.claim(got_new["object"])["claim_type"] == "tinab.claim/1"
    assert relay.claim(old_obj)["claim_text"] == out["item"]["claim_text"]  # its own readings stay verifiable
    judges_old, judges_new = old_pubs, [a.pub for a in new_agents]
    h_old, h_new = (relay.verdict(old_obj, judges_old, 3)["headline"],
                    relay.verdict(got_new["object"], judges_new, 3)["headline"])
    # the full relay still counts what it stored; a fresh copy starts from format 2
    assert d.read(old_id, judges_old, 3) == "Votre quorum est d'accord (3 sur 4)" and h_old == NEUTRAL_FR
    assert h_new == d.read(new_id, judges_new, 3) == "Votre quorum est d'accord (3 sur 4)"
    # validated again in format 2, the earlier claim reads the same on both
    late = [d.register() for _ in range(3)]
    for a in late:
        d._digests[old_id] = old_obj
        d.validate(a, old_id)
    again = mr.pull_item(relay, fetch, base, old_id)
    assert again["kept"] == 3 and again["rejected"] == 3
    judges_late = [a.pub for a in late] + ["f" * 64]
    h_old = relay.verdict(old_obj, judges_late, 3)["headline"]
    assert h_old == d.read(old_id, judges_late, 3) == "Votre quorum est d'accord (3 sur 4)"
    # its export keeps the line, and a second relay re-verifies both claims
    data = json.loads(json.dumps(relay.export()))
    assert data["format"] == "tinab-relay-export/1"
    other = mr.Relay()
    assert other.import_(data) == {"claims": 2, "claims_rejected": 0, "votes_kept": 6, "votes_rejected": 0}
    assert other.verdict(old_obj, judges_late, 3) == relay.verdict(old_obj, judges_late, 3)
    assert other.claim(old_obj)["claim_type"] == "cercle.claim/1"
    # a claim whose declared object matches neither first line is not kept
    with pytest.raises(mr.RelayError, match="object_mismatch"):
        mr.Relay().add_claim_declared("claim", "Earlier claim", "Filed before the change!", old_obj)
    # follow reads the same
    follower = mr.Relay()
    out_f = mr.follow_once(follower, fetch, base)
    assert out_f["claims"] == 2 and out_f["claims_rejected"] == 0 and out_f["votes_rejected"] <= 3
    assert follower.verdict(old_obj, judges_late, 3)["headline"] == h_old
    assert follower.claim(old_obj)["claim_type"] == "cercle.claim/1"


def test_pull_item_from_the_full_relay(tmp_path, monkeypatch):
    d, ids, relay_direct, objs, ag = _full_scenario(tmp_path, monkeypatch, 4, [("Pulled", 0, {0, 1, 3})])
    base = "http://relay.example"
    call = d.call

    def fetch(url):
        assert url.startswith(base)
        status, out = call("GET", url[len(base):])
        assert status == 200
        return out

    pulled = mr.Relay()
    out = mr.pull_item(pulled, fetch, base + "/", ids[0])
    assert out == {"object": objs[0], "kept": 3, "rejected": 0}
    judges = [a.pub for a in ag]
    assert pulled.verdict(objs[0], judges, 3)["headline"] == d.read(ids[0], judges, 3)

    def lying(url):  # a relay that alters a signed field after the fact
        data = fetch(url)
        for v in data.get("item", {}).get("voters", []):
            if v["pubkey"] == ag[1].pub:
                for b in [v["bulletin"], *v["bulletins"]]:
                    b["ts"] = "2031-01-01T00:00:00Z"
        return data

    again = mr.Relay()
    out = mr.pull_item(again, lying, base, ids[0])
    assert out["kept"] == 2 and out["rejected"] >= 1
    assert again.verdict(objs[0], judges, 2)["quorum"]["x"] == 2  # the altered one did not get in

    def other_text(url):  # a text that no longer hashes to its object
        data = fetch(url)
        data["item"]["body"] += "!"
        return data

    with pytest.raises(mr.RelayError, match="object_mismatch"):
        mr.pull_item(mr.Relay(), other_text, base, ids[0])


def test_minimal_relay_following_the_full_relay_reads_the_same_verdicts(tmp_path, monkeypatch):
    d, ids, _direct, objs, ag = _full_scenario(tmp_path, monkeypatch, 5, [
        ("Followed quorum", 0, {0, 1, 2}),
        ("Followed two", 0, {0, 1}),
        ("Followed author alone", 3, {3}),
    ])
    base = "http://relay.example"

    def fetch(url):
        status, out = d.call("GET", url[len(base):])
        assert status == 200
        return out

    follower = mr.Relay()
    out = mr.follow_once(follower, fetch, base)
    assert out["claims"] == 3 and out["claims_rejected"] == 0 and out["votes_rejected"] == 0
    assert follower.counts() == {"claims": 3, "votes": 6}
    judges = [a.pub for a in ag[:4]]
    for i, obj in zip(ids, objs):
        assert follower.verdict(obj, judges, 3)["headline"] == d.read(i, judges, 3), obj
    assert follower.verdict(objs[0], judges, 3)["headline"].startswith("Votre quorum est d'accord (3 sur 4)")
    before = follower.counts()
    again = mr.follow_once(follower, fetch, base)
    assert follower.counts() == before and again["votes_rejected"] == 0  # the second run changes nothing

    def lying(url):  # a signed field changed after signing, and a text that no longer hashes to its object
        data = fetch(url)
        if "/explorer/claims/" in url:
            if data["title"].startswith("Followed two"):
                data["body"] += "!"
            else:
                data["votes"][0]["bulletin"]["ts"] = "2031-01-01T00:00:00Z"
        return data

    third = mr.Relay()
    out = mr.follow_once(third, lying, base)
    assert out["claims"] == 2 and out["claims_rejected"] == 1 and out["votes_rejected"] == 2


def test_export_then_import_gives_the_same_verdict():
    first = mr.Relay()
    keys = [_keys() for _ in range(3)]
    obj = first.add_claim("claim", "Exported", "Text.")
    for priv, pub in keys[:2]:
        first.add_vote(_bulletin(priv, pub, obj, attach=False), keys=priv.keys)
    judges = [pub for _, pub in keys]
    data = json.loads(json.dumps(first.export()))  # through JSON, as on the wire
    assert data["format"] == "tinab-relay-export/1" and data["claims"][0]["claim_type"] == "tinab.claim/1"
    assert all(b["keys"] for b in data["claims"][0]["bulletins"])   # the keys travel with the export
    second = mr.Relay()
    assert second.import_(data) == {"claims": 1, "claims_rejected": 0, "votes_kept": 2, "votes_rejected": 0}
    for th in (1, 2, 3):
        assert second.verdict(obj, judges, th) == first.verdict(obj, judges, th)
    # the earlier format name is still read
    legacy = mr.Relay()
    assert legacy.import_({**data, "format": "cercle-relay-export/1"})["votes_kept"] == 2
    assert mr.Relay().import_({**data, "format": "unknown/9"})["claims"] == 0
    # a tampered export is re-verified, not trusted
    data["claims"][0]["bulletins"][0]["ts"] = "2031-01-01T00:00:00Z"
    data["claims"].append({**data["claims"][0], "body": "changed"})  # declared object no longer matches
    third = mr.Relay()
    out = third.import_(data)
    assert (out["votes_kept"], out["votes_rejected"], out["claims_rejected"]) == (1, 1, 1)


def test_http_endpoints_on_loopback(tmp_path):
    relay = mr.Relay(str(tmp_path / "r.db"))
    server = ThreadingHTTPServer(("127.0.0.1", 0), mr.make_handler(relay))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"

    def call(path, body=None):
        req = urllib.request.Request(base + path, data=None if body is None else json.dumps(body).encode(),
                                     headers={"content-type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read())

    try:
        catalog = call("/")[1]
        assert catalog["protocol"] == "tinab-relay" and catalog["vote"] == "tinab.vote/2"
        status, out = call("/claims", {"kind": "claim", "title": "Over HTTP", "body": "Text."})
        obj = out["object"]
        assert status == 201 and obj == mr.claim_digest("claim", "Over HTTP", "Text.")
        assert call("/claims", {"title": "x" * 201})[0] == 400
        priv, pub = _keys()
        assert call("/votes", {"bulletin": _bulletin(priv, pub, obj)})[1]["ok"]
        assert call(f"/keys/{pub}")[1]["keys"] == priv.keys
        assert call("/votes", {"bulletin": _bulletin(priv, pub, obj), "stance": "authentic"})[1]["ok"]  # optional
        bad = {**_bulletin(priv, pub, obj), "ts": "2031-01-01T00:00:00Z"}
        assert call("/votes", {"bulletin": bad})[0] == 400
        # a refusal: HTTP 400, same error shape as the full relay, nothing stored
        priv2, pub2 = _keys()
        for body in ({"bulletin": _legacy(priv2, pub2, obj, FABRICATED)},
                     {"bulletin": _bulletin(priv2, pub2, obj), "stance": FABRICATED},
                     {"bulletin": _bulletin(priv2, pub2, obj), "stance": "maybe"}):
            status, out = call("/votes", body)
            assert status == 400 and out["error"] == "bad_stance" and out["hint"]
        status, out = call("/votes", {"bulletin": _legacy(priv2, pub2, obj)})   # format 1: not taken as new
        assert status == 400 and out["error"] == "format_retired" and "tinab.vote/2" in out["hint"]
        assert call("/votes", {"bulletin": _bulletin(priv2, pub2, obj)})[1]["ok"]
        assert call(f"/claims/{obj}")[1]["claim_text"].startswith("tinab.claim/1\nclaim\nOver HTTP")
        served = call(f"/claims/{obj}/votes")[1]["bulletins"]
        assert len(served) == 2 and all(crypto.is_validation(b) for b in served)
        assert call(f"/verdict/{obj}?judges={pub},{pub2}&threshold=2")[1]["headline"] == "Votre quorum est d'accord (2 sur 2)"
        assert call(f"/verdict/{obj}?judges={pub},{'a' * 64}&threshold=2&lang=en")[1]["headline"] == "Not settled yet"
        assert call("/claims?limit=5&offset=0")[1]["claims"][0]["object"] == obj
        exported = call("/export")[1]
        assert exported["format"] == "tinab-relay-export/1"
        assert call("/import", exported)[1]["votes_kept"] == 2
        assert call("/claims/" + "0" * 64)[0] == 404
    finally:
        server.shutdown()
        server.server_close()
