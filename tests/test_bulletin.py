"""Paper-faithful vote: node = id of the keys, object = SHA, Q(v) signed, hint is not."""

from datetime import datetime, timezone
from pathlib import Path

from cercle.crypto import (
    build_legacy_vote,
    build_vote_v1,
    canonical_vote,
    generate_keypair,
    is_validation,
    verify_vote,
)
from v2keys import build_vote, keypair
from cercle.store import Store, claim_digest


def test_keypair_sign_verify():
    priv, pub = keypair()
    q = {"threshold": 3, "validators": [pub, "aa" * 32]}
    body = build_vote(
        priv,
        pub,
        "ab" * 32,
        q,
        "2026-08-16T12:00:00Z",
    )
    keys = {pub: priv.keys}
    assert not verify_vote(body, pub=pub)                      # without the two public keys: no
    assert verify_vote(body, pub=pub, digest="ab" * 32, stance="authentic", keys=keys)
    assert not verify_vote(body, pub=pub, stance="fabricated", keys=keys)
    tampered = dict(body)
    tampered["object"] = "cd" * 32
    assert not verify_vote(tampered, pub=pub, keys=keys)
    hinted = dict(body)
    hinted["hint"] = {"name": "Camille", "item_id": 99, "bio": "x", "node_id": "k_abc"}
    assert verify_vote(hinted, pub=pub, keys=keys)
    hinted["hint"]["name"] = "imposteur"
    assert verify_vote(hinted, pub=pub, keys=keys)
    assert "name" not in canonical_vote(body).decode()
    assert "hint" not in canonical_vote(hinted).decode()


def test_store_signs_with_q_and_object_sha(tmp_path: Path):
    st = Store(tmp_path / "b.db")
    st.ensure_example_bots()
    me = st.register_node("Camille", generate_keypair()[1], phone="+33620000011")
    iid = st.add_item(me.id, "claim", "La fontaine était allumée", "à minuit")
    bull = st.bulletin("bot_sceau", iid)
    assert bull
    assert bull["type"] == "tinab.vote/2"
    assert "stance" not in bull
    assert len(bull["node"]) == 64
    assert set(bull["sig"]) == {"ed25519", "ml-dsa-65"}
    assert bull["object"] == claim_digest(st.item(iid))
    assert bull["q"]["threshold"] >= 1
    assert bull["q"]["validators"]
    assert bull["hint"]["node_id"] == "bot_sceau"
    assert bull["hint"]["name"]
    assert verify_vote(bull, keys=st.keys_of)
    assert "item" not in bull or bull.get("item") is None or "item_id" in bull["hint"]


def test_client_signed_vote_roundtrip(tmp_path: Path):
    st = Store(tmp_path / "c.db")
    priv, pub = keypair()
    me = st.register_node("Camille", pub, phone="+33620000012", keys=priv.keys)
    iid = st.add_item(me.id, "claim", "Un oiseau sur le toit")
    it = st.item(iid)
    q = st.quorum_of(me.id)
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    bull = build_vote(priv, pub, claim_digest(it), q, ts)
    assert st.cast(me.id, iid, "authentic", bulletin=bull)
    stored = st.bulletin(me.id, iid)
    assert stored["hint"]["item_id"] == iid
    assert stored["hint"]["name"] == "Camille"
    assert verify_vote(stored, pub=pub, keys=st.keys_of)
    assert not st.cast(me.id, iid, "fabricated", bulletin=bull)


def test_a_message_of_format_1_is_not_taken_as_new(tmp_path: Path):
    st = Store(tmp_path / "d.db")
    priv, pub = keypair()
    me = st.register_node("Camille", pub, phone="+33620000013", keys=priv.keys)
    iid = st.add_item(me.id, "claim", "Le pont est ouvert")
    ed_priv, ed_pub = generate_keypair()
    old = build_vote_v1(ed_priv, ed_pub, claim_digest(st.item(iid)), {"threshold": 1, "validators": [pub]},
                        "2026-12-11T10:00:00Z")
    assert verify_vote(old, pub=ed_pub)              # it still verifies, as a stored message would
    assert not st.cast(me.id, iid, "authentic", bulletin=old)
    assert st.bulletin(me.id, iid) is None


def test_vote_message_has_six_keys_and_no_stance():
    priv, pub = keypair()
    q = {"threshold": 1, "validators": [pub]}
    body = build_vote(priv, pub, "ab" * 32, q, "2026-12-08T12:00:00Z")
    assert set(body) == {"type", "node", "object", "q", "ts", "sig"}
    assert body["type"] == "tinab.vote/2"
    assert "stance" not in canonical_vote(body).decode()
    assert '"sig"' not in canonical_vote(body).decode()
    assert verify_vote(body, pub=pub, digest="ab" * 32, keys={pub: priv.keys})
    assert not verify_vote(body, stance="fabricated", keys={pub: priv.keys})
    attached = build_vote(priv, pub, "ab" * 32, q, "2026-12-08T12:00:00Z", attach_keys=True)
    assert set(attached) == {"type", "node", "object", "q", "ts", "sig", "keys"}
    assert canonical_vote(attached) == canonical_vote(body)    # the keys are not signed: their hash is the id
    assert verify_vote(attached, digest="ab" * 32)
    assert is_validation(body)


def test_legacy_vote_still_verifies_and_only_authentic_counts():
    priv, pub = generate_keypair()
    q = {"threshold": 1, "validators": [pub]}
    ts = "2026-08-16T12:00:00Z"
    old = build_legacy_vote(priv, pub, "ab" * 32, "authentic", q, ts)
    assert old["type"] == "cercle.vote/1" and old["stance"] == "authentic"
    assert verify_vote(old, pub=pub, stance="authentic")
    assert is_validation(old)
    refusal = build_legacy_vote(priv, pub, "ab" * 32, "fabricated", q, ts)
    assert verify_vote(refusal, pub=pub, stance="fabricated")
    assert not is_validation(refusal)
