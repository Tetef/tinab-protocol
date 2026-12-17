"""A relay without ML-DSA-65 (cryptography older than 48, vendor/ missing): it starts, keeps what
was stored, signs and accepts nothing of format 2, and says so in /api/v1/health.

With ML-DSA-65 present these tests turn it off; without it (the suite then runs only this file,
see conftest.py) they run as they are."""

from __future__ import annotations

import json

import pytest

from cercle import crypto
from cercle import store as storemod
from cercle.store import Store, User, claim_digest


@pytest.fixture
def no_mldsa(monkeypatch):
    if crypto.MLDSA_AVAILABLE:
        monkeypatch.setattr(crypto, "MLDSA_AVAILABLE", False)
        monkeypatch.setattr(storemod, "MLDSA_AVAILABLE", False)
    return True


def _held_v1(st):
    priv, pub = crypto.generate_keypair()
    uid = "k_" + pub[:12]
    with st._lock:
        st._upsert_user_unlocked(User(uid, "Held", "mobile", "", 1, [uid], pub, None, False))
        st.conn.execute("UPDATE users SET pubkey=? WHERE id=?", (pub, uid))
        st.conn.execute("INSERT OR REPLACE INTO secrets(user_id, privkey, mldsa) VALUES (?,?,'')", (uid, priv))
        st.conn.commit()
    return uid, priv, pub


def test_the_relay_starts_keeps_format_1_and_takes_nothing_new(tmp_path, no_mldsa):
    st = Store(tmp_path / "c.db")
    uid, priv, pub = _held_v1(st)
    item = st.add_item(uid, "claim", "Stored before", "text", None, None, None)
    digest = claim_digest(st.item(item))
    v1 = crypto.build_vote_v1(priv, pub, digest, {"threshold": 1, "validators": [pub]}, "2026-12-05T10:00:00Z")
    assert crypto.verify_vote(v1, pub=pub, digest=digest)               # format 1 still verifies
    assert crypto.is_retired(v1)                                         # and is not taken as new
    fake = {**v1, "type": crypto.VOTE_TYPE, "sig": {"ed25519": v1["sig"], "ml-dsa-65": "A" * 4412}}
    assert not crypto.verify_vote(fake, pub=pub, digest=digest, keys={"ed25519": pub, "ml-dsa-65": "A" * 2603})
    with pytest.raises(RuntimeError, match="cryptography >= 48"):
        crypto.generate_mldsa_seed()
    st.close()
    again = Store(tmp_path / "c.db")                                     # the migration waits
    assert again.upgraded_at_start == 0 and again.user(uid).pubkey == pub
    assert again.format_counts()["held_keys_format_1"] == 1


def test_health_says_ml_dsa_is_missing(tmp_path, monkeypatch, no_mldsa):
    from fastapi.testclient import TestClient

    from cercle import app as appmod

    appmod._store = None
    monkeypatch.setattr(appmod, "DATA", tmp_path)
    monkeypatch.setattr(appmod, "UPLOADS", tmp_path / "uploads")
    monkeypatch.setattr(appmod, "DB", tmp_path / "c.db")
    monkeypatch.setattr(appmod, "SECRET_FILE", tmp_path / "session.secret")
    monkeypatch.setattr("cercle.api.MLDSA_AVAILABLE", False, raising=False)
    c = TestClient(appmod.app, base_url="https://test")
    r = c.get("/api/v1/health")
    assert r.status_code == 200
    assert json.loads(r.text)["signing"]["ml_dsa_65"] is False
    assert c.get("/").status_code == 200
