"""End-to-end: a real key signs a claim, bots sign, the seal uses verified Q(v)."""

from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from cercle import app as appmod
from cercle.api import limiter
from cercle.crypto import build_vote, generate_keypair, verify_vote
from cercle.store import Store, claim_digest


def _client(tmp_path: Path, monkeypatch) -> TestClient:
    appmod._store = None
    limiter.reset()
    monkeypatch.setattr(appmod, "DATA", tmp_path)
    monkeypatch.setattr(appmod, "UPLOADS", tmp_path / "uploads")
    monkeypatch.setattr(appmod, "DB", tmp_path / "c.db")
    monkeypatch.setattr(appmod, "SECRET_FILE", tmp_path / "session.secret")
    return TestClient(appmod.app, base_url="https://test")


def test_signed_publish_and_bot_quorum(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    priv, pub = generate_keypair()
    reg = c.post(
        "/api/v1/register",
        json={
            "name": "Camille",
            "phone": "+33670000001",
            "pubkey": pub,
            "privkey": priv,
            "bio": "témoin",
        },
    )
    assert reg.status_code == 200, reg.text
    token = reg.json()["token"]
    uid = reg.json()["me"]["id"]
    auth = {"Authorization": f"Bearer {token}"}
    pubed = c.post(
        "/api/v1/items",
        headers=auth,
        json={
            "title": "La fontaine était allumée à minuit",
            "kind": "claim",
            "body": "cinq appareils",
            "stance": "authentic",
        },
    )
    assert pubed.status_code == 201, pubed.text
    item = pubed.json()["item"]
    iid = item["id"]
    digest = item["object"]
    assert len(digest) == 64

    detail = c.get(f"/api/v1/items/{iid}").json()["item"]
    bots = [v for v in detail["voters"] if (v.get("bulletin") or {}).get("hint", {}).get("node_id", "").startswith("bot_")]
    assert len(bots) == 2   # two of the three example bots validate, the third sends nothing
    for v in bots:
        assert v["verified"] is True
        assert verify_vote(v["bulletin"], digest=digest)
        assert v["bulletin"]["node"] == v["pubkey"]
        assert "item" not in v["bulletin"] or "item_id" in v["bulletin"]["hint"]
        assert v["bulletin"]["q"]["validators"]
    mine = next(v for v in detail["voters"] if v["id"] == uid)
    assert mine["voted"] == "authentic"
    assert mine["bulletin"]
    assert verify_vote(mine["bulletin"], digest=digest)
    hinted = dict(mine["bulletin"])
    hinted["hint"] = dict(mine["bulletin"]["hint"])
    hinted["hint"]["name"] = "imposteur"
    assert verify_vote(hinted)


def test_login_restores_server_keys(tmp_path, monkeypatch):
    monkeypatch.setenv("CERCLE_DEV_OTP", "1")
    c = _client(tmp_path, monkeypatch)
    priv, pub = generate_keypair()
    phone = "+33670000099"
    c.post(
        "/api/v1/register",
        json={"name": "Tetef", "phone": phone, "pubkey": pub, "privkey": priv},
    )
    start = c.post("/api/v1/login", json={"phone": phone})
    assert start.status_code == 200
    code = start.json()["dev_code"]
    back = c.post("/api/v1/login/verify", json={"phone": phone, "code": code})
    assert back.status_code == 200
    keys = back.json()["keys"]
    assert keys["privkey"] == priv and keys["keys"]["ed25519"] == pub    # the same Ed25519 key
    assert keys["format"] == 2 and keys["ml_dsa_seed"] and keys["pubkey"] == back.json()["me"]["pubkey"]
    assert back.json()["me"]["name"] == "Tetef"


def test_resign_makes_legacy_votes_count(tmp_path: Path):
    st = Store(tmp_path / "r.db")
    st.ensure_example_bots()
    st.ensure_all_signing_keys()
    me = st.register_node("Camille", generate_keypair()[1], phone="+33670000002")
    iid = st.add_item(me.id, "claim", "Un oiseau")
    # smash a bulletin into the old unsigned shape
    st.conn.execute(
        "UPDATE votes SET bulletin=? WHERE user_id=? AND item_id=?",
        ('{"type":"cercle.vote/1","node":"bot_sceau","item":1,"stance":"authentic","sig":"00"}', "bot_sceau", iid),
    )
    st.conn.commit()
    assert not verify_vote(st.bulletin("bot_sceau", iid) or {}, digest=claim_digest(st.item(iid)))
    n = st.resign_votes()
    assert n >= 1
    bull = st.bulletin("bot_sceau", iid)
    assert verify_vote(bull, digest=claim_digest(st.item(iid)), keys=st.keys_of)
    assert bull["type"] == "tinab.vote/2"
    st2 = st.item(iid).status
    assert st2.voted_authentic >= 1
