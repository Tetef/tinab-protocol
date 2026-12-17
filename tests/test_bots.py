"""Paid bot quota: writes and identified reads cost; votes never do."""

from pathlib import Path

from fastapi.testclient import TestClient

from cercle import app as appmod
from cercle.api import limiter
from cercle.crypto import Signer, build_vote, generate_keypair, sign
from v2keys import keypair


def _client(tmp_path: Path, monkeypatch) -> TestClient:
    appmod._store = None
    limiter.reset()
    monkeypatch.setattr(appmod, "DATA", tmp_path)
    monkeypatch.setattr(appmod, "UPLOADS", tmp_path / "uploads")
    monkeypatch.setattr(appmod, "DB", tmp_path / "c.db")
    monkeypatch.setattr(appmod, "SECRET_FILE", tmp_path / "session.secret")
    return TestClient(appmod.app, base_url="https://test")


def test_bot_quota_and_free_vote(tmp_path, monkeypatch):
    monkeypatch.setenv("CERCLE_BOT_QUOTA", "2")
    c = _client(tmp_path, monkeypatch)
    priv, pub = generate_keypair()
    r = c.post("/api/v1/bots", json={"name": "Archiviste", "pubkey": pub, "privkey": priv})
    assert r.status_code == 201, r.text
    raw = r.json()["token"]
    assert r.json()["me"]["role"] == "bot"
    assert r.json()["quota"]["quota"] == 2
    auth = {"Authorization": f"Bot {raw}"}
    me = c.get("/api/v1/bots/me", headers=auth)
    assert me.status_code == 200
    assert me.json()["quota"]["used"] == 0

    a = c.get("/api/v1/search?q=fontaine", headers=auth)
    assert a.status_code == 200
    b = c.get("/api/v1/items", headers=auth)
    assert b.status_code == 200
    over = c.get("/api/v1/search?q=convoi", headers=auth)
    assert over.status_code == 402
    assert over.json()["error"] == "quota_exceeded"
    assert over.json()["used"] == 2

    from cercle import app as appmod

    appmod.store().add_item("iris", "claim", "A claim to validate", "text")   # a fresh relay has no item
    items = c.get("/api/v1/items").json()["items"]
    iid = items[0]["id"]
    digest = items[0]["object"]
    held = r.json()["keys"]                  # the relay holds the key: it made the ML-DSA-65 key too
    signer = Signer(priv, held["ml_dsa_seed"])
    assert held["keys"]["ed25519"] == pub and signer.id == held["id"] == r.json()["id"]
    q = {"threshold": 1, "validators": [signer.id]}
    bull = build_vote(signer, digest, q, "2026-08-18T00:00:00Z")
    vote = c.post(
        f"/api/v1/items/{iid}/vote",
        headers=auth,
        json={"bulletin": bull},
    )
    assert vote.status_code == 200, vote.text
    assert vote.json()["ok"] is True


def test_sixteenth_bot_from_one_ip_is_limited(tmp_path, monkeypatch):
    """Fifteen registrations an hour per address: five runs of the three-agent recipe."""
    from cercle.api import BOT_REGISTRATIONS_PER_HOUR

    assert BOT_REGISTRATIONS_PER_HOUR == 15
    c = _client(tmp_path, monkeypatch)
    codes = []
    for i in range(16):
        priv, pub = keypair()
        res = c.post("/api/v1/bots", json={"name": f"b{i}", "pubkey": pub, "keys": priv.keys})
        codes.append(res.status_code)
    assert codes[:15] == [201] * 15
    assert codes[15] == 429
    assert res.json()["error"] == "rate_limited"


def test_a_registered_key_gets_a_new_token_only_with_a_proof(tmp_path, monkeypatch):
    """A public key is public: knowing it must not be enough to take an agent's token, rename the
    agent and lock it out. Until 2026-12-09 registering a known key again did exactly that."""
    monkeypatch.setenv("CERCLE_BOT_QUOTA", "5")
    c = _client(tmp_path, monkeypatch)
    priv, pub = keypair()
    first = c.post("/api/v1/bots", json={"name": "archiviste", "pubkey": pub, "keys": priv.keys})
    assert first.status_code == 201, first.text
    old = {"Authorization": f"Bot {first.json()['token']}"}
    assert c.get("/api/v1/items", headers=old).status_code == 200  # one operation of the quota

    stolen = c.post("/api/v1/bots", json={"name": "renamed", "pubkey": pub, "keys": priv.keys})
    assert stolen.status_code == 409 and stolen.json()["error"] == "key_registered"
    assert "recover/start" in stolen.json()["hint"] and "token" not in stolen.json()
    me = c.get("/api/v1/bots/me", headers=old)
    assert me.status_code == 200 and me.json()["me"]["name"] == "archiviste"  # token and name untouched

    wrong = c.post("/api/v1/bots", json={"name": "renamed", "pubkey": pub, "sig": "00" * 64})
    assert wrong.status_code == 409
    limiter.reset()
    challenge = c.post("/api/v1/recover/start", json={"pubkey": pub}).json()["challenge"]
    half = {"ed25519": sign(priv.ed25519, challenge.encode())}       # Ed25519 alone is not a proof
    assert c.post("/api/v1/bots", json={"name": "renamed", "pubkey": pub, "sig": half}).status_code == 409

    limiter.reset()
    challenge = c.post("/api/v1/recover/start", json={"pubkey": pub}).json()["challenge"]
    proof = priv.sign(challenge.encode(), "tinab.recover/2")
    again = c.post("/api/v1/bots", json={"name": "archiviste", "pubkey": pub, "sig": proof})
    assert again.status_code == 201, again.text
    assert again.json()["quota"]["used"] == 1  # a new token is not a new quota
    new = {"Authorization": f"Bot {again.json()['token']}"}
    assert c.get("/api/v1/bots/me", headers=old).status_code == 401
    assert c.get("/api/v1/bots/me", headers=new).json()["quota"]["used"] == 1
    # one proof, one token
    replay = c.post("/api/v1/bots", json={"name": "archiviste", "pubkey": pub, "sig": proof})
    assert replay.status_code == 409


def test_the_private_key_is_a_proof_for_a_key_the_relay_keeps(tmp_path, monkeypatch):
    """Both private parts of a key of format 2 are the proof: the Ed25519 key alone is not."""
    c = _client(tmp_path, monkeypatch)
    priv, pub = generate_keypair()
    other_priv, _other_pub = generate_keypair()
    first = c.post("/api/v1/bots", json={"name": "a", "pubkey": pub, "privkey": priv})
    assert first.status_code == 201
    new_id, seed = first.json()["id"], first.json()["keys"]["ml_dsa_seed"]
    assert c.post("/api/v1/bots", json={"name": "a", "pubkey": new_id}).status_code == 409
    assert c.post("/api/v1/bots", json={"name": "a", "pubkey": pub, "privkey": priv}).status_code == 409
    assert c.post("/api/v1/bots", json={"name": "a", "pubkey": new_id, "privkey": other_priv,
                                        "ml_dsa_seed": seed}).status_code == 409
    again = c.post("/api/v1/bots", json={"name": "a", "pubkey": new_id, "privkey": priv, "ml_dsa_seed": seed})
    assert again.status_code == 201 and again.json()["id"] == new_id


def test_human_not_a_bot(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    priv, pub = generate_keypair()
    hum = c.post(
        "/api/v1/register",
        json={"name": "Léa", "phone": "+33611112222", "pubkey": pub, "privkey": priv},
    )
    assert hum.status_code == 200
    held = hum.json()["keys"]
    clash = c.post("/api/v1/bots", json={"name": "x", "pubkey": held["id"], "keys": held["keys"]})
    assert clash.status_code == 409
    assert clash.json()["error"] == "not_a_bot"


def test_relays_and_health_flags(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    rel = c.get("/api/v1/relays")
    assert rel.status_code == 200
    assert rel.json()["pipe"] == "relay"
    assert any(s["host"] == "tinab.tech" for s in rel.json()["relays"])
    h = c.get("/api/v1/health").json()
    assert h["pipe"] == "relay"
    assert "otp" not in h and "play" not in h
    assert "POST /bots" in c.get("/api/v1/").json()["endpoints"]


def test_an_agent_of_the_team_registry_is_not_billed(tmp_path, monkeypatch):
    """The standing discussion files about one proposition every ten minutes (owner, 2026-12-16):
    an agent listed in config/swarm-nodes.toml does not use up a quota. Any other bot still does."""
    from test_explorer import Bot

    monkeypatch.setenv("CERCLE_BOT_QUOTA", "1")
    c = _client(tmp_path, monkeypatch)
    ours, theirs = Bot("ours"), Bot("theirs")
    reg = tmp_path / "team.toml"
    reg.write_text(f'[[swarm]]\nname = "council"\nnodes = [\n  {{ name = "ours", pubkey = "{ours.pub}" }},\n]\n',
                   encoding="utf-8")
    monkeypatch.setenv("CERCLE_SWARM_NODES", str(reg))
    for _ in range(4):
        assert c.get("/api/v1/items", headers=ours.head).status_code == 200
    assert c.get("/api/v1/bots/me", headers=ours.head).json()["quota"]["used"] == 0
    assert c.get("/api/v1/items", headers=theirs.head).status_code == 200
    assert c.get("/api/v1/items", headers=theirs.head).status_code == 402
