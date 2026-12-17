"""Self-custody: no private key on the relay, recover by signed challenge."""

import hashlib
from pathlib import Path

from fastapi.testclient import TestClient

from cercle import app as appmod
from cercle.api import limiter
from cercle.crypto import build_vote_v1 as build_vote, generate_keypair, sign
from cercle.mnemonic import entropy_to_mnemonic
from cercle.store import Store, RECOVER_TYPE


def _client(tmp_path: Path, monkeypatch) -> TestClient:
    appmod._store = None
    limiter.reset()
    monkeypatch.setattr(appmod, "DATA", tmp_path)
    monkeypatch.setattr(appmod, "UPLOADS", tmp_path / "uploads")
    monkeypatch.setattr(appmod, "DB", tmp_path / "c.db")
    monkeypatch.setattr(appmod, "SECRET_FILE", tmp_path / "session.secret")
    return TestClient(appmod.app, base_url="https://test")


def _phone_for(key: str) -> str:
    n = int(hashlib.sha256(key.encode()).hexdigest(), 16) % 10**8
    return f"+338{n:08d}"


def test_self_custody_keeps_pubkey_and_hides_priv(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    priv, pub = generate_keypair()
    words = entropy_to_mnemonic(bytes.fromhex(priv))
    assert len(words.split()) == 24
    r = c.post(
        "/api/v1/register",
        json={
            "name": "Iris",
            "phone": _phone_for(pub),
            "pubkey": pub,
            "bio": "garde locale",
        },
    )
    assert r.status_code == 200, r.text
    keys = r.json()["keys"]
    assert keys["pubkey"] == pub
    assert keys["privkey"] in (None, "")
    assert keys["custody"] == "self"
    auth = {"Authorization": f"Bearer {r.json()['token']}"}
    me = c.get("/api/v1/me", headers=auth).json()
    assert me["keys"]["custody"] == "self"
    assert me["keys"]["privkey"] in (None, "")
    assert me["me"]["pubkey"] == pub
    st = Store(tmp_path / "c.db")
    st.ensure_all_signing_keys()
    again = st.user_by_pubkey(pub)
    assert again is not None
    assert again.pubkey == pub
    assert st.export_keys(again.id)["custody"] == "self"


def test_recover_with_signed_challenge(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    priv, pub = generate_keypair()
    c.post(
        "/api/v1/register",
        json={"name": "Malik", "phone": _phone_for(pub), "pubkey": pub},
    )
    start = c.post("/api/v1/recover/start", json={"pubkey": pub})
    assert start.status_code == 200, start.text
    challenge = start.json()["challenge"]
    assert challenge.startswith(RECOVER_TYPE)
    assert pub in challenge
    bad = c.post(
        "/api/v1/recover/finish",
        json={"pubkey": pub, "sig": "00" * 64},
    )
    assert bad.status_code == 400
    sig = sign(priv, challenge.encode())
    ok = c.post("/api/v1/recover/finish", json={"pubkey": pub, "sig": sig})
    assert ok.status_code == 200, ok.text
    assert ok.json()["token"]
    assert ok.json()["me"]["pubkey"] == pub
    assert ok.json()["keys"]["custody"] == "self"


def test_login_self_custody_does_not_invent_a_key(tmp_path, monkeypatch):
    monkeypatch.setenv("CERCLE_DEV_OTP", "1")
    c = _client(tmp_path, monkeypatch)
    priv, pub = generate_keypair()
    phone = _phone_for(pub)
    c.post("/api/v1/register", json={"name": "Léa", "phone": phone, "pubkey": pub})
    start = c.post("/api/v1/login", json={"phone": phone})
    code = start.json()["dev_code"]
    back = c.post("/api/v1/login/verify", json={"phone": phone, "code": code})
    assert back.status_code == 200
    assert back.json()["keys"]["pubkey"] == pub
    assert back.json()["keys"]["privkey"] in (None, "")
    assert back.json()["keys"]["custody"] == "self"
    # unused but documents that the 24 words still match
    assert entropy_to_mnemonic(bytes.fromhex(priv)).count(" ") == 23


def test_search_returns_items_from_whole_archive(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    priv, pub = generate_keypair()
    a = c.post(
        "/api/v1/register",
        json={
            "name": "Ada",
            "phone": _phone_for(pub),
            "pubkey": pub,
            "privkey": priv,
        },
    )
    auth_a = {"Authorization": f"Bearer {a.json()['token']}"}
    made = c.post(
        "/api/v1/items",
        headers=auth_a,
        json={
            "title": "Licorne rose dans le métro",
            "body": "trois témoins à Châtelet",
            "kind": "claim",
        },
    )
    assert made.status_code == 201, made.text
    priv2, pub2 = generate_keypair()
    b = c.post(
        "/api/v1/register",
        json={
            "name": "Bo Labo",
            "phone": _phone_for(pub2),
            "pubkey": pub2,
            "privkey": priv2,
        },
    )
    auth_b = {"Authorization": f"Bearer {b.json()['token']}"}
    hit = c.get("/api/v1/search?q=Licorne", headers=auth_b)
    assert hit.status_code == 200
    titles = [it["title"] for it in hit.json()["items"]]
    assert any("Licorne" in t for t in titles)
    people = c.get("/api/v1/search?q=Labo", headers=auth_a)
    assert any(n["name"] == "Bo Labo" for n in people.json()["nodes"])
    assert all("phone" not in n for n in people.json()["nodes"])
    empty = c.get("/api/v1/search?q=", headers=auth_a)
    assert empty.json()["nodes"] == []
    assert empty.json()["items"] == []
    short = c.get("/api/v1/search?q=L", headers=auth_a)
    assert short.json()["nodes"] == []
    assert short.json()["items"] == []
    wild = c.get("/api/v1/search?q=%", headers=auth_a)
    assert wild.status_code == 200
    assert len(wild.json()["items"]) <= 40
    assert len(wild.json()["nodes"]) <= 40
    # literal % is escaped: must not dump the whole archive
    assert not any("Licorne" in (it.get("title") or "") for it in wild.json()["items"])
    quote = c.get("/api/v1/search?q=metro'", headers=auth_a)
    assert quote.status_code == 200


def test_register_existing_pubkey_without_priv_is_rejected(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    priv, pub = generate_keypair()
    first = c.post(
        "/api/v1/register",
        json={"name": "Iris", "phone": _phone_for(pub), "pubkey": pub},
    )
    uid = first.json()["me"]["id"]
    hijack = c.post(
        "/api/v1/register",
        json={"name": "Voleur", "phone": "+33619998877", "pubkey": pub},
    )
    assert hijack.status_code == 409
    assert hijack.json()["error"] == "already_registered"
    again = c.post(
        "/api/v1/register",
        json={"name": "Iris", "pubkey": pub, "privkey": priv},
    )
    assert again.status_code == 200
    assert again.json()["me"]["id"] == uid


def test_self_custody_publish_needs_valid_bulletin(tmp_path, monkeypatch):
    from v2keys import build_vote as build_vote2, keypair

    c = _client(tmp_path, monkeypatch)
    # a node of format 1 (an Ed25519 key alone, kept by its holder) can sign nothing new
    old_priv, old_pub = generate_keypair()
    old = c.post("/api/v1/register", json={"name": "Ancien", "phone": _phone_for(old_pub), "pubkey": old_pub})
    old_auth = {"Authorization": f"Bearer {old.json()['token']}"}
    v1 = build_vote(old_priv, old_pub, "ab" * 32, {"threshold": 1, "validators": [old_pub]}, "2026-12-11T00:00:00Z")
    gone = c.post("/api/v1/items", headers=old_auth,
                  json={"title": "x", "body": "", "kind": "document", "sha256": "ab" * 32, "bulletin": v1})
    assert gone.status_code == 400 and gone.json()["error"] == "format_retired", gone.text
    priv, pub = keypair()
    r = c.post(
        "/api/v1/register",
        json={"name": "Camille", "phone": _phone_for(pub), "pubkey": pub, "keys": priv.keys},
    )
    auth = {"Authorization": f"Bearer {r.json()['token']}"}
    before = c.get("/api/v1/items").json()["total"]
    bare = c.post(
        "/api/v1/items",
        headers=auth,
        json={"title": "Sans signature", "body": "non", "kind": "claim"},
    )
    assert bare.status_code == 400
    assert bare.json()["error"] == "need_signature"
    assert bare.json()["field"] == "bulletin"
    assert bare.json()["type"] == "tinab.vote/2"
    assert c.get("/api/v1/items").json()["total"] == before
    me = c.get("/api/v1/me", headers=auth).json()["me"]
    from cercle.store import claim_digest, Item

    title, body = "Avec signature", "oui"
    digest = claim_digest(
        Item(0, me["id"], "claim", title, body, None, None, None, "")
    )
    bull = build_vote2(priv, pub, digest, me["q"], "2026-08-17T00:00:00Z")
    bad = dict(bull)
    bad["object"] = "ab" * 32
    refused = c.post(
        "/api/v1/items",
        headers=auth,
        json={"title": title, "body": body, "kind": "claim", "bulletin": bad},
    )
    assert refused.status_code == 400
    assert refused.json()["error"] == "bad_signature"
    assert c.get("/api/v1/items").json()["total"] == before
    ok = c.post(
        "/api/v1/items",
        headers=auth,
        json={"title": title, "body": body, "kind": "claim", "bulletin": bull},
    )
    assert ok.status_code == 201, ok.text
    assert ok.json()["item"]["title"] == title


def test_recover_challenge_is_one_shot(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    priv, pub = generate_keypair()
    c.post("/api/v1/register", json={"name": "Paul", "phone": _phone_for(pub), "pubkey": pub})
    start = c.post("/api/v1/recover/start", json={"pubkey": pub})
    challenge = start.json()["challenge"]
    other = sign(priv, b"cercle.recover/1\n" + pub.encode() + b"\nnot-the-nonce")
    assert c.post("/api/v1/recover/finish", json={"pubkey": pub, "sig": other}).status_code == 400
    sig = sign(priv, challenge.encode())
    assert c.post("/api/v1/recover/finish", json={"pubkey": pub, "sig": sig}).status_code == 200
    reused = c.post("/api/v1/recover/finish", json={"pubkey": pub, "sig": sig})
    assert reused.status_code == 400
