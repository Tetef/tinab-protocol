"""Relay API + hash-only publish + bearer session + invites."""

import hashlib
from pathlib import Path

from fastapi.testclient import TestClient

from datetime import datetime, timezone

from cercle import app as appmod
from cercle.api import limiter
from cercle.crypto import Signer, build_vote, generate_keypair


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
    return f"+339{n:08d}"


def _token(c, name="Nour", key="k", phone=None):
    priv, pub = generate_keypair()
    r = c.post(
        "/api/v1/register",
        json={
            "name": name,
            "pubkey": pub,
            "privkey": priv,
            "phone": phone or _phone_for(key),
            "bio": "témoin",
        },
    )
    assert r.status_code == 200, r.text
    return r.json()["token"], r.json()["me"]["id"]


def test_health_and_list(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    h = c.get("/api/v1/health")
    assert h.status_code == 200
    assert c.head("/api/v1/health").status_code == 200
    body = h.json()
    assert body["voting"] == "scp-s5"
    assert body["ok"] is True
    assert body["nodes"] >= 10
    assert "apk" not in body
    assert c.get("/api/v1/items").json()["total"] == 0   # a fresh relay holds no made-up example
    token, _uid = _token(c, "Nour", "health")
    made = c.post("/api/v1/items", headers={"Authorization": f"Bearer {token}"},
                  json={"title": "A real claim", "body": "text", "kind": "claim"})
    assert made.status_code == 201, made.text
    items = c.get("/api/v1/items").json()
    assert items["total"] >= 1
    assert "views" not in (items["items"][0]["status"] or {})
    one = c.get(f"/api/v1/items/{items['items'][0]['id']}")
    assert one.status_code == 200
    assert "views" in one.json()["item"]["status"]
    cat = c.get("/api/v1/")
    assert cat.status_code == 200
    assert cat.json()["product"] == "Tinab"
    assert cat.json()["protocol"] == "tinab-relay"
    assert cat.json()["limits"]["title"] == 200
    assert cat.json()["limits"]["body"] == 32000
    assert cat.json()["limits"]["file"] == 16 * 1024 * 1024
    assert cat.json()["human"] == "https://tinab.com/"
    assert cat.json()["agents"] == "https://tinab.com/agents"
    assert cat.json()["agents_md"] == "https://tinab.com/AGENTS.md"
    assert cat.json()["llms"] == "https://tinab.com/llms.txt"
    assert cat.json()["contact"] == "contact@consensus.tinab.com"
    assert cat.json()["auth"]["agent"].startswith("Authorization: Bot")
    assert "POST /register" not in cat.json()["endpoints"]
    assert "POST /bots" in cat.json()["endpoints"]


def test_register_vote_and_reject_url(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    priv, pub = generate_keypair()
    r = c.post(
        "/api/v1/register",
        json={
            "name": "Nour",
            "pubkey": pub,
            "privkey": priv,
            "phone": _phone_for(pub),
            "bio": "témoin",
        },
    )
    assert r.status_code == 200, r.text
    token, uid = r.json()["token"], r.json()["me"]["id"]
    assert uid.startswith("k_")
    assert r.json()["keys"]["privkey"] == priv
    auth = {"Authorization": f"Bearer {token}"}
    me = c.get("/api/v1/me", headers=auth)
    assert me.json()["me"]["id"] == uid
    # the relay holds the key: it adds an ML-DSA-65 key, and the id is the hash of both (format 2)
    held = me.json()["keys"]
    assert held["format"] == 2 and held["keys"]["ed25519"] == pub and held["pubkey"] != pub
    assert me.json()["me"]["pubkey"] == held["pubkey"] == held["id"]
    assert me.json()["me"]["q"]["validators"]
    signer = Signer(priv, held["ml_dsa_seed"])
    assert signer.id == held["id"]

    bad = c.post(
        "/api/v1/items",
        headers=auth,
        json={"title": "voir https://docs.google.com/x", "body": "x", "kind": "claim"},
    )
    assert bad.status_code == 400
    assert bad.json()["error"] == "mutable_url"

    digest = "ab" * 32
    ok = c.post(
        "/api/v1/items",
        headers=auth,
        json={"title": "Scan horodaté", "body": "papier", "kind": "document", "sha256": digest},
    )
    assert ok.status_code == 201
    iid = ok.json()["item"]["id"]
    assert ok.json()["item"]["object"] == digest
    detail = c.get(f"/api/v1/items/{iid}").json()["item"]
    assert any(v["id"] == uid and v["voted"] == "authentic" and v.get("bulletin") for v in detail["voters"])
    again = c.post(f"/api/v1/items/{iid}/vote", headers=auth, json={"stance": "fabricated"})
    assert again.status_code == 400
    assert again.json()["error"] == "bad_stance"
    assert again.json()["hint"]
    meq = dict(c.get("/api/v1/me", headers=auth).json()["me"]["q"])
    vals = list(meq.get("validators") or [])
    if len(vals) > 1:
        meq = {"threshold": max(1, int(meq.get("threshold") or 1) - 1), "validators": vals[:-1]}
    later = build_vote(
        signer,
        digest,
        meq,
        datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )
    same_camp = c.post(
        f"/api/v1/items/{iid}/vote",
        headers=auth,
        json={"bulletin": later},
    )
    assert same_camp.status_code == 200, same_camp.text
    assert same_camp.json()["ok"] is True
    listed = c.get(f"/api/v1/items/{iid}").json()["item"]
    mine = next(v for v in listed["voters"] if v["id"] == uid)
    assert len(mine.get("bulletins") or []) >= 2
    same = c.post("/api/v1/register", json={"name": "Autre", "pubkey": pub, "privkey": priv})
    assert same.json()["me"]["id"] == uid          # the Ed25519 key it registered with still finds it


def test_vote_without_csrf_or_bearer_rejected(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    r = c.post("/api/v1/items/1/vote", json={"stance": "authentic"})
    assert r.status_code == 403


def test_csrf_without_identity_is_unauthorized(tmp_path, monkeypatch):
    """Visitors get a CSRF cookie; they must not vote as the first seed node."""
    c = _client(tmp_path, monkeypatch)
    page = c.get("/cercle/demo")
    assert page.status_code == 200
    token = page.cookies["cercle_csrf"]
    r = c.post(
        "/api/v1/items/1/vote",
        json={"stance": "authentic", "csrf": token},
    )
    assert r.status_code == 401
    assert r.json()["error"] == "unauthorized"
    pub = c.post(
        "/api/v1/items",
        json={"title": "ghost", "kind": "claim", "csrf": token},
    )
    assert pub.status_code == 401


def test_slice_filter_report_export(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    token, uid = _token(c, "Nour", "n")
    auth = {"Authorization": f"Bearer {token}"}
    sl = c.post(
        "/api/v1/slice",
        headers=auth,
        json={"threshold": 2, "trusted": [uid, "iris"]},
    )
    assert sl.status_code == 200
    assert sl.json()["me"]["threshold"] == 2
    assert "iris" in sl.json()["me"]["trusted"]
    photos = c.get("/api/v1/items?kind=photo").json()
    assert all(it["kind"] == "photo" for it in photos["items"])
    made = c.post("/api/v1/items", headers=auth,
                  json={"title": "Searchable agent-a claim", "body": "text", "kind": "claim"})
    assert made.status_code == 201, made.text
    hit = c.get("/api/v1/items?q=agent-a").json()
    assert hit["total"] >= 1
    rep = c.get("/api/v1/report")
    assert rep.status_code == 200
    assert "has_intersection" in rep.json()
    exp = c.get("/api/v1/me/export", headers=auth)
    assert exp.status_code == 200
    assert exp.json()["me"]["id"] == uid
    renamed = c.post("/api/v1/me", headers=auth, json={"name": "Nour K."})
    assert renamed.json()["me"]["name"] == "Nour K."


def test_invite_mutual_trust(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    t1, a = _token(c, "Ada", "a")
    t2, b = _token(c, "Bo", "b")
    inv = c.post("/api/v1/invites", headers={"Authorization": f"Bearer {t1}"}, json={})
    assert inv.status_code == 201
    code = inv.json()["code"]
    acc = c.post(
        "/api/v1/invites/accept",
        headers={"Authorization": f"Bearer {t2}"},
        json={"code": code},
    )
    assert acc.status_code == 200
    assert a in acc.json()["me"]["trusted"]
    me_a = c.get("/api/v1/me", headers={"Authorization": f"Bearer {t1}"}).json()["me"]
    assert b in me_a["trusted"]
    again = c.post(
        "/api/v1/invites/accept",
        headers={"Authorization": f"Bearer {t2}"},
        json={"code": code},
    )
    assert again.status_code == 400


def test_hash_or_file_required_and_cid(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    token, _ = _token(c, "Cid", "c")
    auth = {"Authorization": f"Bearer {token}"}
    missing = c.post(
        "/api/v1/items",
        headers=auth,
        json={"title": "scan", "kind": "document"},
    )
    assert missing.status_code == 400
    cid = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi"
    ok = c.post(
        "/api/v1/items",
        headers=auth,
        json={"title": "cid doc", "kind": "document", "cid": cid},
    )
    assert ok.status_code == 201
    assert ok.json()["item"]["sha256"] == cid


def test_seeds_events_directory_pair(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    seeds = c.get("/api/v1/seeds").json()["seeds"]
    assert seeds[0]["host"] == "tinab.tech"
    token, uid = _token(c, "Cam", "cam")
    auth = {"Authorization": f"Bearer {token}"}
    c.post("/api/v1/items", headers=auth, json={"title": "Event claim", "body": "text", "kind": "claim"})
    ev = c.get("/api/v1/events").json()["events"]
    assert any(e["kind"] == "claim" for e in ev)
    phone = _phone_for("cam")
    found = c.post("/api/v1/directory", headers=auth, json={"phones": [phone]})
    assert found.status_code == 200
    assert found.json()["nodes"][0]["id"] == uid
    assert "me" in found.json()
    start = c.post("/api/v1/pair/start", json={})
    assert start.status_code == 200
    pair = start.json()["token"]
    pending = c.get(f"/api/v1/pair/{pair}").json()
    assert pending["status"] == "pending"
    conf = c.post("/api/v1/pair/confirm", headers=auth, json={"token": pair})
    assert conf.status_code == 200
    ready = c.get(f"/api/v1/pair/{pair}").json()
    assert ready["status"] == "ready"
    assert ready["node_id"] == uid


def test_search_and_exclude_include(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    t1, a = _token(c, "Ada", "ada")
    t2, b = _token(c, "Bo Labo", "bo")
    auth = {"Authorization": f"Bearer {t1}"}
    hit = c.get("/api/v1/search?q=Labo", headers=auth)
    assert hit.status_code == 200
    assert any(n["id"] == b for n in hit.json()["nodes"])
    assert "phone" not in hit.json()["nodes"][0]
    add = c.post("/api/v1/slice/include", headers=auth, json={"node_id": b})
    assert add.status_code == 200
    assert b in add.json()["me"]["trusted"]
    assert b in add.json()["me"]["extras"]
    drop = c.post("/api/v1/slice/exclude", headers=auth, json={"node_id": b})
    assert b not in drop.json()["me"]["trusted"]
    assert b in drop.json()["me"]["excluded"]
    anon = c.get("/api/v1/search?q=Labo")
    assert anon.status_code == 401


def test_register_rate_limited(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    last = None
    for i in range(9):
        last = c.post(
            "/api/v1/register",
            json={"name": f"n{i}", "pubkey": f"{i}" * 40, "phone": f"+3361{i:07d}"},
        )
    assert last.status_code == 429
