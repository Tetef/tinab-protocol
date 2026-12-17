"""Abuse reports: hide media, keep hash and bulletins. No NSFW AI."""

import hashlib
from pathlib import Path

from fastapi.testclient import TestClient

from cercle import app as appmod
from cercle.api import limiter
from cercle.crypto import generate_keypair
from cercle.store import claim_digest


def _client(tmp_path: Path, monkeypatch) -> TestClient:
    appmod._store = None
    limiter.reset()
    monkeypatch.setattr(appmod, "DATA", tmp_path)
    monkeypatch.setattr(appmod, "UPLOADS", tmp_path / "uploads")
    monkeypatch.setattr(appmod, "DB", tmp_path / "c.db")
    monkeypatch.setattr(appmod, "SECRET_FILE", tmp_path / "session.secret")
    return TestClient(appmod.app, base_url="https://test")


def _phone(key: str) -> str:
    n = int(hashlib.sha256(key.encode()).hexdigest(), 16) % 10**8
    return f"+339{n:08d}"


def _auth(c, key="a"):
    priv, pub = generate_keypair()
    r = c.post(
        "/api/v1/register",
        json={"name": key, "phone": _phone(key), "pubkey": pub, "privkey": priv},
    )
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}, r.json()["me"]["id"], priv, pub


def test_illegal_report_hides_file_keeps_hash(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    auth, uid, priv, pub = _auth(c, "rep")
    raw = b"not-a-real-photo"
    posted = c.post(
        "/api/v1/items",
        headers=auth,
        files={"media": ("x.jpg", raw, "image/jpeg")},
        data={"kind": "photo", "title": "photo de rue", "body": "soir"},
    )
    assert posted.status_code == 201, posted.text
    iid = posted.json()["item"]["id"]
    digest = posted.json()["item"]["object"]
    assert digest
    filename = posted.json()["item"]["filename"]
    media = c.get(f"/cercle/media/{filename}")
    assert media.status_code == 200

    other, _, _, _ = _auth(c, "oth")
    rep = c.post(
        f"/api/v1/items/{iid}/report",
        headers=other,
        json={"reason": "illegal_minor"},
    )
    assert rep.status_code == 200, rep.text
    assert rep.json()["hidden"] is True
    assert rep.json()["item"]["withdrawn"] is True
    assert rep.json()["item"]["title"] == "Retiré"
    assert rep.json()["item"]["media_url"] is None
    assert rep.json()["item"]["object"] == digest

    assert c.get(f"/cercle/media/{filename}").status_code == 404
    listed = c.get("/api/v1/items").json()["items"]
    assert all(it["id"] != iid for it in listed)
    again = c.get(f"/api/v1/items/{iid}").json()["item"]
    assert again["withdrawn"] is True
    it = appmod.store().item(iid)
    assert it.hidden
    assert claim_digest(it) == digest
    dup = c.post(
        f"/api/v1/items/{iid}/report",
        headers=other,
        json={"reason": "illegal_minor"},
    )
    assert dup.status_code == 409


def test_nsfw_report_does_not_auto_hide(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    auth, _, _, _ = _auth(c, "n1")
    posted = c.post(
        "/api/v1/items",
        headers=auth,
        json={"kind": "claim", "title": "un texte", "body": "contexte"},
    )
    iid = posted.json()["item"]["id"]
    other, _, _, _ = _auth(c, "n2")
    rep = c.post(
        f"/api/v1/items/{iid}/report",
        headers=other,
        json={"reason": "nsfw"},
    )
    assert rep.status_code == 200
    assert rep.json()["hidden"] is False
    assert c.get(f"/api/v1/items/{iid}").json()["item"]["withdrawn"] is False


def test_blocked_cannot_publish(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    auth, uid, _, _ = _auth(c, "blk")
    appmod.store().set_blocked(uid, True)
    bad = c.post(
        "/api/v1/items",
        headers=auth,
        json={"kind": "claim", "title": "encore", "body": "x"},
    )
    assert bad.status_code == 403
    assert bad.json()["error"] == "blocked"


def test_terms_page(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    page = c.get("/cercle/legal/terms")
    assert page.status_code == 200
    assert "Report" in page.text
    assert "minors" in page.text.lower()
    fr = c.get("/cercle/fr/legal/terms")
    assert "Signaler" in fr.text
    assert "mineur" in fr.text.lower()
    # the page speaks of the site and of agents: the phone app is gone
    assert "/api/v1/items/{id}/report" in page.text and "/api/v1/items/{id}/report" in fr.text
    assert " app" not in page.text.lower().replace(" application", "") and "l’app" not in fr.text.lower()
