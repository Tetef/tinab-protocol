"""Admin login lockout, session cookie, /docs → /guide, public-only OpenAPI."""

from pathlib import Path

from fastapi.testclient import TestClient

from cercle import admin as adminmod
from cercle import app as appmod
from cercle.api import limiter


def _client(tmp_path: Path, monkeypatch) -> TestClient:
    appmod._store = None
    limiter.reset()
    adminmod.reset_admin_state()
    monkeypatch.setattr(appmod, "DATA", tmp_path)
    monkeypatch.setattr(appmod, "UPLOADS", tmp_path / "uploads")
    monkeypatch.setattr(appmod, "DB", tmp_path / "c.db")
    monkeypatch.setattr(appmod, "SECRET_FILE", tmp_path / "session.secret")
    return TestClient(appmod.app, base_url="https://test")


def _login(c, pwd, ip="198.51.100.7"):
    return c.post("/admin/login", data={"password": pwd}, headers={"X-Real-IP": ip}, follow_redirects=False)


def test_lockout_after_five_failures_even_with_right_password(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    pwd = adminmod.admin_password()
    for _ in range(5):
        assert _login(c, "faux", "203.0.113.9").status_code == 200
    assert _login(c, "faux", "203.0.113.9").status_code == 429
    blocked = _login(c, pwd, "203.0.113.9")
    assert blocked.status_code == 429
    assert "set-cookie" not in blocked.headers
    # Another IP is not affected.
    assert _login(c, pwd, "203.0.113.10").status_code == 303


def test_lockout_expires_and_success_resets(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    pwd = adminmod.admin_password()
    clock = [1000.0]
    monkeypatch.setattr(adminmod.time, "monotonic", lambda: clock[0])
    for _ in range(4):
        _login(c, "faux")
    assert _login(c, pwd).status_code == 303  # resets the counter
    for _ in range(4):
        assert _login(c, "faux").status_code == 200
    assert _login(c, "faux").status_code == 200  # 5th failure
    assert _login(c, pwd).status_code == 429
    clock[0] += adminmod.LOCKOUT + 1
    assert _login(c, pwd).status_code == 303


def test_cookie_is_random_secure_and_revocable(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    pwd = adminmod.admin_password()
    ok = _login(c, pwd)
    assert ok.status_code == 303
    raw = ok.headers["set-cookie"]
    assert "Secure" in raw and "HttpOnly" in raw and "samesite=lax" in raw.lower()
    assert pwd not in raw
    token = c.cookies.get(adminmod.COOKIE)
    assert token and token != pwd and len(token) >= 40
    assert c.get("/admin/nodes", follow_redirects=False).status_code == 200
    out = c.post("/admin/logout", follow_redirects=False)
    assert out.status_code == 303
    c.cookies.set(adminmod.COOKIE, token)
    assert c.get("/admin/nodes", follow_redirects=False).status_code == 303


def test_old_password_cookie_rejected(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    c.cookies.set(adminmod.COOKIE, adminmod.admin_password())
    for path in ("/admin/nodes", "/admin/items", "/admin/votes", "/admin/events",
                 "/admin/bots", "/admin/reports", "/admin/gate"):
        r = c.get(path, follow_redirects=False)
        assert r.status_code == 303, path
        assert r.headers["location"] == "/admin"


def test_session_expires(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    clock = [5000.0]
    monkeypatch.setattr(adminmod.time, "monotonic", lambda: clock[0])
    _login(c, adminmod.admin_password())
    assert c.get("/admin/nodes", follow_redirects=False).status_code == 200
    clock[0] += adminmod.SESSION_TTL + 1
    assert c.get("/admin/nodes", follow_redirects=False).status_code == 303


def test_docs_redirects_to_guide(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    for src, dst in (("/docs", "/cercle/guide"), ("/cercle/docs", "/cercle/guide"),
                     ("/cercle/fr/docs", "/cercle/fr/guide")):
        r = c.get(src, follow_redirects=False)
        assert r.status_code == 301, src
        assert r.headers["location"] == dst
    assert c.get("/guide").status_code == 200
    assert c.get("/cercle/guide").status_code == 200


def test_openapi_lists_only_public_api(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    for url in ("/openapi.json", "/cercle/openapi.json", "/api/v1/openapi.json"):
        spec = c.get(url)
        assert spec.status_code == 200, url
        paths = spec.json()["paths"]
        assert paths
        assert all(p.startswith("/api/v1") for p in paths), url
        assert not any(k in p for p in paths for k in ("/admin", "/docs", "/guide"))
