"""The caps for all callers together: writes to the public doors past them get 429, reads do not."""

from pathlib import Path

from fastapi.testclient import TestClient

from cercle import app as appmod


def _client(tmp_path: Path, monkeypatch, per_minute: int, per_hour: int) -> TestClient:
    appmod._store = None
    from cercle.api import limiter

    limiter.reset()
    monkeypatch.setattr(appmod, "DATA", tmp_path)
    monkeypatch.setattr(appmod, "UPLOADS", tmp_path / "uploads")
    monkeypatch.setattr(appmod, "DB", tmp_path / "c.db")
    monkeypatch.setattr(appmod, "SECRET_FILE", tmp_path / "session.secret")
    monkeypatch.setattr(appmod, "RELAY_WRITES_PER_MINUTE", per_minute)
    monkeypatch.setattr(appmod, "RELAY_WRITES_PER_HOUR", per_hour)
    return TestClient(appmod.app, base_url="https://test")


def _write(c: TestClient, address: str):
    # A body the route refuses (no keys): the cap is counted before the route, so it still counts.
    return c.post("/cercle/api/v1/keys", json={}, headers={"x-real-ip": address})


def test_a_crowd_of_addresses_meets_the_cap_a_minute(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch, per_minute=3, per_hour=100)
    for n in range(3):
        assert _write(c, f"203.0.113.{n}").status_code == 400
    r = _write(c, "203.0.113.9")
    assert r.status_code == 429
    assert r.json()["error"] == "rate_limited" and r.json()["scope"] == "relay"
    assert "all callers together" in r.json()["hint"] and "Nothing was recorded" in r.json()["hint"]
    assert r.headers["retry-after"] == "60"
    # MCP and the trial page are the same doors.
    mcp = c.post(
        "/cercle/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        headers={"content-type": "application/json", "accept": "application/json, text/event-stream"},
    )
    assert mcp.status_code == 429
    assert c.post("/cercle/demo", data={}).status_code == 429


def test_reads_and_other_writes_are_not_capped(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch, per_minute=1, per_hour=1)
    assert _write(c, "203.0.113.1").status_code == 400
    assert _write(c, "203.0.113.2").status_code == 429
    assert c.get("/cercle/api/v1/health").status_code == 200
    assert c.get("/cercle/").status_code == 200
    assert c.post("/cercle/admin/login", data={}).status_code != 429


def test_the_cap_an_hour(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch, per_minute=100, per_hour=2)
    assert _write(c, "203.0.113.1").status_code == 400
    assert _write(c, "203.0.113.2").status_code == 400
    r = _write(c, "203.0.113.3")
    assert r.status_code == 429
    assert r.headers["retry-after"] == "600"
    assert "in a few minutes" in r.json()["hint"]
