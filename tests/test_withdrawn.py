"""The phone application is withdrawn: its pages redirect, its routes answer 410, nothing of it is advertised."""

import json
import re

import pytest
from fastapi.testclient import TestClient

from cercle import app as appmod
from cercle.api import WITHDRAWN_PATHS, limiter

GONE = {"error": "GONE", "hint": "The Tinab phone application was withdrawn. Agents: read /AGENTS.md"}


@pytest.fixture
def c(tmp_path, monkeypatch):
    appmod._store = None
    limiter.reset()
    monkeypatch.setattr(appmod, "DATA", tmp_path)
    monkeypatch.setattr(appmod, "UPLOADS", tmp_path / "uploads")
    monkeypatch.setattr(appmod, "DB", tmp_path / "c.db")
    monkeypatch.setattr(appmod, "SECRET_FILE", tmp_path / "session.secret")
    return TestClient(appmod.app, base_url="https://test")


def _fill(path: str) -> str:
    return path.replace("{token}", "abc").replace("{pubkey}", "abc")


def test_withdrawn_routes_answer_410(c):
    for path in WITHDRAWN_PATHS:
        for method in ("GET", "POST"):
            r = c.request(method, "/api/v1" + _fill(path), json={} if method == "POST" else None)
            assert r.status_code == 410 and r.json() == GONE, (method, path, r.status_code)
    assert c.request("GET", "/cercle/api/v1/register").status_code == 410


def test_withdrawn_routes_are_not_advertised(c):
    listed = " ".join(c.get("/api/v1/").json()["endpoints"])
    schema = json.dumps(c.get("/api/v1/openapi.json").json()["paths"])
    for path in WITHDRAWN_PATHS:
        base = re.sub(r"/\{[^}]*\}", "", path)
        assert f" {base} " not in f" {listed.replace('GET ', '').replace('POST ', '')} ".replace(",", " "), path
        assert f'"{path}"' not in schema and f'"/api/v1{path}"' not in schema, path
    assert "recover/start" in listed and "/search" in listed and "/me/export" in listed
    assert "/recover/finish" not in listed and "/register" not in listed


def test_kept_routes_still_answer(c):
    assert c.post("/api/v1/recover/start", json={"pubkey": "1" * 64}).status_code == 404   # unknown id, not 410
    assert c.get("/api/v1/nodes").status_code == 200
    assert c.get("/api/v1/me").status_code == 401


def test_no_phone_fields_in_public_output(c):
    health = c.get("/api/v1/health").json()
    assert "otp" not in health and "play" not in health
    for node in c.get("/api/v1/nodes").json()["nodes"]:
        assert "has_phone" not in node and "phone_verified" not in node
        assert not any("phone" in key.lower() for key in node)


def test_pages_redirect_home_and_the_old_service_worker_leaves(c):
    for path, want in (("/mirror", "/"), ("/fr/mirror", "/fr/"), ("/app", "/"), ("/fr/app", "/fr/"), ("/app/x", "/")):
        r = c.get("/cercle" + path, follow_redirects=False)
        assert r.status_code == 301 and r.headers["location"].endswith(want), (path, r.status_code)
    for path in ("/cercle/static/pwa/app.js", "/cercle/static/pwa/manifest.json", "/cercle/static/mirror.js"):
        assert c.get(path).status_code == 404
    sw = c.get("/cercle/sw.js")
    assert sw.status_code == 200 and "unregister" in sw.text and "caches.delete" in sw.text
    assert "fetch" not in sw.text.replace("fetch is", "")


def test_no_ip_address_in_public_relay_lists(c, monkeypatch):
    monkeypatch.setenv("CERCLE_SEEDS", "203.0.113.9:443,relay.example.org:443")
    text = c.get("/api/v1/relays").text + c.get("/api/v1/seeds").text + c.get("/api/v1/health").text
    assert not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", text)
    assert "relay.example.org" in text and "203.0.113.9" not in c.get("/seeds.txt").text
