"""A second relay is just another process with its own CERCLE_DATA."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from fastapi.testclient import TestClient

from cercle import app as appmod
from cercle.api import limiter
from cercle.crypto import generate_keypair


PROJECT = Path(__file__).resolve().parents[1]


def _client(tmp_path: Path, monkeypatch) -> TestClient:
    appmod._store = None
    limiter.reset()
    monkeypatch.setattr(appmod, "DATA", tmp_path)
    monkeypatch.setattr(appmod, "UPLOADS", tmp_path / "uploads")
    monkeypatch.setattr(appmod, "DB", tmp_path / "c.db")
    monkeypatch.setattr(appmod, "SECRET_FILE", tmp_path / "session.secret")
    return TestClient(appmod.app, base_url="https://test")


def _get(url: str) -> tuple[int, dict | str]:
    try:
        with urllib.request.urlopen(url, timeout=2) as r:
            raw = r.read().decode()
            code = r.status
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()
    try:
        return code, json.loads(raw)
    except json.JSONDecodeError:
        return code, raw


def _post(url: str, payload: dict, headers: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(payload).encode()
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, headers=hdrs, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=4) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        try:
            body = json.loads(e.read().decode())
        except Exception:
            body = {"error": "http"}
        return e.code, body


def test_extra_seed_listed(tmp_path, monkeypatch):
    monkeypatch.setenv("CERCLE_SEEDS", "autre.example:8443")
    c = _client(tmp_path, monkeypatch)
    rel = c.get("/api/v1/relays")
    assert rel.status_code == 200
    hosts = [s["host"] for s in rel.json()["relays"]]
    assert "tinab.tech" in hosts
    assert "autre.example" in hosts
    apis = [s["api"] for s in rel.json()["relays"]]
    assert "https://autre.example/api/v1" in apis
    health = c.get("/api/v1/health").json()
    assert any("autre.example" in u for u in health["relays"])


def test_second_relay_own_store_and_api(tmp_path):
    data = tmp_path / "relay2"
    data.mkdir()
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    env = os.environ.copy()
    env["CERCLE_DATA"] = str(data)
    env["CERCLE_PREFIX"] = ""
    env["CERCLE_NSFW"] = "0"
    env["CERCLE_DEV_OTP"] = "1"
    src = str(PROJECT / "src")
    env["PYTHONPATH"] = src + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")

    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "cercle.app:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--ws",
            "none",
            "--log-level",
            "warning",
        ],
        cwd=str(PROJECT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    base = f"http://127.0.0.1:{port}"
    try:
        health = None
        for _ in range(80):
            if proc.poll() is not None:
                err = (proc.stderr.read() or b"").decode()
                raise AssertionError(f"second relay died: {err}")
            try:
                code, body = _get(base + "/api/v1/health")
                if code == 200 and isinstance(body, dict) and body.get("ok"):
                    health = body
                    break
            except Exception:
                pass
            time.sleep(0.15)
        assert health is not None, "second relay did not become healthy"
        assert health["pipe"] == "relay"
        assert health["protocol"] == "tinab-relay"
        assert health["nodes"] >= 10
        assert "apk" not in health

        code, cat = _get(base + "/api/v1/")
        assert code == 200
        assert cat["product"] == "Tinab"
        assert cat["auth"]["agent"].startswith("Authorization: Bot")
        assert "POST /bots" in cat["endpoints"]

        code, home = _get(base + "/")
        assert code == 200
        assert isinstance(home, str)
        assert "Tinab" in home
        assert "Reach quorum" in home
        assert "Cercle" not in home
        code, fr_home = _get(base + "/fr/")
        assert code == 200
        assert isinstance(fr_home, str)
        assert "Atteindre le quorum" in fr_home

        code, agents = _get(base + "/agents")
        assert code == 200
        assert isinstance(agents, str)
        assert "Authorization: Bot" in agents
        assert "cercle.vote/1" in agents

        priv, pub = generate_keypair()
        code, bot = _post(
            base + "/api/v1/bots",
            {"name": "deuxieme", "pubkey": pub, "privkey": priv},
        )
        assert code == 201, bot
        token = bot["token"]
        assert bot["me"]["role"] == "bot"
        auth = {"Authorization": f"Bot {token}"}
        req = urllib.request.Request(
            base + "/api/v1/bots/me",
            headers=auth,
        )
        with urllib.request.urlopen(req, timeout=4) as r:
            quota = json.loads(r.read().decode())
        assert quota["quota"]["used"] == 0

        digest = "ab" * 32
        code, posted = _post(
            base + "/api/v1/items",
            {
                "kind": "document",
                "title": "scan relais 2",
                "body": "papier",
                "sha256": digest,
            },
            headers=auth,
        )
        assert code == 201, posted
        assert posted["item"]["object"] == digest

        # Isolated store: this relay's sqlite lives under CERCLE_DATA.
        assert (data / "cercle.db").is_file()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
