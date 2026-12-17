"""OTP: demo code always; WhatsApp only if configured."""

import json
from pathlib import Path

from fastapi.testclient import TestClient

from cercle import app as appmod
from cercle.api import limiter
from cercle.crypto import generate_keypair
from cercle.notify import (
    contact_address,
    otp_response,
    otp_status,
    send_gate_alert,
    send_mail,
    send_otp,
)


def _client(tmp_path: Path, monkeypatch) -> TestClient:
    appmod._store = None
    limiter.reset()
    monkeypatch.setattr(appmod, "DATA", tmp_path)
    monkeypatch.setattr(appmod, "UPLOADS", tmp_path / "uploads")
    monkeypatch.setattr(appmod, "DB", tmp_path / "c.db")
    monkeypatch.setattr(appmod, "SECRET_FILE", tmp_path / "session.secret")
    return TestClient(appmod.app, base_url="https://test")


def test_dev_code_stays_without_whatsapp(monkeypatch):
    monkeypatch.delenv("WHATSAPP_TOKEN", raising=False)
    monkeypatch.delenv("WHATSAPP_PHONE_ID", raising=False)
    monkeypatch.delenv("MAIL_CONTACT_PASSWORD", raising=False)
    monkeypatch.delenv("MAIL_CONTACT_ADDRESS", raising=False)
    monkeypatch.setenv("CERCLE_DEV_OTP", "1")
    st = otp_status()
    assert st["dev"] is True
    assert st["whatsapp"] is False
    assert st["contact"] == "contact@consensus.tinab.com"
    assert st["mail"] is False
    out = otp_response("+33612345678", "424242", hint="x")
    assert out["dev_code"] == "424242"
    assert out["sent"] is False
    assert out["channel"] == "dev"


def test_send_otp_never_posts_a_template(monkeypatch):
    monkeypatch.setenv("WHATSAPP_TOKEN", "tok")
    monkeypatch.setenv("WHATSAPP_PHONE_ID", "123")
    monkeypatch.setenv("WHATSAPP_BUSINESS_NUMBER", "+33600000000")
    monkeypatch.setenv("WHATSAPP_VERIFY_TOKEN", "verify-me")
    monkeypatch.setenv("CERCLE_DEV_OTP", "1")

    def boom(*_a, **_k):
        raise AssertionError("outbound template must not be sent")

    monkeypatch.setattr("cercle.notify.urllib.request.urlopen", boom)
    out = send_otp("+33612345678", "654321")
    assert out["sent"] is False
    assert out["detail"] == "no_outbound_template"
    wrapped = otp_response("+33612345678", "654321", hint="x")
    assert wrapped["dev_code"] == "654321"
    assert wrapped["sent"] is False


def test_login_still_returns_dev_code(tmp_path, monkeypatch):
    monkeypatch.setenv("CERCLE_DEV_OTP", "1")
    c = _client(tmp_path, monkeypatch)
    priv, pub = generate_keypair()
    c.post(
        "/api/v1/register",
        json={"name": "N", "phone": "+33611223344", "pubkey": pub, "privkey": priv},
    )
    start = c.post("/api/v1/login", json={"phone": "0611223344"})
    assert start.status_code == 200
    body = start.json()
    assert body["dev_code"]
    assert body["channel"] == "dev"
    assert "sent" in body


def test_contact_mail_noop_without_password(monkeypatch):
    monkeypatch.delenv("MAIL_CONTACT_PASSWORD", raising=False)
    monkeypatch.delenv("MAIL_CONTACT_ADDRESS", raising=False)
    assert contact_address() == "contact@consensus.tinab.com"
    opened = []

    def boom(*a, **k):
        opened.append(1)
        raise AssertionError("smtp must not open")

    monkeypatch.setattr("cercle.notify.smtplib.SMTP", boom)
    out = send_mail("sujet", "corps")
    assert out["sent"] is False
    assert out["detail"] == "no_password"
    assert opened == []
    queued = send_gate_alert("possible_minor", "k_x", "t", "ab" * 32, [10])
    assert queued["detail"] == "no_password"


def test_send_mail_error_is_type_name_only(monkeypatch):
    monkeypatch.setenv("MAIL_CONTACT_PASSWORD", "secret-do-not-leak")
    monkeypatch.setenv("MAIL_CONTACT_ADDRESS", "contact@consensus.tinab.com")

    class Boom(Exception):
        pass

    def fail(*a, **k):
        raise Boom("secret-do-not-leak")

    monkeypatch.setattr("cercle.notify.smtplib.SMTP", fail)
    out = send_mail("sujet", "corps")
    assert out["sent"] is False
    assert out["detail"] == "Boom"
    assert "secret" not in out["detail"]
