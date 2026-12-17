"""Reverse phone check: inbound WhatsApp or a Telegram contact. No paid OTP."""

import hashlib
import hmac
import json
import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient

from cercle import app as appmod
from cercle.api import limiter
from cercle.crypto import generate_keypair


def _client(tmp_path: Path, monkeypatch) -> TestClient:
    appmod._store = None
    limiter.reset()
    monkeypatch.setattr(appmod, "DATA", tmp_path)
    monkeypatch.setattr(appmod, "UPLOADS", tmp_path / "uploads")
    monkeypatch.setattr(appmod, "DB", tmp_path / "c.db")
    monkeypatch.setattr(appmod, "SECRET_FILE", tmp_path / "session.secret")
    monkeypatch.delenv("CERCLE_DEV_OTP", raising=False)
    return TestClient(appmod.app, base_url="https://test")


def _status(c: TestClient, phone: str, client: str):
    return c.post(
        "/api/v1/verify/status",
        json={"phone": phone, "client_secret": client},
    )


def _wa_on(monkeypatch) -> None:
    monkeypatch.setenv("WHATSAPP_TOKEN", "test-token")
    monkeypatch.setenv("WHATSAPP_BUSINESS_NUMBER", "+33601020304")
    monkeypatch.setenv("WHATSAPP_VERIFY_TOKEN", "verify-me")
    monkeypatch.delenv("WHATSAPP_PHONE_ID", raising=False)
    monkeypatch.delenv("WHATSAPP_APP_SECRET", raising=False)


def test_unconfigured_hides_the_path_and_the_dev_code(tmp_path, monkeypatch):
    monkeypatch.delenv("WHATSAPP_TOKEN", raising=False)
    monkeypatch.delenv("WHATSAPP_BUSINESS_NUMBER", raising=False)
    monkeypatch.delenv("WHATSAPP_VERIFY_TOKEN", raising=False)
    monkeypatch.delenv("TELEGRAM_BOT_TOKEN", raising=False)
    monkeypatch.delenv("TELEGRAM_BOT_USERNAME", raising=False)
    c = _client(tmp_path, monkeypatch)
    res = c.post("/api/v1/verify/start", json={"phone": "0611223344"})
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["configured"] is False
    assert body["whatsapp"] is False
    assert body["wa_url"] is None
    assert "dev_code" not in body
    assert "code" not in body
    hook = c.post("/api/v1/whatsapp/webhook", json={})
    assert hook.status_code == 404
    login = c.post("/api/v1/login", json={"phone": "+33600000000"})
    if login.status_code == 200:
        assert "dev_code" not in login.json()


def test_whatsapp_inbound_matches_sender_and_code(tmp_path, monkeypatch):
    _wa_on(monkeypatch)
    c = _client(tmp_path, monkeypatch)
    start = c.post("/api/v1/verify/start", json={"phone": "06 11 22 33 44"})
    assert start.status_code == 200, start.text
    body = start.json()
    assert body["whatsapp"] is True
    assert body["wa_url"].startswith("https://wa.me/33601020304?text=")
    assert "dev_code" not in body
    code = body["wa_url"].split("Tinab%20", 1)[1]
    client = body["client_secret"]
    phone = body["phone"]
    wrong = c.post(
        "/api/v1/whatsapp/webhook",
        json={
            "entry": [
                {
                    "changes": [
                        {
                            "value": {
                                "messages": [
                                    {
                                        "from": "33699999999",
                                        "type": "text",
                                        "text": {"body": f"Tinab {code}"},
                                    }
                                ]
                            }
                        }
                    ]
                }
            ]
        },
    )
    assert wrong.status_code == 200
    leaked = c.get(
        "/api/v1/verify/status", params={"phone": phone, "client_secret": client}
    )
    assert leaked.status_code == 405
    assert client not in leaked.text
    assert _status(c, phone, client).json()["verified"] is False
    ok = c.post(
        "/api/v1/whatsapp/webhook",
        json={
            "entry": [
                {
                    "changes": [
                        {
                            "value": {
                                "messages": [
                                    {
                                        "from": "33611223344",
                                        "type": "text",
                                        "text": {"body": f"Tinab {code}"},
                                    }
                                ]
                            }
                        }
                    ]
                }
            ]
        },
    )
    assert ok.status_code == 200
    status = _status(c, phone, client).json()
    assert status["verified"] is True
    assert status["account"] is False
    assert "proof" in status
    stranger = _status(c, phone, "nope").json()
    assert stranger["verified"] is False
    priv, pub = generate_keypair()
    reg = c.post(
        "/api/v1/register",
        json={
            "name": "Nour",
            "phone": phone,
            "pubkey": pub,
            "privkey": priv,
            "proof": status["proof"],
            "client_secret": client,
        },
    )
    assert reg.status_code == 200, reg.text
    again = c.post(
        "/api/v1/register",
        json={
            "name": "Autre",
            "phone": phone,
            "pubkey": "z" * 64,
            "proof": status["proof"],
            "client_secret": client,
        },
    )
    assert again.status_code == 400


def test_webhook_handshake_uses_the_verify_token(tmp_path, monkeypatch):
    _wa_on(monkeypatch)
    c = _client(tmp_path, monkeypatch)
    bad = c.get(
        "/api/v1/whatsapp/webhook",
        params={"hub.mode": "subscribe", "hub.verify_token": "no", "hub.challenge": "abc"},
    )
    assert bad.status_code == 403
    ok = c.get(
        "/api/v1/whatsapp/webhook",
        params={
            "hub.mode": "subscribe",
            "hub.verify_token": "verify-me",
            "hub.challenge": "abc",
        },
    )
    assert ok.status_code == 200
    assert ok.text == "abc"


def _wa_message(sender: str, text: str) -> dict:
    return {
        "entry": [
            {
                "changes": [
                    {
                        "value": {
                            "messages": [
                                {
                                    "from": sender,
                                    "type": "text",
                                    "text": {"body": text},
                                }
                            ]
                        }
                    }
                ]
            }
        ]
    }


def test_bad_signature_and_wrong_code_do_not_verify(tmp_path, monkeypatch):
    _wa_on(monkeypatch)
    monkeypatch.setenv("WHATSAPP_APP_SECRET", "app-secret")
    c = _client(tmp_path, monkeypatch)
    start = c.post("/api/v1/verify/start", json={"phone": "0611223344"})
    body = start.json()
    code = body["wa_url"].split("Tinab%20", 1)[1]
    phone = body["phone"]
    client = body["client_secret"]
    payload = json.dumps(_wa_message("33611223344", f"Tinab {code}")).encode()
    bad = c.post(
        "/api/v1/whatsapp/webhook",
        content=payload,
        headers={
            "content-type": "application/json",
            "X-Hub-Signature-256": "sha256=" + ("ab" * 32),
        },
    )
    assert bad.status_code == 403
    assert code not in bad.text
    assert _status(c, phone, client).json()["verified"] is False
    wrong_code = json.dumps(_wa_message("33611223344", "Tinab 000000")).encode()
    digest = hmac.new(b"app-secret", wrong_code, hashlib.sha256).hexdigest()
    refused = c.post(
        "/api/v1/whatsapp/webhook",
        content=wrong_code,
        headers={
            "content-type": "application/json",
            "X-Hub-Signature-256": "sha256=" + digest,
        },
    )
    assert refused.status_code == 200
    assert _status(c, phone, client).json()["verified"] is False
    good = hmac.new(b"app-secret", payload, hashlib.sha256).hexdigest()
    ok = c.post(
        "/api/v1/whatsapp/webhook",
        content=payload,
        headers={
            "content-type": "application/json",
            "X-Hub-Signature-256": "sha256=" + good,
        },
    )
    assert ok.status_code == 200
    assert code not in ok.text
    seen = _status(c, phone, client).json()
    assert seen["verified"] is True
    db = sqlite3.connect(tmp_path / "c.db")
    db.execute("UPDATE phone_proofs SET expires='1999-01-01 00:00:00'")
    db.commit()
    db.close()
    expired = _status(c, phone, client).json()
    assert expired["verified"] is False
    assert "proof" not in expired


def _tg_on(monkeypatch, sent: list) -> None:
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "tg-token")
    monkeypatch.setenv("TELEGRAM_BOT_USERNAME", "TinabVerifyBot")
    monkeypatch.setenv("TELEGRAM_WEBHOOK_SECRET", "tg-hook")
    monkeypatch.delenv("WHATSAPP_TOKEN", raising=False)
    monkeypatch.delenv("WHATSAPP_BUSINESS_NUMBER", raising=False)
    monkeypatch.delenv("WHATSAPP_VERIFY_TOKEN", raising=False)
    from cercle.notify import telegram_reset_limits

    telegram_reset_limits()

    def fake(chat_id, text, reply_markup=None):
        sent.append({"chat": chat_id, "text": text, "markup": reply_markup})
        return {"sent": True, "detail": "telegram"}

    monkeypatch.setattr("cercle.notify.telegram_send", fake)


def _tg_post(c: TestClient, payload: dict, secret: str | None = "tg-hook"):
    headers = {}
    if secret is not None:
        headers["x-telegram-bot-api-secret-token"] = secret
    return c.post("/api/v1/telegram/webhook", json=payload, headers=headers)


def _start_update(code: str, lang: str = "en", user: int = 42) -> dict:
    text = f"/start {code}" if code else "/start"
    return {
        "message": {
            "from": {"id": user, "language_code": lang},
            "chat": {"id": user, "type": "private"},
            "text": text,
        }
    }


def _contact_update(phone: str, user: int = 42, contact_user: int | None = 42, lang: str = "en") -> dict:
    contact: dict = {"phone_number": phone, "first_name": "Ada"}
    if contact_user is not None:
        contact["user_id"] = contact_user
    return {
        "message": {
            "from": {"id": user, "language_code": lang},
            "chat": {"id": user, "type": "private"},
            "contact": contact,
        }
    }


def test_unsigned_telegram_contact_does_not_verify(tmp_path, monkeypatch):
    sent: list = []
    _tg_on(monkeypatch, sent)
    monkeypatch.delenv("TELEGRAM_WEBHOOK_SECRET", raising=False)
    c = _client(tmp_path, monkeypatch)
    start = c.post("/api/v1/verify/start", json={"phone": "0611223344"})
    body = start.json()
    phone = body["phone"]
    client = body["client_secret"]
    contact = _contact_update("33611223344")
    unsigned = _tg_post(c, contact, secret=None)
    assert unsigned.status_code == 403
    assert _status(c, phone, client).json()["verified"] is False
    monkeypatch.setenv("TELEGRAM_WEBHOOK_SECRET", "tg-hook")
    wrong = _tg_post(c, contact, secret="nope")
    assert wrong.status_code == 403
    assert "tg-hook" not in wrong.text
    assert _status(c, phone, client).json()["verified"] is False
    signed = _tg_post(c, contact, secret="tg-hook")
    assert signed.status_code == 200
    assert _status(c, phone, client).json()["verified"] is False
    assert signed.json() == {"ok": True}


def test_telegram_start_payload_then_own_contact(tmp_path, monkeypatch):
    sent: list = []
    _tg_on(monkeypatch, sent)
    c = _client(tmp_path, monkeypatch)
    start = c.post("/api/v1/verify/start", json={"phone": "06 11 22 33 44"})
    assert start.status_code == 200, start.text
    body = start.json()
    assert body["telegram"] is True
    assert body["whatsapp"] is False
    assert body["configured"] is True
    assert "dev_code" not in body
    assert body["telegram_url"].startswith("https://t.me/TinabVerifyBot?start=")
    code = body["telegram_url"].rsplit("start=", 1)[1]
    assert len(code) == 6 and code.isdigit()
    phone = body["phone"]
    client = body["client_secret"]
    bare = _tg_post(c, _start_update(code, "en"), secret=None)
    assert bare.status_code == 403
    opened = _tg_post(c, _start_update(code, "en"))
    assert opened.status_code == 200
    assert sent[-1]["text"] == "Tap the button to share your number, we only check it matches."
    button = sent[-1]["markup"]["keyboard"][0][0]
    assert button["request_contact"] is True
    assert button["text"] == "Share my number"
    again = _tg_post(c, _start_update(code, "en"))
    assert again.status_code == 200
    assert len(sent) == 1
    stolen = _tg_post(c, _contact_update("33611223344", user=42, contact_user=99))
    assert stolen.status_code == 200
    assert _status(c, phone, client).json()["verified"] is False
    assert "Someone else's contact does not count." in sent[-1]["text"]
    other = _tg_post(c, _contact_update("33699999999", user=42, contact_user=42))
    assert other.status_code == 200
    missed = _status(c, phone, client).json()
    assert missed["verified"] is False
    assert missed.get("mismatch") is True
    assert "proof" not in missed
    assert sent[-1]["text"] == "That is not the number you typed in Tinab."
    ok = _tg_post(c, _contact_update("+33 6 11 22 33 44", user=42, contact_user=42))
    assert ok.status_code == 200
    assert code not in ok.text
    status = _status(c, phone, client).json()
    assert status["verified"] is True
    assert status["account"] is False
    assert status["proof"]
    assert sent[-1]["text"].startswith("Verified. Go back to Tinab.")
    assert "https://tinab.tech/return" in sent[-1]["text"]
    assert sent[-1]["markup"] == {"remove_keyboard": True}
    priv, pub = generate_keypair()
    reg = c.post(
        "/api/v1/register",
        json={
            "name": "Nour",
            "phone": phone,
            "pubkey": pub,
            "privkey": priv,
            "proof": status["proof"],
            "client_secret": client,
        },
    )
    assert reg.status_code == 200, reg.text
    from cercle.app import PREFIX

    back = c.get((PREFIX or "") + "/return")
    assert back.status_code == 200
    assert "tinab://return" in back.text
    assert "Verified. Go back to Tinab." in back.text


def test_telegram_french_and_missing_payload(tmp_path, monkeypatch):
    sent: list = []
    _tg_on(monkeypatch, sent)
    c = _client(tmp_path, monkeypatch)
    start = c.post("/api/v1/verify/start", json={"phone": "0611000002"})
    body = start.json()
    code = body["telegram_url"].rsplit("start=", 1)[1]
    phone = body["phone"]
    client = body["client_secret"]
    opened = _tg_post(c, _start_update("", "fr"))
    assert opened.status_code == 200
    assert sent[-1]["text"] == "Ouvrez Tinab, entrez votre numéro, puis appuyez sur Vérifier avec Telegram."
    fr = _tg_post(c, _start_update(code, "fr-FR"))
    assert fr.status_code == 200
    assert sent[-1]["text"].startswith("Appuyez sur le bouton")
    assert sent[-1]["markup"]["keyboard"][0][0]["text"] == "Partager mon numéro"
    done = _tg_post(c, _contact_update("33611000002", lang="fr"))
    assert done.status_code == 200
    assert _status(c, phone, client).json()["verified"] is True
    assert sent[-1]["text"].startswith("C'est vérifié. Revenez dans Tinab.")
    burst = []
    _tg_on(monkeypatch, burst)
    for _ in range(8):
        assert _tg_post(c, _start_update(code, "en", user=77)).status_code == 200
    assert len(burst) == 1
