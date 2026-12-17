"""Deliver OTP codes. Demo code stays available; WhatsApp is optional.

Public Tinab mailbox: contact@consensus.tinab.com (IONOS).
"""

from __future__ import annotations

import json
import os
import smtplib
import threading
import time
import urllib.request
from email.message import EmailMessage


def contact_address() -> str:
    return (
        os.environ.get("MAIL_CONTACT_ADDRESS", "").strip()
        or "contact@consensus.tinab.com"
    )


def mail_configured() -> bool:
    return bool(os.environ.get("MAIL_CONTACT_PASSWORD", "").strip())


def dev_otp_enabled() -> bool:
    """Off unless explicitly enabled. Production must not return dev_code."""
    return os.environ.get("CERCLE_DEV_OTP", "0") not in {"0", "false", "no", ""}


def whatsapp_configured() -> bool:
    """Inbound reverse verification. Outbound authentication templates stay off."""
    return whatsapp_reverse_configured()


def whatsapp_reverse_configured() -> bool:
    return bool(
        os.environ.get("WHATSAPP_TOKEN", "").strip()
        and os.environ.get("WHATSAPP_BUSINESS_NUMBER", "").strip()
        and os.environ.get("WHATSAPP_VERIFY_TOKEN", "").strip()
    )


def business_wa_digits() -> str:
    raw = os.environ.get("WHATSAPP_BUSINESS_NUMBER", "")
    return "".join(ch for ch in raw if ch.isdigit())


def wa_link(code: str) -> str | None:
    if not whatsapp_reverse_configured():
        return None
    digits = business_wa_digits()
    if not digits or not code:
        return None
    from urllib.parse import quote

    text = quote(f"Tinab {code}")
    return f"https://wa.me/{digits}?text={text}"


def telegram_configured() -> bool:
    return bool(
        os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
        and os.environ.get("TELEGRAM_BOT_USERNAME", "").strip()
    )


def telegram_link(code: str | None = None) -> str | None:
    """t.me link. A 6-digit handoff code is the /start payload, never a dev_code."""
    if not telegram_configured():
        return None
    user = os.environ.get("TELEGRAM_BOT_USERNAME", "").strip().lstrip("@")
    if not user:
        return None
    url = f"https://t.me/{user}"
    digits = "".join(ch for ch in str(code or "") if ch.isdigit())
    if len(digits) == 6 and digits == str(code or "").strip():
        return f"{url}?start={digits}"
    return url


def telegram_lang(language_code: str | None) -> str:
    raw = (language_code or "").strip().lower().replace("_", "-")
    if raw == "fr" or raw.startswith("fr-"):
        return "fr"
    return "en"


_SHARE_EN = "Tap the button to share your number, we only check it matches."
_SHARE_FR = "Appuyez sur le bouton pour partager votre numéro, on vérifie seulement qu'il correspond."
_VERIFIED_EN = "Verified. Go back to Tinab."
_VERIFIED_FR = "C'est vérifié. Revenez dans Tinab."
_MISMATCH_EN = "That is not the number you typed in Tinab."
_MISMATCH_FR = "Ce n'est pas le numéro saisi dans Tinab."
_NOTOWN_EN = "Share your own number. Someone else's contact does not count."
_NOTOWN_FR = "Partagez votre propre numéro. Le contact de quelqu'un d'autre ne compte pas."
_OPEN_EN = "Open Tinab, enter your number, then tap Check with Telegram."
_OPEN_FR = "Ouvrez Tinab, entrez votre numéro, puis appuyez sur Vérifier avec Telegram."
_UNKNOWN_EN = "That check was not found. Go back to Tinab and tap Retry."
_UNKNOWN_FR = "Cette vérification est introuvable. Revenez dans Tinab et appuyez sur Réessayer."
_RETURN_URL = "https://tinab.tech/return"

_tg_lock = threading.Lock()
_tg_sent: dict[str, list[tuple[float, str]]] = {}


def telegram_reset_limits() -> None:
    with _tg_lock:
        _tg_sent.clear()


def telegram_allow(chat_id, kind: str, *, window: float = 120.0, limit: int = 6, gap: float = 20.0) -> bool:
    """Per-chat cap so the bot does not spam. Same kind is not repeated inside gap."""
    key = str(chat_id)
    now = time.monotonic()
    with _tg_lock:
        events = [item for item in _tg_sent.get(key, []) if now - item[0] < window]
        if any(item[1] == kind and now - item[0] < gap for item in events):
            _tg_sent[key] = events
            return False
        if len(events) >= limit:
            _tg_sent[key] = events
            return False
        events.append((now, kind))
        _tg_sent[key] = events
        return True


def telegram_send(chat_id, text: str, reply_markup: dict | None = None) -> dict:
    """Send one message. Never raises and never returns the token or the URL."""
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    if not token or chat_id is None or str(chat_id).strip() in {"", "0"}:
        return {"sent": False, "detail": "no_bot"}
    payload: dict = {
        "chat_id": chat_id,
        "text": (text or "")[:500],
        "disable_web_page_preview": True,
    }
    if reply_markup:
        payload["reply_markup"] = reply_markup
    req = urllib.request.Request(
        f"https://api.telegram.org/bot{token}/sendMessage",
        data=json.dumps(payload).encode(),
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            resp.read()
            if 200 <= resp.status < 300:
                return {"sent": True, "detail": "telegram"}
    except Exception:
        return {"sent": False, "detail": "telegram"}
    return {"sent": False, "detail": "telegram"}


def telegram_reply(chat_id, kind: str, lang: str) -> dict:
    """One short reply. kind: share, verified, mismatch, not_own, open, unknown."""
    if chat_id is None or str(chat_id).strip() in {"", "0"}:
        return {"sent": False, "detail": "no_chat"}
    if not telegram_allow(chat_id, kind):
        return {"sent": False, "detail": "rate"}
    fr = lang == "fr"
    if kind == "share":
        text = _SHARE_FR if fr else _SHARE_EN
        button = "Partager mon numéro" if fr else "Share my number"
        markup = {
            "keyboard": [[{"text": button, "request_contact": True}]],
            "one_time_keyboard": True,
            "resize_keyboard": True,
        }
        return telegram_send(chat_id, text, markup)
    if kind == "verified":
        text = (_VERIFIED_FR if fr else _VERIFIED_EN) + "\n" + _RETURN_URL
        return telegram_send(chat_id, text, {"remove_keyboard": True})
    texts = {
        "mismatch": _MISMATCH_FR if fr else _MISMATCH_EN,
        "not_own": _NOTOWN_FR if fr else _NOTOWN_EN,
        "open": _OPEN_FR if fr else _OPEN_EN,
        "unknown": _UNKNOWN_FR if fr else _UNKNOWN_EN,
    }
    text = texts.get(kind)
    if not text:
        return {"sent": False, "detail": "no_kind"}
    return telegram_send(chat_id, text)


def otp_status() -> dict:
    return {
        "dev": dev_otp_enabled(),
        "whatsapp": whatsapp_reverse_configured(),
        "telegram": telegram_configured(),
        "mail": mail_configured(),
        "contact": contact_address(),
    }


def send_mail(subject: str, body: str, *, to: str | None = None) -> dict:
    """SMTP STARTTLS to IONOS. Never raises. No-op without MAIL_CONTACT_PASSWORD."""
    out = {"sent": False, "detail": "no_password"}
    password = os.environ.get("MAIL_CONTACT_PASSWORD", "").strip()
    if not password:
        return out
    addr = contact_address()
    dest = (to or addr).strip() or addr
    host = os.environ.get("MAIL_SMTP_HOST", "smtp.ionos.fr").strip() or "smtp.ionos.fr"
    try:
        port = int(os.environ.get("MAIL_SMTP_PORT", "587") or "587")
    except ValueError:
        port = 587
    msg = EmailMessage()
    msg["From"] = f"Tinab <{addr}>"
    msg["To"] = dest
    msg["Subject"] = subject[:200]
    msg.set_content(body or "")
    try:
        with smtplib.SMTP(host, port, timeout=8) as smtp:
            smtp.ehlo()
            if os.environ.get("MAIL_SMTP_STARTTLS", "1") not in {"0", "false", "no"}:
                smtp.starttls()
                smtp.ehlo()
            smtp.login(addr, password)
            smtp.send_message(msg)
        out["sent"] = True
        out["detail"] = "smtp"
    except Exception as exc:
        out["detail"] = type(exc).__name__
    return out


def send_gate_alert(reason: str, node_id: str, title: str, sha256: str, ages: list) -> dict:
    """Queue SMTP off the request path. Never blocks POST /items."""
    if not mail_configured():
        return {"sent": False, "detail": "no_password"}
    lines = [
        "Refus automatique minor_blocked (le fichier n’est pas gardé).",
        f"motif: {reason}",
        f"nœud: {node_id}",
        f"titre: {title}",
        f"sha256: {sha256}",
        f"âges: {ages}",
        "Revue: https://tinab.tech/admin/gate",
    ]
    subject = f"[Tinab] refus mineur · {reason}"
    body = "\n".join(lines)

    def _run() -> None:
        try:
            send_mail(subject, body)
        except Exception:
            pass

    threading.Thread(target=_run, name="cercle-mail", daemon=True).start()
    return {"sent": False, "detail": "queued"}


def send_otp(phone: str, code: str) -> dict:
    """Never send a billed authentication template. The code stays hashed locally."""
    del phone, code
    return {
        "channel": "dev" if dev_otp_enabled() else "none",
        "sent": False,
        "detail": "no_outbound_template",
    }


def reply_whatsapp_session(to_digits: str, text: str) -> dict:
    """Free-form reply inside the 24h window. Not an authentication template."""
    phone_id = os.environ.get("WHATSAPP_PHONE_ID", "").strip()
    token = os.environ.get("WHATSAPP_TOKEN", "").strip()
    digits = "".join(ch for ch in (to_digits or "") if ch.isdigit())
    if not phone_id or not token or not digits:
        return {"sent": False, "detail": "no_session_reply"}
    graph = os.environ.get("WHATSAPP_GRAPH", "https://graph.facebook.com/v21.0").rstrip("/")
    payload = {
        "messaging_product": "whatsapp",
        "to": digits,
        "type": "text",
        "text": {"body": text[:1000]},
    }
    req = urllib.request.Request(
        f"{graph}/{phone_id}/messages",
        data=json.dumps(payload).encode(),
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            if 200 <= resp.status < 300:
                return {"sent": True, "detail": "session"}
    except Exception as exc:
        return {"sent": False, "detail": type(exc).__name__}
    return {"sent": False, "detail": "session"}


def otp_response(phone: str, code: str, *, hint: str) -> dict:
    delivered = send_otp(phone, code)
    out = {
        "phone": phone,
        "hint": hint,
        "channel": delivered["channel"],
        "sent": delivered["sent"],
    }
    if dev_otp_enabled():
        out["dev_code"] = code
    return out
