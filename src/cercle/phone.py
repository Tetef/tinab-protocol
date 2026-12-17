"""App-level phone identity. Protocol identity stays the pubkey fingerprint."""

from __future__ import annotations

import hashlib
import re

# Default country when the user types a national number (Tinab is FR-first).
DEFAULT_CC = "33"
PHONE_RE = re.compile(r"^[1-9]\d{7,14}$")


class BadPhone(ValueError):
    pass


class PhoneTaken(ValueError):
    pass


def normalize_phone(raw: str | None, default_cc: str = DEFAULT_CC) -> str:
    """Return E.164 (``+336…``) or raise ``BadPhone``."""
    if raw is None:
        raise BadPhone("empty")
    s = re.sub(r"[^\d+]", "", str(raw).strip())
    if not s:
        raise BadPhone("empty")
    if s.startswith("00"):
        s = "+" + s[2:]
    if s.startswith("+330") and len(s) >= 12:
        s = "+33" + s[4:]
    if s.startswith("+"):
        digits = s[1:]
    elif s.startswith("0") and len(s) >= 9:
        digits = default_cc + s[1:]
    else:
        digits = s
    if not PHONE_RE.fullmatch(digits):
        raise BadPhone(s)
    return "+" + digits


def mask_phone(phone: str) -> str:
    if not phone or len(phone) < 6:
        return phone or ""
    return phone[:3] + "•" * (len(phone) - 7) + phone[-4:]


def code_hash(phone: str, code: str) -> str:
    return hashlib.sha256(f"{phone}:{code}".encode()).hexdigest()
