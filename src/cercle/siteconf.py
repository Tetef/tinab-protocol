"""Canonical public address of the service (config/site.toml, TINAB_CANONICAL overrides)."""
from __future__ import annotations

import os
import re
import tomllib
from pathlib import Path
from urllib.parse import urlsplit

DEFAULT = "https://tinab.com"
# Hard-coded name found in served files and templates; replaced by the canonical one on output.
LEGACY = "https://tinab.com"
# Only the exact name, followed by "/" or the end of a word: not tinab.com.example, not tinab.community.
_LEGACY_RE = re.compile(re.escape(LEGACY) + r"(?![\w-])(?!\.\w)")
CONFIG = Path(__file__).resolve().parent.parent.parent / "config" / "site.toml"

_canonical = DEFAULT
_aliases: list[str] = [DEFAULT]


def _norm(url: str) -> str:
    return url.strip().rstrip("/")


def load() -> None:
    canonical, aliases = DEFAULT, [DEFAULT]
    try:
        data = tomllib.loads(CONFIG.read_text(encoding="utf-8"))
        canonical = _norm(str(data.get("canonical") or canonical))
        aliases = [_norm(str(a)) for a in data.get("aliases", aliases)]
    except (OSError, tomllib.TOMLDecodeError):
        pass
    env = os.environ.get("TINAB_CANONICAL", "").strip()
    if env:
        canonical = _norm(env)
    set_site(canonical, aliases)


def set_site(canonical: str, aliases: list[str]) -> None:
    global _canonical, _aliases
    _canonical = _norm(canonical)
    _aliases = [_norm(a) for a in aliases]


def canonical() -> str:
    return _canonical


def is_default() -> bool:
    return _canonical == LEGACY


def sub(text: str) -> str:
    """Replace the hard-coded name by the canonical one (no-op with the default setting)."""
    if _canonical == LEGACY:
        return text
    return _LEGACY_RE.sub(lambda _m: _canonical, text)


def _host(url: str) -> str:
    return (urlsplit(url).netloc or url).lower()


def redirect_target(host_header: str, path: str, query: str) -> str | None:
    """Canonical URL to redirect to, or None (same host, unknown host, or not an alias)."""
    host = (host_header or "").strip().lower()
    if not host or host == _host(_canonical):
        return None
    if host not in {_host(a) for a in _aliases}:
        return None
    return _canonical + path + ("?" + query if query else "")


load()
