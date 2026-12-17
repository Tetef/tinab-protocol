"""Bitcoin-style seed list: relays that hold the full node directory.

At genesis there is one. Others may be added later; clients bootstrap from this.
"""

from __future__ import annotations

import ipaddress
import os

DEFAULT_SEEDS = [
    {
        "host": "tinab.tech",
        "ip": "tinab.tech",
        "port": 443,
        "tls": True,
        "api": "https://tinab.tech/api/v1",
    }
]


def seeds() -> list[dict]:
    extra = os.environ.get("CERCLE_SEEDS", "").strip()
    out = list(DEFAULT_SEEDS)
    if extra:
        for part in extra.split(","):
            part = part.strip()
            if not part:
                continue
            host, _, port = part.partition(":")
            out.append(
                {
                    "host": host,
                    "ip": host,
                    "port": int(port or 443),
                    "tls": True,
                    "api": f"https://{host}/api/v1",
                }
            )
    return out


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


def public_seeds() -> list[dict]:
    """What a public route may show: the name of each relay, its port and its https address, never
    an IP address. A relay known only by an IP address is left out."""
    out = []
    for s in seeds():
        host = str(s.get("host") or "")
        if not host or _is_ip(host):
            continue
        out.append({"host": host, "port": s["port"], "tls": s["tls"], "api": s["api"]})
    return out


def seeds_txt() -> str:
    lines = [
        "# Tinab seed relays — one host:port per line",
        "# Clients fetch /api/v1/seeds then sync the journal.",
    ]
    for s in public_seeds():
        lines.append(f"{s['host']}:{s['port']}")
    return "\n".join(lines) + "\n"
