"""Weekly count of real outside users. Numbers only: no identity leaves this module.

The same file is copied into each service (Pay With Prompt, Tinab,
centpourcentmonnaie); Cloudhil has its own older version in cloudhil/usage.py.

A service gives a list of events (ts, identity, address, flagged) where each
event is one key action of the product. This module drops what is ours
(exclusion lists, private networks, flagged test accounts) and returns, week by
week (Monday 00:00, Europe/Paris), how many distinct identities acted, and how
many of them acted on two different weeks.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import os
import tomllib
from pathlib import Path
from zoneinfo import ZoneInfo

PARIS = ZoneInfo("Europe/Paris")
MAX_WEEKS = 60
_MAX_ENUM = 65536
_TAILNET = ipaddress.ip_network("100.64.0.0/10")
_PRIVATE = [
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
]
# One shared pair of lists for every product: the committed one and the private one.
SHARED_LISTS = (
    "config/usage-exclusions.toml",
    "config/usage-exclusions.local.toml",
)
DEFAULT_SCOPES = ("loopback", "private", "tailnet", "link_local", "unknown")


def fingerprint(value: str | None) -> str:
    if not value:
        return ""
    return hashlib.sha256(value.encode()).hexdigest()[:16]


def ip_scope(ip: str | None) -> str:
    try:
        addr = ipaddress.ip_address((ip or "").strip().strip("[]"))
    except ValueError:
        return "unknown"
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped:
        addr = mapped
    if addr.is_loopback:
        return "loopback"
    if addr.version == 4 and addr in _TAILNET:
        return "tailnet"
    if addr.is_link_local:
        return "link_local"
    if any(addr.version == n.version and addr in n for n in _PRIVATE):
        return "private"
    return "public"


def week_start(ts: int) -> tuple[str, int]:
    """(ISO label, epoch of Monday 00:00 Europe/Paris) of the week holding ts."""
    day = dt.datetime.fromtimestamp(ts, PARIS).date()
    monday = day - dt.timedelta(days=day.weekday())
    iso = monday.isocalendar()
    start = dt.datetime.combine(monday, dt.time(0, 0), PARIS)
    return f"{iso.year}-W{iso.week:02d}", int(start.timestamp())


def load_exclusions(paths: list[str] | None = None) -> dict:
    """Merge the exclusion lists that exist and that this account may read."""
    if paths is None:
        env = os.environ.get("USAGE_EXCLUSIONS", "").strip()
        paths = [p for p in env.split(":") if p] if env else list(SHARED_LISTS)
    files: list[str] = []
    unreadable: list[str] = []
    scopes: set[str] = set(DEFAULT_SCOPES)
    nets: list = []
    hashes: set[str] = set()
    accounts: set[str] = set()
    seen: set[str] = set()
    for raw in paths:
        path = Path(raw)
        if path.name in seen:
            continue
        try:
            if not path.is_file():
                continue
            data = tomllib.loads(path.read_text(encoding="utf-8"))
        except PermissionError:
            unreadable.append(path.name)
            continue
        except (OSError, tomllib.TOMLDecodeError):
            unreadable.append(path.name)
            continue
        seen.add(path.name)
        files.append(path.name)
        scopes.update(str(s) for s in data.get("scopes", []))
        for item in data.get("exclude", []):
            if not isinstance(item, dict):
                continue
            if "ip" in item:
                try:
                    nets.append(ipaddress.ip_network(str(item["ip"]).strip(), strict=False))
                except ValueError:
                    pass
            if "ip_hash" in item:
                hashes.add(str(item["ip_hash"]).strip().lower())
            if "account" in item:
                accounts.add(str(item["account"]).strip())
    return {
        "files": files,
        "unreadable": [u for u in unreadable if u not in seen],
        "scopes": scopes,
        "nets": nets,
        "hashes": hashes,
        "accounts": accounts,
    }


def ours(identity: str, address: str | None, excl: dict, *, need_address: bool = True) -> bool:
    """True when the action came from us: listed account, listed or private address."""
    if identity and any(identity.startswith(a) for a in excl["accounts"] if a):
        return True
    if not address:
        return need_address and "unknown" in excl["scopes"]
    if ip_scope(address) in excl["scopes"]:
        return True
    if fingerprint(address) in excl["hashes"]:
        return True
    try:
        addr = ipaddress.ip_address(address.strip().strip("[]"))
    except ValueError:
        return False
    return any(addr.version == n.version and addr in n for n in excl["nets"])


def totals(app: str, action: str, identity: str, events, since: int, now: int, excl: dict) -> dict:
    """events: iterable of (ts, identity, address, ours_flag). Returns numbers only."""
    per_week: dict[int, dict] = {}
    for ts, ident, address, flagged, *rest in events:
        if ts < since or ts > now:
            continue
        need_address = rest[0] if rest else True
        label, start = week_start(int(ts))
        week = per_week.setdefault(start, {"label": label, "idents": set(), "actions": 0, "excluded": 0})
        if flagged or ours(ident, address, excl, need_address=need_address):
            week["excluded"] += 1
            continue
        week["actions"] += 1
        week["idents"].add(ident)
    weeks: list[dict] = []
    seen: dict[str, int] = {}
    _, cursor = week_start(since)
    for _ in range(MAX_WEEKS):
        if cursor > now:
            break
        label, start = week_start(cursor)
        nxt = week_start(start + 8 * 86400)[1]
        w = per_week.get(start, {"label": label, "idents": set(), "actions": 0, "excluded": 0})
        weeks.append(
            {
                "week": label,
                "complete": now >= nxt,
                "users": len(w["idents"]),
                "new_users": len(w["idents"] - seen.keys()),
                "actions": w["actions"],
                "excluded_actions": w["excluded"],
            }
        )
        for ident in w["idents"]:
            seen[ident] = seen.get(ident, 0) + 1
        cursor = nxt
    return {
        "app": app,
        "action": action,
        "identity": identity,
        "weeks": weeks,
        "users": len(seen),
        "returning": sum(1 for n in seen.values() if n >= 2),
        "exclusion_files": excl["files"],
        "exclusion_files_unreadable": excl["unreadable"],
        "exclusion_entries": len(excl["nets"]) + len(excl["hashes"]) + len(excl["accounts"]),
    }


def loopback_direct(peer: str | None, headers) -> bool:
    """True for a caller on this machine that did not come through nginx."""
    if any(headers.get(h) for h in ("x-real-ip", "x-forwarded-for", "forwarded")):
        return False
    return ip_scope(peer) == "loopback"
