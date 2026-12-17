"""Feed order shared by the app, the site, and agents.

Tiers, first match wins:

(a) waiting for the viewer's reply, oldest first
(b) contacts, not yet handled, newest first
(c) quorum members and posts the quorum already answered, newest first
(d) everything else, random but stable for one seed

Agree and local ignores leave the to-do pile. Political posts stay out
unless the caller includes them. An item is returned once.
"""

from __future__ import annotations

import hashlib


def stable_ids(ids: list[int], seed: str) -> list[int]:
    key = seed or "tinab"
    return sorted(ids, key=lambda item_id: _key(key, item_id))


def _key(seed: str, item_id: int) -> str:
    return hashlib.sha256(f"{seed}:{int(item_id)}".encode()).hexdigest()


def _newest(rows: list[dict]) -> list[dict]:
    return sorted(rows, key=lambda row: (row.get("created") or "", int(row["id"])), reverse=True)


def _oldest(rows: list[dict]) -> list[dict]:
    return sorted(rows, key=lambda row: (row.get("created") or "", int(row["id"])))


def order_feed(
    heads: list[dict],
    *,
    mode: str,
    seed: str,
    contacts: set[str],
    circle: set[str],
    publishers: set[str],
    answered: set[int],
    agreed: dict[int, str],
    ignored: list[int],
) -> tuple[list[int], int]:
    """Return ``(ordered ids, waiting count)``.

    ``waiting`` is tier (a) on the default pile: not political, not agreed,
    not ignored. Oldest waiting first, so a direct request does not sit
    under newer mail.
    """
    by_id = {}
    for row in heads:
        iid = int(row["id"])
        if iid in by_id:
            continue
        by_id[iid] = row
    ignored_set = {int(i) for i in ignored if int(i) in by_id}
    agreed_ids = {int(i) for i in agreed if int(i) in by_id}

    def waiting_rows() -> list[dict]:
        rows = []
        for row in by_id.values():
            iid = int(row["id"])
            if iid in agreed_ids or iid in ignored_set:
                continue
            if (row.get("topic") or "") == "political":
                continue
            if row.get("author_id") in publishers:
                rows.append(row)
        return _oldest(rows)

    waiting = [int(row["id"]) for row in waiting_rows()]

    if mode == "ignored":
        seen: set[int] = set()
        ordered: list[int] = []
        for raw in ignored:
            iid = int(raw)
            if iid in seen or iid not in by_id:
                continue
            seen.add(iid)
            ordered.append(iid)
        return ordered, len(waiting)

    if mode == "replies":
        rows = [by_id[iid] for iid in agreed_ids]
        rows.sort(
            key=lambda row: (agreed.get(int(row["id"])) or "", int(row["id"])),
            reverse=True,
        )
        return [int(row["id"]) for row in rows], len(waiting)

    include_political = mode == "all"
    pool = []
    seen_ids: set[int] = set()
    for row in by_id.values():
        iid = int(row["id"])
        if iid in seen_ids or iid in agreed_ids or iid in ignored_set:
            continue
        if not include_political and (row.get("topic") or "") == "political":
            continue
        seen_ids.add(iid)
        pool.append(row)

    tier_a: list[dict] = []
    tier_b: list[dict] = []
    tier_c: list[dict] = []
    tier_d: list[dict] = []
    for row in pool:
        iid = int(row["id"])
        author = row.get("author_id") or ""
        if author in publishers:
            tier_a.append(row)
        elif author in contacts:
            tier_b.append(row)
        elif author in circle or iid in answered:
            tier_c.append(row)
        else:
            tier_d.append(row)
    tier_d.sort(key=lambda row: _key(seed or "tinab", int(row["id"])))
    ordered = [
        int(row["id"])
        for row in _oldest(tier_a) + _newest(tier_b) + _newest(tier_c) + tier_d
    ]
    return ordered, len(waiting)
