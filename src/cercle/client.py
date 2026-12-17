"""Reference client: the phone (or a bot) processes the journal locally.

The relay stores every message. Visibility and the seal are computed here.
"""

from __future__ import annotations

from cercle.crypto import is_validation
from cercle.engine import AUTHENTIC, ItemStatus, tally
from scp.quorum import FBAS


TYPICAL_SLICE = 4
TYPICAL_THRESHOLD = 3


def majority_threshold(n: int) -> int:
    """3 of 4 when the slice is typical-sized. Never 3/4 of a huge book."""
    n = max(1, int(n))
    if n >= TYPICAL_SLICE:
        return min(TYPICAL_THRESHOLD, n)
    return n // 2 + 1


def visible_item_ids(events: list[dict], contact_ids: set[str]) -> set[int]:
    """Show a claim if a contact created it, or answered (voted) it.

    ``contact_ids`` must include yourself if you want to see your own posts.
    """
    out: set[int] = set()
    for ev in events:
        item_id = ev.get("item_id")
        if item_id is None:
            continue
        author = ev.get("author_id")
        if author not in contact_ids:
            continue
        if ev.get("kind") in {"claim", "vote"}:
            out.add(int(item_id))
    return out


def votes_from_events(events: list[dict], item_id: int) -> dict[str, str]:
    votes: dict[str, str] = {}
    for ev in events:
        if ev.get("kind") != "vote" or ev.get("item_id") != item_id:
            continue
        # A vote event carries the signed message: a validation, of either type.
        if is_validation(ev.get("body") or {}) and ev.get("author_id"):
            votes.setdefault(ev["author_id"], AUTHENTIC)
    return votes


def local_seal(fbas: FBAS, events: list[dict], item_id: int) -> ItemStatus:
    """SCP §5 on the device — the relay's tally is not the source of truth."""
    return tally(fbas, votes_from_events(events, item_id))
