"""Idempotent import of public X posts as Tinab assertions.

RETIRED: these examples are no longer shown. Rows written here are stored
hidden (``retired_example``) and an update never makes a row visible again.
The command line entry point refuses to run.

The source file stays outside this repository. Re-running updates the text
and does not add a second row or any reply. ``analyst`` keeps the source
file's category as an internal label. It is not a verdict.

Posts about minors, private individuals, violence, or hate are not imported.
Posts about a government, a party, or a named elected official are stored
with ``topic='political'`` and stay out of the default feed.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path

from cercle.store import RETIRED_EXAMPLE, User

X_AUTHOR = "xposts"
DEFAULT_PATH = Path("x-examples/examples.json")
NOTE_MENTIONED = "note mentioned in replies"

# Whole-post exclusion. Checked on the claim and the verbatim text.
_EXCLUDE = (
    "epstein",
    "littlestjeff",
    "17-year-old",
    "video of a couple",
    "against israel",
    "killed civilians",
    "missile hit",
    "italian ceo",
    "smoke bomb",
    "bombed",
    "mineur",
    "underage",
)

# Hidden from the default feed. Still imported.
_POLITICAL = (
    "biden",
    "trump",
    "macron",
    "zelensky",
    "maduro",
    "putin",
    "labour",
    "senator",
    "white house",
    " doj",
    "doj ",
    "department of war",
    "department of justice",
    "tariff",
    " mayor",
    "mayor ",
    " nato",
    "nato ",
    "massie",
    "xi jinping",
    "president",
    "président",
    "political leader",
    "defence spending",
    "defense spending",
    "chemtrail",
    "gulf of america",
    "mark kelly",
    "subsidize",
    "government spending",
    "iran is finished",
    "daddy's home",
    "daddy’s home",
    "norwegian",
    "hitler",
    " cia",
    "cia ",
    "khesari",
    "sean duffy",
    "interest rate",
)


def _blob(record: dict) -> str:
    parts = [
        record.get("claim_en") or "",
        record.get("claim_fr") or "",
        record.get("text") or "",
        record.get("why") or "",
    ]
    return " ".join(str(part) for part in parts).lower()


def classify(record: dict) -> str:
    """``skip``, ``political``, or ``neutral``.

    ``skip`` is not stored. ``political`` is stored and masked by default.
    """
    text = _blob(record)
    if any(needle in text for needle in _EXCLUDE):
        return "skip"
    if any(needle in text for needle in _POLITICAL):
        return "political"
    return "neutral"


def short_quote(text: str, limit: int = 280) -> str:
    """Short verbatim citation. Links are dropped. Words are not rewritten."""
    cleaned = re.sub(r"https?://t\.co/\S+", "", text or "")
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if len(cleaned) <= limit:
        return cleaned
    cut = cleaned[:limit].rsplit(" ", 1)[0].strip() or cleaned[:limit].strip()
    return cut.rstrip(".,;:") + "…"


def _created(raw: str) -> str:
    text = (raw or "").strip().replace("Z", "+00:00")
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        moment = datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _day(raw: str) -> str:
    created = _created(raw)
    return created[:10]


def ensure_x_author(store) -> None:
    if store.user(X_AUTHOR):
        return
    store.upsert_user(
        User(
            X_AUTHOR,
            "Post X",
            "source",
            "Citations de posts publics. Ce n'est pas un avis.",
            1,
            [X_AUTHOR],
        )
    )


def import_records(store, records: list[dict]) -> dict:
    """Insert or update by X post id. Never writes a reply."""
    ensure_x_author(store)
    inserted = updated = skipped = political = neutral = 0
    sample: list[int] = []
    for record in records:
        source_id = str(record.get("id") or "").strip()
        title = str(record.get("claim_en") or "").strip()
        title_fr = str(record.get("claim_fr") or "").strip()
        if not source_id or not title:
            skipped += 1
            continue
        kind = classify(record)
        if kind == "skip":
            skipped += 1
            continue
        if len(title) > 200:
            title = title[:200].rsplit(" ", 1)[0] or title[:200]
        if len(title_fr) > 200:
            title_fr = title_fr[:200].rsplit(" ", 1)[0] or title_fr[:200]
        evidence = str(record.get("note_evidence") or "").strip().lower()
        note_hint = 1 if evidence == NOTE_MENTIONED else 0
        topic = "political" if kind == "political" else ""
        item_id, action = store.upsert_source_item(
            author_id=X_AUTHOR,
            source_id=source_id,
            source_url=str(record.get("url") or "").strip(),
            source_handle=str(record.get("author") or "").strip().lstrip("@"),
            source_date=_day(str(record.get("date") or "")),
            title=title,
            title_fr=title_fr,
            body=short_quote(str(record.get("text") or "")),
            topic=topic,
            analyst=str(record.get("category") or "").strip()[:40],
            note_hint=note_hint,
            created=_created(str(record.get("date") or "")),
        )
        # Retired: whatever is written here stays out of every public view.
        current = store.item(item_id)
        if current is not None and not current.hidden:
            store.hide_item(item_id, RETIRED_EXAMPLE)
        if action == "inserted":
            inserted += 1
        else:
            updated += 1
        if topic == "political":
            political += 1
        else:
            neutral += 1
            if len(sample) < 5:
                sample.append(item_id)
        # The category stays in analyst. Nothing here casts a reply.
        _ = item_id
    return {
        "inserted": inserted,
        "updated": updated,
        "skipped": skipped,
        "political": political,
        "neutral": neutral,
        "sample_ids": sample,
    }


def main() -> None:
    import sys

    print(
        "ximport is retired: the X examples are withdrawn from Tinab and nothing "
        "is imported. Rows already stored stay hidden.",
        file=sys.stderr,
    )
    raise SystemExit(1)


if __name__ == "__main__":
    main()
