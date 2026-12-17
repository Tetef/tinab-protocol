"""Stored media for imported X posts, captured once from X's public embed data.

Pages never load X scripts: the photo, or the poster of a video, is saved under
static/x/ and the card links to the original post. ``x_posts.json`` maps an X
post id to its media (and its kind, size and alt text); ``x_posts_fr.json``
holds the French translation of each quoted post. The capture command is retired and
the images are no longer served (``/static/x/`` answers 404).
"""

from __future__ import annotations

import json
import time
import urllib.request
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parent
STATIC_DIR = ROOT / "static" / "x"
MEDIA_JSON = ROOT / "data" / "x_posts.json"
FR_JSON = ROOT / "data" / "x_posts_fr.json"
_API = "https://cdn.syndication.twimg.com/tweet-result?id={id}&token=a&lang=en"
_UA = "Mozilla/5.0 (compatible; TinabMediaCapture/1.0; +https://tinab.com)"


def _load(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


@lru_cache(maxsize=1)
def media_table() -> dict:
    return _load(MEDIA_JSON)


@lru_cache(maxsize=1)
def fr_table() -> dict:
    return _load(FR_JSON)


def translation(source_id: str | None) -> str:
    return str(fr_table().get(str(source_id or ""), "") or "")


def _alt(entry: dict, m: dict, item, lang: str) -> str:
    own = (m.get("alt") or {}).get(lang)
    if own:
        return own
    handle = (getattr(item, "source_handle", None) or "").strip().lstrip("@")
    title = ""
    if lang == "fr":
        title = (getattr(item, "title_fr", None) or "").strip()
    title = title or (getattr(item, "title", None) or "").strip()
    if m.get("kind") == "video":
        lead = f"Image de la vidéo publiée par @{handle}" if lang == "fr" else f"Still from the video posted by @{handle}"
    else:
        lead = f"Photo publiée par @{handle}" if lang == "fr" else f"Photo posted by @{handle}"
    return f"{lead} — {title}" if title else lead


def media_for(item, lang: str, prefix: str = "") -> list[dict]:
    """Stored media of an X item, ready for a template. Empty when there is none."""
    sid = str(getattr(item, "source_id", "") or "")
    entry = media_table().get(sid) if sid else None
    if not entry:
        return []
    out = []
    for m in entry.get("media") or []:
        name = m.get("file")
        if not name or not (STATIC_DIR / name).is_file():
            continue
        out.append(
            {
                "src": f"{prefix}/static/x/{name}",
                "kind": m.get("kind") or "photo",
                "w": int(m.get("w") or 0) or None,
                "h": int(m.get("h") or 0) or None,
                "alt": _alt(entry, m, item, lang),
            }
        )
    return out


def _fetch_json(post_id: str) -> dict | None:
    req = urllib.request.Request(_API.format(id=post_id), headers={"User-Agent": _UA})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:  # noqa: S310 - fixed https host
            return json.loads(resp.read().decode("utf-8"))
    except Exception:  # noqa: BLE001 - a missing post just has no media
        return None


def _download(url: str, dest: Path) -> bool:
    req = urllib.request.Request(url, headers={"User-Agent": _UA})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310
            data = resp.read(4_000_000)
    except Exception:  # noqa: BLE001
        return False
    if not data.startswith(b"\xff\xd8") and not data[:8] == b"\x89PNG\r\n\x1a\n":
        return False
    dest.write_bytes(data)
    return True


def capture(post_ids: list[str], *, refresh: bool = False) -> dict:
    table = dict(_load(MEDIA_JSON))
    STATIC_DIR.mkdir(parents=True, exist_ok=True)
    done = skipped = failed = 0
    for pid in post_ids:
        pid = str(pid)
        if pid in table and not refresh:
            skipped += 1
            continue
        data = _fetch_json(pid)
        if data is None:
            failed += 1
            continue
        media = []
        for n, md in enumerate((data.get("mediaDetails") or [])[:4]):
            base = md.get("media_url_https") or ""
            if not base.startswith("https://pbs.twimg.com/"):
                continue
            kind = "video" if md.get("type") in {"video", "animated_gif"} else "photo"
            ext = ".png" if base.endswith(".png") else ".jpg"
            name = f"{pid}-{n}{ext}"
            sep = "&" if "?" in base else "?"
            if not _download(f"{base}{sep}name=small", STATIC_DIR / name):
                continue
            info = md.get("original_info") or {}
            w, h = int(info.get("width") or 0), int(info.get("height") or 0)
            if w and h and max(w, h) > 680:
                scale = 680 / max(w, h)
                w, h = round(w * scale), round(h * scale)
            media.append({"file": name, "kind": kind, "w": w, "h": h})
        table[pid] = {"media": media, "captured": time.strftime("%Y-%m-%d")}
        done += 1
        time.sleep(0.4)
    MEDIA_JSON.write_text(json.dumps(table, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    media_table.cache_clear()
    return {"captured": done, "skipped": skipped, "failed": failed}


def main() -> None:
    import sys

    print("xmedia is retired: no X media is captured or served.", file=sys.stderr)
    raise SystemExit(1)


if __name__ == "__main__":
    main()
