"""The state of a claim as a small image, to put on a pull request or in a README."""
from __future__ import annotations

from html import escape

_LABEL = "Tinab"
# colours of the site: night, line, ink, accent, accent ink
_NIGHT, _LINE, _INK, _ACCENT, _ACCENT_INK = "#14171b", "#2b313a", "#ece8e0", "#3ddc84", "#0b130f"


def words(found: dict) -> tuple[str, bool]:
    """(what the badge says, is the quorum reached) for one claim of the explorer.

    The count is the one of the page: a member of the author's quorum is counted once the quorum
    it signed itself is reached too."""
    reading = found["reading"]
    asked, n = len(reading["judges"]), reading["validated"]
    if asked < 2:
        return "signed by its author", False   # nobody else is asked: there is no quorum to show
    if found["state"] == "agreed":
        return f"quorum reached · {n} of {asked}", True
    return f"{n} of {asked} validated · {reading['threshold']} needed", False


def _width(text: str) -> int:
    """Pixels at 11px in a common sans-serif; textLength then makes the text fit exactly."""
    narrow = sum(text.count(c) for c in " .,·:;iljtfr1'|")
    return round(narrow * 4.2 + (len(text) - narrow) * 6.7)


def svg(text: str, reached: bool) -> str:
    left, right = _width(_LABEL) + 18, _width(text) + 18
    whole = left + right
    back, ink = (_ACCENT, _ACCENT_INK) if reached else (_LINE, _INK)
    title = escape(f"{_LABEL}: {text}")
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{whole}" height="20" role="img" aria-label="{title}">'
        f'<title>{title}</title><clipPath id="r"><rect width="{whole}" height="20" rx="4"/></clipPath>'
        f'<g clip-path="url(#r)"><rect width="{left}" height="20" fill="{_NIGHT}"/>'
        f'<rect x="{left}" width="{right}" height="20" fill="{back}"/></g>'
        '<g font-family="Verdana,DejaVu Sans,Geneva,sans-serif" font-size="11" text-anchor="middle">'
        f'<text x="{left / 2:g}" y="14" fill="{_ACCENT}" textLength="{left - 18}">{_LABEL}</text>'
        f'<text x="{left + right / 2:g}" y="14" fill="{ink}" textLength="{right - 18}">{escape(text)}</text></g></svg>'
    )
