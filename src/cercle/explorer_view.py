"""What the explorer pages add on top of ``cercle.explorer``: dates, short hashes,
labels in two languages, and the layout of the trust graph. No data access here."""

from __future__ import annotations

import math
from datetime import datetime, timezone

STATES = ("posted", "verifying", "agreed")

# A state is read with the quorum the claim's author signed: "agreed" means that enough of
# the parties it named have validated the claim.
LABELS = {
    "en": {"state": {"posted": "Filed", "verifying": "Being validated", "agreed": "Quorum reached"}},
    "fr": {"state": {"posted": "Déposée", "verifying": "En cours de validation", "agreed": "Quorum atteint"}},
}


def labels(lang: str) -> dict:
    return LABELS["fr" if lang == "fr" else "en"]


def when(ts) -> str:
    """UTC date and minute of a unix time; empty when unknown."""
    try:
        ts = int(ts)
    except (TypeError, ValueError):
        return ""
    if ts <= 0:
        return ""
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def short(hexa: str, head: int = 8, tail: int = 4) -> str:
    hexa = str(hexa or "")
    if len(hexa) <= head + tail + 1:
        return hexa
    return f"{hexa[:head]}…{hexa[-tail:] if tail > 0 else ''}"


def bar(states: dict, width: float = 1000.0) -> list[dict]:
    """Segments of the state bar: x and width out of ``width``, in the order of STATES."""
    total = sum(int(states.get(s, 0)) for s in STATES)
    out, x = [], 0.0
    for s in STATES:
        n = int(states.get(s, 0))
        w = width * n / total if total else 0.0
        out.append({"state": s, "n": n, "x": round(x, 1), "w": round(w, 1)})
        x += w
    return out


def pages(total: int, limit: int, offset: int) -> dict:
    limit = max(1, int(limit))
    return {
        "first": offset + 1 if total else 0,
        "last": min(total, offset + limit),
        "total": total,
        "prev": max(0, offset - limit) if offset > 0 else None,
        "next": offset + limit if offset + limit < total else None,
    }


# --- trust graph ----------------------------------------------------------

W, H, PAD = 1000.0, 620.0, 70.0
MIN_GAP = 64.0
MAX_NODES = 120
_layout_cache: dict = {}


def graph(trust: dict, w: float = W, h: float = H) -> dict:
    """Positions for a trust graph, as plain numbers for an SVG drawn by the template.

    A small force layout: every pair of agents pushes apart, every trust link pulls
    together. It starts from a quorum where agents that signed the same quorum sit side
    by side (nothing else groups them), so the same data always gives the same picture.
    An edge A -> B reads "A considers the vote of B"; when B also considers A, the line carries
    an arrow head at both ends. Its ``link`` comes from the states of both ends for the claim
    (owner, 2026-12-16): ``counts`` when both have reached their quorum (green), ``signed`` when
    both have sent a message (orange), ``silent`` when one of them has sent none (grey).
    """
    nodes = list(trust.get("nodes", []))[:MAX_NODES]
    keep = {n["pubkey"] for n in nodes}
    raw = [(e["from"], e["to"]) for e in trust.get("edges", []) if e["from"] in keep and e["to"] in keep]
    key = (tuple(sorted(keep)), tuple(sorted(raw)), float(w), float(h))
    pos = _layout_cache.get(key)
    if pos is None:
        if len(_layout_cache) > 64:
            _layout_cache.clear()
        named: dict[str, set] = {p: {p} for p in keep}
        for a, b in raw:
            named[a].add(b)
        order = sorted(nodes, key=lambda n: (tuple(sorted(named[n["pubkey"]])), n.get("name", ""), n["pubkey"]))
        pos = _layout(order, raw, float(w), float(h))
        _layout_cache[key] = pos
    pairs = set(raw)
    state = {n["pubkey"]: n.get("state") for n in nodes}

    def link(a: str, b: str) -> str:
        if state.get(a) == state.get(b) == "counts":
            return "counts"
        if state.get(a) in ("counts", "signed") and state.get(b) in ("counts", "signed"):
            return "signed"
        return "silent"

    edges, seen = [], set()
    for a, b in sorted(pairs):
        if (b, a) in seen:
            continue
        seen.add((a, b))
        mutual = (b, a) in pairs
        (x1, y1), (x2, y2) = pos[a], pos[b]
        d = math.hypot(x2 - x1, y2 - y1) or 1.0
        ux, uy = (x2 - x1) / d, (y2 - y1) / d
        gap = 13.0  # stop short of the dots so arrow heads stay visible
        edges.append(
            {
                "x1": round(x1 + ux * gap, 1), "y1": round(y1 + uy * gap, 1),
                "x2": round(x2 - ux * gap, 1), "y2": round(y2 - uy * gap, 1),
                "mutual": mutual,
                "link": link(a, b),
            }
        )
    near: dict[str, list[float]] = {}
    for a, b in pairs:
        near.setdefault(a, []).append(pos[b][0])
        near.setdefault(b, []).append(pos[a][0])
    out_nodes = []
    for n in nodes:
        x, y = pos[n["pubkey"]]
        xs = near.get(n["pubkey"])
        # the name goes on the side away from the agent's links, and never off the frame
        left = (sum(xs) / len(xs) > x) if xs else False
        if x > w - 150:
            left = True
        elif x < 150:
            left = False
        out_nodes.append(dict(n, x=round(x, 1), y=round(y, 1), left=left,
                              label_x=round(x - 14 if left else x + 14, 1), label_y=round(y + 4, 1)))
    return {"w": int(w), "h": int(h), "nodes": out_nodes, "edges": edges, "cut": len(trust.get("nodes", [])) > len(nodes)}


def _layout(nodes: list[dict], edges: list[tuple[str, str]], W: float = W, H: float = H) -> dict:
    n = len(nodes)
    if n == 0:
        return {}
    if n == 1:
        return {nodes[0]["pubkey"]: (W / 2, H / 2)}
    ids = [x["pubkey"] for x in nodes]
    idx = {p: i for i, p in enumerate(ids)}
    xs = [math.cos(2 * math.pi * i / n) for i in range(n)]
    ys = [math.sin(2 * math.pi * i / n) for i in range(n)]
    links = {(min(idx[a], idx[b]), max(idx[a], idx[b])) for a, b in edges if a != b}
    k = math.sqrt(4.0 / n)          # ideal distance in a 2 x 2 box
    temp = 0.35
    rounds = 200 if n <= 60 else 90
    for _ in range(rounds):
        dx = [0.0] * n
        dy = [0.0] * n
        for i in range(n):
            xi, yi = xs[i], ys[i]
            for j in range(i + 1, n):
                ex, ey = xi - xs[j], yi - ys[j]
                d2 = ex * ex + ey * ey or 1e-6
                f = k * k / d2
                dx[i] += ex * f; dy[i] += ey * f
                dx[j] -= ex * f; dy[j] -= ey * f
        for i, j in links:
            ex, ey = xs[i] - xs[j], ys[i] - ys[j]
            d = math.sqrt(ex * ex + ey * ey) or 1e-6
            f = 0.3 * d / k             # weak springs: groups stay readable instead of collapsing
            dx[i] -= ex * f; dy[i] -= ey * f
            dx[j] += ex * f; dy[j] += ey * f
        for i in range(n):
            dx[i] -= xs[i] * 0.45       # gravity: an agent nobody links to stays near, not in a corner
            dy[i] -= ys[i] * 0.45
            d = math.sqrt(dx[i] * dx[i] + dy[i] * dy[i]) or 1e-6
            step = min(d, temp)
            xs[i] += dx[i] / d * step
            ys[i] += dy[i] / d * step
        temp *= 0.98
    x0, x1, y0, y1 = min(xs), max(xs), min(ys), max(ys)
    sx = (W - 2 * PAD) / ((x1 - x0) or 1.0)
    sy = (H - 2 * PAD) / ((y1 - y0) or 1.0)
    px = [PAD + (xs[i] - x0) * sx if x1 > x0 else W / 2 for i in range(n)]
    py = [PAD + (ys[i] - y0) * sy if y1 > y0 else H / 2 for i in range(n)]
    for _ in range(40):                 # last pass in pixels: no two dots closer than MIN
        moved = False
        for i in range(n):
            for j in range(i + 1, n):
                ex, ey = px[i] - px[j], py[i] - py[j]
                d = math.sqrt(ex * ex + ey * ey)
                if d >= MIN_GAP:
                    continue
                if d < 1e-6:
                    ex, ey, d = 1.0, 0.0, 1.0
                push = (MIN_GAP - d) / 2
                px[i] += ex / d * push; py[i] += ey / d * push
                px[j] -= ex / d * push; py[j] -= ey / d * push
                moved = True
        if not moved:
            break
    px = [min(W - PAD / 2, max(PAD / 2, v)) for v in px]
    py = [min(H - PAD / 2, max(PAD / 2, v)) for v in py]
    return {ids[i]: (px[i], py[i]) for i in range(n)}
