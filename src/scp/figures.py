"""Paper figures 2, 3, 4, 6, 7 as concrete FBAS instances."""

from __future__ import annotations

from scp.quorum import FBAS, QuorumSet
from scp.types import NodeId


def figure2() -> FBAS:
    """v1's slice is not a quorum without v4 (Figure 2)."""
    return FBAS(
        {
            "v1": QuorumSet.threshold_of(3, ["v1", "v2", "v3"]),
            "v2": QuorumSet.threshold_of(3, ["v2", "v3", "v4"]),
            "v3": QuorumSet.threshold_of(3, ["v2", "v3", "v4"]),
            "v4": QuorumSet.threshold_of(3, ["v2", "v3", "v4"]),
        }
    )


def figure3() -> FBAS:
    """Tiered quorum structure (Figure 3)."""
    top = ["v1", "v2", "v3", "v4"]
    mid = ["v5", "v6", "v7", "v8"]
    q: dict[NodeId, QuorumSet] = {}
    for v in top:
        q[v] = QuorumSet.threshold_of(3, top)
    for v in mid:
        q[v] = QuorumSet.self_plus(v, 2, top)
    for v in ("v9", "v10"):
        q[v] = QuorumSet.self_plus(v, 2, mid)
    return FBAS(q)


def figure4() -> FBAS:
    """Cyclic quorum structure (Figure 4)."""
    ids = [f"v{i}" for i in range(1, 7)]
    q = {}
    for i, v in enumerate(ids):
        nxt = ids[(i + 1) % 6]
        q[v] = QuorumSet.threshold_of(2, [v, nxt])
    return FBAS(q)


def figure6() -> FBAS:
    """Two disjoint quorums — no intersection (Figure 6)."""
    left = ["v1", "v2", "v3"]
    right = ["v4", "v5", "v6"]
    q = {v: QuorumSet.threshold_of(3, left) for v in left}
    q.update({v: QuorumSet.threshold_of(3, right) for v in right})
    return FBAS(q)


def figure7() -> FBAS:
    """Ill-behaved v7 is the only intersection (Figure 7)."""
    left = ["v1", "v2", "v3", "v7"]
    right = ["v4", "v5", "v6", "v7"]
    q = {v: QuorumSet.threshold_of(4, left) for v in ("v1", "v2", "v3")}
    q.update({v: QuorumSet.threshold_of(4, right) for v in ("v4", "v5", "v6")})
    q["v7"] = QuorumSet.threshold_of(1, ["v7"])
    return FBAS(q)


def figure9() -> FBAS:
    """Four-node 3/4 cluster (Figures 9–10)."""
    ids = ["v1", "v2", "v3", "v4"]
    qs = QuorumSet.threshold_of(3, ids)
    return FBAS({v: qs for v in ids})


FIGURES = {
    "2": figure2,
    "3": figure3,
    "4": figure4,
    "6": figure6,
    "7": figure7,
    "9": figure9,
}
