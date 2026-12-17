"""Deterministic combination of candidate values (paper §6.1)."""

from __future__ import annotations

import hashlib
from collections.abc import Iterable

from scp.types import Value


def combine_stellar(values: Iterable[Value]) -> Value:
    """Union of transaction sets and maximum timestamp.

    A value with an empty ``txs`` field treats ``name`` as its sole
    transaction, so scalar fixtures still compose.
    """
    vs = list(values)
    if not vs:
        raise ValueError("combine() of empty set")
    if len(vs) == 1:
        return vs[0]
    txs: set[str] = set()
    ts = 0
    names: set[str] = set()
    for v in vs:
        names.add(v.name)
        ts = max(ts, v.timestamp)
        if v.txs:
            txs.update(v.txs)
        else:
            txs.add(v.name)
    return Value(
        name="+".join(sorted(names)),
        timestamp=ts,
        txs=tuple(sorted(txs)),
    )


def combine_max_hash(values: Iterable[Value]) -> Value:
    """Pick the candidate whose SHA-256(name) is largest."""
    vs = list(values)
    if not vs:
        raise ValueError("combine() of empty set")
    return max(vs, key=lambda v: hashlib.sha256(v.name.encode()).digest())


def hash_int(*parts: object) -> int:
    """``G_i`` helper: SHA-256 of a canonical encoding, as an integer."""
    h = hashlib.sha256()
    for p in parts:
        raw = str(p).encode()
        h.update(len(raw).to_bytes(4, "big"))
        h.update(raw)
    return int.from_bytes(h.digest(), "big")


HMAX = 1 << 256
