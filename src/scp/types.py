"""Core SCP types: values, ballots, phases (paper §§3, 6.2)."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Optional

NodeId = str
SlotId = int

# Counter greater than every finite ballot number (paper: ∞).
INF = 10**12


class Phase(IntEnum):
    PREPARE = 1
    CONFIRM = 2
    EXTERNALIZE = 3


@dataclass(frozen=True, order=True)
class Value:
    """Application value for a slot.

    ``name`` is the identity used for ballot compatibility. ``txs`` and
    ``timestamp`` support the paper's Stellar-style ``combine`` (union of
    transaction sets, maximum timestamp). A scalar value is just a name.
    """

    name: str
    timestamp: int = 0
    txs: tuple[str, ...] = field(default_factory=tuple)

    def __str__(self) -> str:
        if self.txs:
            return f"{self.name}{{ts={self.timestamp},txs={','.join(self.txs)}}}"
        if self.timestamp:
            return f"{self.name}@{self.timestamp}"
        return self.name


@dataclass(frozen=True)
class Ballot:
    """Ballot ``⟨n, x⟩``. Ordered by ``n`` then ``x`` (paper §6.2).

    The null ballot is ``⟨0, ⊥⟩``. ``x is None`` encodes ⊥.
    """

    n: int
    x: Optional[Value]

    def __post_init__(self) -> None:
        if self.n < 0:
            raise ValueError("ballot counter must be >= 0")
        if self.n == 0 and self.x is not None:
            raise ValueError("null ballot must have x = ⊥")
        if self.n > 0 and self.x is None:
            raise ValueError("non-null ballot must have a value")

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Ballot):
            return NotImplemented
        if self.n != other.n:
            return self.n < other.n
        if self.x is None:
            return other.x is not None
        if other.x is None:
            return False
        return self.x < other.x

    def __le__(self, other: object) -> bool:
        if not isinstance(other, Ballot):
            return NotImplemented
        return self == other or self < other

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, Ballot):
            return NotImplemented
        return other < self

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, Ballot):
            return NotImplemented
        return self == other or other < self

    def compatible(self, other: Ballot) -> bool:
        """``b1 ~ b2`` iff the values are equal (paper §6.2)."""
        if self.is_null() or other.is_null():
            return self.is_null() and other.is_null()
        return self.x == other.x

    def le_compat(self, other: Ballot) -> bool:
        """``b1 ≲ b2``: ``b1 ≤ b2`` and compatible."""
        return self <= other and self.compatible(other)

    def le_incompat(self, other: Ballot) -> bool:
        """``b1 ⋦ b2``: ``b1 ≤ b2`` and incompatible."""
        return self <= other and not self.compatible(other)

    def is_null(self) -> bool:
        return self.n == 0

    def __str__(self) -> str:
        if self.is_null():
            return "0"
        n = "∞" if self.n >= INF else str(self.n)
        return f"⟨{n}, {self.x}⟩"


NULL_BALLOT = Ballot(0, None)
