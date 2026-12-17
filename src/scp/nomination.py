"""Nomination protocol (paper §6.1, Figures 14–15)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Optional

from scp.combine import HMAX, combine_stellar, hash_int
from scp.quorum import FBAS
from scp.types import NodeId, SlotId, Value

CombineFn = Callable[[list[Value]], Value]


@dataclass(frozen=True)
class NominateMessage:
    """``NOMINATE v i X Y D`` (Figure 15)."""

    node: NodeId
    slot: SlotId
    X: frozenset[Value]
    Y: frozenset[Value]
    # D is implicit: we look up Q(v) from the FBAS (static slices in v1).

    def newer_than(self, other: Optional["NominateMessage"]) -> bool:
        if other is None:
            return True
        return self.X >= other.X and self.Y >= other.Y and self != other


@dataclass
class NominationState:
    """Per-slot nomination state at one node (Figure 14)."""

    X: set[Value] = field(default_factory=set)
    Y: set[Value] = field(default_factory=set)
    Z: set[Value] = field(default_factory=set)
    N: dict[NodeId, NominateMessage] = field(default_factory=dict)
    round: int = 0
    timer_deadline: Optional[int] = None


class NominationProtocol:
    def __init__(
        self,
        fbas: FBAS,
        node: NodeId,
        slot: SlotId,
        local_value: Value,
        prev_value: Value | None = None,
        combine: CombineFn = combine_stellar,
        timeout_base: int = 10,
    ) -> None:
        self.fbas = fbas
        self.node = node
        self.slot = slot
        self.local_value = local_value
        self.prev_value = prev_value
        self.combine = combine
        self.timeout_base = timeout_base
        self.state = NominationState()
        self._valid: Callable[[Value], bool] = lambda _v: True

    def set_validity(self, fn: Callable[[Value], bool]) -> None:
        self._valid = fn

    def composite(self) -> Value | None:
        """Optimistic composite: ``combine(Z)`` else ``Y`` else ``X``."""
        st = self.state
        for group in (st.Z, st.Y, st.X):
            if group:
                return self.combine(sorted(group, key=lambda v: v.name))
        return None

    def message(self) -> NominateMessage:
        st = self.state
        return NominateMessage(
            node=self.node,
            slot=self.slot,
            X=frozenset(st.X),
            Y=frozenset(st.Y),
        )

    def start(self, now: int = 0) -> NominateMessage:
        self._nominate_from_round(0)
        self.state.timer_deadline = now + self._timeout(0)
        return self.message()

    def on_message(self, msg: NominateMessage) -> bool:
        """Ingest a peer NOMINATE. Returns True if local X/Y/Z grew."""
        if msg.slot != self.slot:
            return False
        prev = self.state.N.get(msg.node)
        if not msg.newer_than(prev) and prev is not None:
            return False
        self.state.N[msg.node] = msg
        return self._recompute()

    def tick(self, now: int) -> bool:
        """Advance nomination rounds on timeout. Returns True if X grew."""
        if self.state.Z:
            return False
        deadline = self.state.timer_deadline
        if deadline is None or now < deadline:
            return False
        self.state.round += 1
        self.state.timer_deadline = now + self._timeout(self.state.round)
        before = set(self.state.X)
        self._nominate_from_round(self.state.round)
        return self.state.X != before

    def _timeout(self, rnd: int) -> int:
        return self.timeout_base * (rnd + 1)

    def _g(self, tag: str, n: int, node: NodeId) -> int:
        prev = self.prev_value.name if self.prev_value else ""
        return hash_int(self.slot, prev, tag, n, node)

    def neighbors(self, n: int) -> list[NodeId]:
        out: list[NodeId] = []
        for other in self.fbas.nodes:
            w = self.fbas.weight(self.node, other)
            if self._g("N", n, other) < int(HMAX * w):
                out.append(other)
        if self.node not in out:
            # Always consider self so a lone node can introduce a value.
            out.append(self.node)
        return out

    def priority(self, n: int, node: NodeId) -> int:
        return self._g("P", n, node)

    def leader(self, n: int, known: set[NodeId] | None = None) -> NodeId:
        pool = self.neighbors(n)
        if known is not None:
            reachable = [p for p in pool if p in known or p == self.node]
            if reachable:
                pool = reachable
        return max(pool, key=lambda v: self.priority(n, v))

    def _nominate_from_round(self, n: int) -> None:
        if self.state.Z:
            return
        known = set(self.state.N) | {self.node}
        lead = self.leader(n, known)
        if lead == self.node:
            self._vote_nominate(self.local_value)
            return
        msg = self.state.N.get(lead)
        if msg is None:
            self._vote_nominate(self.local_value)
            return
        for val in msg.X:
            self._vote_nominate(val)

    def _vote_nominate(self, value: Value) -> bool:
        if self.state.Z:
            return False
        if not self._valid(value):
            return False
        if value in self.state.X:
            return False
        self.state.X.add(value)
        return True

    def _recompute(self) -> bool:
        """Accept / confirm nominate statements from ``N`` ∪ self (paper §6.1)."""
        changed = False
        # Echo: while no candidate, vote for anything peers nominated.
        if not self.state.Z:
            for msg in self.state.N.values():
                for val in msg.X:
                    if self._vote_nominate(val):
                        changed = True

        seen: set[Value] = set(self.state.X) | set(self.state.Y)
        for msg in self.state.N.values():
            seen |= set(msg.X) | set(msg.Y)
        seen |= set(self.state.Z)

        for val in seen:
            if val not in self.state.Y and self._can_accept(val):
                self.state.Y.add(val)
                changed = True
            if val not in self.state.Z and val in self.state.Y and self._can_confirm(val):
                self.state.Z.add(val)
                changed = True
        return changed

    def _voted_or_accepted(self, val: Value) -> set[NodeId]:
        out: set[NodeId] = set()
        if val in self.state.X or val in self.state.Y:
            out.add(self.node)
        for nid, msg in self.state.N.items():
            if val in msg.X or val in msg.Y:
                out.add(nid)
        return out

    def _accepted_by(self, val: Value) -> set[NodeId]:
        out: set[NodeId] = set()
        if val in self.state.Y:
            out.add(self.node)
        for nid, msg in self.state.N.items():
            if val in msg.Y:
                out.add(nid)
        return out

    def _can_accept(self, val: Value) -> bool:
        voa = self._voted_or_accepted(val)
        acc = self._accepted_by(val)
        return self.fbas.quorum_containing(self.node, voa) or self.fbas.is_v_blocking(
            self.node, acc
        )

    def _can_confirm(self, val: Value) -> bool:
        return self.fbas.quorum_containing(self.node, self._accepted_by(val))
