"""Ballot protocol (paper §6.2, Figures 16–17, steps 1–9)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from scp.quorum import FBAS
from scp.types import (
    INF,
    Ballot,
    NodeId,
    NULL_BALLOT,
    Phase,
    SlotId,
    Value,
)


@dataclass(frozen=True)
class BallotMessage:
    """PREPARE / CONFIRM / EXTERNALIZE (Figure 17)."""

    node: NodeId
    slot: SlotId
    phase: Phase
    b: Ballot
    p: Ballot = NULL_BALLOT
    p_prime: Ballot = NULL_BALLOT
    c: Ballot = NULL_BALLOT
    h: Ballot = NULL_BALLOT
    x: Optional[Value] = None  # EXTERNALIZE value (else b.x)

    def sort_key(self) -> tuple:
        return (int(self.phase), self.b, self.p, self.p_prime, self.h)

    def newer_than(self, other: Optional["BallotMessage"]) -> bool:
        if other is None:
            return True
        return self.sort_key() > other.sort_key()

    def value(self) -> Value | None:
        if self.phase is Phase.EXTERNALIZE:
            return self.x
        return self.b.x

    def ballot_n(self) -> int:
        if self.phase is Phase.EXTERNALIZE:
            return INF
        return self.b.n


@dataclass
class BallotState:
    """Per-slot ballot state (Figure 16)."""

    phase: Phase = Phase.PREPARE
    b: Ballot = NULL_BALLOT
    p: Ballot = NULL_BALLOT
    p_prime: Ballot = NULL_BALLOT
    c: Ballot = NULL_BALLOT
    h: Ballot = NULL_BALLOT
    z: Optional[Value] = None
    M: dict[NodeId, BallotMessage] = field(default_factory=dict)
    timer_deadline: Optional[int] = None
    timer_armed: bool = False
    externalized: Optional[Value] = None


class BallotProtocol:
    def __init__(
        self,
        fbas: FBAS,
        node: NodeId,
        slot: SlotId,
        timeout_base: int = 20,
    ) -> None:
        self.fbas = fbas
        self.node = node
        self.slot = slot
        self.timeout_base = timeout_base
        self.state = BallotState()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def set_composite(self, z: Value) -> bool:
        """Feed the nomination composite into ``z`` while ``h = 0``."""
        st = self.state
        if st.phase is Phase.EXTERNALIZE:
            return False
        if not st.h.is_null():
            return False
        if st.z == z:
            return False
        st.z = z
        if st.b.is_null():
            st.b = Ballot(1, z)
        return True

    def message(self) -> BallotMessage | None:
        st = self.state
        if st.z is None or st.b.is_null():
            return None
        if st.phase is Phase.PREPARE:
            return BallotMessage(
                node=self.node,
                slot=self.slot,
                phase=Phase.PREPARE,
                b=st.b,
                p=st.p,
                p_prime=st.p_prime,
                c=st.c,
                h=st.h,
            )
        if st.phase is Phase.CONFIRM:
            return BallotMessage(
                node=self.node,
                slot=self.slot,
                phase=Phase.CONFIRM,
                b=st.b,
                p=st.p,
                c=st.c,
                h=st.h,
            )
        assert st.externalized is not None
        return BallotMessage(
            node=self.node,
            slot=self.slot,
            phase=Phase.EXTERNALIZE,
            b=Ballot(INF, st.externalized),
            p=Ballot(INF, st.externalized),
            c=st.c,
            h=st.h,
            x=st.externalized,
        )

    def on_message(self, msg: BallotMessage) -> bool:
        if msg.slot != self.slot:
            return False
        prev = self.state.M.get(msg.node)
        if not msg.newer_than(prev):
            return False
        self.state.M[msg.node] = msg
        return self._update()

    def tick(self, now: int) -> bool:
        st = self.state
        if st.phase is Phase.EXTERNALIZE:
            return False
        self._maybe_arm_timer(now)
        if not st.timer_armed or st.timer_deadline is None or now < st.timer_deadline:
            return False
        if st.z is None:
            return False
        st.b = Ballot(st.b.n + 1, st.z)
        st.timer_armed = False
        st.timer_deadline = None
        self._update()
        # The counter bump is itself a protocol step: peers must hear the
        # new PREPARE even if p/h/c did not move (paper §6.2.2 (b)).
        return True

    # ------------------------------------------------------------------
    # Figure 17: statements implied by a concrete message
    # ------------------------------------------------------------------

    def _vote_prepare(self, msg: BallotMessage) -> Ballot:
        """Highest ballot this message votes to prepare."""
        if msg.phase is Phase.PREPARE:
            return msg.b
        x = msg.value()
        assert x is not None
        return Ballot(INF, x)

    def _accepted_prepared(self, msg: BallotMessage) -> list[Ballot]:
        if msg.phase is Phase.PREPARE:
            return [b for b in (msg.p, msg.p_prime) if not b.is_null()]
        if msg.phase is Phase.CONFIRM:
            if msg.p.is_null():
                return []
            x = msg.value()
            assert x is not None
            # CONFIRM: p.n is stored; p.x = b.x.
            return [Ballot(msg.p.n, x) if msg.p.x != x else msg.p]
        x = msg.value()
        assert x is not None
        return [Ballot(INF, x)]

    def _vote_commit_range(self, msg: BallotMessage) -> tuple[Ballot, Ballot] | None:
        if msg.phase is Phase.PREPARE:
            if msg.c.is_null():
                return None
            x = msg.b.x
            assert x is not None
            return Ballot(msg.c.n, x), Ballot(msg.h.n, x)
        x = msg.value()
        assert x is not None
        if msg.c.is_null():
            return None
        return Ballot(msg.c.n, x), Ballot(INF, x)

    def _accept_commit_range(self, msg: BallotMessage) -> tuple[Ballot, Ballot] | None:
        if msg.phase is Phase.PREPARE:
            return None
        x = msg.value()
        assert x is not None
        if msg.c.is_null():
            return None
        if msg.phase is Phase.CONFIRM:
            return Ballot(msg.c.n, x), Ballot(msg.h.n, x)
        return Ballot(msg.c.n, x), Ballot(INF, x)

    def _covers(self, lo: Ballot, hi: Ballot, target: Ballot) -> bool:
        return lo.le_compat(target) and target.le_compat(hi)

    # ------------------------------------------------------------------
    # Federated accept / confirm of prepared / commit
    # ------------------------------------------------------------------

    def _all_messages(self) -> dict[NodeId, BallotMessage]:
        msgs = dict(self.state.M)
        own = self.message()
        if own is not None:
            msgs[self.node] = own
        return msgs

    def _nodes_vote_or_accept_prepared(self, ballot: Ballot) -> set[NodeId]:
        out: set[NodeId] = set()
        for nid, msg in self._all_messages().items():
            vp = self._vote_prepare(msg)
            if ballot.le_compat(vp):
                out.add(nid)
                continue
            if any(ballot.le_compat(p) for p in self._accepted_prepared(msg)):
                out.add(nid)
        return out

    def _nodes_accept_prepared(self, ballot: Ballot) -> set[NodeId]:
        out: set[NodeId] = set()
        for nid, msg in self._all_messages().items():
            if any(ballot.le_compat(p) for p in self._accepted_prepared(msg)):
                out.add(nid)
        return out

    def _can_accept_prepared(self, ballot: Ballot) -> bool:
        if ballot.is_null():
            return False
        voa = self._nodes_vote_or_accept_prepared(ballot)
        acc = self._nodes_accept_prepared(ballot)
        return self.fbas.quorum_containing(self.node, voa) or self.fbas.is_v_blocking(
            self.node, acc
        )

    def _can_confirm_prepared(self, ballot: Ballot) -> bool:
        if ballot.is_null():
            return False
        return self.fbas.quorum_containing(self.node, self._nodes_accept_prepared(ballot))

    def _nodes_vote_or_accept_commit(self, ballot: Ballot) -> set[NodeId]:
        out: set[NodeId] = set()
        for nid, msg in self._all_messages().items():
            vr = self._vote_commit_range(msg)
            if vr and self._covers(*vr, ballot):
                out.add(nid)
                continue
            ar = self._accept_commit_range(msg)
            if ar and self._covers(*ar, ballot):
                out.add(nid)
        return out

    def _nodes_accept_commit(self, ballot: Ballot) -> set[NodeId]:
        out: set[NodeId] = set()
        for nid, msg in self._all_messages().items():
            ar = self._accept_commit_range(msg)
            if ar and self._covers(*ar, ballot):
                out.add(nid)
        return out

    def _can_accept_commit(self, ballot: Ballot) -> bool:
        if ballot.is_null():
            return False
        voa = self._nodes_vote_or_accept_commit(ballot)
        acc = self._nodes_accept_commit(ballot)
        return self.fbas.quorum_containing(self.node, voa) or self.fbas.is_v_blocking(
            self.node, acc
        )

    def _can_confirm_commit(self, ballot: Ballot) -> bool:
        if ballot.is_null():
            return False
        return self.fbas.quorum_containing(self.node, self._nodes_accept_commit(ballot))

    def _candidate_ballots(self) -> list[Ballot]:
        seen: set[Ballot] = set()
        st = self.state
        for b in (st.b, st.p, st.p_prime, st.c, st.h):
            if not b.is_null():
                seen.add(b)
        for msg in self._all_messages().values():
            for b in (msg.b, msg.p, msg.p_prime, msg.c, msg.h):
                if not b.is_null():
                    seen.add(b)
            if msg.phase is not Phase.PREPARE:
                x = msg.value()
                if x is not None:
                    seen.add(Ballot(INF, x))
                    if not msg.p.is_null():
                        seen.add(Ballot(msg.p.n, x))
                    if not msg.c.is_null():
                        seen.add(Ballot(msg.c.n, x))
                    if not msg.h.is_null():
                        seen.add(Ballot(msg.h.n, x))
        return sorted(seen, reverse=True)

    def _highest_accepted_prepared(self) -> Ballot:
        for b in self._candidate_ballots():
            if self._can_accept_prepared(b):
                return b
        return NULL_BALLOT

    def _highest_accepted_prepared_incompat(self, p: Ballot) -> Ballot:
        if p.is_null():
            return NULL_BALLOT
        for b in self._candidate_ballots():
            if not b.compatible(p) and self._can_accept_prepared(b):
                return b
        return NULL_BALLOT

    def _highest_confirmed_prepared(self) -> Ballot:
        for b in self._candidate_ballots():
            if self._can_confirm_prepared(b):
                return b
        return NULL_BALLOT

    def _accepted_commits(self) -> list[Ballot]:
        return [b for b in self._candidate_ballots() if self._can_accept_commit(b)]

    def _confirmed_commits(self) -> list[Ballot]:
        return [b for b in self._candidate_ballots() if self._can_confirm_commit(b)]

    # ------------------------------------------------------------------
    # Steps 1–9 (paper pp. 23–24)
    # ------------------------------------------------------------------

    def _update(self) -> bool:
        before = self._snapshot()
        # Step 9 may raise b and ask us to re-run. Bound the loop.
        for _ in range(32):
            self._step_1()
            self._step_2()
            self._step_3()
            self._step_4()
            self._step_5()
            self._step_6()
            self._step_7()
            self._step_8()
            if not self._step_9():
                break
        self._assert_invariant()
        return self._snapshot() != before

    def _snapshot(self) -> tuple:
        st = self.state
        return (st.phase, st.b, st.p, st.p_prime, st.c, st.h, st.z, st.externalized)

    def _step_1(self) -> None:
        st = self.state
        if st.phase is not Phase.PREPARE:
            return
        p = self._highest_accepted_prepared()
        p_prime = self._highest_accepted_prepared_incompat(p)
        st.p, st.p_prime = p, p_prime
        # If we accepted abort of h (p ⋗ h or p' ⋗ h), drop pending commit votes.
        if _strict_incompat_ge(p, st.h) or _strict_incompat_ge(p_prime, st.h):
            st.c = NULL_BALLOT

    def _step_2(self) -> None:
        st = self.state
        if st.phase is not Phase.PREPARE:
            return
        h = self._highest_confirmed_prepared()
        if not h.is_null() and h > st.h:
            st.h = h
            st.z = h.x

    def _step_3(self) -> None:
        st = self.state
        if st.phase is not Phase.PREPARE:
            return
        if not st.c.is_null():
            return
        if st.h.is_null() or st.b > st.h:
            return
        if _strict_incompat_ge(st.p, st.h) or _strict_incompat_ge(st.p_prime, st.h):
            return
        c = _lowest_between(st.b, st.h)
        if c is not None:
            st.c = c

    def _step_4(self) -> None:
        st = self.state
        if st.phase is not Phase.PREPARE:
            return
        accepted = [b for b in self._accepted_commits() if not b.is_null()]
        if not accepted:
            return
        # All accepted commits that an intact node can hold share a value.
        accepted.sort()
        c = accepted[0]
        same = [b for b in accepted if b.compatible(c)]
        # Highest h such that every c ≲ b' ≲ h is accepted.
        same.sort()
        h = same[0]
        accepted_set = set(same)
        for b in same:
            rng = _range_compat(c, b)
            if all(x in accepted_set or self._can_accept_commit(x) for x in rng):
                h = b
            else:
                break
        st.c = c
        st.h = h
        st.z = h.x
        st.phase = Phase.CONFIRM
        if not h.le_compat(st.b):
            st.b = h

    def _step_5(self) -> None:
        st = self.state
        if st.phase is not Phase.CONFIRM:
            return
        p = self._highest_accepted_prepared()
        if not p.is_null() and p.compatible(st.c) and p > st.p:
            st.p = p

    def _step_6(self) -> None:
        st = self.state
        if st.phase is not Phase.CONFIRM:
            return
        if st.b.is_null() or st.b.x is None:
            return
        # Highest h' such that we accept every commit b ≲ b' ≲ h'.
        candidates = [
            b
            for b in self._candidate_ballots()
            if st.b.le_compat(b) and self._can_accept_commit(b)
        ]
        if not candidates:
            return
        h_prime = max(candidates)
        # Verify the contiguous range from b to h_prime is accepted; shrink if not.
        while h_prime >= st.b:
            rng = _range_compat(st.b, h_prime)
            if rng and all(self._can_accept_commit(x) for x in rng):
                break
            if h_prime.n <= st.b.n:
                return
            h_prime = Ballot(h_prime.n - 1, st.b.x)
        if h_prime > st.h:
            st.h = h_prime
            # Raise c to the lowest ballot such that we accept all c ≲ · ≲ h.
            c = st.c if not st.c.is_null() else st.b
            while c.n > 1:
                prev = Ballot(c.n - 1, c.x)
                rng = _range_compat(prev, st.h)
                if rng and all(self._can_accept_commit(x) for x in rng):
                    c = prev
                else:
                    break
            st.c = c

    def _step_7(self) -> None:
        st = self.state
        if st.phase is not Phase.CONFIRM:
            return
        confirmed = [b for b in self._confirmed_commits() if not b.is_null()]
        if not confirmed:
            return
        confirmed.sort()
        # Restrict to one value (safety).
        x = confirmed[0].x
        same = [b for b in confirmed if b.x == x]
        st.c = min(same)
        st.h = max(same)
        st.phase = Phase.EXTERNALIZE
        st.externalized = st.c.x
        st.z = st.c.x
        st.timer_armed = False
        st.timer_deadline = None

    def _step_8(self) -> None:
        st = self.state
        if st.phase is Phase.EXTERNALIZE:
            return
        if not st.h.is_null() and st.b < st.h:
            st.b = st.h

    def _step_9(self) -> bool:
        """Catch up if a v-blocking set is on a strictly higher counter."""
        st = self.state
        if st.phase is Phase.EXTERNALIZE or st.z is None:
            return False
        n = st.b.n
        target = self._lowest_unblocked_counter(n)
        if target is None or target == n:
            return False
        st.b = Ballot(target, st.z)
        return True

    def _lowest_unblocked_counter(self, current: int) -> int | None:
        """Lowest ``n >= current`` such that ``{m | b_m.n > n}`` is not v-blocking.

        Step 9 fires only when the *current* counter is already blocked.
        """
        if not self._counter_blocked(current):
            return None
        n = current
        # Upper bound: one past the highest observed counter.
        observed = [current]
        for msg in self.state.M.values():
            bn = msg.ballot_n()
            if bn < INF:
                observed.append(bn)
        cap = max(observed) + 1
        while n < cap and self._counter_blocked(n):
            n += 1
        return n

    def _counter_blocked(self, n: int) -> bool:
        higher = {nid for nid, msg in self.state.M.items() if msg.ballot_n() > n}
        return self.fbas.is_v_blocking(self.node, higher)

    def _maybe_arm_timer(self, now: int) -> None:
        """Paper §6.2.2 (a): arm when a quorum (containing self) has ``b.n ≥ b_v.n``."""
        st = self.state
        if st.phase is Phase.EXTERNALIZE or st.b.is_null():
            st.timer_armed = False
            return
        if st.timer_armed:
            return
        caught_up = {self.node}
        for nid, msg in st.M.items():
            if msg.ballot_n() >= st.b.n:
                caught_up.add(nid)
        if self.fbas.quorum_containing(self.node, caught_up):
            st.timer_armed = True
            st.timer_deadline = now + self.timeout_base * max(1, st.b.n)

    def _assert_invariant(self) -> None:
        st = self.state
        if st.c.is_null():
            return
        # if c ≠ 0 then c ≲ h ≲ b
        if st.h.is_null() or not st.c.le_compat(st.h) or not st.h.le_compat(st.b):
            raise RuntimeError(
                f"ballot invariant violated: c={st.c} h={st.h} b={st.b} phase={st.phase}"
            )


def _strict_incompat_ge(left: Ballot, right: Ballot) -> bool:
    """``left ⋗ right``: ``left ≥ right`` and incompatible, ``right`` not null."""
    if left.is_null() or right.is_null():
        return False
    return right <= left and not left.compatible(right)


def _lowest_between(low: Ballot, high: Ballot) -> Ballot | None:
    """Lowest ballot ``c`` with ``low ≤ c ≲ high``."""
    if high.is_null() or high.x is None:
        return None
    if low.is_null():
        return Ballot(1, high.x) if Ballot(1, high.x) <= high else None
    if low.compatible(high) and low <= high:
        return low
    cand = Ballot(low.n, high.x)
    if cand >= low and cand <= high:
        return cand
    cand = Ballot(low.n + 1, high.x)
    if cand <= high:
        return cand
    return None


def _range_compat(lo: Ballot, hi: Ballot) -> list[Ballot]:
    """Finite compatible ballots ``lo ≲ · ≲ hi`` (counters only; same value)."""
    if lo.is_null() or hi.is_null() or lo.x is None or not lo.compatible(hi):
        return []
    if lo > hi:
        return []
    if hi.n >= INF:
        # Don't materialise an infinite range; just endpoints.
        return [lo, hi] if lo != hi else [lo]
    return [Ballot(n, lo.x) for n in range(lo.n, hi.n + 1)]
