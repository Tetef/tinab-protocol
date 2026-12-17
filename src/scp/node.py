"""One SCP node: nomination + ballot for a single slot (paper §6)."""

from __future__ import annotations

from dataclasses import dataclass
from scp.ballot import BallotMessage, BallotProtocol
from scp.combine import combine_stellar
from scp.nomination import CombineFn, NominateMessage, NominationProtocol
from scp.quorum import FBAS
from scp.types import NodeId, Phase, SlotId, Value


@dataclass
class Outbox:
    nominate: NominateMessage | None = None
    ballot: BallotMessage | None = None

    def empty(self) -> bool:
        return self.nominate is None and self.ballot is None


class Node:
    """Well-behaved SCP node for one slot."""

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
        self.id = node
        self.fbas = fbas
        self.slot = slot
        self.nom = NominationProtocol(
            fbas,
            node,
            slot,
            local_value,
            prev_value=prev_value,
            combine=combine,
            timeout_base=timeout_base,
        )
        self.ball = BallotProtocol(fbas, node, slot, timeout_base=timeout_base * 2)
        self._pending: Outbox = Outbox()

    def start(self, now: int = 0) -> Outbox:
        nom = self.nom.start(now)
        self._feed_composite()
        return Outbox(nominate=nom, ballot=self.ball.message())

    def on_nominate(self, msg: NominateMessage) -> Outbox:
        if msg.node == self.id:
            return Outbox()
        changed = self.nom.on_message(msg)
        if changed:
            self._feed_composite()
        if not changed:
            return Outbox()
        return Outbox(nominate=self.nom.message(), ballot=self.ball.message())

    def on_ballot(self, msg: BallotMessage) -> Outbox:
        if msg.node == self.id:
            return Outbox()
        changed = self.ball.on_message(msg)
        if not changed:
            return Outbox()
        return Outbox(ballot=self.ball.message())

    def tick(self, now: int) -> Outbox:
        nchg = self.nom.tick(now)
        if nchg:
            self._feed_composite()
        bchg = self.ball.tick(now)
        if not nchg and not bchg:
            return Outbox()
        return Outbox(
            nominate=self.nom.message() if nchg else None,
            ballot=self.ball.message() if (nchg or bchg) else None,
        )

    def _feed_composite(self) -> None:
        z = self.nom.composite()
        if z is not None:
            self.ball.set_composite(z)

    @property
    def phase(self) -> Phase:
        return self.ball.state.phase

    @property
    def externalized(self) -> Value | None:
        return self.ball.state.externalized

    def latest(self) -> Outbox:
        return Outbox(nominate=self.nom.message(), ballot=self.ball.message())


class MuteNode:
    """Ill-behaved node that never sends (fail-stop)."""

    def __init__(self, node: NodeId) -> None:
        self.id = node
        self.externalized: Value | None = None
        self.phase = Phase.PREPARE

    def start(self, now: int = 0) -> Outbox:
        return Outbox()

    def on_nominate(self, msg: NominateMessage) -> Outbox:
        return Outbox()

    def on_ballot(self, msg: BallotMessage) -> Outbox:
        return Outbox()

    def tick(self, now: int) -> Outbox:
        return Outbox()

    def latest(self) -> Outbox:
        return Outbox()


class EquivocatingNode:
    """Byzantine node that nominates a different value toward each peer."""

    def __init__(
        self,
        fbas: FBAS,
        node: NodeId,
        slot: SlotId,
        values_for: dict[NodeId, Value],
    ) -> None:
        self.id = node
        self.fbas = fbas
        self.slot = slot
        self.values_for = values_for
        self.externalized: Value | None = None
        self.phase = Phase.PREPARE

    def start(self, now: int = 0) -> Outbox:
        # Broadcast is handled specially by the simulator.
        return Outbox()

    def message_for(self, peer: NodeId) -> NominateMessage:
        val = self.values_for.get(peer) or next(iter(self.values_for.values()))
        return NominateMessage(
            node=self.id,
            slot=self.slot,
            X=frozenset({val}),
            Y=frozenset({val}),
        )

    def on_nominate(self, msg: NominateMessage) -> Outbox:
        return Outbox()

    def on_ballot(self, msg: BallotMessage) -> Outbox:
        return Outbox()

    def tick(self, now: int) -> Outbox:
        return Outbox()

    def latest(self) -> Outbox:
        return Outbox()


AnyNode = Node | MuteNode | EquivocatingNode
