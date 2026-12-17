"""Deterministic discrete-event simulator for SCP nodes."""

from __future__ import annotations

from dataclasses import dataclass, field
from heapq import heappop, heappush
from typing import Callable, Optional

from scp.ballot import BallotMessage
from scp.node import AnyNode, EquivocatingNode, Node, Outbox
from scp.nomination import NominateMessage
from scp.types import NodeId, Phase, Value

DeliveryFn = Callable[[int, NodeId, NodeId], int]


def unit_delay(_now: int, _src: NodeId, _dst: NodeId) -> int:
    return 1


@dataclass(order=True)
class Event:
    time: int
    seq: int
    src: NodeId = field(compare=False)
    dst: NodeId = field(compare=False)
    nominate: Optional[NominateMessage] = field(compare=False, default=None)
    ballot: Optional[BallotMessage] = field(compare=False, default=None)


class Simulator:
    def __init__(
        self,
        nodes: dict[NodeId, AnyNode],
        delay: DeliveryFn = unit_delay,
        drop: Optional[Callable[[NodeId, NodeId], bool]] = None,
    ) -> None:
        self.nodes = nodes
        self.delay = delay
        self.drop = drop or (lambda _a, _b: False)
        self.time = 0
        self._seq = 0
        self.queue: list[Event] = []
        self.muted: set[NodeId] = set()
        self.delivered = 0

    def mute(self, node: NodeId) -> None:
        self.muted.add(node)

    def broadcast(self, src: NodeId, out: Outbox) -> None:
        if src in self.muted or out.empty():
            return
        sender = self.nodes[src]
        for dst in self.nodes:
            if dst == src:
                continue
            if self.drop(src, dst):
                continue
            nom = out.nominate
            bal = out.ballot
            if isinstance(sender, EquivocatingNode) and nom is None:
                nom = sender.message_for(dst)
                # Equivocation is a nomination-only attack in this toolkit.
            if nom is None and bal is None:
                continue
            dt = max(1, self.delay(self.time, src, dst))
            self._seq += 1
            heappush(
                self.queue,
                Event(
                    time=self.time + dt,
                    seq=self._seq,
                    src=src,
                    dst=dst,
                    nominate=nom,
                    ballot=bal,
                ),
            )

    def start(self) -> None:
        for nid, node in self.nodes.items():
            out = node.start(self.time)
            if isinstance(node, EquivocatingNode):
                self._broadcast_equivocation(nid, node)
            else:
                self.broadcast(nid, out)

    def _broadcast_equivocation(self, src: NodeId, node: EquivocatingNode) -> None:
        for dst in self.nodes:
            if dst == src or self.drop(src, dst):
                continue
            self._seq += 1
            heappush(
                self.queue,
                Event(
                    time=self.time + max(1, self.delay(self.time, src, dst)),
                    seq=self._seq,
                    src=src,
                    dst=dst,
                    nominate=node.message_for(dst),
                    ballot=None,
                ),
            )

    def step(self) -> bool:
        if not self.queue:
            return False
        ev = heappop(self.queue)
        self.time = ev.time
        dst = self.nodes[ev.dst]
        out = Outbox()
        if ev.nominate is not None:
            got = dst.on_nominate(ev.nominate)
            out.nominate = got.nominate
            out.ballot = got.ballot
        if ev.ballot is not None:
            got = dst.on_ballot(ev.ballot)
            if got.nominate is not None:
                out.nominate = got.nominate
            if got.ballot is not None:
                out.ballot = got.ballot
        self.delivered += 1
        self.broadcast(ev.dst, out)
        return True

    def tick_nodes(self) -> None:
        for nid, node in self.nodes.items():
            self.broadcast(nid, node.tick(self.time))

    def run(
        self,
        until: Optional[Callable[["Simulator"], bool]] = None,
        max_time: int = 10_000,
        max_events: int = 100_000,
    ) -> bool:
        events = 0
        next_tick = 1
        while self.time <= max_time and events < max_events:
            if until is not None and until(self):
                return True
            if not self.queue:
                # Advance time to the next timeout so timers can fire.
                self.time += 1
                if self.time > max_time:
                    break
                self.tick_nodes()
                if not self.queue:
                    continue
            # Fire timers that are due before the next queued event.
            nxt = self.queue[0].time
            if self.time < nxt:
                self.time = min(nxt, self.time + 1)
                if self.time >= next_tick:
                    self.tick_nodes()
                    next_tick = self.time + 1
                continue
            self.step()
            events += 1
            self.tick_nodes()
        return bool(until is not None and until(self))

    def externalized(self) -> dict[NodeId, Value]:
        out: dict[NodeId, Value] = {}
        for nid, node in self.nodes.items():
            val = getattr(node, "externalized", None)
            if val is not None:
                out[nid] = val
        return out

    def all_intact_externalized(self, intact: set[NodeId]) -> bool:
        vals = []
        for nid in intact:
            node = self.nodes[nid]
            if not isinstance(node, Node):
                continue
            if node.phase is not Phase.EXTERNALIZE or node.externalized is None:
                return False
            vals.append(node.externalized)
        return bool(vals) and len(set(vals)) == 1


def all_externalized(sim: Simulator) -> bool:
    if not sim.nodes:
        return False
    return len(sim.externalized()) == len(sim.nodes)
