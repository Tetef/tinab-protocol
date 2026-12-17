"""Federated voting: vote, ratify, accept, confirm (paper §5)."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Hashable, Iterable

from scp.quorum import FBAS
from scp.types import NodeId


class VotePhase(Enum):
    UNKNOWN = 0
    VOTED = 1
    ACCEPTED = 2
    CONFIRMED = 3


@dataclass
class StatementRecord:
    """Local state for one abstract statement at one node (Figure 11)."""

    voted: bool = False
    accepted: bool = False
    confirmed: bool = False
    voted_against: bool = False

    @property
    def phase(self) -> VotePhase:
        if self.confirmed:
            return VotePhase.CONFIRMED
        if self.accepted:
            return VotePhase.ACCEPTED
        if self.voted:
            return VotePhase.VOTED
        return VotePhase.UNKNOWN


@dataclass
class FederatedVoting:
    """Track votes on a family of mutually exclusive statements.

    ``contradicts(a, b)`` defaults to equality-as-same (no two distinct
    statements are compatible). Nominate statements are irrefutable:
    pass ``contradicts=lambda a, b: False``.
    """

    fbas: FBAS
    node: NodeId
    contradicts: callable = field(default=lambda a, b: a != b)
    records: dict[Hashable, StatementRecord] = field(default_factory=dict)

    def record(self, statement: Hashable) -> StatementRecord:
        return self.records.setdefault(statement, StatementRecord())

    def can_vote(self, statement: Hashable) -> bool:
        rec = self.record(statement)
        if rec.voted or rec.voted_against:
            return False
        for other, orec in self.records.items():
            if other == statement:
                continue
            if (orec.accepted or orec.voted) and self.contradicts(statement, other):
                rec.voted_against = True
                return False
        return True

    def vote(self, statement: Hashable) -> bool:
        """Cast a vote if legal (paper §5.1). Returns True if newly voted."""
        if not self.can_vote(statement):
            return False
        rec = self.record(statement)
        rec.voted = True
        for other, orec in self.records.items():
            if other != statement and self.contradicts(statement, other):
                orec.voted_against = True
        return True

    def try_accept(
        self,
        statement: Hashable,
        voted_or_accepted: Iterable[NodeId],
        accepted: Iterable[NodeId],
    ) -> bool:
        """Accept via a quorum (cond. 1) or a v-blocking set (cond. 2)."""
        rec = self.record(statement)
        if rec.accepted:
            return False
        for other, orec in self.records.items():
            if other != statement and orec.accepted and self.contradicts(statement, other):
                return False
        voa = set(voted_or_accepted)
        acc = set(accepted)
        by_quorum = self.fbas.quorum_containing(self.node, voa)
        by_blocking = self.fbas.is_v_blocking(self.node, acc)
        if not (by_quorum or by_blocking):
            return False
        rec.accepted = True
        rec.voted = True
        return True

    def try_confirm(self, statement: Hashable, accepted: Iterable[NodeId]) -> bool:
        """Confirm = ratify ``accept(statement)`` (paper §5.5)."""
        rec = self.record(statement)
        if rec.confirmed:
            return False
        if not rec.accepted:
            return False
        if not self.fbas.quorum_containing(self.node, set(accepted)):
            return False
        rec.confirmed = True
        return True


def nodes_claiming(
    claims: dict[NodeId, Iterable[Hashable]],
    statement: Hashable,
) -> set[NodeId]:
    return {n for n, stmts in claims.items() if statement in stmts}
