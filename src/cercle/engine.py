"""Federated attestation: slices + votes. No accept / confirm phases.

The human seal is from one viewer's slice: enough of *their* judges
voted authentic. A global quorum of authentic votes is only a fallback
when there is no viewer. No stuck / split / ratified-fake seals.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from scp.quorum import FBAS, QuorumSet
from scp.types import NodeId

AUTHENTIC = "authentic"
FABRICATED = "fabricated"
STANCES = (AUTHENTIC, FABRICATED)


class Stance(str, Enum):
    AUTHENTIC = AUTHENTIC
    FABRICATED = FABRICATED


def contradicts(a: object, b: object) -> bool:
    return {a, b} == {AUTHENTIC, FABRICATED}


@dataclass
class NodeView:
    """One node's recorded vote on one item. No accept / confirm columns."""

    node: NodeId
    voted: str | None
    accepted: str | None = None
    confirmed: str | None = None
    voted_against: str | None = None

    @property
    def phase(self) -> str:
        return "voted" if self.voted else "unknown"


@dataclass
class ItemStatus:
    views: dict[NodeId, NodeView]
    confirmed_authentic: int
    confirmed_fabricated: int
    accepted_authentic: int
    accepted_fabricated: int
    voted_authentic: int
    voted_fabricated: int
    ratified_authentic: bool = False

    def majority_confirmed(self) -> str | None:
        """Only two outcomes for the human: ratified authentic, or not."""
        return AUTHENTIC if self.ratified_authentic else None


def fbas_from_slices(slices: dict[NodeId, tuple[int, list[NodeId]]]) -> FBAS:
    """``slices[node] = (threshold, validators_including_self)``."""
    return FBAS(
        {
            node: QuorumSet.threshold_of(threshold, validators)
            for node, (threshold, validators) in slices.items()
        }
    )


def slice_ratified(
    threshold: int,
    validators: list[NodeId],
    authentic: set[NodeId],
) -> bool:
    """True iff this slice has enough authentic votes (viewer's point of view)."""
    if not validators:
        return False
    need = max(1, min(int(threshold), len(validators)))
    hit = sum(1 for v in validators if v in authentic)
    return hit >= need


def _qsets_of(
    fbas: FBAS,
    extra: dict[NodeId, list[tuple[int, list[NodeId]]]] | None,
) -> dict[NodeId, list[tuple[int, list[NodeId]]]]:
    out: dict[NodeId, list[tuple[int, list[NodeId]]]] = {}
    for node, qs in fbas.qmap.items():
        out[node] = [(qs.threshold, list(qs.validators))]
    if extra:
        for node, lst in extra.items():
            out.setdefault(node, []).extend(lst)
    return out


def any_slice_satisfied(
    qsets: dict[NodeId, list[tuple[int, list[NodeId]]]],
    node: NodeId,
    universe: set[NodeId],
) -> bool:
    """True if any published slice of ``node`` is met by ``universe``."""
    for threshold, validators in qsets.get(node, []):
        if slice_ratified(threshold, validators, universe):
            return True
    return False


def is_quorum_any(
    qsets: dict[NodeId, list[tuple[int, list[NodeId]]]],
    members: set[NodeId],
) -> bool:
    if not members:
        return False
    return all(any_slice_satisfied(qsets, n, members) for n in members)


def tally(
    fbas: FBAS,
    votes: dict[NodeId, str],
    *,
    viewer: NodeId | None = None,
    extra_qsets: dict[NodeId, list[tuple[int, list[NodeId]]]] | None = None,
) -> ItemStatus:
    """One voice per node. Every published slice may complete a quorum."""
    qsets = _qsets_of(fbas, extra_qsets)
    nodes = set(fbas.nodes) | set(votes) | set(qsets)
    views: dict[NodeId, NodeView] = {}
    va = vf = 0
    authentic: set[NodeId] = set()
    for node in nodes:
        stance = votes.get(node) if votes.get(node) in STANCES else None
        views[node] = NodeView(node=node, voted=stance)
        if stance == AUTHENTIC:
            va += 1
            authentic.add(node)
        elif stance == FABRICATED:
            vf += 1
    if viewer:
        ratified = any_slice_satisfied(qsets, viewer, authentic)
    else:
        ratified = is_quorum_any(qsets, authentic)
    return ItemStatus(
        views=views,
        confirmed_authentic=0,
        confirmed_fabricated=0,
        accepted_authentic=0,
        accepted_fabricated=0,
        voted_authentic=va,
        voted_fabricated=vf,
        ratified_authentic=ratified,
    )
