"""Quorum slices, quorums, intersection, v-blocking, DSets (paper §§3–4)."""

from __future__ import annotations

from dataclasses import dataclass, field
from itertools import combinations
from typing import Iterable, Iterator, Mapping, Sequence

from scp.types import NodeId


@dataclass(frozen=True)
class QuorumSet:
    """Threshold encoding of ``Q(v)``.

    A set ``U`` satisfies this quorum set when at least ``threshold``
    children are satisfied. A validator child is satisfied if it is in
    ``U``; an inner set is satisfied if ``U`` satisfies it.

    This is the representation used by stellar-core and the IETF draft.
    It generates the paper's slices: every set that meets the threshold
    (a node is defined to belong to all of its own slices).
    """

    threshold: int
    validators: frozenset[NodeId] = field(default_factory=frozenset)
    inner_sets: tuple["QuorumSet", ...] = ()

    def __post_init__(self) -> None:
        vals = frozenset(self.validators)
        object.__setattr__(self, "validators", vals)
        children = len(vals) + len(self.inner_sets)
        if self.threshold < 0:
            raise ValueError("threshold must be >= 0")
        if self.threshold > children:
            raise ValueError(
                f"threshold {self.threshold} exceeds {children} children"
            )

    @classmethod
    def threshold_of(cls, threshold: int, nodes: Iterable[NodeId]) -> "QuorumSet":
        return cls(threshold=threshold, validators=frozenset(nodes))

    @classmethod
    def unanimous(cls, nodes: Iterable[NodeId]) -> "QuorumSet":
        ns = frozenset(nodes)
        return cls(threshold=len(ns), validators=ns)

    @classmethod
    def self_plus(cls, self_id: NodeId, threshold: int, others: Iterable[NodeId]) -> "QuorumSet":
        """Slice is ``{self}`` plus any ``threshold`` of ``others``."""
        others_f = frozenset(others)
        return cls(
            threshold=threshold + 1,
            validators=others_f | {self_id},
        )

    @property
    def child_count(self) -> int:
        return len(self.validators) + len(self.inner_sets)

    def satisfied_by(self, nodes: Iterable[NodeId]) -> bool:
        """True iff ``nodes`` meets this threshold (recursive)."""
        have = set(nodes)
        if self.threshold == 0:
            return True
        got = sum(1 for v in self.validators if v in have)
        if got >= self.threshold:
            return True
        need = self.threshold - got
        for inner in self.inner_sets:
            if inner.satisfied_by(have):
                need -= 1
                if need <= 0:
                    return True
        return False

    def validators_recursive(self) -> frozenset[NodeId]:
        acc = set(self.validators)
        for inner in self.inner_sets:
            acc |= inner.validators_recursive()
        return frozenset(acc)

    def minimal_slices(self, self_id: NodeId) -> list[frozenset[NodeId]]:
        """Minimal sufficient sets, each containing ``self_id`` (paper §3.1)."""
        options: list[list[frozenset[NodeId]]] = []
        for v in sorted(self.validators):
            options.append([frozenset({v})])
        for inner in self.inner_sets:
            inner_slices = inner.minimal_slices(self_id)
            if not inner_slices:
                inner_slices = [inner.validators_recursive()]
            options.append(inner_slices)
        if self.threshold == 0:
            return [frozenset({self_id})]
        out: set[frozenset[NodeId]] = set()
        for combo in combinations(range(len(options)), self.threshold):
            _accumulate_unions(options, combo, 0, frozenset({self_id}), out)
        # Always including ``self_id`` can produce supersets (e.g. 3-of-4
        # plus self when self was not among the three). Keep inclusion-minima.
        raw = list(out)
        return [s for s in raw if not any(t < s for t in raw)]

    def to_dict(self) -> dict:
        d: dict = {"threshold": self.threshold, "validators": sorted(self.validators)}
        if self.inner_sets:
            d["inner_sets"] = [inner.to_dict() for inner in self.inner_sets]
        return d

    @classmethod
    def from_dict(cls, data: Mapping) -> "QuorumSet":
        inners = tuple(cls.from_dict(s) for s in data.get("inner_sets", ()))
        return cls(
            threshold=int(data["threshold"]),
            validators=frozenset(data.get("validators", ())),
            inner_sets=inners,
        )


def _accumulate_unions(
    options: Sequence[Sequence[frozenset[NodeId]]],
    combo: Sequence[int],
    i: int,
    acc: frozenset[NodeId],
    out: set[frozenset[NodeId]],
) -> None:
    if i == len(combo):
        out.add(acc)
        return
    for piece in options[combo[i]]:
        _accumulate_unions(options, combo, i + 1, acc | piece, out)


class FBAS:
    """Federated Byzantine agreement system ``⟨V, Q⟩`` (paper §3.1)."""

    def __init__(
        self,
        slices: Mapping[NodeId, QuorumSet],
        deleted: Iterable[NodeId] = (),
    ) -> None:
        self._full: dict[NodeId, QuorumSet] = dict(slices)
        self.deleted: frozenset[NodeId] = frozenset(deleted)
        self.qmap: dict[NodeId, QuorumSet] = {
            n: qs for n, qs in self._full.items() if n not in self.deleted
        }
        self.nodes: frozenset[NodeId] = frozenset(self.qmap)
        if not self._full:
            raise ValueError("FBAS requires at least one node")

    def __contains__(self, node: NodeId) -> bool:
        return node in self.qmap

    def __len__(self) -> int:
        return len(self.qmap)

    def qset(self, node: NodeId) -> QuorumSet:
        return self.qmap[node]

    def has_slice_in(self, node: NodeId, universe: Iterable[NodeId]) -> bool:
        """``∃ q ∈ Q(node)`` such that ``q ⊆ universe``.

        After ``delete(B)``, slices are ``{q \\ B | q ∈ Q(v)}`` (paper §4.1),
        which is equivalent to satisfying the original ``Q(v)`` against
        ``universe ∪ B``.
        """
        u = set(universe)
        if node not in u or node not in self.qmap:
            return False
        return self.qmap[node].satisfied_by(u | self.deleted)

    def is_quorum(self, members: Iterable[NodeId]) -> bool:
        """Nonempty ``U`` containing a slice of every member (paper §3.1)."""
        u = frozenset(members)
        if not u or not u <= self.nodes:
            return False
        return all(self.has_slice_in(v, u) for v in u)

    def greatest_quorum(self, universe: Iterable[NodeId]) -> frozenset[NodeId]:
        """Largest quorum contained in ``universe`` (possibly empty).

        Iteratively drop nodes that have no remaining slice. The fixpoint
        is a quorum if nonempty (paper Theorem 1 / stellar-core).
        """
        remaining = set(universe) & self.nodes
        changed = True
        while changed:
            changed = False
            for v in list(remaining):
                if not self.has_slice_in(v, remaining):
                    remaining.remove(v)
                    changed = True
        return frozenset(remaining)

    def quorum_containing(self, node: NodeId, universe: Iterable[NodeId]) -> bool:
        return node in self.greatest_quorum(universe)

    def is_v_blocking(self, node: NodeId, blocking: Iterable[NodeId]) -> bool:
        """``B`` intersects every slice of ``node`` (paper §5.2)."""
        b = set(blocking)
        if node in b:
            return True
        return not self.has_slice_in(node, self.nodes - b)

    def delete(self, gone: Iterable[NodeId]) -> "FBAS":
        """``⟨V, Q⟩^B`` — drop ``B`` from ``V`` and from every slice (paper §4.1)."""
        return FBAS(self._full, deleted=self.deleted | frozenset(gone))

    def quorums(self) -> list[frozenset[NodeId]]:
        """All quorums. Enumerates subsets; intended for small systems."""
        nodes = sorted(self.nodes)
        n = len(nodes)
        if n > 20:
            raise ValueError(f"quorum enumeration infeasible for {n} nodes")
        found: list[frozenset[NodeId]] = []
        for mask in range(1, 1 << n):
            u = frozenset(nodes[i] for i in range(n) if mask & (1 << i))
            if self.is_quorum(u):
                found.append(u)
        return found

    def minimal_quorums(self) -> list[frozenset[NodeId]]:
        qs = self.quorums()
        return [q for q in qs if not any(p < q for p in qs)]

    def has_quorum_intersection(self) -> bool:
        """Any two quorums share a node (paper §4.1)."""
        if not self.nodes:
            return True
        min_qs = self.minimal_quorums()
        for i, a in enumerate(min_qs):
            for b in min_qs[i + 1 :]:
                if a.isdisjoint(b):
                    return False
        return True

    def disjoint_quorum_pair(
        self,
    ) -> tuple[frozenset[NodeId], frozenset[NodeId]] | None:
        min_qs = self.minimal_quorums()
        for i, a in enumerate(min_qs):
            for b in min_qs[i + 1 :]:
                if a.isdisjoint(b):
                    return a, b
        return None

    def is_dset(self, b: Iterable[NodeId]) -> bool:
        """Dispensable set (paper §4.2)."""
        b_set = frozenset(b)
        if b_set == self.nodes:
            return True
        if not b_set <= self.nodes:
            return False
        deleted = self.delete(b_set)
        if deleted.nodes and not deleted.has_quorum_intersection():
            return False
        return self.is_quorum(self.nodes - b_set)

    def minimal_dsets(self) -> list[frozenset[NodeId]]:
        """Inclusion-minimal *nonempty* DSets (smallest survivable failure sets).

        The empty set is a DSet exactly when the FBAS itself has quorum
        intersection and ``V`` is a quorum; that fact is reported separately.
        """
        nodes = sorted(self.nodes)
        n = len(nodes)
        if n > 16:
            raise ValueError(f"DSet enumeration infeasible for {n} nodes")
        found: list[frozenset[NodeId]] = []
        for mask in range(1, 1 << n):  # skip empty
            b = frozenset(nodes[i] for i in range(n) if mask & (1 << i))
            if self.is_dset(b):
                found.append(b)
        return [d for d in found if not any(p < d for p in found)]

    def intact(self, ill_behaved: Iterable[NodeId]) -> frozenset[NodeId]:
        """Nodes outside every DSet that covers the ill-behaved set (§4.2)."""
        ill = frozenset(ill_behaved) & self.nodes
        covering = [d for d in _all_dsets(self) if ill <= d]
        if not covering:
            return frozenset()
        befouled = covering[0]
        for d in covering[1:]:
            befouled &= d
        return self.nodes - befouled

    def weight(self, node: NodeId, other: NodeId) -> float:
        """Fraction of ``Q(node)`` slices that contain ``other`` (paper §6.1)."""
        slices = self.qmap[node].minimal_slices(node)
        if not slices:
            return 0.0
        return sum(1 for s in slices if other in s) / len(slices)


def _all_dsets(fbas: FBAS) -> Iterator[frozenset[NodeId]]:
    nodes = sorted(fbas.nodes)
    n = len(nodes)
    if n > 16:
        raise ValueError(f"DSet enumeration infeasible for {n} nodes")
    for mask in range(0, 1 << n):
        b = frozenset(nodes[i] for i in range(n) if mask & (1 << i))
        if fbas.is_dset(b):
            yield b


def flat_cluster(node_ids: Sequence[NodeId], threshold: int) -> FBAS:
    """Classic BFT slice: every node uses the same ``T``-of-``N`` set."""
    ids = list(node_ids)
    qs = QuorumSet.threshold_of(threshold, ids)
    return FBAS({n: qs for n in ids})
