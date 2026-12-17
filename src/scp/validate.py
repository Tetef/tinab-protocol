"""Static analysis of an FBAS: intersection, DSets, intact nodes."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable

from scp.quorum import FBAS
from scp.types import NodeId


@dataclass
class Analysis:
    nodes: list[NodeId]
    quorum_count: int
    minimal_quorums: list[list[NodeId]]
    has_intersection: bool
    disjoint_pair: tuple[list[NodeId], list[NodeId]] | None
    minimal_dsets: list[list[NodeId]]
    ill_behaved: list[NodeId]
    intact: list[NodeId]
    befouled: list[NodeId]
    notes: list[str] = field(default_factory=list)

    def summary(self) -> str:
        lines = [
            f"nodes ({len(self.nodes)}): {', '.join(self.nodes)}",
            f"quorums: {self.quorum_count} total, {len(self.minimal_quorums)} minimal",
        ]
        for q in self.minimal_quorums:
            lines.append(f"  quorum  {{{', '.join(q)}}}")
        if self.has_intersection:
            lines.append("quorum intersection: YES")
        else:
            lines.append("quorum intersection: NO  — safety cannot be guaranteed")
            if self.disjoint_pair:
                a, b = self.disjoint_pair
                lines.append(f"  disjoint {{{', '.join(a)}}}  ∩  {{{', '.join(b)}}} = ∅")
        lines.append(f"minimal nonempty DSets: {len(self.minimal_dsets)}")
        if not self.minimal_dsets:
            lines.append("  (none — only ∅, or the whole V)")
        for d in self.minimal_dsets:
            lines.append(f"  DSet    {{{', '.join(d)}}}")
        if self.ill_behaved:
            lines.append(f"ill-behaved: {{{', '.join(self.ill_behaved)}}}")
            lines.append(f"intact:      {{{', '.join(self.intact) or '∅'}}}")
            lines.append(f"befouled:    {{{', '.join(self.befouled) or '∅'}}}")
        for note in self.notes:
            lines.append(f"note: {note}")
        return "\n".join(lines) + "\n"


def analyze(fbas: FBAS, ill_behaved: Iterable[NodeId] = ()) -> Analysis:
    ill = [n for n in sorted(set(ill_behaved)) if n in fbas]
    min_qs = [sorted(q) for q in fbas.minimal_quorums()]
    pair = fbas.disjoint_quorum_pair()
    notes: list[str] = []
    if len(fbas.nodes) > 12:
        dsets: list[list[str]] = []
        intact = sorted(fbas.nodes)
        notes.append(
            "DSets non énumérés au-delà de 12 nœuds (coût 2^n). "
            "L’intersection des quorums, elle, est calculée."
        )
    else:
        dsets = [sorted(d) for d in fbas.minimal_dsets()]
        intact = sorted(fbas.intact(ill)) if ill else sorted(fbas.nodes)
    if not fbas.has_quorum_intersection():
        notes.append(
            "Without quorum intersection, two quorums can externalize "
            "contradictory values (paper §4.1). SCP cannot repair this."
        )
    if ill:
        deleted = fbas.delete(ill)
        if deleted.nodes and not deleted.has_quorum_intersection():
            notes.append(
                "After deleting ill-behaved nodes, well-behaved quorums "
                "no longer intersect (Figure 7 / Theorem 5)."
            )
    return Analysis(
        nodes=sorted(fbas.nodes),
        quorum_count=len(fbas.quorums()),
        minimal_quorums=min_qs,
        has_intersection=fbas.has_quorum_intersection(),
        disjoint_pair=(sorted(pair[0]), sorted(pair[1])) if pair else None,
        minimal_dsets=dsets,
        ill_behaved=ill,
        intact=intact,
        befouled=sorted(set(fbas.nodes) - set(intact)),
        notes=notes,
    )
