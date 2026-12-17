"""Reproduce the paper's quorum figures."""

from scp.figures import figure2, figure3, figure4, figure6, figure7
from scp.validate import analyze


def test_figure2_only_full_set_is_quorum_containing_v1():
    fbas = figure2()
    # v1's slice {v1,v2,v3} is not a quorum: v2 and v3 need v4.
    assert not fbas.is_quorum({"v1", "v2", "v3"})
    assert fbas.is_quorum({"v1", "v2", "v3", "v4"})
    assert fbas.is_quorum({"v2", "v3", "v4"})
    assert fbas.has_quorum_intersection()
    # v1 is dispensable; the top-right trio is not.
    assert fbas.minimal_dsets() == [frozenset({"v1"})]


def test_figure3_tiered():
    fbas = figure3()
    assert fbas.has_quorum_intersection()
    # Top tier is itself a quorum (3/4).
    assert fbas.is_quorum({"v1", "v2", "v3"})
    # A leaf plus two middle nodes is a slice of the leaf, not a system quorum.
    assert not fbas.is_quorum({"v9", "v5", "v6"})
    # {v1} is a DSet (one top-tier failure).
    assert fbas.is_dset({"v1"})
    # {v9} is a DSet (nobody depends on the leaf).
    assert fbas.is_dset({"v9"})
    # {v5,v6} is a slice of the leaves, so not a DSet.
    assert not fbas.is_dset({"v5", "v6"})
    # Smallest DSet containing v5 and v6 includes the leaves.
    intact = fbas.intact(ill_behaved=["v5", "v6"])
    assert "v9" not in intact and "v10" not in intact
    assert "v1" in intact


def test_figure4_cycle():
    fbas = figure4()
    # Only the full ring is a quorum.
    assert fbas.minimal_quorums() == [frozenset(f"v{i}" for i in range(1, 7))]
    assert fbas.has_quorum_intersection()


def test_figure6_no_intersection():
    fbas = figure6()
    assert not fbas.has_quorum_intersection()
    pair = fbas.disjoint_quorum_pair()
    assert pair is not None
    a, b = pair
    assert a.isdisjoint(b)
    report = analyze(fbas)
    assert not report.has_intersection


def test_figure7_hinge():
    fbas = figure7()
    assert fbas.has_quorum_intersection()
    # Safety of the well-behaved set collapses once v7 is deleted.
    assert not fbas.delete({"v7"}).has_quorum_intersection()
    # v7 is a singleton quorum (Q(v7) = {{v7}}).
    assert fbas.is_quorum({"v7"})
    report = analyze(fbas, ill_behaved=["v7"])
    assert report.intact == []
