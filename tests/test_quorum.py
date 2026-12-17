"""Quorum slices, quorums, intersection, DSets (paper §§3–4)."""

from scp.quorum import FBAS, QuorumSet, flat_cluster
from scp.figures import figure2, figure3, figure4, figure6, figure7, figure9


def test_slice_contains_self():
    qs = QuorumSet.threshold_of(3, ["a", "b", "c", "d"])
    slices = qs.minimal_slices("a")
    assert slices
    assert all("a" in s for s in slices)
    assert all(len(s) == 3 for s in slices)


def test_greatest_quorum_drops_unsatisfied():
    fbas = figure9()
    # Three of four is a quorum; two is not.
    assert fbas.is_quorum({"v1", "v2", "v3"})
    assert not fbas.is_quorum({"v1", "v2"})
    assert fbas.greatest_quorum({"v1", "v2", "v3", "v4"}) == {"v1", "v2", "v3", "v4"}
    assert fbas.greatest_quorum({"v1", "v2"}) == frozenset()


def test_v_blocking_3_of_4():
    fbas = figure9()
    # A 3/4 node is blocked by any 2 others (every slice has 3 including self,
    # so 2 others hit every slice that isn't {self}+1).
    # Slice of v1: any 3 of {v1..v4} containing v1, i.e. {v1}+2 of the other 3.
    # {v2,v3} intersects every such slice. {v2} does not ({v1,v3,v4}).
    assert fbas.is_v_blocking("v1", {"v2", "v3"})
    assert not fbas.is_v_blocking("v1", {"v2"})


def test_delete_restores_intersection():
    fbas = figure7()
    assert fbas.has_quorum_intersection()
    deleted = fbas.delete({"v7"})
    # After deleting the hinge, left and right no longer intersect.
    assert not deleted.has_quorum_intersection()


def test_dset_empty_when_healthy():
    fbas = figure9()
    assert fbas.is_dset(set())
    assert fbas.is_dset({"v1"})  # one of four, classic f=1
    assert not fbas.is_dset({"v1", "v2"})  # two of four wrecks intersection or availability


def test_flat_cluster_pbft():
    fbas = flat_cluster(["a", "b", "c", "d"], 3)
    assert fbas.has_quorum_intersection()
    assert fbas.intact(ill_behaved=["d"]) == {"a", "b", "c"}
    singles = {frozenset(d) for d in fbas.minimal_dsets()}
    assert singles == {frozenset({x}) for x in "abcd"}


def test_self_plus_middle_tier():
    qs = QuorumSet.self_plus("v5", 2, ["v1", "v2", "v3", "v4"])
    slices = qs.minimal_slices("v5")
    assert all("v5" in s for s in slices)
    assert all(len(s & {"v1", "v2", "v3", "v4"}) == 2 for s in slices)
