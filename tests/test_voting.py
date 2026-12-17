"""Federated voting: accept via quorum or v-blocking set (paper §5)."""

from scp.figures import figure9
from scp.voting import FederatedVoting


def test_cannot_vote_both_sides():
    fbas = figure9()
    fv = FederatedVoting(fbas, "v1", contradicts=lambda a, b: a != b)
    assert fv.vote("a")
    assert not fv.vote("not-a")
    assert fv.record("a").voted
    assert fv.record("not-a").voted_against


def test_accept_via_quorum_of_votes():
    fbas = figure9()
    fv = FederatedVoting(fbas, "v1")
    fv.vote("a")
    # v1,v2,v3 voted — a quorum containing v1.
    assert fv.try_accept("a", voted_or_accepted={"v1", "v2", "v3"}, accepted=set())
    assert fv.record("a").accepted


def test_accept_via_blocking_set():
    """Figure 9: v4 voted ā but accepts a after a v-blocking set accepts a."""
    fbas = figure9()
    fv = FederatedVoting(fbas, "v4", contradicts=lambda a, b: {a, b} == {"a", "not-a"})
    assert fv.vote("not-a")
    assert not fv.can_vote("a")
    # {v1,v2} is v4-blocking (2 of the other 3).
    assert fv.try_accept("a", voted_or_accepted={"v1", "v2"}, accepted={"v1", "v2"})
    assert fv.record("a").accepted
    # Still cannot accept the contradiction.
    assert not fv.try_accept(
        "not-a", voted_or_accepted={"v4"}, accepted={"v4"}
    )


def test_confirm_requires_quorum_of_accepts():
    fbas = figure9()
    fv = FederatedVoting(fbas, "v1")
    fv.vote("a")
    fv.try_accept("a", {"v1", "v2", "v3"}, set())
    assert not fv.try_confirm("a", accepted={"v1"})
    assert fv.try_confirm("a", accepted={"v1", "v2", "v3"})
    assert fv.record("a").confirmed


def test_two_votes_not_enough_in_3_of_4():
    fbas = figure9()
    fv = FederatedVoting(fbas, "v1")
    fv.vote("a")
    assert not fv.try_accept("a", voted_or_accepted={"v1", "v2"}, accepted=set())
