"""Simplified seal: quorum of authentic votes, or not."""

from cercle.engine import (
    AUTHENTIC,
    FABRICATED,
    fbas_from_slices,
    slice_ratified,
    tally,
)


def _cluster4():
    ids = ["a", "b", "c", "d"]
    return fbas_from_slices({n: (3, ids) for n in ids})


def test_three_of_four_ratifies_authentic():
    fbas = _cluster4()
    st = tally(fbas, {"a": AUTHENTIC, "b": AUTHENTIC, "c": AUTHENTIC})
    assert st.voted_authentic == 3
    assert st.ratified_authentic is True
    assert st.majority_confirmed() == AUTHENTIC
    assert st.views["d"].voted is None
    assert st.views["d"].accepted is None
    assert st.views["d"].confirmed is None


def test_two_votes_do_not_ratify():
    fbas = _cluster4()
    st = tally(fbas, {"a": AUTHENTIC, "b": AUTHENTIC})
    assert st.ratified_authentic is False
    assert st.majority_confirmed() is None


def test_cannot_vote_both_sides_in_tally():
    fbas = _cluster4()
    st = tally(fbas, {"a": AUTHENTIC, "b": FABRICATED})
    assert st.views["a"].voted == AUTHENTIC
    assert st.views["b"].voted == FABRICATED
    assert st.ratified_authentic is False


def test_fake_majority_is_not_ratified_authentic():
    fbas = _cluster4()
    st = tally(
        fbas,
        {"a": FABRICATED, "b": FABRICATED, "c": FABRICATED, "d": AUTHENTIC},
    )
    assert st.views["d"].voted == AUTHENTIC
    assert st.voted_fabricated == 3
    assert st.majority_confirmed() is None
    assert st.ratified_authentic is False


def test_split_islands_authentic_side_can_still_ratify():
    left = ["v1", "v2", "v3"]
    right = ["v4", "v5", "v6"]
    fbas = fbas_from_slices(
        {n: (3, left) for n in left} | {n: (3, right) for n in right}
    )
    assert not fbas.has_quorum_intersection()
    st = tally(
        fbas,
        {n: AUTHENTIC for n in left} | {n: FABRICATED for n in right},
    )
    # Human seal: authentic quorum exists. No "split" / "fake" outcome.
    assert st.ratified_authentic is True
    assert st.majority_confirmed() == AUTHENTIC
    assert st.views["v4"].voted == FABRICATED


def test_viewer_seal_uses_own_slice():
    left = ["a1", "a2", "a3"]
    right = ["b1", "b2", "b3"]
    fbas = fbas_from_slices(
        {n: (3, left) for n in left} | {n: (3, right) for n in right}
    )
    votes = {n: AUTHENTIC for n in left} | {n: FABRICATED for n in right}
    assert tally(fbas, votes).ratified_authentic is True
    assert tally(fbas, votes, viewer="a1").ratified_authentic is True
    assert tally(fbas, votes, viewer="b1").ratified_authentic is False
    assert slice_ratified(3, left, set(left)) is True
    assert slice_ratified(3, right, set(left)) is False


def test_self_approval_still_ratifies():
    """A node may approve itself. Display rules do not change this quorum."""
    alone = fbas_from_slices({"a": (1, ["a"])})
    st = tally(alone, {"a": AUTHENTIC})
    assert st.voted_authentic == 1
    assert st.ratified_authentic is True
    assert st.majority_confirmed() == AUTHENTIC
    weak = fbas_from_slices({n: (1, [n]) for n in ("a", "b", "c")})
    many = tally(weak, {n: AUTHENTIC for n in ("a", "b", "c")})
    assert many.ratified_authentic is True
    assert many.voted_authentic == 3


def test_any_published_slice_can_complete_quorum():
    """One voice; a later Q of the same node may satisfy a quorum."""
    ids = ["a", "b", "c"]
    fbas = fbas_from_slices({n: (3, ids) for n in ids})
    extra = {"a": [(1, ["a"])]}
    st = tally(fbas, {"a": AUTHENTIC}, extra_qsets=extra)
    assert st.voted_authentic == 1
    assert st.ratified_authentic is True
    assert tally(fbas, {"a": AUTHENTIC}).ratified_authentic is False
