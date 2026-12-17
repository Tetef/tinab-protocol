"""Ballot state machine: prepare → commit → externalize, plus the invariant."""

from scp.ballot import BallotProtocol
from scp.figures import figure9
from scp.types import Ballot, Phase, Value


def test_no_message_until_composite():
    fbas = figure9()
    bp = BallotProtocol(fbas, "v1", slot=1)
    assert bp.message() is None
    assert bp.set_composite(Value("x"))
    msg = bp.message()
    assert msg is not None
    assert msg.phase is Phase.PREPARE
    assert msg.b == Ballot(1, Value("x"))


def test_invariant_holds_after_set_composite():
    fbas = figure9()
    bp = BallotProtocol(fbas, "v1", slot=1)
    bp.set_composite(Value("x"))
    bp._assert_invariant()


def test_four_nodes_prepare_accept_confirm():
    """Drive the 9 steps by exchanging PREPARE/CONFIRM among 4 honest nodes."""
    fbas = figure9()
    val = Value("x")
    nodes = {v: BallotProtocol(fbas, v, 1) for v in ("v1", "v2", "v3", "v4")}
    for bp in nodes.values():
        bp.set_composite(val)

    def exchange(rounds: int = 12) -> None:
        for _ in range(rounds):
            snaps = [bp.message() for bp in nodes.values()]
            for bp in nodes.values():
                for msg in snaps:
                    if msg is None or msg.node == bp.node:
                        continue
                    bp.on_message(msg)

    exchange()
    phases = {n: bp.state.phase for n, bp in nodes.items()}
    assert all(p is Phase.EXTERNALIZE for p in phases.values()), phases
    assert all(bp.state.externalized == val for bp in nodes.values())
    for bp in nodes.values():
        bp._assert_invariant()


def test_ballot_order():
    a = Value("a")
    b = Value("b")
    assert Ballot(1, a) < Ballot(2, a)
    assert Ballot(1, a) < Ballot(1, b) or Ballot(1, b) < Ballot(1, a)
    assert Ballot(0, None) < Ballot(1, a)
