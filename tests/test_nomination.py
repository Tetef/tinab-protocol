"""Nomination protocol: X/Y/Z growth and composite convergence."""

from scp.combine import combine_max_hash, combine_stellar
from scp.figures import figure9
from scp.nomination import NominationProtocol
from scp.types import Value


def _exchange(nodes: list[NominationProtocol]) -> None:
    progressed = True
    rounds = 0
    while progressed and rounds < 16:
        progressed = False
        snapshots = [n.message() for n in nodes]
        for n in nodes:
            for msg in snapshots:
                if msg.node == n.node:
                    continue
                if n.on_message(msg):
                    progressed = True
        rounds += 1


def test_same_value_becomes_candidate():
    fbas = figure9()
    val = Value("txA")
    nodes = [
        NominationProtocol(fbas, v, slot=1, local_value=val) for v in sorted(fbas.nodes)
    ]
    for n in nodes:
        n.start()
    _exchange(nodes)
    for n in nodes:
        assert val in n.state.Z
        assert n.composite() == val


def test_stop_voting_new_values_after_candidate():
    fbas = figure9()
    a = Value("A")
    nodes = [
        NominationProtocol(fbas, v, slot=1, local_value=a) for v in ("v1", "v2", "v3", "v4")
    ]
    for n in nodes:
        n.start()
    _exchange(nodes)
    assert all(n.state.Z for n in nodes)
    late = Value("late")
    assert not nodes[0]._vote_nominate(late)
    assert late not in nodes[0].state.X


def test_combine_stellar_unions_txs():
    a = Value("a", timestamp=1, txs=("t1",))
    b = Value("b", timestamp=5, txs=("t2",))
    c = combine_stellar([a, b])
    assert set(c.txs) == {"t1", "t2"}
    assert c.timestamp == 5


def test_combine_max_hash_deterministic():
    vs = [Value("x"), Value("y"), Value("z")]
    assert combine_max_hash(vs) == combine_max_hash(reversed(list(vs)))


def test_echo_peer_nominations_before_candidate():
    fbas = figure9()
    n1 = NominationProtocol(fbas, "v1", 1, Value("A"))
    n2 = NominationProtocol(fbas, "v2", 1, Value("B"))
    n1.start()
    n2.start()
    n1.on_message(n2.message())
    # v1 has no candidate yet, so it echoes B.
    assert Value("B") in n1.state.X
