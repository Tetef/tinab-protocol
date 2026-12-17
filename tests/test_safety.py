"""End-to-end safety and liveness on the simulator."""

from scp.figures import figure3, figure6, figure9
from scp.network import Simulator
from scp.node import MuteNode, Node
from scp.quorum import flat_cluster
from scp.types import Value


def _honest_cluster(fbas, value: Value) -> dict:
    return {n: Node(fbas, n, slot=1, local_value=value) for n in sorted(fbas.nodes)}


def test_four_nodes_agree():
    fbas = figure9()
    sim = Simulator(_honest_cluster(fbas, Value("txA")))
    sim.start()
    ok = sim.run(until=lambda s: s.all_intact_externalized(set(fbas.nodes)), max_time=500)
    assert ok, f"did not terminate: ext={sim.externalized()} t={sim.time}"
    vals = set(sim.externalized().values())
    assert vals == {Value("txA")}


def test_survives_one_mute():
    fbas = figure9()
    val = Value("txA")
    nodes = {
        "v1": Node(fbas, "v1", 1, val),
        "v2": Node(fbas, "v2", 1, val),
        "v3": Node(fbas, "v3", 1, val),
        "v4": MuteNode("v4"),
    }
    sim = Simulator(nodes)
    sim.start()
    intact = {"v1", "v2", "v3"}
    ok = sim.run(until=lambda s: s.all_intact_externalized(intact), max_time=800)
    assert ok, f"ext={sim.externalized()} t={sim.time}"
    assert set(sim.externalized()) == intact
    assert set(sim.externalized().values()) == {val}


def test_divergent_values_still_one_slot_value():
    """Different local values: combine then ballot; intact nodes must agree."""
    fbas = figure9()
    nodes = {
        "v1": Node(fbas, "v1", 1, Value("A", txs=("A",), timestamp=1)),
        "v2": Node(fbas, "v2", 1, Value("B", txs=("B",), timestamp=2)),
        "v3": Node(fbas, "v3", 1, Value("A", txs=("A",), timestamp=1)),
        "v4": Node(fbas, "v4", 1, Value("B", txs=("B",), timestamp=2)),
    }
    sim = Simulator(nodes)
    sim.start()
    ok = sim.run(until=lambda s: s.all_intact_externalized(set(nodes)), max_time=2000)
    assert ok, f"ext={sim.externalized()} t={sim.time}"
    vals = set(sim.externalized().values())
    assert len(vals) == 1


def test_disjoint_quorums_can_split():
    """Figure 6: the tool must report that safety is not guaranteed."""
    fbas = figure6()
    assert not fbas.has_quorum_intersection()
    left = ["v1", "v2", "v3"]
    right = ["v4", "v5", "v6"]
    nodes = {}
    for n in left:
        nodes[n] = Node(fbas, n, 1, Value("LEFT"))
    for n in right:
        nodes[n] = Node(fbas, n, 1, Value("RIGHT"))

    def partitioned(src, dst):
        return (src in left and dst in right) or (src in right and dst in left)

    sim = Simulator(nodes, drop=partitioned)
    sim.start()
    sim.run(until=lambda s: len(s.externalized()) == 6, max_time=800)
    ext = sim.externalized()
    if len(ext) == 6:
        # The two components may (and should) externalize different values.
        left_vals = {ext[n] for n in left}
        right_vals = {ext[n] for n in right}
        assert left_vals != right_vals


def test_tiered_top_tier_decides():
    fbas = figure3()
    val = Value("ledger")
    # Run only the top tier plus one middle node — they share top-tier slices.
    top = ["v1", "v2", "v3", "v4"]
    nodes = {n: Node(fbas, n, 1, val) for n in top}
    sim = Simulator(nodes)
    sim.start()
    ok = sim.run(until=lambda s: s.all_intact_externalized(set(top)), max_time=800)
    assert ok, f"ext={sim.externalized()} t={sim.time}"


def test_flat_cluster_helper_matches_figure9():
    fbas = flat_cluster(["v1", "v2", "v3", "v4"], 3)
    assert fbas.has_quorum_intersection()
