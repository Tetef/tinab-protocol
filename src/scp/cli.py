"""CLI: ``scp validate`` / ``scp simulate`` / ``scp paper-figure``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from scp.figures import FIGURES
from scp.network import Simulator
from scp.node import MuteNode, Node
from scp.quorum import FBAS, QuorumSet, flat_cluster
from scp.types import Value
from scp.validate import analyze


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="scp",
        description="Stellar Consensus Protocol validation toolkit (Mazieres 2016).",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_val = sub.add_parser("validate", help="analyze a quorum configuration")
    p_val.add_argument("config", help="JSON config path")

    p_sim = sub.add_parser("simulate", help="run a one-slot consensus simulation")
    p_sim.add_argument("--nodes", type=int, default=4)
    p_sim.add_argument("--threshold", type=int, default=3)
    p_sim.add_argument("--value", default="txA")
    p_sim.add_argument("--mute", default="", help="comma-separated node ids to silence")
    p_sim.add_argument("--max-time", type=int, default=2000)

    p_fig = sub.add_parser("paper-figure", help="analyze a figure from the paper")
    p_fig.add_argument("n", choices=sorted(FIGURES), help="figure number (2, 3, 4, 6, 7, 9)")
    p_fig.add_argument(
        "--ill",
        default="",
        help="comma-separated ill-behaved nodes (e.g. v7 for figure 7)",
    )

    args = parser.parse_args(argv)
    if args.cmd == "validate":
        return _cmd_validate(args.config)
    if args.cmd == "simulate":
        return _cmd_simulate(args)
    if args.cmd == "paper-figure":
        return _cmd_figure(args.n, args.ill)
    return 2


def _cmd_validate(path: str) -> int:
    data = json.loads(Path(path).read_text())
    fbas, ill = fbas_from_config(data)
    report = analyze(fbas, ill)
    print(report.summary(), end="")
    return 0 if report.has_intersection else 1


def _cmd_simulate(args: argparse.Namespace) -> int:
    ids = [f"n{i}" for i in range(args.nodes)]
    fbas = flat_cluster(ids, args.threshold)
    mute = {x for x in args.mute.split(",") if x}
    nodes: dict[str, Node | MuteNode] = {}
    val = Value(args.value)
    for i in ids:
        if i in mute:
            nodes[i] = MuteNode(i)
        else:
            nodes[i] = Node(fbas, i, slot=1, local_value=val)
    sim = Simulator(nodes)
    sim.start()
    intact = set(ids) - mute
    ok = sim.run(until=lambda s: s.all_intact_externalized(intact), max_time=args.max_time)
    ext = sim.externalized()
    print(f"time={sim.time} delivered={sim.delivered}")
    if not ext:
        print("no value externalized")
        return 1
    for nid, v in sorted(ext.items()):
        print(f"  {nid} externalized {v}")
    unique = set(ext.values())
    if len(unique) > 1:
        print("SAFETY VIOLATION: intact nodes disagree")
        return 2
    if not ok:
        print("liveness: some intact nodes did not externalize")
        return 1
    print("ok")
    return 0


def _cmd_figure(n: str, ill: str) -> int:
    fbas = FIGURES[n]()
    bad = [x for x in ill.split(",") if x]
    print(f"Figure {n}")
    print(analyze(fbas, bad).summary(), end="")
    return 0


def fbas_from_config(data: dict[str, Any]) -> tuple[FBAS, list[str]]:
    raw_nodes = data["nodes"]
    qmap = {name: QuorumSet.from_dict(spec) for name, spec in raw_nodes.items()}
    return FBAS(qmap), list(data.get("ill_behaved", []))


if __name__ == "__main__":
    sys.exit(main())
