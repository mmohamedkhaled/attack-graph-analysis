# SPDX-FileCopyrightText: 2026 Mohamed Khaled <mohamedabdelfatah572@aucegypt.edu>
# SPDX-License-Identifier: MIT

"""Simple path listing, and the exact single point of failure check."""
from __future__ import annotations

import random
import subprocess
import sys
from pathlib import Path

import networkx as nx
import pytest

from attack_graph import Edge, GraphSpec, analyze, save_graph
from attack_graph.cli import print_report
from attack_graph.connectivity import single_points_of_failure
from attack_graph.security import ATTACK_PATH_CAP
from attack_graph.shortest_paths import all_attack_paths, simple_paths


def _random_graph(rng: random.Random) -> nx.DiGraph:
    names = ["s", "t"] + [f"v{i}" for i in range(rng.randint(1, 5))]
    density = rng.uniform(0.2, 0.8)
    graph = nx.DiGraph()
    graph.add_nodes_from(names)
    graph.add_weighted_edges_from(
        (u, v, rng.randint(1, 6)) for u in names for v in names
        if u != v and rng.random() < density
    )
    return graph


def _spec(vertices: list, edges: list) -> GraphSpec:
    return GraphSpec("test", vertices, [Edge(u, v, w) for u, v, w in edges], "s", "t")


def _mesh(names: list, weight: float) -> list:
    return [(u, v, weight) for u in names for v in names if u != v]


def test_paths_match_networkx() -> None:
    rng = random.Random(7)
    total = 0
    for _ in range(1500):
        graph = _random_graph(rng)
        expected = sorted(nx.all_simple_paths(graph, "s", "t"))
        assert sorted(simple_paths(graph, "s", "t")) == expected
        total += len(expected)

        budget = rng.choice([3, 6, 9, 12])
        cheap = [p for p in expected if nx.path_weight(graph, p, "weight") <= budget]
        assert sorted(simple_paths(graph, "s", "t", budget)) == cheap

        cap = rng.randint(1, 5)
        assert len(all_attack_paths(graph, "s", "t", cap)) == min(cap, len(expected))
    assert total > 10_000  # the sample is not trivial


def test_single_points_of_failure_match_the_full_path_list() -> None:
    rng = random.Random(11)
    found = 0
    for _ in range(1000):
        graph = _random_graph(rng)
        paths = [set(p) for p in nx.all_simple_paths(graph, "s", "t")]
        expected = set.intersection(*paths) - {"s", "t"} if paths else set()
        assert single_points_of_failure(graph, "s", "t") == expected
        found += bool(expected)
    assert found >= 100


@pytest.mark.parametrize("shape", ["dead end", "tied paths"])
def test_hard_graphs_finish_quickly(tmp_path: Path, shape: str) -> None:
    """Both graphs ran for longer than anyone would wait before the fix.

    The command runs in its own process, so a hang fails the test by timeout.
    """
    if shape == "dead end":
        # 40 linked hosts whose only way out is a host already on the path.
        hosts = [f"h{i}" for i in range(40)]
        edges = [("s", "gate", 1.0), ("gate", "t", 1.0), *_mesh(hosts, 0.1)]
        edges += [("gate", h, 0.1) for h in hosts] + [(h, "gate", 0.1) for h in hosts]
        spec = _spec(["s", "gate", "t", *hosts], edges)
    else:
        # 24 choices in a row between two equal routes: 2**24 tied paths.
        joints = ["s", *(f"j{i}" for i in range(23)), "t"]
        edges = [e for i, (u, v) in enumerate(zip(joints, joints[1:], strict=False))
                 for mid in (f"a{i}", f"b{i}") for e in ((u, mid, 1.0), (mid, v, 1.0))]
        spec = _spec(list(dict.fromkeys(v for e in edges for v in e[:2])), edges)
    save_graph(spec, tmp_path / "hard.json")
    result = subprocess.run(
        [sys.executable, "-m", "attack_graph.cli", str(tmp_path / "hard.json"),
         "--no-plot"], capture_output=True, text=True, timeout=30,
    )
    assert result.returncode == 0, result.stderr
    expected = {"dead end": "Total attack paths    = 1\n",
                "tied paths": "Tied shortest paths   = 5000 (cap reached; lower bound)\n"}
    assert expected[shape] in result.stdout


def test_single_point_of_failure_is_exact_when_the_list_is_capped(capsys) -> None:
    """The first 5000 paths all use "a", but s -> b -> t avoids it."""
    hosts = [f"h{i}" for i in range(8)]
    vertices = ["s", "a", *hosts, "b", "t"]
    edges = [("s", "a", 1.0), *(("a", h, 1.0) for h in hosts), *_mesh(hosts, 1.0),
             *((h, "t", 1.0) for h in hosts)]
    detour = [("s", "b", 1.0), ("b", "t", 1.0)]

    report = analyze(_spec(vertices, edges + detour))
    metrics, ranking = report.metrics, report.vulnerabilities
    assert metrics.attack_paths_capped
    assert len(metrics.attack_paths) == ATTACK_PATH_CAP
    assert all("a" in path for path in metrics.attack_paths)  # the trap
    assert not ranking.has_single_point_of_failure
    assert not any(v.on_all_paths for v in ranking.hotspots)

    # The report says that the shares are estimates.
    assert ranking.path_shares_estimated
    print_report(report)
    out = capsys.readouterr().out
    assert "Note: there are more than 5000 attack paths." in out
    assert "carries about 100% of all attack paths (estimate from the first 5000" in out

    # Without the detour "a" really is on every path.
    ranking = analyze(_spec(vertices, edges)).vulnerabilities
    assert [v.node for v in ranking.hotspots if v.on_all_paths] == ["a"]


def test_shares_are_exact_when_all_paths_are_listed(sample_graph: Path) -> None:
    from attack_graph import load_graph

    report = analyze(load_graph(sample_graph))
    assert not report.vulnerabilities.path_shares_estimated
    assert not report.metrics.attack_paths_capped


def test_score_counts_stop_early() -> None:
    """Affordable paths stop at 5 and exposure at 10, where the parts reach 0."""
    hosts = [f"h{i}" for i in range(8)]
    edges = [*(("s", h, 1.0) for h in hosts), *_mesh(hosts, 1.0),
             *((h, "t", 1.0) for h in hosts)]
    report = analyze(_spec(["s", *hosts, "t"], edges))
    parts = {c.name: c for c in report.components}
    assert parts["Affordable paths"].score == parts["Exposure"].score == 0
    assert parts["Affordable paths"].detail == "at least 5 path(s) cost at most 12"
    assert parts["Exposure"].detail == "at least 10 attack path(s)"
