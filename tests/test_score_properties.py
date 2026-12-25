# SPDX-FileCopyrightText: 2026 Mohamed Khaled <mohamedabdelfatah572@aucegypt.edu>
# SPDX-License-Identifier: MIT

"""The score must never rise when an attack becomes easier.

"Easier" means that an edge weight is lowered or that an edge is added. The
property is checked on seeded random graphs, and the two cases that broke it in
version 0.1.0 are kept as regression tests.
"""
from __future__ import annotations

import random
from dataclasses import replace
from pathlib import Path
from typing import List

import networkx as nx
import pytest

from attack_graph import Edge, GraphSpec, analyze, build_digraph, load_graph
from attack_graph.security import compute_metrics, compute_score
from attack_graph.shortest_paths import count_paths_within_budget

GRAPHS_PER_SEED = 150
SEEDS = range(10)  # 10 * 150 = 1500 graphs, each changed in both ways


def _random_spec(rng: random.Random) -> GraphSpec:
    """A random directed graph with 3 to 7 vertices; cycles are allowed.

    Small integer weights make ties common, which is where the old score failed.
    """
    names = ["s", "t"] + [f"v{i}" for i in range(rng.randint(1, 5))]
    density = rng.uniform(0.2, 0.7)
    edges = [
        Edge(u, v, float(rng.randint(1, 6)))
        for u in names for v in names
        if u != v and rng.random() < density
    ]
    return GraphSpec("random", names, edges, "s", "t")


def _lower_one_weight(rng: random.Random, spec: GraphSpec) -> GraphSpec:
    i = rng.randrange(len(spec.edges))
    edges = list(spec.edges)
    factor = rng.choice([0.01, 0.5, 0.9, 0.99])
    edges[i] = replace(edges[i], weight=edges[i].weight * factor)
    return replace(spec, edges=edges)


def _add_one_edge(rng: random.Random, spec: GraphSpec, u: str, v: str) -> GraphSpec:
    return replace(spec, edges=[*spec.edges, Edge(u, v, float(rng.randint(1, 15)))])


def _missing_edges(spec: GraphSpec) -> List[tuple]:
    present = {(e.source, e.target) for e in spec.edges}
    return [(u, v) for u in spec.vertices for v in spec.vertices
            if u != v and (u, v) not in present]


def _assert_not_safer(before: GraphSpec, after: GraphSpec) -> None:
    old, old_parts = compute_score(compute_metrics(before))
    new, new_parts = compute_score(compute_metrics(after))
    assert new <= old, f"score rose from {old} to {new}: {before} -> {after}"
    for a, b in zip(old_parts, new_parts, strict=True):
        assert b.score <= a.score, f"{a.name} rose: {before} -> {after}"


@pytest.mark.parametrize("seed", SEEDS)
def test_easier_attack_never_raises_the_score(seed: int) -> None:
    rng = random.Random(seed)
    direct_before = direct_added = 0
    for _ in range(GRAPHS_PER_SEED):
        spec = _random_spec(rng)
        missing = _missing_edges(spec)
        if ("s", "t") in missing:
            if rng.random() < 0.3:  # make sure new s -> t edges are common
                missing = [("s", "t")]
        else:
            direct_before += 1
        if spec.edges:
            _assert_not_safer(spec, _lower_one_weight(rng, spec))
        if missing:
            u, v = rng.choice(missing)
            direct_added += (u, v) == ("s", "t")
            _assert_not_safer(spec, _add_one_edge(rng, spec, u, v))
    # The sample must really contain direct edges, old and new.
    assert direct_before >= 20 and direct_added >= 20


def test_direct_edge_to_target_lowers_the_score(graphs_dir: Path) -> None:
    """Regression (a): this edge used to raise campus from 68.63 to 85.17."""
    spec = load_graph(graphs_dir / "campus.json")
    report = analyze(replace(spec, edges=[*spec.edges, Edge("s", "t", 10.0)]))
    assert (analyze(spec).score, analyze(spec).grade) == (56.13, "C")
    assert (report.score, report.grade) == (35.17, "F")
    part = next(c for c in report.components if c.name == "Mitigation effort")
    assert part.score == 0
    assert "no vertex cut exists" in part.detail
    assert report.metrics.min_vertex_cut_size is None


def test_breaking_a_tie_does_not_raise_the_score(graphs_dir: Path) -> None:
    """Regression (b): this change used to raise campus from 68.63 to 74.83."""
    spec = load_graph(graphs_dir / "campus.json")
    edges = [replace(e, weight=1.98) if (e.source, e.target) == ("s", "v1") else e
             for e in spec.edges]
    report = analyze(replace(spec, edges=edges))
    assert report.metrics.num_shortest_paths == 1  # the tie is broken
    assert (report.score, report.grade) == (56.07, "C")


def test_affordable_path_count_matches_brute_force() -> None:
    rng = random.Random(2026)
    for _ in range(500):
        spec = _random_spec(rng)
        graph = build_digraph(spec)
        costs = [nx.path_weight(graph, p, "weight")
                 for p in nx.all_simple_paths(graph, "s", "t")]
        budget = rng.choice([3, 6, 12, 20])
        expected = sum(c <= budget + 1e-9 for c in costs)
        assert count_paths_within_budget(graph, "s", "t", budget, 10**6) == expected
        assert count_paths_within_budget(graph, "s", "t", budget, 5) == min(expected, 5)


def test_budget_check_tolerates_float_rounding() -> None:
    graph = nx.DiGraph()
    graph.add_weighted_edges_from([("s", "a", 0.1), ("a", "b", 0.2), ("b", "t", 0.3)])
    assert 0.1 + 0.2 + 0.3 > 0.6  # one unit of rounding above the budget
    assert count_paths_within_budget(graph, "s", "t", 0.6, 5) == 1


def test_affordable_path_search_skips_dead_ends() -> None:
    """25 linked hosts whose only way out is a host that is already on the path.

    A search that ignored the current path would try every order of these hosts.
    """
    hosts = [f"h{i}" for i in range(25)]
    graph = nx.DiGraph()
    graph.add_edge("s", "gate", weight=1)
    graph.add_edge("gate", "t", weight=1)
    for h in hosts:
        graph.add_edge("gate", h, weight=0.1)
        graph.add_edge(h, "gate", weight=0.1)
        graph.add_weighted_edges_from((h, other, 0.1) for other in hosts if other != h)
    assert count_paths_within_budget(graph, "s", "t", 12, 5) == 1
