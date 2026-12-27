# SPDX-FileCopyrightText: 2026 Mohamed Khaled <mohamedabdelfatah572@aucegypt.edu>
# SPDX-License-Identifier: MIT

"""Check the max flow results against exhaustive search, which uses no flow."""
from __future__ import annotations

import random
from collections import Counter

import networkx as nx

from attack_graph.connectivity import (
    all_minimum_vertex_cuts,
    max_vertex_disjoint_paths,
    min_vertex_cut,
    vertex_splitting_min_cut,
)


def test_edge_from_target_to_source_does_not_change_the_cut() -> None:
    """Regression: with NetworkX 3.4.2 this gave an empty cut."""
    graph = nx.DiGraph([("s", "a"), ("a", "t"), ("t", "s")])
    assert min_vertex_cut(graph, "s", "t") == {"a"}
    assert graph.has_edge("t", "s")  # the input graph is not modified


def test_cut_size_matches_exhaustive_search() -> None:
    rng = random.Random(1927)
    sizes: Counter = Counter()
    for _ in range(600):
        names = ["s", "t"] + [f"v{i}" for i in range(rng.randint(1, 7))]
        density = rng.uniform(0.2, 0.8)
        graph = nx.DiGraph()
        graph.add_nodes_from(names)
        graph.add_edges_from(
            (u, v) for u in names for v in names
            if u != v and (u, v) != ("s", "t") and rng.random() < density
        )
        size, cuts = all_minimum_vertex_cuts(graph, "s", "t", max_size=len(names))
        cut = min_vertex_cut(graph, "s", "t")
        split_size, split_cut = vertex_splitting_min_cut(graph, "s", "t")
        assert len(cut) == size and cut in cuts
        assert split_size == size and split_cut in cuts
        assert max_vertex_disjoint_paths(graph, "s", "t")[0] == size
        sizes[size] += 1
    # The sample must cover unreachable targets and cuts of several sizes.
    assert all(sizes[k] >= 20 for k in range(5)), sizes
