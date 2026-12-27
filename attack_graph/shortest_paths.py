# SPDX-FileCopyrightText: 2026 Mohamed Khaled <mohamedabdelfatah572@aucegypt.edu>
# SPDX-License-Identifier: MIT

"""Shortest-path routines, including a from-scratch Bellman-Ford.

The Bellman-Ford implementation here is deliberately *not* a NetworkX shortcut:
it follows the textbook relaxation loop and additionally

* runs an iteration-by-iteration trace when ``verbose=True`` (useful for
  reproducing the course project's convergence table), and
* detects negative-weight cycles (so the toolkit works on arbitrary graphs,
  not just the course project's DAG).
"""

from __future__ import annotations

import math
from heapq import heappop, heappush
from itertools import islice
from typing import Dict, Iterator, List, Optional, Set, Tuple

import networkx as nx

_INF = float("inf")

# Absolute slack when a path cost is compared with a budget, so that float
# rounding cannot exclude a path that costs exactly the budget.
_BUDGET_TOLERANCE = 1e-9


def _format(values: Dict[str, float]) -> str:
    return "[" + ", ".join(
        f"{k}={int(v) if v != _INF else 'inf'}" for k, v in values.items()
    ) + "]"


def bellman_ford(
    vertices: List[str],
    edges: List[Tuple[str, str, float]],
    source: str,
    verbose: bool = False,
) -> Tuple[Dict[str, float], Dict[str, Optional[str]], int, bool]:
    """Run Bellman-Ford from ``source``.

    Parameters
    ----------
    vertices : ordered list of vertex labels.
    edges : list of ``(u, v, weight)`` in the desired scanning order.
    source : the source vertex.
    verbose : if True, print the per-iteration relaxation trace.

    Returns
    -------
    dist : dict vertex -> shortest distance (``inf`` if unreachable).
    pred : dict vertex -> predecessor on a shortest path (``None`` if none).
    converged_at : 1-based iteration on which distances stabilised.
    has_negative_cycle : True if a negative-weight cycle is reachable.
    """
    dist: Dict[str, float] = {v: _INF for v in vertices}
    pred: Dict[str, Optional[str]] = {v: None for v in vertices}
    dist[source] = 0

    n = len(vertices)
    converged_at = n - 1

    if verbose:
        print("=" * 72)
        print(" BELLMAN-FORD trace")
        print("=" * 72)
        print(f"|V|={n} -> at most {n - 1} iterations.")
        print(f"init: {_format(dist)}\n")

    # --- relaxation loop (|V|-1 passes) ----------------------------------
    for iteration in range(1, n):
        updated = False
        if verbose:
            print(f"-- Iteration {iteration} | start {_format(dist)}")
        for u, v, w in edges:
            old = dist[v]
            candidate = dist[u] + w
            if dist[u] != _INF and candidate < old:
                dist[v] = candidate
                pred[v] = u
                updated = True
                if verbose:
                    print(f"   ({u:>3},{v:>3}) w={w}: {candidate:g} < "
                          f"{old if old == _INF else int(old)} -> update")
        if verbose and updated:
            print(f"   after: {_format(dist)}\n")
        if not updated:
            converged_at = iteration
            if verbose:
                print(f"\n* Converged on iteration {iteration} (no updates).\n")
            break

    # --- negative-cycle check (one extra pass) ---------------------------
    has_negative_cycle = False
    for u, v, w in edges:
        if dist[u] != _INF and dist[u] + w < dist[v]:
            has_negative_cycle = True
            break

    return dist, pred, converged_at, has_negative_cycle


def shortest_path_dag(
    dist: Dict[str, float], edges: List[Tuple[str, str, float]]
) -> nx.DiGraph:
    """Build the sub-DAG of edges that lie on *some* shortest path.

    An edge ``(u, v)`` qualifies when ``dist[u] + w(u, v)`` equals ``dist[v]``.
    The comparison uses :func:`math.isclose`, so ties between CVSS derived
    (floating point) costs are not lost to rounding.
    Enumerating paths inside this DAG recovers every tied shortest path that a
    single predecessor pointer would miss.
    """
    dag = nx.DiGraph()
    for u, v, w in edges:
        if dist[u] != _INF and math.isclose(dist[u] + w, dist[v]):
            dag.add_edge(u, v, weight=w)
    return dag


def _distances_to(
    incoming: Dict[str, List[Tuple[str, float]]],
    target: str,
    blocked: Set[str],
    limit: float,
) -> Dict[str, float]:
    """Shortest distance to ``target`` without entering a ``blocked`` vertex.

    Dijkstra on the reversed edges: ``incoming[v]`` lists ``(u, weight)`` for each
    edge ``u -> v``. A vertex that is missing from the result cannot reach the
    target at all, or only at a distance above ``limit``.
    """
    dist: Dict[str, float] = {}
    heap = [(0.0, target)]
    while heap:
        d, v = heappop(heap)
        if d > limit:
            break
        if v in dist:
            continue
        dist[v] = d
        for u, w in incoming[v]:
            if u not in dist and u not in blocked:
                heappush(heap, (d + w, u))
    return dist


def simple_paths(
    graph: nx.DiGraph, source: str, target: str, budget: float = _INF
) -> Iterator[List[str]]:
    """Yield the simple s-t paths that cost at most ``budget`` (default: all).

    Depth first search. Before the path is extended to a vertex, the search
    checks that the target can still be reached from there without using a
    vertex already on the path, and within the budget. Every extension therefore
    leads to at least one path, so the search cannot get lost in a dead end and
    the time per path is polynomial. ``networkx.all_simple_paths`` has no such
    check and can take exponential time to find one path. All weights must be
    positive.
    """
    limit = budget + _BUDGET_TOLERANCE
    # Plain lists: the search reads the neighbours very often.
    outgoing: Dict[str, List[Tuple[str, float]]] = {v: [] for v in graph.nodes}
    incoming: Dict[str, List[Tuple[str, float]]] = {v: [] for v in graph.nodes}
    for u, v, w in graph.edges(data="weight", default=1.0):
        outgoing[u].append((v, w))
        incoming[v].append((u, w))
    path = [source]
    on_path = {source}

    def next_steps(u: str, cost: float) -> Iterator[Tuple[str, float]]:
        # The extra tolerance covers the different summation order of the two
        # parts; the exact check is made below, when the target is reached.
        prune = limit + _BUDGET_TOLERANCE
        to_target = _distances_to(incoming, target, on_path, prune)
        return iter([
            (v, cost + w)
            for v, w in outgoing[u]
            if v in to_target and cost + w + to_target[v] <= prune
        ])

    stack = [next_steps(source, 0.0)]
    while stack:
        step = next(stack[-1], None)
        if step is None:
            stack.pop()
            on_path.discard(path.pop())
            continue
        v, cost = step
        if v == target:
            if cost <= limit:
                yield [*path, target]
            continue
        path.append(v)
        on_path.add(v)
        stack.append(next_steps(v, cost))


def all_shortest_paths(
    dist: Dict[str, float],
    edges: List[Tuple[str, str, float]],
    source: str,
    target: str,
    cap: int = 5000,
) -> List[List[str]]:
    """Return the shortest s-t paths (handles ties), at most ``cap`` of them."""
    if dist.get(target, _INF) == _INF:
        return []
    dag = shortest_path_dag(dist, edges)
    if source not in dag or target not in dag:
        return []
    return list(islice(simple_paths(dag, source, target), cap))


def vertices_on_shortest_paths(
    dist: Dict[str, float], edges: List[Tuple[str, str, float]], target: str
) -> Set[str]:
    """Every vertex that lies on some shortest path to ``target``.

    Exact even when there are too many tied paths to list.
    """
    dag = shortest_path_dag(dist, edges)
    if target not in dag:
        return set()
    return nx.ancestors(dag, target) | {target}


def all_attack_paths(
    graph: nx.DiGraph, source: str, target: str, cap: int = 5000
) -> List[List[str]]:
    """Return the simple s-t attack paths, at most ``cap`` of them."""
    return list(islice(simple_paths(graph, source, target), cap))


def count_paths_within_budget(
    graph: nx.DiGraph, source: str, target: str, budget: float, stop_at: int
) -> int:
    """Count simple s-t paths that cost at most ``budget``, up to ``stop_at``."""
    return sum(1 for _ in islice(simple_paths(graph, source, target, budget), stop_at))
