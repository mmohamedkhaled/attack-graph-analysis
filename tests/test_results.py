# SPDX-FileCopyrightText: 2026 Mohamed Khaled <mohamedabdelfatah572@aucegypt.edu>
# SPDX-License-Identifier: MIT

"""Regression tests for the numbers quoted in README.md and DETAILS.md.

If one of these fails, the documentation (or the course project reproduction) no longer
matches what the code computes, and one of them must be corrected.
"""
from __future__ import annotations

import filecmp
import importlib.util
import subprocess
import sys
from pathlib import Path

import networkx as nx
import pytest

from attack_graph import (
    analyze,
    derive_weight,
    from_wifi_scan,
    host_weight,
    load_graph,
    parse_nmap_xml,
    wifi_weight,
)
from attack_graph.connectivity import vertex_splitting_min_cut
from attack_graph.probes.nmap import NmapHost, Port
from attack_graph.probes.wifi import AccessPoint

# name -> (d(s,t) rounded to 2 dp or None, #shortest, #attack paths, |C*|,
#          score, grade). Mirrors the "Results" table in README.md.
EXPECTED_TABLE = {
    "campus_cvss.json": (17.88, 1, 5, 2, 77.8, "B"),
    "campus.json": (11, 2, 5, 2, 56.13, "C"),
    "deep_defense.json": (20, 1, 1, 1, 92.5, "A"),
    "highly_redundant.json": (3, 5, 5, 3, 19.05, "F"),
    "isolated_target.json": (None, 0, 0, 0, 100.0, "A"),
    "single_chokepoint.json": (9, 1, 1, 1, 83.75, "B"),
    "social_influence.json": (10, 1, 4, 2, 67.52, "C"),
    "supply_chain.json": (13, 2, 5, 2, 77.8, "B"),
    "transport_road.json": (17, 1, 4, 2, 79.6, "B"),
}


@pytest.mark.parametrize("filename", sorted(EXPECTED_TABLE))
def test_comparison_table(graphs_dir: Path, filename: str) -> None:
    cost, n_sh, n_atk, cut, score, grade = EXPECTED_TABLE[filename]
    report = analyze(load_graph(graphs_dir / filename))
    m = report.metrics
    got_cost = None if m.shortest_path_cost is None else round(m.shortest_path_cost, 2)
    assert got_cost == cost
    assert m.num_shortest_paths == n_sh
    assert m.num_attack_paths == n_atk
    assert m.min_vertex_cut_size == cut
    assert report.score == score
    assert report.grade == grade


@pytest.mark.parametrize("filename", sorted(EXPECTED_TABLE))
def test_menger_values_agree(graphs_dir: Path, filename: str) -> None:
    m = analyze(load_graph(graphs_dir / filename)).metrics
    assert m.max_vertex_disjoint_paths == m.min_vertex_cut_size
    assert m.min_vertex_cut_size == m.vertex_split_cut_size
    # The exhaustive search is the independent check. It is skipped only when
    # there is nothing to cut.
    assert m.exhaustive_cut_size == (m.min_vertex_cut_size or None)


def test_campus_matches_course_project(graphs_dir: Path) -> None:
    m = analyze(load_graph(graphs_dir / "campus.json")).metrics
    assert m.shortest_path_cost == 11
    assert sorted(m.shortest_paths) == [
        ["s", "v1", "v4", "v7", "t"],
        ["s", "v3", "v5", "v6", "t"],
    ]
    # Five minimum cuts of size 2 exist; the course project's {v4, v5} is one of them.
    assert m.num_min_vertex_cuts == 5


def test_campus_cvss_cheapest_path(graphs_dir: Path) -> None:
    metrics = analyze(load_graph(graphs_dir / "campus_cvss.json")).metrics
    assert metrics.shortest_paths == [["s", "v3", "v5", "v6", "t"]]


def test_bundled_presets_identical_to_graphs_dir(repo_root: Path) -> None:
    """graphs/ (used by README commands) must equal the bundled package data."""
    graphs = repo_root / "graphs"
    bundled = repo_root / "attack_graph" / "data"
    names = sorted(p.name for p in graphs.glob("*.json"))
    assert names == sorted(p.name for p in bundled.glob("*.json"))
    _, mismatch, errors = filecmp.cmpfiles(graphs, bundled, names, shallow=False)
    assert not mismatch and not errors


# CVSS table in DETAILS.md: vector -> (E, weight), both rounded.
CVSS_TABLE = {
    "AV:N/AC:L/PR:N/UI:N": (3.887, 1.00),
    "AV:N/AC:L/PR:N/UI:R": (2.835, 3.51),
    "AV:A/AC:L/PR:L/UI:N": (2.068, 5.35),
    "AV:N/AC:H/PR:N/UI:N": (2.221, 4.98),
    "AV:N/AC:L/PR:H/UI:N": (1.235, 7.34),
    "AV:L/AC:H/PR:H/UI:N": (0.457, 9.20),
    "AV:A/AC:H/PR:H/UI:N": (0.515, 9.06),
    "AV:L/AC:L/PR:H/UI:N": (0.799, 8.38),
    "AV:P/AC:H/PR:H/UI:R": (0.121, 10.00),
}


@pytest.mark.parametrize("vector", sorted(CVSS_TABLE))
def test_cvss_table(vector: str) -> None:
    e, w = CVSS_TABLE[vector]
    d = derive_weight(vector)
    assert round(d.exploitability, 3) == e
    assert round(d.weight, 2) == w


def test_wifi_weight_examples() -> None:
    assert wifi_weight(signal=54, security="WEP") == 2.97
    assert wifi_weight(signal=100, security="open") == 1.45
    assert wifi_weight(signal=0, security="WPA3") == 10.0


@pytest.mark.parametrize(
    "service, weight",
    [("telnet", 1.45), ("ftp", 2.35), ("mysql", 2.98), ("microsoft-ds", 3.52),
     ("ms-wbt-server", 3.88), ("ssh", 7.3)],
)
def test_nmap_single_service_weights(service: str, weight: float) -> None:
    host = NmapHost(ip="192.0.2.1", ports=[Port(1, service=service)])
    assert host_weight(host) == weight


def test_nmap_sample(repo_root: Path) -> None:
    hosts = parse_nmap_xml(repo_root / "discovery" / "nmap_sample.xml")
    assert len(hosts) == 6
    assert sum(1 for h in hosts if h.status == "up" and h.ports) == 4


def test_nmap_missing_file_is_a_clean_error(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        parse_nmap_xml(str(tmp_path / "missing.xml"))
    bad = tmp_path / "bad.xml"
    bad.write_text("<nmaprun><host", encoding="utf-8")
    with pytest.raises(ValueError):
        parse_nmap_xml(bad)


def test_cli_nmap_missing_file_exits_1(tmp_path: Path) -> None:
    result = subprocess.run(
        [sys.executable, "-m", "attack_graph.cli", "--nmap",
         str(tmp_path / "missing.xml"), "--no-plot"],
        capture_output=True, text=True, timeout=30,
    )
    assert result.returncode == 1
    assert "Traceback" not in result.stderr


def test_vertex_splitting_keeps_node_names() -> None:
    graph = nx.DiGraph([("s", "dmz_inner"), ("dmz_inner", "t")])
    value, cut = vertex_splitting_min_cut(graph, "s", "t")
    assert value == 1 and cut == {"dmz_inner"}


def test_hidden_networks_are_not_merged() -> None:
    aps = [
        AccessPoint("--:01", "<hidden>", 1, 50, "WPA2"),
        AccessPoint("--:02", "<hidden>", 6, 40, "WPA2"),
    ]
    cg = from_wifi_scan(aps)
    assert {"--:01", "--:02"} <= set(cg.spec.vertices)


def test_course_project_reproduction_numbers(repo_root: Path) -> None:
    """The functions in course_project/reproduction.py give the course project's numbers."""
    spec = importlib.util.spec_from_file_location(
        "reproduction", repo_root / "course_project" / "reproduction.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    dist, _, converged_at = mod.bellman_ford(
        mod.VERTICES, mod.EDGES, mod.SOURCE, verbose=False
    )
    assert dist[mod.TARGET] == 11
    assert converged_at == 2
    graph = mod.build_attack_graph()
    size, cuts = mod.all_minimum_vertex_cuts(graph, mod.SOURCE, mod.TARGET)
    assert size == 2 and len(cuts) == 5 and {"v4", "v5"} in cuts
    value, _ = mod.vertex_splitting_min_cut(graph, mod.SOURCE, mod.TARGET)
    assert value == 2
