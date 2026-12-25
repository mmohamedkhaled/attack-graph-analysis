# SPDX-FileCopyrightText: 2026 Mohamed Khaled <mohamedabdelfatah572@aucegypt.edu>
# SPDX-License-Identifier: MIT

"""Input validation, saving and loading, and the WiFi and nmap graph builders."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from attack_graph import (
    Edge,
    GraphSpec,
    analyze,
    from_nmap,
    from_wifi_scan,
    host_weight,
    load_graph,
    save_graph,
    wifi_weight,
)
from attack_graph.probes.nmap import NmapHost, Port
from attack_graph.probes.wifi import AccessPoint


def _spec(*edges: tuple) -> GraphSpec:
    names = dict.fromkeys(["s", "t", *(v for e in edges for v in e[:2])])
    return GraphSpec("test", list(names), [Edge(*e) for e in edges], "s", "t")


def _weights_from_scanner(spec: GraphSpec) -> dict:
    return {e.target: e.weight for e in spec.edges if e.source == "scanner"}


@pytest.mark.parametrize("weight", [float("nan"), float("inf"), float("-inf")])
def test_non_finite_weight_is_rejected(weight: float) -> None:
    with pytest.raises(ValueError, match="must be finite"):
        analyze(_spec(("s", "a", 1.0), ("a", "t", weight)))


@pytest.mark.parametrize("literal", ["NaN", "Infinity", "1e999"])
def test_non_finite_weight_in_json_is_rejected(tmp_path: Path, literal: str) -> None:
    path = tmp_path / "bad.json"
    path.write_text(
        '{"name": "x", "source": "s", "target": "t", "vertices": ["s", "t"], '
        f'"edges": [["s", "t", {literal}]]}}', encoding="utf-8")
    with pytest.raises(ValueError, match="must be finite"):
        load_graph(path)


def test_duplicate_edge_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "dup.json"
    path.write_text(json.dumps({
        "name": "x", "source": "s", "target": "t", "vertices": ["s", "t"],
        "edges": [["s", "t", 1], {"from": "s", "to": "t", "weight": 9}],
    }), encoding="utf-8")
    with pytest.raises(ValueError, match=r"Edge \(s, t\) is listed more than once"):
        load_graph(path)
    # The opposite direction is a different edge.
    _spec(("s", "t", 1.0), ("t", "s", 1.0)).validate()


def test_wifi_keeps_the_cheapest_access_point_per_ssid() -> None:
    strong = AccessPoint("--:01", "Cafe", 36, 40, "WPA3")
    weak = AccessPoint("--:02", "Cafe", 1, 90, "open")
    for order in ([strong, weak], [weak, strong]):
        weights = _weights_from_scanner(from_wifi_scan(order).spec)
        assert weights == {"Cafe": wifi_weight(90, "open")}


def test_wifi_without_dedupe_keeps_access_points_separate() -> None:
    aps = [AccessPoint("--:01", "Cafe", 36, 40, "WPA3"),
           AccessPoint("--:02", "Cafe", 1, 90, "open")]
    weights = _weights_from_scanner(from_wifi_scan(aps, dedupe_by_ssid=False).spec)
    assert set(weights) == {"Cafe (--:01)", "Cafe (--:02)"}


def test_nmap_hosts_with_the_same_hostname_stay_separate() -> None:
    ssh = NmapHost("192.0.2.1", "web.example", ports=[Port(22, service="ssh")])
    telnet = NmapHost("192.0.2.2", "web.example", ports=[Port(23, service="telnet")])
    other = NmapHost("192.0.2.3", "db.example", ports=[Port(3306, service="mysql")])
    weights = _weights_from_scanner(from_nmap([ssh, telnet, other]).spec)
    assert weights == {
        "web.example (192.0.2.1)": host_weight(ssh),
        "web.example (192.0.2.2)": host_weight(telnet),
        "db.example": host_weight(other),
    }


def test_nmap_repeated_host_keeps_the_cheapest_record() -> None:
    first = NmapHost("192.0.2.1", ports=[Port(22, service="ssh")])
    later = NmapHost("192.0.2.1", ports=[Port(23, service="telnet")])
    weights = _weights_from_scanner(from_nmap([first, later]).spec)
    assert weights == {"192.0.2.1": host_weight(later)}


def test_cvss_graph_is_unchanged_by_save_and_load(
    graphs_dir: Path, tmp_path: Path
) -> None:
    spec = load_graph(graphs_dir / "campus_cvss.json")
    save_graph(spec, tmp_path / "copy.json")
    copy = load_graph(tmp_path / "copy.json")
    assert [(e.source, e.target, e.weight, e.cvss) for e in copy.edges] == [
        (e.source, e.target, e.weight, e.cvss) for e in spec.edges]
    before, after = analyze(spec), analyze(copy)
    assert after.score == before.score
    assert after.metrics.shortest_path_cost == before.metrics.shortest_path_cost


def test_ties_between_float_costs_are_found() -> None:
    assert 0.1 + 0.2 != 0.15 + 0.15  # equal costs, different floats
    metrics = analyze(_spec(
        ("s", "a", 0.1), ("a", "t", 0.2), ("s", "b", 0.15), ("b", "t", 0.15),
    )).metrics
    assert metrics.num_shortest_paths == 2
