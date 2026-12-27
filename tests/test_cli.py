# -*- coding: utf-8 -*-
# SPDX-FileCopyrightText: 2026 Mohamed Khaled <mohamedabdelfatah572@aucegypt.edu>
# SPDX-License-Identifier: MIT

"""Tests for the ``aga`` command-line interface.

The first part proves that the package imports, that ``argparse`` builds
without errors, and that the canonical entry points (``--version``, ``--help``)
exit cleanly.

The second part runs the commands listed in DETAILS.md and checks the outputs
given there. It calls ``main()`` directly, which is fast and counts for coverage.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import networkx as nx
import pytest

from attack_graph import __version__, load_graph
from attack_graph.cli import build_parser, main


# --------------------------------------------------------------------------- #
# In-process: parser construction.
# --------------------------------------------------------------------------- #
def test_version_is_pep440_like() -> None:
    assert isinstance(__version__, str)
    # At least major.minor, and starts with a digit.
    assert __version__.count(".") >= 1
    assert __version__[0].isdigit()


def test_build_parser_returns_argument_parser() -> None:
    parser = build_parser()
    assert parser.prog == "aga"


def test_parser_advertises_help() -> None:
    # build_parser() must succeed and the formatted help must mention the tool.
    text = build_parser().format_help()
    assert "usage:" in text.lower()
    assert "attack graph" in text.lower()


def test_parser_has_documented_flags() -> None:
    """Every flag advertised in the README must be registered on the parser."""
    parser = build_parser()
    declared = {
        token
        for action in parser._actions
        for token in action.option_strings
    }
    required = {
        "-V", "--version",
        "--dir", "--no-plot", "--list", "--graphs-dir",
        "--explain-cvss", "--export",
    }
    missing = required - declared
    assert not missing, f"missing documented flags: {missing}"


# --------------------------------------------------------------------------- #
# Subprocess: the actual entry point.
# --------------------------------------------------------------------------- #
def _run(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "attack_graph.cli", *args],
        capture_output=True,
        text=True,
        timeout=20,
    )


def test_cli_version_flag() -> None:
    result = _run(["--version"])
    assert result.returncode == 0, result.stderr
    assert __version__ in result.stdout
    assert result.stdout.strip().startswith("aga ")


def test_cli_version_short_flag() -> None:
    result = _run(["-V"])
    assert result.returncode == 0, result.stderr
    assert __version__ in result.stdout


def test_cli_help_flag() -> None:
    result = _run(["--help"])
    assert result.returncode == 0, result.stderr
    assert "usage:" in result.stdout.lower()


def test_cli_explain_cvss_smoke() -> None:
    """``--explain-cvss`` must not crash on a canonical CVSS vector."""
    result = _run(["--explain-cvss", "AV:N/AC:L/PR:N/UI:N"])
    assert result.returncode == 0, result.stderr
    assert "weight" in result.stdout.lower()


# --------------------------------------------------------------------------- #
# In-process: the commands in DETAILS.md.
# --------------------------------------------------------------------------- #
@pytest.fixture()
def aga(capsys, monkeypatch, repo_root: Path):
    """Run ``aga`` from the repository root; return its exit code and stdout."""
    monkeypatch.chdir(repo_root)

    def run(*args: str) -> tuple[int, str]:
        code = main([*args])
        return code, capsys.readouterr().out

    return run


def _score_line(out: str) -> str:
    match = re.search(r"Composite score :\s+(\S+) / 100\s+GRADE: (\w)", out)
    assert match, out
    return f"{match[1]} ({match[2]})"


@pytest.mark.parametrize(
    "args, cost, score, text",
    [
        (["graphs/campus.json"], "11", "56.13 (C)", "4 path(s) cost at most 12"),
        (["graphs/campus_cvss.json"], "17.8794", "77.8 (B)", "CVSS AV:N/AC:L/PR:L/UI:N"),
        (["--construct", "3-tier-webapp"], "9", "60.15 (C)", "Access    : none"),
        (["--discover", "discovery/foothold_web.json"], "6", "59.45 (C)",
         "Access    : minimal"),
        (["--discover", "discovery/external_only.json"], "8", "72.78 (B)",
         "Access    : none"),
        (["--wifi-from-file", "discovery/wifi_sample_scan.txt"], "6.5", "24.96 (F)",
         "1. scanner -> CafeGuest -> foothold"),
        (["--nmap", "discovery/nmap_sample.xml"], "6.27", "40.39 (D)",
         "1. scanner -> legacy-nas.example -> foothold"),
    ],
    ids=lambda value: value[-1] if isinstance(value, list) else "",
)
def test_analysis_commands(aga, args, cost: str, score: str, text: str) -> None:
    code, out = aga(*args, "--no-plot")
    assert code == 0
    assert re.search(rf"d\(s, t\) = {re.escape(cost)}$", out, re.MULTILINE)
    assert _score_line(out) == score
    assert "Menger equality holds      : True" in out
    assert text in out


def test_dir_prints_the_readme_table(aga, repo_root: Path) -> None:
    code, out = aga("--dir", "graphs/", "--no-plot")
    assert code == 0
    readme = (repo_root / "README.md").read_text(encoding="utf-8")
    table = readme[readme.index("Graph    "):readme.index("Legend: #sh")].splitlines()
    assert len(table) == 9  # header, line, six graphs, blank line
    for line in table:
        assert line in out.splitlines()


def test_kind_changes_only_the_words(aga, tmp_path: Path, repo_root: Path) -> None:
    data = json.loads((repo_root / "graphs" / "campus.json").read_text("utf-8"))
    path = tmp_path / "road.json"
    path.write_text(json.dumps({**data, "kind": "transport"}), encoding="utf-8")
    code, out = aga(str(path), "--no-plot")
    assert code == 0
    assert _score_line(out) == "56.13 (C)"  # the same as campus.json
    assert "on the cheapest route" in out and "attack path" not in out.split(
        "FINDINGS")[1]


def test_list_commands(aga) -> None:
    code, out = aga("--list")
    assert code == 0 and out.count(".json") == 6
    code, out = aga("--list-templates")
    assert code == 0 and out.count("(template)") == 3


@pytest.mark.parametrize("suffix", ["json", "graphml", "dot"])
def test_export(aga, tmp_path: Path, repo_root: Path, suffix: str) -> None:
    target = tmp_path / f"out.{suffix}"
    code, out = aga("graphs/campus_cvss.json", "--no-plot", "--export", str(target))
    assert code == 0 and "[Export] Saved" in out
    spec = load_graph(repo_root / "graphs" / "campus_cvss.json")
    expected = {(e.source, e.target): e.weight for e in spec.edges}
    if suffix == "json":
        assert json.loads(target.read_text(encoding="utf-8"))["name"] == spec.name
        got = {(e.source, e.target): e.weight for e in load_graph(target).edges}
        assert got == expected
    elif suffix == "graphml":
        graph = nx.read_graphml(target)
        got = {(u, v): w for u, v, w in graph.edges(data="weight")}
        assert got == expected
    else:
        text = target.read_text(encoding="utf-8")
        assert text.startswith("digraph") and text.count("->") == len(expected)


def test_direct_edge_is_reported(aga, tmp_path: Path) -> None:
    path = tmp_path / "direct.json"
    path.write_text(json.dumps({
        "name": "direct", "source": "s", "target": "t",
        "vertices": ["s", "a", "t"],
        "edges": [["s", "t", 10], ["s", "a", 1], ["a", "t", 1]],
    }), encoding="utf-8")
    code, out = aga(str(path), "--no-plot")
    assert code == 0
    assert "Min vertex cut |C*|        = none exists" in out
    assert "That edge must be removed first." in out


def test_plot_is_saved(aga, tmp_path: Path, monkeypatch, repo_root: Path) -> None:
    matplotlib = pytest.importorskip("matplotlib")
    matplotlib.use("Agg")
    monkeypatch.chdir(tmp_path)
    assert main([str(repo_root / "graphs" / "single_chokepoint.json")]) == 0
    image = tmp_path / "plots" / "Single_Chokepoint.png"
    assert image.read_bytes().startswith(b"\x89PNG")


@pytest.mark.parametrize(
    "args, message",
    [
        (["missing.json"], "[ERROR] Graph config not found"),
        (["--dir", "missing/"], "[ERROR] Not a directory"),
        (["--construct", "missing"], "[ERROR] Unknown template 'missing'"),
        (["--discover", "missing.json"], "[ERROR] Could not load discovery file"),
        (["--nmap", "missing.xml"], "[ERROR] Could not parse nmap XML"),
        (["--wifi-from-file", "missing.txt"], "[ERROR]"),
        # Live scans must be refused before anything is sent.
        (["--scan-wifi"], "[REFUSED]"),
        (["--nmap-live", "192.0.2.1"], "[REFUSED]"),
    ],
    ids=lambda value: value[0] if isinstance(value, list) else "",
)
def test_error_cases_exit_1(aga, args, message: str) -> None:
    code, out = aga(*args, "--no-plot")
    assert code == 1
    assert message in out


def test_invalid_graph_exits_1(aga, tmp_path: Path) -> None:
    path = tmp_path / "bad.json"
    path.write_text(
        '{"name": "x", "source": "s", "target": "t", "vertices": ["s", "t"], '
        '"edges": [["s", "t", NaN]]}', encoding="utf-8")
    code, out = aga(str(path), "--no-plot")
    assert code == 1
    assert "[ERROR] Invalid graph config" in out and "must be finite" in out
