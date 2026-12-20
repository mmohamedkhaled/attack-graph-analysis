# Changelog

All notable changes to **Attack Graph Analysis** (`aga`) are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
- `aga --nmap FILE` no longer crashes with a traceback when the file is
  missing or the XML is malformed; it prints an error and exits with code 1.
- The vertex-splitting min cut no longer corrupts vertex names that contain
  `_in` (e.g. `dmz_inner`).
- Hidden WiFi networks are no longer merged into a single node.
- The `nmcli` call no longer passes two conflicting field options.
- nmap's service names for RDP (`ms-wbt-server`) and MSSQL (`ms-sql-s`) are
  now recognised.
- Plots: legend no longer overlaps the title; edge labels are rounded to
  2 decimals.

### Changed
- The vertex-splitting max flow is now computed in every analysis and shown
  next to the other two Menger values, so the "three independent ways" claim
  holds for the package, not only for the reproduction script.
- The report says when the path enumeration cap is reached, when the number
  of minimum cuts is too expensive to count, and when source and target are
  directly connected (no vertex cut exists).
- Hotspot text "easily reached -- only X" is now "reached at a cost of X",
  because it was printed for every node regardless of cost.
- `paper/` is renamed `course_project/`; `course_project/reproduction.py`
  saves `course_project/figure.png` and no longer blocks on `plt.show()`.
- The repository is described as an extension of a group course project.
  `graphs/campus_paper.json` (and its packaged copy) is renamed
  `campus.json`, and the graph is now named "Campus Network".
- Documentation no longer claims CVSS weights come from real CVE records, or
  that the nmap/WiFi coefficients are calibrated; they are hand-assigned.
- ruff is pinned (0.4.10); `requirements*.txt` pin the tested versions.

### Added
- `scripts/reproduce.sh`: one-command reproduction from a fresh clone.
- `tests/test_results.py`: checks every number quoted in the README.
- `discovery/nmap_sample.xml`: synthetic nmap sample (documentation IPs).

### Removed
- `paper/paper.pdf` (the original course project report).
- Unused helpers `probes.nmap._looks_like_path` and
  `shortest_paths.path_cost`.

## [0.1.0] - 2026-06-28

First public release.

### Added
- Weighted directed-graph security engine with a from-scratch **Bellman-Ford**
  shortest-path implementation (with negative-cycle detection and an optional
  iteration trace).
- **Menger's Theorem** machinery: maximum vertex-disjoint paths and minimum
  vertex cut, cross-validated three ways (NetworkX flow, explicit
  vertex-splitting max-flow, and exhaustive enumeration).
- **CVSS v3.1 Exploitability**-based edge-weight derivation, so every weight is
  reproducible from a CVE record and explainable factor by factor
  (`aga --explain-cvss`).
- Composite **security score (0-100) + letter grade (A-F)** blending attack
  cost, path diversity, mitigation effort, and exposure.
- **Vulnerability hotspot detection** blending exposure (attacker's view) with
  criticality (defender's view), including single-point-of-failure flagging.
- Pluggable network **domains** (security, transport, supply-chain, social) so
  the same engine analyses any weighted directed network.
- Graph **construction** from access levels (none / minimal / partial / full)
  with observed-vs-inferred provenance tagging.
- Live / offline **probes**: passive WiFi scanning (nmcli/iwlist) and nmap XML
  ingest (the network-interior layer), both authorization-gated.
- Graph **export** to GraphML, Graphviz DOT, and round-trip JSON.
- Optional **Matplotlib** visualisation (auto-layered layout), installed via the
  `plot` extra so the base install stays headless.
- `aga` command-line interface with `--version`/`--help`, `--dir`, `--list`,
  `--explain-cvss`, `--construct`, `--discover`, `--wifi-from-file`,
  `--scan-wifi`, `--nmap`, `--nmap-live`, and `--export`.
- Bundled preset graphs (cyber, transport, supply-chain, social) shipped as
  package data so a bare `aga` works from anywhere.
- `pytest` suite and `ruff` lint in CI; `--version`/`--help` smoke tests
  suitable for Debian/Kali `autopkgtest`.

[0.1.0]: https://github.com/mmohamedkhaled/attack-graph-analysis/releases/tag/v0.1.0
