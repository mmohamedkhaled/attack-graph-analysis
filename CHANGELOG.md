# Changelog

All notable changes to **Attack Graph Analysis** (`aga`) are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-27

### Score changes
Scores from 0.1.0 and 0.2.0 cannot be compared. Making an attack easier can no
longer raise the score. In 0.1.0 this failed in two cases:
- A direct edge from source to target has no vertex cut, but the score read this
  as a cut of size 0 and gave 100 for mitigation effort. It now gives 0.
- "Path diversity" counted exact ties, so breaking a tie raised the score. It is
  replaced by "Affordable paths": the number of simple paths that cost at most a
  fixed attacker budget (12). Tied shortest paths are still reported.

The campus graph now scores 56.13 (was 68.63). The scores of the other presets that
are still included did not change.

### Fixed
- The path search could take exponential time in a dead end, even to find one path.
  It now checks that the target is still reachable before each step. Tied shortest
  paths are listed up to the same cap of 5000.
- A host could be reported as a single point of failure only because the first 5000
  paths shared it. This is now checked exactly, by removing the host.
- The report says when the share of paths per host is an estimate.
- With older NetworkX versions (3.4.2, for example), an edge from target to
  source gave an empty vertex cut and 100 for mitigation effort.
- NaN and infinite edge weights are rejected. They used to give 100 (A).
- Edges that are listed twice are rejected. The last one used to win silently.
- WiFi: when access points share a name, the one that is cheapest to attack is
  used, not the first in the list.
- nmap: hosts that share a hostname stay separate nodes, named with the IP.
- `save_graph` keeps full weight precision, so CVSS graphs survive save and load.
- Tied shortest paths are found with `math.isclose`, so ties between CVSS
  derived costs are not missed.
- Six vectors in `campus_cvss.json` did not fit their exploit: the first step to
  the file server, SMB relay (two edges), Kerberoasting, default credentials and
  the step from the file server to Active Directory. The cheapest path is still
  `s -> v1 -> v4 -> v7 -> t`, now with cost 19.31 (was 20.07). The score is still
  77.8 (B).
- setuptools license deprecation warnings.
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
- In Python, `ScoringConfig.WEIGHT_PATH_DIVERSITY` is now
  `WEIGHT_AFFORDABLE_PATHS`, `SHORTEST_PATH_PENALTY` is now
  `AFFORDABLE_PATH_PENALTY`, and `SecurityMetrics.min_vertex_cut_size` is `None`
  when no vertex cut exists.
- The documentation no longer says that the minimum cut is computed in three
  independent ways. All three use vertex splitting and max flow. The independent
  check is the exhaustive search, and the report now shows it.
- The `cve` field in `campus_cvss.json` is renamed `exploit`.
- Formulas, commands and further limitations moved from the README to DETAILS.md.
- `scripts/reproduce.sh` stops with a clear message on Python older than 3.12.
- Only a published GitHub release uploads to PyPI, no longer a pushed tag.
- The vertex-splitting max flow is now computed in every analysis and shown
  next to the other two Menger values. The three are not independent (see
  above).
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
- Seeded property tests for the score, a comparison of the cut size with
  exhaustive search, and tests for the main CLI commands.
- `scripts/score_changes.py`: prints the before and after scores.
- `scripts/reproduce.sh`: one-command reproduction from a fresh clone.
- `tests/test_results.py`: checks every number quoted in the README.
- `discovery/nmap_sample.xml`: synthetic nmap sample (documentation IPs).

### Removed
- `debian/`, `completions/`, `aga.desktop` and the man page `aga.1`.
- The transport, supply chain and social example graphs, and the "Kind" column of
  the comparison table. The `kind` field still works for your own graphs.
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
  vertex cut, computed with NetworkX flow and explicit vertex-splitting
  max-flow, and checked with exhaustive enumeration.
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
