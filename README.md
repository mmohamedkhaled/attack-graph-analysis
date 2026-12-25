# Attack Graph Analysis

[![CI](https://github.com/mmohamedkhaled/attack-graph-analysis/actions/workflows/ci.yml/badge.svg)](https://github.com/mmohamedkhaled/attack-graph-analysis/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A Python toolkit that models a network as a weighted directed graph and uses
shortest paths and Menger's Theorem to find the cheapest attack route and the
smallest set of nodes that cuts every route.

It extends a group course project from an undergraduate graph theory course,
which analysed a small university campus network by hand. I implemented that
idea in code and then generalised it into a package (`attack_graph`) with a
command line tool called `aga`.

---

## Contents

1. [The problem](#the-problem)
2. [How it works](#how-it-works)
3. [Install and run](#install-and-run)
4. [Results](#results)
5. [Limitations](#limitations)
6. [Next steps](#next-steps)
7. [Repository layout](#repository-layout)
8. [Course project and credits](#course-project-and-credits)

---

## The problem

An attacker rarely breaks into a critical system in one step. They exploit one
weakness, move to the next machine, and repeat. An **attack graph** captures
this: each vertex is a host or vulnerability, each directed edge is an exploit
that moves the attacker from one vertex to the next, and each edge weight is
the effort that exploit costs.

Two questions then become graph problems:

* **What is the cheapest way in?** The shortest path from the attacker's entry
  point `s` to the protected asset `t`, written `d(s, t)`.
* **What is the least we must fix to block every way in?** The minimum vertex
  cut: the smallest set of vertices whose removal leaves no path from `s` to
  `t`. Menger's Theorem says its size equals the largest number of `s` to `t`
  paths that share no inner vertex.

---

## How it works

**1. Graph model.** A graph is a JSON file with vertices, weighted directed
edges, a source and a target. All weights must be positive.

```json
{
  "name": "Campus Network",
  "source": "s",
  "target": "t",
  "vertices": ["s", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "t"],
  "edges": [
    {"from": "s", "to": "v1", "weight": 2},
    ["s", "v2", 4],
    {"from": "v1", "to": "v4", "cvss": "AV:A/AC:L/PR:L/UI:N"}
  ],
  "node_roles": {"s": "public web server", "t": "records database"}
}
```

An edge can be an object with a `weight`, a `[u, v, w]` triple, or an object
with a `cvss` vector (step 4). An optional `"kind"` field (`security`,
`transport`, `supply-chain`, `social`) only changes the words used in the
report; the maths is the same for every kind.

**2. Shortest paths.** `attack_graph/shortest_paths.py` implements
Bellman-Ford by hand (not a library call). It relaxes every edge up to
`|V| - 1` times and stops early once a full pass changes nothing. Ties are
found by keeping every edge with `dist[u] + w(u, v) == dist[v]` and listing all
`s` to `t` paths through those edges.

**3. Menger's Theorem.** The size of the minimum vertex cut is computed three
times, and the report shows all three:

1. the number of vertex disjoint paths (`networkx.node_disjoint_paths`),
2. the minimum node cut (`networkx.minimum_node_cut`),
3. an explicit vertex splitting max flow written in this repo: every vertex
   `v` becomes `v_in -> v_out` with capacity 1, so a minimum edge cut in the
   new graph is a minimum vertex cut in the old one.

These three are not independent: both NetworkX functions also use vertex
splitting and max flow internally. The independent check is an exhaustive search
over sets of vertices, which uses only reachability. It runs on small graphs and
also counts how many minimum cuts exist.

**4. Edge weights from CVSS (optional).** Instead of choosing a number by
hand, an edge can carry a CVSS v3.1 Exploitability vector. The weight is:

```
E          = 8.22 * AV * AC * PR * UI        (official CVSS v3.1 formula)
norm       = (E - 0.121) / (3.887 - 0.121)   (0.121 and 3.887 are the min and max of E)
weight     = 1 + 9 * (1 - norm)              (easy exploit = cheap edge, scale 1 to 10)
```

`aga --explain-cvss "AV:N/AC:L/PR:N/UI:R"` prints every step. The CVSS
coefficients are published values; choosing the vector for each edge and the
linear 1 to 10 mapping are modelling choices.

**5. Score and grade.** A 0 to 100 score is a fixed weighted sum of four parts
(`attack_graph/security.py`, `ScoringConfig`):

| Part (weight) | Input | Sub score |
|---|---|---|
| Attack cost (35%) | `d(s, t)` | `min(100, d / 12 * 100)` |
| Path diversity (25%) | number of tied shortest paths `k` | `100 - 25 * (k - 1)` |
| Mitigation effort (25%) | minimum cut size `c` | `100 - 30 * c` |
| Exposure (15%) | number of simple `s` to `t` paths `n` | `100 - 12 * (n - 1)` |

Each sub score is clamped to 0 to 100. Grades: A at 85 or more, B at 70, C at
55, D at 40, otherwise F. An unreachable target scores 100.

**6. Hotspots.** For each vertex the report combines how cheap it is to reach,
its betweenness centrality, the share of `s` to `t` paths through it, and
whether it is in the minimum cut or on every path (a single point of failure).
Rule based floors set the severity: on every path gives at least Critical, in
the chosen minimum cut at least High, on a shortest path at least Medium.

**7. Building graphs from partial knowledge.** `attack_graph/construction.py`
builds graphs from templates, from a foothold and its neighbours, or from a
discovery JSON file, and tags every node and edge as *observed* or *inferred*.
Two probes feed it: a passive WiFi scan (`nmcli` or `iwlist`) and nmap XML
output. Live scans run only with `--i-am-authorized`; the WiFi probe never
injects packets, captures handshakes or joins networks.

---

## Install and run

### One command (from a fresh clone)

```bash
git clone https://github.com/mmohamedkhaled/attack-graph-analysis.git
cd attack-graph-analysis
bash scripts/reproduce.sh
```

This creates `.venv`, installs the pinned versions in `requirements-dev.txt`,
runs the tests, prints the results table below, and reruns the course
project's analysis (which writes `course_project/figure.png`). It was tested on Linux with
Python 3.12. The analysis is deterministic; the only random step is the
layout for drawing cyclic graphs, which uses a fixed seed (42).

### Manual install

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
pip install --no-deps -e .
pytest
```

The package itself only needs `networkx>=3.0`; `matplotlib` is needed for
plots. Version 0.1.0 is also on PyPI as `attack-graph-analysis`, but that
release predates the fixes in this repository, so install from source to get
the results below.

### Commands

Run these from the repository root with the virtual environment active.
Without `--no-plot`, a PNG is also saved in `plots/`.

```bash
aga graphs/campus.json --no-plot              # analyse one graph
aga --dir graphs/ --no-plot                   # compare every graph in a folder
aga --list                                    # list preset graphs
aga --explain-cvss "AV:N/AC:L/PR:N/UI:R"      # show how a CVSS vector becomes a weight
aga --list-templates                          # list graph templates
aga --construct 3-tier-webapp --no-plot       # analyse a template (no access)
aga --discover discovery/foothold_web.json --no-plot      # minimal access
aga --discover discovery/external_only.json --no-plot     # no access
aga --wifi-from-file discovery/wifi_sample_scan.txt --no-plot
aga --nmap discovery/nmap_sample.xml --no-plot
aga graphs/campus.json --no-plot --export out.graphml   # also .dot or .json
python course_project/reproduction.py         # the course project's analysis and figure
```

All sample files in `discovery/` are synthetic. `nmap_sample.xml` uses the
reserved documentation address range 192.0.2.0/24.

As a library:

```python
from attack_graph import analyze, load_graph

report = analyze(load_graph("graphs/campus.json"))
print(report.score, report.grade)          # 68.63 C
print(report.metrics.shortest_path_cost)   # 11.0
```

---

## Results

All numbers below are printed by `aga --dir graphs/ --no-plot` and checked by
`tests/test_results.py`.

### The course project's campus network

`course_project/reproduction.py` rebuilds the graph from the course project
and confirms its results:

* Bellman-Ford converges on iteration 2 with `d(s, t) = 11`.
* Two shortest paths tie: `s -> v1 -> v4 -> v7 -> t` and
  `s -> v3 -> v5 -> v6 -> t`.
* The largest number of vertex disjoint paths is 2, and the minimum vertex cut
  has size 2, as Menger's Theorem requires. All three methods agree.
* Exhaustive search finds **five** different minimum cuts of size 2:
  `{v3, v4}`, `{v4, v5}`, `{v4, v6}`, `{v5, v7}`, `{v6, v7}`. The course project
  chose `{v4, v5}`; NetworkX returns `{v6, v7}`. Both are correct.

![Campus network attack graph](course_project/figure.png)

### All preset graphs

```
Graph                      Kind           Reach   d(s,t)  #sh  #atk  |C*|   Score Grade
---------------------------------------------------------------------------------------
Campus Network             security       yes         11    2     5     2   68.63     C
Campus Network (CVSS-weigh security       yes    20.0742    1     5     2    77.8     B
Deep Defense               security       yes         20    1     1     1    92.5     A
Highly Redundant           security       yes          3    5     5     3   19.05     F
Isolated Target            security       NO           -    0     0     0   100.0     A
Single Chokepoint          security       yes          9    1     1     1   83.75     B
Organisational Influence G social         yes         10    1     4     2   73.77     B
Global Supply Chain        supply-chain   yes         13    2     5     2   71.55     B
City Road Network          transport      yes         17    1     4     2    79.6     B
```

`#sh` is the number of tied shortest paths, `#atk` the number of simple paths
and `|C*|` the minimum vertex cut size. All graphs except the two campus
graphs are small hand made examples, written to show different shapes
(one long chain, many parallel routes, an unreachable target) and different
domains. They are not real networks.

### CVSS weights

| Scenario | CVSS vector | `E` | Weight |
|---|---|---|---|
| Remote exploit, no conditions | `AV:N/AC:L/PR:N/UI:N` | 3.887 | 1.00 |
| Needs a user to click | `AV:N/AC:L/PR:N/UI:R` | 2.835 | 3.51 |
| High complexity | `AV:N/AC:H/PR:N/UI:N` | 2.221 | 4.98 |
| Adjacent network, low privileges | `AV:A/AC:L/PR:L/UI:N` | 2.068 | 5.35 |
| Network, needs admin rights | `AV:N/AC:L/PR:H/UI:N` | 1.235 | 7.34 |
| Local, needs admin rights | `AV:L/AC:L/PR:H/UI:N` | 0.799 | 8.38 |
| Adjacent, high complexity, admin | `AV:A/AC:H/PR:H/UI:N` | 0.515 | 9.06 |
| Local, high complexity, admin | `AV:L/AC:H/PR:H/UI:N` | 0.457 | 9.20 |
| Physical, everything required | `AV:P/AC:H/PR:H/UI:R` | 0.121 | 10.00 |

`graphs/campus_cvss.json` keeps the campus topology but gives each edge a
CVSS vector that I chose to describe a plausible exploit (the `cve` field is a
text description, not a real CVE ID). With these weights there is one
shortest path, `s -> v1 -> v4 -> v7 -> t`, with cost 20.07. This number
**cannot** be compared with the course project's 11: its weights are on a 1 to
5 scale and the CVSS weights on a 1 to 10 scale. The change of grade from C to
B comes mostly from that change of scale (see Limitations).

### Hotspots example (road network)

Output of `aga graphs/transport_road.json --no-plot` (first entries):

```
  High      j5     (score  70.0) [MIN-CUT, ON-CHEAPEST-ROUTE]  east junction
             - in the minimum defense set -- closing it severs every route
             - on the cheapest route (first to traverse)
             - critical chokepoint (betweenness 0.12)
             - carries 75% of all routes
             - reached at a cost of 14 (travel distance / time) from the origin
  High      j6     (score  70.0) [MIN-CUT]  bypass junction
             - in the minimum defense set -- closing it severs every route
             - reached at a cost of 18 (travel distance / time) from the origin
```

### Probes on synthetic samples

* WiFi weight: `1 + 9 * security * (1 - 0.5 * signal / 100)`, with security
  0.10 (open), 0.30 (WEP), 0.55 (WPA1), 0.80 (WPA2), 1.00 (WPA3). A strong
  open network gets 1.45, a WEP network at signal 54 gets 2.97, and a WPA3
  network at signal 0 gets 10.
* nmap host weight: `1 + 9 * (1 - a)`, where `a` is the highest service score
  on the host plus a small bonus for extra open ports. One open port gives:
  telnet 1.45, ftp 2.35, mysql 2.98, SMB 3.52, RDP 3.88, ssh 7.30.

These coefficients are hand assigned heuristics, not measured values.

---

## Limitations

**Weights**

* The course project's weights (1 to 5) were chosen by hand. The CVSS weights are more
  systematic, but the vector for each edge is still my judgement, and the
  linear mapping to 1 to 10 is a design choice, not a measurement.
* The WiFi and nmap coefficients are heuristics and have not been validated
  against real attacks.
* Weights are static and independent: exploiting one edge never changes the
  cost of another, and there is no notion of time, detection or probability.

**Score**

* The score is a fixed weighted sum with hand chosen weights and thresholds.
  It has not been calibrated against real incidents.
* The attack cost part divides by a fixed constant (12), so the score depends
  on the units of the weights. Scores are only comparable between graphs whose
  weights use the same scale. Comparing a road network in km with an attack
  graph, or the 1 to 5 campus graph with the 1 to 10 CVSS version, is not
  meaningful.
* "Mitigation effort" rewards a *small* minimum cut (cheap to fix fully). One
  could argue the opposite reading; the choice is documented in
  `security.py`.

**Algorithms**

* When several minimum cuts exist, the one reported is whichever NetworkX
  returns. The hotspot severity floors use that one cut, so equally valid cut
  vertices can be ranked differently (in the campus graph, `v6` and `v7` are
  High while `v4` and `v5` are Medium).
* Tied shortest paths are found by exact float comparison, so ties between
  CVSS derived (floating point) costs can be missed.
* Simple path enumeration stops at 5000 paths, and minimum cuts are only
  counted for graphs with at most 20 vertices and cuts of at most 5 vertices.
  The report says so when either limit is hit.
* If the source has a direct edge to the target, no vertex cut exists; the
  report flags this instead of giving a cut.

**Data and scope**

* All graphs in this repository are small, hand made or synthetic. The tool
  has not been evaluated on a real enterprise network.
* The nmap graph is a star (scanner to each host): one external scan does not
  reveal which host can reach which.
* The test suite checks the numbers in this README and some error cases; the
  live scanning code (`nmcli`, `iwlist`, `nmap`) is not tested automatically.

---

## Next steps

* Probabilistic attack graphs: weights as `-log(P(success))`, so the shortest
  path is the most likely attack.
* CVSS v4.0 support.
* Weights that depend on earlier steps (for example, lateral moves become
  cheaper once domain admin is held).
* Choosing among tied minimum cuts by a second criterion (for example, the
  cheapest cut to patch) instead of by solver order.
* Evaluating the score against real incident data, or replacing it with a
  calibrated model.

---

## Repository layout

```
attack_graph/          the package
  shortest_paths.py      Bellman-Ford and tied shortest paths
  connectivity.py        Menger: disjoint paths, vertex cuts, vertex splitting
  weights.py             CVSS v3.1 to edge weight
  security.py            metrics, score, grade, findings
  vulnerabilities.py     per node hotspot ranking
  construction.py        graphs from partial knowledge (observed or inferred)
  probes/                WiFi and nmap input
  domains.py             wording for security, transport, supply chain, social
  graph_io.py, export.py JSON load and save; GraphML, DOT and JSON export
  visualization.py       Matplotlib plots
  cli.py                 the aga command
  data/                  preset graphs shipped with the package (same as graphs/)
graphs/                preset graphs used by the commands above
discovery/             synthetic discovery, WiFi and nmap samples
course_project/        reproduction.py and figure.png for the original campus example
scripts/reproduce.sh   one command reproduction
tests/                 pytest suite (test_results.py checks the README numbers)
debian/, completions/, aga.1, aga.desktop   Debian packaging, shell completion, man page
analyze.py             same as running aga, for use inside the repository
```

---

## Course project and credits

The original course project (May 2026) was group work by **Mohamed Khaled,
Malak Ahmed, Hoda Hussein and Ali Elkhouly**: it modelled the campus network
and applied Bellman-Ford and Menger's Theorem to it. Mohamed Khaled then
implemented the idea in code and extended it into this repository.
`course_project/reproduction.py` reproduces the original analysis, and the
`attack_graph` package generalises that code. This is a course project
extension, not published research.

## License

MIT, see [LICENSE](LICENSE). See [SECURITY.md](SECURITY.md) to report a
vulnerability, and only scan networks you own or are authorised to assess.
