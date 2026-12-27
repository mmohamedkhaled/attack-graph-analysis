# Details

Formulas, commands and further limitations. Start with the [README](README.md).

1. [Graph model](#graph-model)
2. [Shortest paths](#shortest-paths)
3. [Minimum vertex cut](#minimum-vertex-cut)
4. [Edge weights from CVSS](#edge-weights-from-cvss)
5. [Score and grade](#score-and-grade)
6. [Hotspots](#hotspots)
7. [Graphs from partial knowledge](#graphs-from-partial-knowledge)
8. [Install](#install)
9. [Commands](#commands)
10. [Further limitations](#further-limitations)
11. [Next steps](#next-steps)
12. [Repository layout](#repository-layout)

## Graph model

An attacker rarely breaks into a critical system in one step. They exploit one
weakness, move to the next machine, and repeat. In an attack graph each vertex is
a host or vulnerability, each directed edge is an exploit that moves the attacker
one step, and each edge weight is the effort that exploit costs.

A graph is a JSON file with vertices, weighted directed edges, a source and a
target. Weights must be positive and finite, and each edge may be listed only once.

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

An edge can be an object with a `weight`, a `[u, v, w]` triple, or an object with a
`cvss` vector. An optional `"kind"` field changes the words used in the report, not the
analysis; see [domains.py](attack_graph/domains.py).

## Shortest paths

[shortest_paths.py](attack_graph/shortest_paths.py) implements Bellman-Ford
directly (not a library call). It relaxes every edge up to `|V| - 1` times and stops
once a full pass changes nothing. Ties are found by keeping every edge where
`dist[u] + w(u, v)` equals `dist[v]` (up to float rounding) and listing all `s` to
`t` paths through those edges.

On the course project's campus graph, Bellman-Ford converges on iteration 2 with
`d(s, t) = 11`, and two paths tie: `s -> v1 -> v4 -> v7 -> t` and
`s -> v3 -> v5 -> v6 -> t`. `python course_project/reproduction.py` prints the
full trace.

## Minimum vertex cut

The minimum vertex cut is the smallest set of vertices whose removal leaves no
path from `s` to `t`. Menger's Theorem says its size equals the largest number of
`s` to `t` paths that share no inner vertex.
[connectivity.py](attack_graph/connectivity.py) computes the size three times:

1. the number of vertex disjoint paths (`networkx.node_disjoint_paths`),
2. the minimum node cut (`networkx.minimum_node_cut`),
3. a vertex splitting max flow written in this repository: every vertex `v`
   becomes `v_in -> v_out` with capacity 1, so a minimum edge cut in the new graph
   is a minimum vertex cut in the old one.

These three are not independent: both NetworkX functions also use vertex splitting
and max flow internally. The independent check is an exhaustive search over sets of
vertices, which uses only reachability. It runs on graphs with at most 20 vertices
and cuts of at most 5, and also counts how many minimum cuts exist.
[test_connectivity.py](tests/test_connectivity.py) compares all four on 600 random
graphs. This test found a real error: NetworkX 3.4.2 returns an empty cut when there
is an edge from `t` back to `s`, so the code now removes that edge first.

On the campus graph the size is 2, and there are five minimum cuts: `{v3, v4}`,
`{v4, v5}`, `{v4, v6}`, `{v5, v7}`, `{v6, v7}`. The course project chose
`{v4, v5}`; NetworkX returns `{v6, v7}`. Both are correct.

## Edge weights from CVSS

Instead of choosing a number by hand, an edge can carry a CVSS v3.1 Exploitability
vector ([weights.py](attack_graph/weights.py)):

```
E          = 8.22 * AV * AC * PR * UI        (official CVSS v3.1 formula)
norm       = (E - 0.121) / (3.887 - 0.121)   (0.121 and 3.887 are the min and max of E)
weight     = 1 + 9 * (1 - norm)              (easy exploit = cheap edge, scale 1 to 10)
```

The coefficients are published values. The vector for each edge and the linear
1 to 10 mapping are modelling choices.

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

These rows are checked by [test_results.py](tests/test_results.py).

`graphs/campus_cvss.json` keeps the campus topology but gives each edge a CVSS
vector that I chose to describe a plausible exploit. The `exploit` field is a text
description for readers and is not used in the analysis. With these weights there
is one shortest path, `s -> v3 -> v5 -> v6 -> t`, with cost 17.88. This number
**cannot** be compared with the course project's 11: its weights are on a 1 to 5
scale and the CVSS weights on a 1 to 10 scale. The change of grade from C to B
comes mostly from that change of scale.

## Score and grade

The score is a fixed weighted sum of four parts, each clamped to 0 to 100
(`ScoringConfig` in [security.py](attack_graph/security.py)):

| Part (weight) | Input | Sub score |
|---|---|---|
| Attack cost (35%) | `d(s, t)` | `min(100, d / 12 * 100)` |
| Affordable paths (25%) | number `k` of simple `s` to `t` paths that cost at most 12 | `100 - 25 * max(0, k - 1)` |
| Mitigation effort (25%) | minimum cut size `c` | `100 - 30 * c`, or 0 if no vertex cut exists |
| Exposure (15%) | number `n` of simple `s` to `t` paths | `100 - 12 * (n - 1)` |

Grades: A at 85 or more, B at 70, C at 55, D at 40, otherwise F. An unreachable
target scores 100.

Making an attack easier (a lower weight or a new edge) never raises the score,
because no single part can rise: `d` can only fall, and `k`, `c` and `n` can only
grow. This needs a fixed budget for `k`. A budget relative to the cheapest path,
such as `1.1 * d`, breaks the rule: when `d` falls, the budget falls too, and paths
that counted before stop counting.

Version 0.1.0 counted tied shortest paths instead of affordable paths, and gave 100
for mitigation effort when no vertex cut exists. This compares the two versions:

```bash
git worktree add -q ../aga-0.1.0 v0.1.0
PYTHONPATH=../aga-0.1.0 python scripts/score_changes.py
python scripts/score_changes.py
git worktree remove ../aga-0.1.0
```

```
attack_graph 0.1.0
  unchanged                  68.63 (C)
  new edge s -> t, cost 10   85.17 (A)
  s -> v1 lowered to 1.98    74.83 (B)
attack_graph 0.2.0
  unchanged                  56.13 (C)
  new edge s -> t, cost 10   35.17 (F)
  s -> v1 lowered to 1.98    56.07 (C)
```

Paths are found by a depth first search. Before it extends a path to a host, it
checks that the target can still be reached from there without using a host already
on the path, and within the budget. It therefore never gets lost in a dead end.
[test_paths.py](tests/test_paths.py) compares it with `networkx.all_simple_paths` on
1500 random graphs. For the score, counting stops as soon as the sub score is 0: at 5
affordable paths, and at 10 paths in total. Tied shortest paths are still reported,
but are not part of the score.

## Hotspots

For each vertex the report combines how cheap it is to reach, its betweenness
centrality, the share of `s` to `t` paths through it, and whether it is in the
minimum cut or on every path. The last check is exact: the vertex is removed and
reachability is tested again. Fixed rules then set a lowest severity: on every path
gives at least Critical, in the chosen minimum cut at least High, on a shortest path
at least Medium.

First entries of `aga graphs/campus.json --no-plot`:

```
  High      v7     (score  70.0) [MIN-CUT, ON-CHEAPEST-ROUTE]  backup gateway
             - in the minimum defense set -- patching it severs every attack path
             - on the cheapest attack path (first to compromise)
             - reached at a cost of 8 (exploit cost) from the attacker entry point
  High      v6     (score  70.0) [MIN-CUT, ON-CHEAPEST-ROUTE]  application server
             - in the minimum defense set -- patching it severs every attack path
             - on the cheapest attack path (first to compromise)
             - carries 60% of all attack paths
             - reached at a cost of 10 (exploit cost) from the attacker entry point
  Medium    v4     (score  51.2) [ON-CHEAPEST-ROUTE]  internal pivot host
             - on the cheapest attack path (first to compromise)
             - critical chokepoint (betweenness 0.17)
             - carries 80% of all attack paths
             - reached at a cost of 5 (exploit cost) from the attacker entry point
```

## Graphs from partial knowledge

[construction.py](attack_graph/construction.py) builds graphs from templates, from a
foothold and its neighbours, or from a discovery JSON file, and tags every node and
edge as *observed* or *inferred*. Two probes feed it: a passive WiFi scan (`nmcli` or
`iwlist`) and nmap XML output. Live scans run only with `--i-am-authorized`. The WiFi
probe never injects packets, captures handshakes or joins networks.

* WiFi weight: `1 + 9 * security * (1 - 0.5 * signal / 100)`, with security 0.10
  (open), 0.30 (WEP), 0.55 (WPA1), 0.80 (WPA2), 1.00 (WPA3). An open network at full
  signal gets 1.45, a WEP network at signal 54 gets 2.97, and a WPA3 network at
  signal 0 gets 10. If several access points share a name, the cheapest one is used.
* nmap host weight: `1 + 9 * (1 - a)`, where `a` is the highest service score on the
  host plus a small bonus for extra open ports. One open port gives: telnet 1.45, ftp
  2.35, mysql 2.98, SMB 3.52, RDP 3.88, ssh 7.30. Hosts that share a hostname stay
  separate.

These numbers are checked by [test_results.py](tests/test_results.py). The
coefficients behind them are hand assigned, not measured. All files in `discovery/`
are synthetic; `nmap_sample.xml` uses the reserved address range 192.0.2.0/24.

## Install

`bash scripts/reproduce.sh` creates `.venv` with the pinned versions in
`requirements-dev.txt`, which need Python 3.12 or newer. The package itself supports
Python 3.10 or newer. This installs it without the pins:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

The package only needs `networkx>=3.0`; plots also need `matplotlib`. Version 0.1.0
on PyPI still has the old score.

## Commands

Run these from the repository root, after `source .venv/bin/activate`. Without
`--no-plot`, a PNG is also saved in `plots/`. The outputs are checked by
[test_cli.py](tests/test_cli.py).

| Command | Expected output |
|---|---|
| `aga graphs/campus.json --no-plot` | cost 11, score 56.13 (C) |
| `aga --dir graphs/ --no-plot` | the results table in the README |
| `aga --list` | the 6 preset graphs |
| `aga --explain-cvss "AV:N/AC:L/PR:N/UI:R"` | edge weight 3.51 |
| `aga --list-templates` | 3 templates |
| `aga --construct 3-tier-webapp --no-plot` | cost 9, score 60.15 (C) |
| `aga --discover discovery/foothold_web.json --no-plot` | cost 6, score 59.45 (C) |
| `aga --discover discovery/external_only.json --no-plot` | cost 8, score 72.78 (B) |
| `aga --wifi-from-file discovery/wifi_sample_scan.txt --no-plot` | cheapest first step `CafeGuest`, score 24.96 (F) |
| `aga --nmap discovery/nmap_sample.xml --no-plot` | cheapest first step `legacy-nas.example`, score 40.39 (D) |
| `aga graphs/campus.json --no-plot --export out.graphml` | writes `out.graphml` (also `.dot` or `.json`) |
| `python course_project/reproduction.py` | the course project's analysis, writes `course_project/figure.png` |

As a library:

```python
from attack_graph import analyze, load_graph

report = analyze(load_graph("graphs/campus.json"))
print(report.score, report.grade)          # 56.13 C
print(report.metrics.shortest_path_cost)   # 11.0
```

The analysis is deterministic. The only random step is the layout for drawing
cyclic graphs, which uses a fixed seed (42).

## Further limitations

The most important ones are in the [README](README.md#limitations).

* Attack cost and affordable paths both compare costs with the constant 12. Every
  path in `campus_cvss.json` costs more than that, so both parts are at 100 and small
  changes to its vectors do not move the score.
* "Mitigation effort" rewards a *small* minimum cut (cheap to fix fully). One could
  argue the opposite reading.
* When several minimum cuts exist, the one reported is whichever NetworkX returns.
  The hotspot rules use that one cut, so equally valid cut vertices can be ranked
  differently (in the campus graph, `v6` and `v7` are High while `v4` and `v5` are
  Medium).
* The report lists at most 5000 paths. If there are more, the share of paths that each
  vertex carries is an estimate from the first ones found, which are not a random
  sample, and the hotspot ranking uses it. The report says so, and also when a graph is
  too large for the exhaustive cut search.
* Allodi and Massacci studied CVSS v2 and attacks on user machines. Their result may
  not carry over exactly to CVSS v3.1 or to servers.
* The nmap graph is a star (scanner to each host): one external scan does not reveal
  which host can reach which.
* The live scanning code (`nmcli`, `iwlist`, `nmap`) is not tested automatically.

## Next steps

* Probabilistic attack graphs: weights as `-log(P(success))`, so the shortest path is
  the most likely attack.
* CVSS v4.0 support.
* Weights that depend on earlier steps (for example, lateral moves become cheaper
  once domain admin is held).
* Choosing among tied minimum cuts by a second criterion, such as the cheapest cut to
  patch.
* Evaluating the score against real incident data, or replacing it with a calibrated
  model.

## Repository layout

```
attack_graph/          the package
  shortest_paths.py      Bellman-Ford, tied shortest paths, affordable paths
  connectivity.py        Menger: disjoint paths, vertex cuts, vertex splitting
  weights.py             CVSS v3.1 to edge weight
  security.py            metrics, score, grade, findings
  vulnerabilities.py     per node hotspot ranking
  construction.py        graphs from partial knowledge (observed or inferred)
  probes/                WiFi and nmap input
  domains.py             words used in the report
  graph_io.py, export.py JSON load and save; GraphML, DOT and JSON export
  visualization.py       Matplotlib plots
  cli.py                 the aga command
  data/                  preset graphs shipped with the package (same as graphs/)
graphs/                preset graphs used by the commands above
discovery/             synthetic discovery, WiFi and nmap samples
course_project/        reproduction.py and figure.png for the original campus example
scripts/               reproduce.sh (one command reproduction), score_changes.py
tests/                 pytest suite
analyze.py             same as running aga, for use inside the repository
```
