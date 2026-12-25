# Attack Graph Analysis

[![CI](https://github.com/mmohamedkhaled/attack-graph-analysis/actions/workflows/ci.yml/badge.svg)](https://github.com/mmohamedkhaled/attack-graph-analysis/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A Python tool that models a network as a weighted directed graph, then finds the
cheapest attack path and the smallest set of hosts that blocks every path.

![Campus network attack graph](course_project/figure.png)

*The course project's campus network. Dark edges: cheapest paths. Red: a smallest
blocking set.*

## Results

```
Graph                      Kind           Reach   d(s,t)  #sh  #atk  |C*|   Score Grade
---------------------------------------------------------------------------------------
Campus Network             security       yes         11    2     5     2   56.13     C
Campus Network (CVSS-weigh security       yes    20.0742    1     5     2    77.8     B
Deep Defense               security       yes         20    1     1     1    92.5     A
Highly Redundant           security       yes          3    5     5     3   19.05     F
Isolated Target            security       NO           -    0     0     0   100.0     A
Single Chokepoint          security       yes          9    1     1     1   83.75     B
Organisational Influence G social         yes         10    1     4     2   67.52     C
Global Supply Chain        supply-chain   yes         13    2     5     2    77.8     B
City Road Network          transport      yes         17    1     4     2    79.6     B

Legend: #sh = #shortest paths | #atk = #attack paths | |C*| = min vertex cut
```

`d(s,t)` is the cheapest attack cost. Printed by `aga --dir graphs/ --no-plot`,
checked by [tests/test_results.py](tests/test_results.py).

## How it works

* **Cheapest path:** Bellman-Ford, written by hand.
* **Smallest blocking set:** Menger's Theorem and max flow, checked on small
  graphs by an exhaustive search that uses no flow.
* **Score:** a weighted sum of attack cost, affordable paths, blocking set size
  and total paths.
* **Edge weights:** chosen by hand or from CVSS v3.1 vectors.

Formulas, commands and code layout: [DETAILS.md](DETAILS.md).

## Where the first score failed and how it was fixed

Making an attack easier must never raise the score. Version 0.1.0 broke this
rule:

| Campus graph | Score in 0.1.0 | Score now |
|---|---|---|
| Unchanged | 68.63 (C) | 56.13 (C) |
| Easier: new edge `s -> t` with cost 10 | 85.17 (A) | 35.17 (F) |
| Easier: `s -> v1` lowered from 2 to 1.98 | 74.83 (B) | 56.07 (C) |

No set of hosts blocks a direct edge, but the old score read this as a set of size
0 and gave full marks. It also counted exact ties, so a tiny change could hide a
path. Now a direct edge gets zero for that part, and every path that costs at
most 12 counts.
[Tests](tests/test_score_properties.py) check the rule on 1500 random graphs, and
[a script](DETAILS.md#score-and-grade) prints this table. The new score is
consistent, but still not validated against real incidents.

## Related work

* [Jha, Sheyner and Wing (2002)](https://pages.cs.wisc.edu/~jha/jha-papers/security/CSFW_2002_1.html)
  look for the smallest set of attacks to prevent. One fix can block many attack
  steps, and they prove this equivalent to minimum hitting set (NP-complete).
  Here each fix removes one host. This is a minimum vertex cut, which max flow
  solves in polynomial time.
* [Wang et al. (2008)](https://doi.org/10.1007/978-3-540-70567-3_22) give each
  exploit a probability and compute the likelihood of reaching a goal. Here costs
  are added instead.
* [Allodi and Massacci (2017)](https://arxiv.org/abs/1801.04703) study which
  vulnerabilities are attacked in practice.

## Limitations

* The score formula and its constants are hand made.
* CVSS scores are a weak guide to which vulnerabilities are really attacked
  (Allodi and Massacci, 2017).
* Weights are my judgement, and one step never changes the cost of the next.
* Only scores on the same weight scale can be compared.
* All graphs are small and hand made, not real networks.
* Listing all paths can take exponential time on dense cyclic graphs.

## Run it

```bash
git clone https://github.com/mmohamedkhaled/attack-graph-analysis.git
cd attack-graph-analysis
bash scripts/reproduce.sh   # runs the tests, prints the table, redraws the figure
```

The pinned versions need Python 3.12 or newer. The package itself supports
[3.10 or newer](DETAILS.md#install). Tested on Linux.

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
