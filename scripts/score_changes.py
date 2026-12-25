#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mohamed Khaled <mohamedabdelfatah572@aucegypt.edu>
# SPDX-License-Identifier: MIT

"""Print the campus score before and after two changes that make the attack easier.

Works with version 0.1.0 and with the current code, so the two can be compared.
DETAILS.md ("Score and grade") shows how.
"""

from dataclasses import replace
from pathlib import Path

import attack_graph
from attack_graph import Edge, analyze, load_graph

CAMPUS = Path(__file__).resolve().parents[1] / "graphs" / "campus.json"


def main() -> None:
    spec = load_graph(CAMPUS)
    direct = [*spec.edges, Edge("s", "t", 10.0)]
    lowered = [replace(e, weight=1.98) if (e.source, e.target) == ("s", "v1") else e
               for e in spec.edges]
    print(f"attack_graph {attack_graph.__version__}")
    for label, edges in [("unchanged", spec.edges),
                         ("new edge s -> t, cost 10", direct),
                         ("s -> v1 lowered to 1.98", lowered)]:
        report = analyze(replace(spec, edges=edges))
        print(f"  {label:<26}{report.score:6.2f} ({report.grade})")


if __name__ == "__main__":
    main()
