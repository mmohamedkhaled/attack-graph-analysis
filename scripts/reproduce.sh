#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Mohamed Khaled <mohamedabdelfatah572@aucegypt.edu>
# SPDX-License-Identifier: MIT
#
# Reproduce every result in README.md from a fresh clone, in one command:
#
#     bash scripts/reproduce.sh
#
# It creates a local virtual environment (.venv), installs the pinned
# versions from requirements-dev.txt, runs the test suite, analyses every
# preset graph, and reruns the course project's analysis (which writes
# course_project/figure.png). Nothing is random, except the spring layout used to draw
# cyclic graphs, which is seeded (seed=42).
#
# Set PYTHON to choose the interpreter (default: python3; tested with 3.12).
set -euo pipefail

cd "$(dirname "$0")/.."
PYTHON="${PYTHON:-python3}"

echo "==> Creating virtual environment in .venv"
"$PYTHON" -m venv .venv
.venv/bin/python -m pip install --quiet --upgrade pip
.venv/bin/python -m pip install --quiet -r requirements-dev.txt
.venv/bin/python -m pip install --quiet --no-deps -e .

echo "==> Running the test suite"
.venv/bin/python -m pytest

echo "==> Analysing every preset graph (README 'Results' table)"
.venv/bin/aga --dir graphs/ --no-plot

echo "==> Reproducing the course project's analysis (writes course_project/figure.png)"
.venv/bin/python course_project/reproduction.py

echo "==> Done."
