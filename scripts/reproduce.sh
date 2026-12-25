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
# The pinned versions need Python 3.12 or newer, although the package itself
# supports 3.10 or newer. Set PYTHON to choose the interpreter (default: python3).
set -euo pipefail

cd "$(dirname "$0")/.."
PYTHON="${PYTHON:-python3}"

if ! command -v "$PYTHON" >/dev/null; then
    echo "[ERROR] '$PYTHON' was not found. Set PYTHON to a Python 3.12+ interpreter." >&2
    exit 1
fi
if ! "$PYTHON" -c 'import sys; sys.exit(sys.version_info < (3, 12))'; then
    echo "[ERROR] The pinned versions need Python 3.12 or newer, but '$PYTHON' is" \
         "$("$PYTHON" -c 'import platform; print(platform.python_version())')." >&2
    echo "        Set PYTHON to a newer interpreter, for example:" >&2
    echo "        PYTHON=python3.12 bash scripts/reproduce.sh" >&2
    echo "        To install the package on Python 3.10 or 3.11, see DETAILS.md." >&2
    exit 1
fi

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
