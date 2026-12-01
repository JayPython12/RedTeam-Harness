#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== behavioural suites =="
python3 verify_all.py

echo "== precision/recall eval =="
python3 eval/eval_run.py --json "${1:-/tmp/harness-eval.json}"

echo "== done =="
