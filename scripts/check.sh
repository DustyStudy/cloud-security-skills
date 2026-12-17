#!/usr/bin/env bash
# The checks that define "done" for this repo. CI's `Validate skills` job and the Claude
# Stop hook both run this. Needs python3 with ruff and pytest on PATH:
#   pip install --require-hashes -r requirements-dev.txt
set -uo pipefail
cd "$(dirname "$0")/.."

failures=()

run() {
  local name=$1; shift
  echo "== $name"
  if ! "$@"; then failures+=("$name"); fi
}

run "ruff" ruff check --quiet .
run "pytest" python3 -m pytest tests -q

if ((${#failures[@]})); then
  echo
  echo "FAILED (${#failures[@]}):"
  printf '  - %s\n' "${failures[@]}"
  exit 1
fi
echo
echo "All checks passed."
