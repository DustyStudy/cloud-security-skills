#!/usr/bin/env bash
# The checks that define "done" for this repo. CI's `Validate skills` job and the Claude
# Stop hook both run this. Needs python3 with ruff and pytest on PATH:
#   pip install --require-hashes -r requirements-dev.txt
# Prints output only for failing checks, so the hook's 60-line tail shows the failure.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

failures=()

run() {
  local name=$1 out; shift
  if ! out=$("$@" 2>&1); then
    failures+=("$name")
    printf '== %s\n%s\n\n' "$name" "$out"
  fi
}

run "ruff" ruff check .
run "pytest" python3 -m pytest tests -q

if ((${#failures[@]})); then
  echo "FAILED (${#failures[@]}):"
  printf '  - %s\n' "${failures[@]}"
  exit 1
fi
echo "All checks passed."
