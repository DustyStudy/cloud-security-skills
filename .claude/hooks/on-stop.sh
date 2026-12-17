#!/usr/bin/env bash
# Stop hook: before Claude ends a turn in a cloud session, run scripts/check.sh.
# On failure, exit 2 so Claude sees the output on stderr and keeps working.
# Gives up after 3 failed tries in a row so a broken check can't loop forever.
set -uo pipefail

# Hooks run outside the sandbox, so only run in cloud sessions.
[[ "${CLAUDE_CODE_REMOTE:-}" == "true" ]] || exit 0

cd "${CLAUDE_PROJECT_DIR:-$(dirname "$0")/../..}" || exit 0
tries_file=/tmp/check.tries

if out=$(bash scripts/check.sh 2>&1); then
  rm -f "$tries_file"
  exit 0
fi

prev=$(cat "$tries_file" 2>/dev/null)
[[ "$prev" =~ ^[0-9]+$ ]] || prev=0  # missing or garbled file counts as no tries
tries=$(( 10#$prev + 1 ))  # 10#: "08" is not octal
if (( tries >= 3 )); then
  rm -f "$tries_file"
  echo '{"systemMessage": "scripts/check.sh still fails after 3 tries; stopping anyway. Fix the checks by hand."}'
  exit 0
fi
echo "$tries" > "$tries_file"

{
  echo "$out" | tail -n 60
  echo "Checks failed"
} >&2
exit 2
