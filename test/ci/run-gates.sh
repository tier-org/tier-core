#!/usr/bin/env bash
# Run all four CI gates locally in sequence. Each gate's full output streams to
# the terminal and is also kept in test/ci/artifacts/logs/<gate>-console.log; a
# table at the end sums up. Every gate runs even if an earlier one failed.
set -uo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
artifacts="$root/test/ci/artifacts"
logs="$artifacts/logs"
summary="$artifacts/summary.md"

# Ctrl+C (or a TERM) stops the whole run, not just the current gate. The gate's
# make and container get the signal too (the containers run with --init).
trap 'echo; echo "run-tests: interrupted" >&2; exit 130' INT TERM

mkdir -p "$logs"
rm -f "$summary" "$artifacts/unit.xml" "$artifacts/fuzz-results.txt"

rows=()
failed=0
started=$SECONDS

# Run one gate: output to the terminal and the per-gate log. Sets `outcome`.
outcome=
gate() {
  local name=$1 target=$2
  make -C "$root" "$target" 2>&1 | tee "$logs/$name-console.log"
  if [ "${PIPESTATUS[0]}" -eq 0 ]; then
    outcome=success
  else
    outcome=failure
  fi
}

record() {
  printf '%-5s %-7s %s\n' "$1" "$2" "$3"
  rows+=("$1 $2 $3")
}

echo '== unit =='
gate unit run-unit
[ "$outcome" = success ] || failed=1
if [ "$outcome" = success ]; then
  detail="$(python3 "$root/test/ci/junit-summary.py" "$artifacts/unit.xml" 2>/dev/null || echo 'see artifacts/logs/unit-console.log')"
else
  detail='see artifacts/logs/unit-console.log'
fi
record unit "$outcome" "$detail"

echo '== e2e =='
gate e2e run-e2e
[ "$outcome" = success ] || failed=1
record e2e "$outcome" 'mesh gates'

echo '== fuzz =='
gate fuzz run-fuzz
[ "$outcome" = success ] || failed=1
ok="$(awk '$2 == "success" { n++ } END { print n+0 }' "$artifacts/fuzz-results.txt" 2>/dev/null || echo 0)"
total="$(wc -l < "$artifacts/fuzz-results.txt" 2>/dev/null || echo 0)"
record fuzz "$outcome" "$ok/$total targets"

echo '== tidy =='
gate tidy run-tidy
[ "$outcome" = success ] || failed=1
if [ "$outcome" = success ]; then
  detail='0 findings'
else
  detail='see artifacts/logs/tidy-console.log'
fi
record tidy "$outcome" "$detail"

{
  echo '## Local CI gates'
  printf '%s\n' "${rows[@]}" | bash "$root/test/ci/summary-gates.sh"
} > "$summary"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  cat "$summary" >> "$GITHUB_STEP_SUMMARY"
fi

printf '\n'
cat "$summary"
printf '\nTotal: %ss\n' "$((SECONDS - started))"
printf 'Full logs: test/ci/artifacts/logs/\n'
exit "$failed"
