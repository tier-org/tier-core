#!/usr/bin/env bash
# Run all four CI gates locally in sequence. Full output stays in
# test/ci/artifacts/logs/; the terminal gets one line per gate and a final
# table. Every gate runs even if an earlier one failed.
set -uo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
artifacts="$root/test/ci/artifacts"
logs="$artifacts/logs"
summary="$artifacts/summary.md"
export QUIET=1

mkdir -p "$logs"
rm -f "$summary" "$artifacts/unit.xml" "$artifacts/fuzz-results.txt"

rows=()
failed=0
started=$SECONDS

# Prints only the outcome; the make output is captured in the per-gate log.
# Note: this runs in a command substitution, so it must not mutate `failed`.
gate() {
  local name=$1 target=$2
  if make -C "$root" "$target" > "$logs/$name-console.log" 2>&1; then
    echo success
  else
    echo failure
  fi
}

record() {
  printf '%-5s %-7s %s\n' "$1" "$2" "$3"
  rows+=("$1 $2 $3")
}

echo '== unit =='
outcome="$(gate unit run-unit)"
[ "$outcome" = success ] || failed=1
if [ "$outcome" = success ]; then
  detail="$(python3 "$root/test/ci/junit-summary.py" "$artifacts/unit.xml" 2>/dev/null || echo 'see artifacts/logs/unit.log')"
else
  detail='see artifacts/logs/unit-console.log'
fi
record unit "$outcome" "$detail"

echo '== e2e =='
outcome="$(gate e2e run-e2e)"
[ "$outcome" = success ] || failed=1
record e2e "$outcome" '5 mesh gates'

echo '== fuzz =='
outcome="$(gate fuzz run-fuzz)"
[ "$outcome" = success ] || failed=1
ok="$(awk '$2 == "success" { n++ } END { print n+0 }' "$artifacts/fuzz-results.txt" 2>/dev/null || echo 0)"
total="$(wc -l < "$artifacts/fuzz-results.txt" 2>/dev/null || echo 0)"
record fuzz "$outcome" "$ok/$total targets"

echo '== tidy =='
outcome="$(gate tidy run-tidy)"
[ "$outcome" = success ] || failed=1
if [ "$outcome" = success ]; then
  detail='0 findings'
else
  detail='see artifacts/logs/tidy.log'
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
