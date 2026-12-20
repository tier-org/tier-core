#!/usr/bin/env bash
#
# Run the local test suites one after another, keep going past a failure, and
# print one summary table at the end.
#
#   unit  scripts/dev_test_unit.sh  host build + ctest (fast; host compiler)
#   e2e   scripts/dev_test_e2e.sh   Docker e2e gates (the CI set)
#   fuzz  scripts/dev_test_fuzz.sh  libFuzzer targets in the CI image
#   tidy  scripts/dev_test_tidy.sh  clang-tidy in the CI image
#
# Usage:
#   scripts/dev_test.sh              # all four
#   scripts/dev_test.sh unit tidy    # selected suites
#
# The unit suite runs on the host; for the exact CI unit job (Ubuntu 22.04,
# GCC 11) use `make run-unit`. JOBS and MEM_MAX are passed to every suite.
set -uo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

suites=()
for a in "$@"; do
  case "$a" in
    -h|--help) sed -n '2,17p' "$0"; exit 0 ;;
    unit|e2e|fuzz|tidy) suites+=("$a") ;;
    *) echo "dev_test: unknown suite '$a' (unit|e2e|fuzz|tidy)" >&2; exit 2 ;;
  esac
done
[ "${#suites[@]}" -gt 0 ] || suites=(unit e2e fuzz tidy)

rows=()
failed=0
started=$SECONDS
for s in "${suites[@]}"; do
  echo "######## $s ########"
  t0=$SECONDS
  if "$root/scripts/dev_test_$s.sh"; then
    rows+=("$(printf '%-5s %-4s %6ss' "$s" ok "$((SECONDS - t0))")")
  else
    rows+=("$(printf '%-5s %-4s %6ss' "$s" FAIL "$((SECONDS - t0))")")
    failed=1
  fi
done

echo
echo "== summary =="
printf '%s\n' "${rows[@]}"
printf 'total %ss; logs: test/ci/artifacts/logs/\n' "$((SECONDS - started))"
exit "$failed"
