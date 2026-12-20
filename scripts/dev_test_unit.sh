#!/usr/bin/env bash
#
# Rebuild (scripts/dev_rebuild.sh) and run the unit tests (ctest).
#
# The unit tests run nodes in-process on loopback only; nothing here starts
# Docker or touches the public network. ctest runs under the same memory cap
# as the build.
#
# Usage:
#   scripts/dev_test_unit.sh                       # all unit tests
#   scripts/dev_test_unit.sh -R 'gateway|tier'     # extra args go to ctest
#   scripts/dev_test_unit.sh --clean               # clean rebuild first
#
# Environment: everything dev_rebuild.sh reads (BUILD_DIR, BUILD_TYPE, JOBS,
# MEM_MAX), plus:
#   TEST_JOBS    parallel tests (default: 1; some tests use fixed timeouts)
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

build_dir="${BUILD_DIR:-build}"
mem_max="${MEM_MAX:-4G}"
test_jobs="${TEST_JOBS:-1}"

rebuild_args=()
ctest_args=()
for a in "$@"; do
  case "$a" in
    --clean) rebuild_args+=(--clean) ;;
    -h|--help) sed -n '2,17p' "$0"; exit 0 ;;
    *) ctest_args+=("$a") ;;
  esac
done

"$root/scripts/dev_rebuild.sh" "${rebuild_args[@]}"

echo "== unit tests ($build_dir, -j$test_jobs) =="
cmd=(ctest --test-dir "$build_dir" -j"$test_jobs" --output-on-failure "${ctest_args[@]}")
if [ "$mem_max" != "0" ] && command -v systemd-run >/dev/null 2>&1 &&
   systemd-run --user --scope -q true >/dev/null 2>&1; then
  systemd-run --user --scope -q -p MemoryMax="$mem_max" -p MemorySwapMax=0 "${cmd[@]}"
else
  "${cmd[@]}"
fi
