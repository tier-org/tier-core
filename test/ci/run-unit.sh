#!/usr/bin/env bash
# Mirrors CI job "test": Debug with project defaults (ASan/UBSan, Werror on).
# QUIET=1 puts the build and ctest output in /artifacts/logs and prints one line.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
build=${BUILD_DIR:-/tmp/tier-ci-unit}
# Version 0.0.0 unless TIER_VERSION_OVERRIDE is set.
version_arg=()
[ -z "${TIER_VERSION_OVERRIDE:-}" ] || version_arg=(-DTIER_VERSION_OVERRIDE="$TIER_VERSION_OVERRIDE")
artifacts=${ARTIFACTS:-/artifacts}
# PHASE=build: configure and build only; PHASE=test: only what runs on the
# build (make run-tests PARALLEL=1 splits them); unset: both.
phase=${PHASE:-all}
case "$phase" in build|test|all) ;; *) echo "PHASE must be build, test or unset" >&2; exit 2 ;; esac

configure() { cmake -S "$root" -B "$build" -G Ninja -DCMAKE_BUILD_TYPE=Debug "${version_arg[@]}"; }
build_all() { cmake --build "$build" -j${JOBS:-}; }
# Tests in parallel, as many as JOBS (unset: all cores).
test_all() { ctest --test-dir "$build" -j "${JOBS:-$(nproc)}" --output-on-failure --output-junit "$artifacts/unit.xml"; }

steps() {
  if [ "$phase" != test ]; then configure && build_all || return 1; fi
  if [ "$phase" != build ]; then test_all || return 1; fi
}

mkdir -p "$artifacts/logs"
log="$artifacts/logs/unit.log"
[ "$phase" = test ] || : > "$log"
if [ "${QUIET:-0}" = 1 ]; then
  if ! steps >> "$log" 2>&1; then
    echo "unit failed, see /artifacts/logs/unit.log" >&2
    tail -30 "$log" >&2
    exit 1
  fi
else
  steps
fi

[ "$phase" = build ] || python3 "$root/test/ci/junit-summary.py" "$artifacts/unit.xml"
