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

configure() { cmake -S "$root" -B "$build" -G Ninja -DCMAKE_BUILD_TYPE=Debug "${version_arg[@]}"; }
build_all() { cmake --build "$build" -j${JOBS:-}; }
# Tests in parallel, as many as JOBS (unset: all cores).
test_all() { ctest --test-dir "$build" -j "${JOBS:-$(nproc)}" --output-on-failure --output-junit "$artifacts/unit.xml"; }

mkdir -p "$artifacts/logs"
if [ "${QUIET:-0}" = 1 ]; then
  if ! { configure && build_all && test_all; } > "$artifacts/logs/unit.log" 2>&1; then
    echo "unit failed, see /artifacts/logs/unit.log" >&2
    tail -30 "$artifacts/logs/unit.log" >&2
    exit 1
  fi
else
  configure
  build_all
  test_all
fi

python3 "$root/test/ci/junit-summary.py" "$artifacts/unit.xml"
