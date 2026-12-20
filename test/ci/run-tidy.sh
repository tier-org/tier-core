#!/usr/bin/env bash
# Mirrors CI job "tidy": fresh Clang build for a complete compile database, then
# clang-tidy 18 with every enabled check promoted to an error. QUIET=1 puts the
# build and checker output in /artifacts/logs and prints one line.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
build=${BUILD_DIR:-/tmp/tier-ci-tidy}
# Version 0.0.0 unless TIER_VERSION_OVERRIDE is set.
version_arg=()
[ -z "${TIER_VERSION_OVERRIDE:-}" ] || version_arg=(-DTIER_VERSION_OVERRIDE="$TIER_VERSION_OVERRIDE")
artifacts=${ARTIFACTS:-/artifacts}

configure() {
  cmake -S "$root" -B "$build" -G Ninja \
    -DCMAKE_BUILD_TYPE=Debug \
    -DTIER_SANITIZE=OFF \
    -DTIER_WERROR=OFF \
    -DCMAKE_C_COMPILER=clang \
    -DCMAKE_CXX_COMPILER=clang++ \
    "${version_arg[@]}"
}
build_all() { cmake --build "$build" -j${JOBS:-}; }
check() {
  # A stale database silently skips files and makes run-clang-tidy's exit code
  # meaningless, so fail loudly if a known project source is missing.
  grep -qF 'apps/agent/src/config.cpp' "$build/compile_commands.json" || {
    echo "stale compile database in $build" >&2
    return 1
  }
  run-clang-tidy ${JOBS:+-j "$JOBS"} -p "$build" -quiet -warnings-as-errors='*' '(libs|apps)/.*\.cpp'
}

mkdir -p "$artifacts/logs"
if [ "${QUIET:-0}" = 1 ]; then
  if ! { configure && build_all && check; } > "$artifacts/logs/tidy.log" 2>&1; then
    n="$(grep -c 'error:' "$artifacts/logs/tidy.log" || true)"
    echo "tidy failed ($n errors), see /artifacts/logs/tidy.log" >&2
    tail -30 "$artifacts/logs/tidy.log" >&2
    exit 1
  fi
  echo 'tidy passed (0 findings)'
else
  configure
  build_all
  check
fi
