#!/usr/bin/env bash
# Mirrors CI job "tidy": fresh Clang build for a complete compile database, then
# clang-tidy 18 with every enabled check promoted to an error.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
build=/tmp/tier-ci-tidy

cmake -S "$root" -B "$build" -G Ninja \
  -DCMAKE_BUILD_TYPE=Debug \
  -DTIER_SANITIZE=OFF \
  -DTIER_WERROR=OFF \
  -DCMAKE_C_COMPILER=clang \
  -DCMAKE_CXX_COMPILER=clang++
cmake --build "$build" -j

# A stale database silently skips files and makes run-clang-tidy's exit code
# meaningless, so fail loudly if a known project source is missing.
grep -qF 'apps/agent/src/config.cpp' "$build/compile_commands.json" || {
  echo "stale compile database in $build" >&2
  exit 1
}

run-clang-tidy -p "$build" -quiet -warnings-as-errors='*' '(libs|apps)/.*\.cpp'
