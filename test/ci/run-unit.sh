#!/usr/bin/env bash
# Mirrors CI job "test": Debug with project defaults (ASan/UBSan, Werror on).
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
build=/tmp/tier-ci-unit

cmake -S "$root" -B "$build" -G Ninja -DCMAKE_BUILD_TYPE=Debug
cmake --build "$build" -j
ctest --test-dir "$build" --output-on-failure
