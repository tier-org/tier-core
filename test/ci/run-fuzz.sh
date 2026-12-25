#!/usr/bin/env bash
# Mirrors CI job "fuzz": libFuzzer build with Clang + ASan/UBSan, then every
# target for 30 seconds. Corpus, timeout/crash artifacts, per-target logs and
# results are written to /artifacts, mounted by `make run-fuzz`.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
build=${BUILD_DIR:-/tmp/tier-ci-fuzz}
# Version 0.0.0 unless TIER_VERSION_OVERRIDE is set.
version_arg=()
[ -z "${TIER_VERSION_OVERRIDE:-}" ] || version_arg=(-DTIER_VERSION_OVERRIDE="$TIER_VERSION_OVERRIDE")
artifacts=${ARTIFACTS:-/artifacts}
# PHASE=build: configure and build only; PHASE=test: only what runs on the
# build (make run-tests PARALLEL=1 splits them); unset: both.
phase=${PHASE:-all}
case "$phase" in build|test|all) ;; *) echo "PHASE must be build, test or unset" >&2; exit 2 ;; esac

# ASan reserves [0x600000000000, 0x640000002000) with MAP_FIXED. A randomly
# placed PIE executable can land inside that range; the reservation then maps
# PROT_NONE over ASan's own signal handlers and the process spins in an endless
# SIGSEGV loop before libFuzzer prints anything. Non-PIE pins the load address
# at 0x400000, so the collision cannot happen (verified: 0/30 hangs vs 3/20).
configure() {
  cmake -S "$root" -B "$build" -G Ninja \
    -DCMAKE_BUILD_TYPE=Debug \
    -DTIER_FUZZ=ON \
    -DTIER_SANITIZE=ON \
    -DTIER_WERROR=OFF \
    -DCMAKE_EXE_LINKER_FLAGS=-no-pie \
    -DCMAKE_C_COMPILER=clang \
    -DCMAKE_CXX_COMPILER=clang++ \
    "${version_arg[@]}"
}
# fuzz_all: every target in fuzz/CMakeLists.txt (the one list).
build_all() { cmake --build "$build" -j${JOBS:-} --target fuzz_all; }

mkdir -p "$artifacts/logs"
if [ "$phase" = test ]; then
  :  # built by an earlier PHASE=build run
elif [ "${QUIET:-0}" = 1 ]; then
  if ! { configure && build_all; } > "$artifacts/logs/fuzz-build.log" 2>&1; then
    echo "fuzz build failed, see /artifacts/logs/fuzz-build.log" >&2
    tail -30 "$artifacts/logs/fuzz-build.log" >&2
    exit 1
  fi
else
  configure
  build_all
fi

[ "$phase" = build ] && exit 0
bash "$root/test/ci/fuzz-targets.sh" \
  "$build/fuzz" "$artifacts/corpus" "$artifacts/fuzz-results.txt" \
  "$artifacts/logs" "$artifacts/"
