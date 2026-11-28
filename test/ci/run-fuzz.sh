#!/usr/bin/env bash
# Mirrors CI job "fuzz": libFuzzer build with Clang + ASan/UBSan, then every
# target for 30 seconds. Corpus and any timeout/crash artifacts are written to
# /artifacts, mounted from the host by `make run-fuzz`.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
build=/tmp/tier-ci-fuzz
artifacts=/artifacts
targets="fuzz_frame fuzz_membership fuzz_control fuzz_semver fuzz_sealed fuzz_presence fuzz_user fuzz_holepunch fuzz_app"

# ASan reserves [0x600000000000, 0x640000002000) with MAP_FIXED. A randomly
# placed PIE executable can land inside that range; the reservation then maps
# PROT_NONE over ASan's own signal handlers and the process spins in an endless
# SIGSEGV loop before libFuzzer prints anything. Non-PIE pins the load address
# at 0x400000, so the collision cannot happen (verified: 0/30 hangs vs 3/20).
cmake -S "$root" -B "$build" -G Ninja \
  -DCMAKE_BUILD_TYPE=Debug \
  -DTIER_FUZZ=ON \
  -DTIER_SANITIZE=ON \
  -DTIER_WERROR=OFF \
  -DCMAKE_EXE_LINKER_FLAGS=-no-pie \
  -DCMAKE_C_COMPILER=clang \
  -DCMAKE_CXX_COMPILER=clang++
cmake --build "$build" -j --target $targets

mkdir -p "$artifacts"
for t in $targets; do
  echo "== $t =="
  corpus="$artifacts/corpus/$t"
  mkdir -p "$corpus"
  "$build/fuzz/$t" -timeout=5 -max_total_time=30 -print_final_stats=1 \
    -artifact_prefix="$artifacts/" "$corpus"
done
