#!/usr/bin/env bash
# Build the binaries the e2e gates stage into their images, with the flags of
# CI job "e2e" (Release, no sanitizers, static libstdc++), inside the Ubuntu
# 22.04 CI image so they run on the 22.04 runtime images (glibc 2.35).
# `make run-e2e` mounts the source at /src and a persistent build directory at
# BUILD_DIR, so repeated runs rebuild only what changed.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
build=${BUILD_DIR:-/tmp/tier-ci-e2e}
version_arg=()
[ -z "${TIER_VERSION_OVERRIDE:-}" ] || version_arg=(-DTIER_VERSION_OVERRIDE="$TIER_VERSION_OVERRIDE")

cmake -S "$root" -B "$build" -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DTIER_SANITIZE=OFF \
  -DTIER_WERROR=OFF \
  -DCMAKE_EXE_LINKER_FLAGS="-static-libgcc -static-libstdc++" \
  "${version_arg[@]}"
cmake --build "$build" -j${JOBS:-} --target tierd tierctl tier-agent tier
