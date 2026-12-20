#!/usr/bin/env bash
#
# Run the fuzz gate as CI does (make run-fuzz: the libFuzzer targets in the
# Ubuntu 22.04 CI image, 30 s each), with a memory cap on the container.
# Corpus, crash/timeout artifacts and per-target logs land in
# test/ci/artifacts/.
#
# Environment:
#   JOBS     build parallelism inside the container (default: 4)
#   MEM_MAX  container memory cap (default: 4G; 0 = none)
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
case "${1:-}" in -h|--help) sed -n '2,10p' "$0"; exit 0 ;; esac
export JOBS="${JOBS:-4}"
mem_max="${MEM_MAX:-4G}"
flags=""
[ "$mem_max" = "0" ] || flags="--memory=$mem_max --memory-swap=$mem_max"
mkdir -p test/ci/artifacts/logs
make run-fuzz DOCKER_RUN_FLAGS="$flags" 2>&1 | tee test/ci/artifacts/logs/fuzz-console.log
