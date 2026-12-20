#!/usr/bin/env bash
#
# Run the clang-tidy gate as CI does (make run-tidy: clang-tidy 18 with
# warnings as errors in the Ubuntu 24.04 CI image), with a memory cap on the
# container. Findings: test/ci/artifacts/logs/.
#
# Environment:
#   JOBS     build and clang-tidy parallelism in the container (default: 4)
#   MEM_MAX  container memory cap (default: 4G; 0 = none)
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
case "${1:-}" in -h|--help) sed -n '2,9p' "$0"; exit 0 ;; esac
export JOBS="${JOBS:-4}"
mem_max="${MEM_MAX:-4G}"
flags=""
[ "$mem_max" = "0" ] || flags="--memory=$mem_max --memory-swap=$mem_max"
mkdir -p test/ci/artifacts/logs
make run-tidy DOCKER_RUN_FLAGS="$flags" 2>&1 | tee test/ci/artifacts/logs/tidy-console.log
