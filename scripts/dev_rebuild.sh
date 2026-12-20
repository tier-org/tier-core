#!/usr/bin/env bash
#
# Configure (if needed) and build the development tree with bounded memory.
#
# The build runs in its own cgroup via systemd-run when available, so running
# out of memory kills the build, not the rest of the machine. Ninja is used if
# installed, otherwise the default CMake generator.
#
# Usage:
#   scripts/dev_rebuild.sh                 # incremental build
#   scripts/dev_rebuild.sh --clean         # remove the build dir first
#   scripts/dev_rebuild.sh --target tier   # build only some targets
#   scripts/dev_rebuild.sh -- -DTIER_SANITIZE=OFF   # extra configure args
#
# Environment:
#   BUILD_DIR    build directory (default: build)
#   BUILD_TYPE   CMake build type (default: Debug)
#   JOBS         parallel compile jobs (default: 4)
#   MEM_MAX      memory cap for the build cgroup (default: 4G; "0" = no cap)
#
# A build directory configured from another checkout path (copied or moved
# repository) cannot be reused; the script detects that and asks for --clean.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

build_dir="${BUILD_DIR:-build}"
build_type="${BUILD_TYPE:-Debug}"
jobs="${JOBS:-4}"
mem_max="${MEM_MAX:-4G}"

clean=0
targets=()
extra_cmake=()
while [ $# -gt 0 ]; do
  case "$1" in
    --clean) clean=1; shift ;;
    --target)
      [ $# -ge 2 ] || { echo "dev_rebuild: --target needs a name" >&2; exit 2; }
      targets+=(--target "$2"); shift 2 ;;
    --) shift; extra_cmake=("$@"); break ;;
    -h|--help) sed -n '2,23p' "$0"; exit 0 ;;
    *) echo "dev_rebuild: unknown argument '$1' (see --help)" >&2; exit 2 ;;
  esac
done

# Run a command inside a memory-capped cgroup when possible.
capped() {
  if [ "$mem_max" != "0" ] && command -v systemd-run >/dev/null 2>&1 &&
     systemd-run --user --scope -q true >/dev/null 2>&1; then
    systemd-run --user --scope -q -p MemoryMax="$mem_max" -p MemorySwapMax=0 "$@"
  else
    [ "$mem_max" = "0" ] || echo "dev_rebuild: systemd-run unavailable, building without a memory cap" >&2
    "$@"
  fi
}

if [ "$clean" = 1 ]; then
  echo "== removing $build_dir =="
  rm -rf "$build_dir"
fi

cache="$build_dir/CMakeCache.txt"
if [ -f "$cache" ]; then
  cached_src="$(sed -n 's/^CMAKE_HOME_DIRECTORY:INTERNAL=//p' "$cache")"
  if [ -n "$cached_src" ] && [ "$cached_src" != "$root" ]; then
    echo "dev_rebuild: $build_dir was configured from $cached_src," >&2
    echo "             not $root. Rerun with --clean." >&2
    exit 1
  fi
fi

if [ ! -f "$cache" ] || [ ${#extra_cmake[@]} -gt 0 ]; then
  generator=()
  if [ ! -f "$cache" ] && command -v ninja >/dev/null 2>&1; then
    generator=(-G Ninja)
  fi
  echo "== configuring $build_dir ($build_type) =="
  cmake -S . -B "$build_dir" "${generator[@]}" \
    -DCMAKE_BUILD_TYPE="$build_type" "${extra_cmake[@]}"
fi

echo "== building $build_dir (-j$jobs, memory cap ${mem_max/#0/none}) =="
capped cmake --build "$build_dir" -j"$jobs" "${targets[@]}"
