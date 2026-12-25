#!/usr/bin/env bash
# Run every libFuzzer target. Full output goes to <logs>/<target>.log, the
# terminal gets one compact line per target, and <results> gets one
# "target outcome duration" line per target for the run summary.
#
# Usage: fuzz-targets.sh <fuzz-dir> <corpus-root> <results> <logs> [artifact-prefix]
# QUIET=1 keeps libFuzzer's own output out of the terminal (it still goes to
# <logs>/<target>.log).
set -euo pipefail

fuzz_dir=${1:?usage: fuzz-targets.sh <fuzz-dir> <corpus-root> <results> <logs> [artifact-prefix]}
corpus_root=${2:?}
results=${3:?}
logs=${4:?}
artifact_prefix=${5:-}

# The targets come from the build (fuzz/CMakeLists.txt writes the list), so
# there is no second list here to forget a target in.
list_file="$fuzz_dir/fuzz_targets.txt"
if [ ! -s "$list_file" ]; then
  echo "fuzz: $list_file missing or empty (build the fuzz_all target)" >&2
  exit 1
fi
targets="$(tr '\n' ' ' < "$list_file")"
# Every fuzz source must be a target: a fuzz_*.cpp left out of CMake fails.
src_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/fuzz"
for src in "$src_root"/fuzz_*.cpp; do
  name="$(basename "$src" .cpp)"
  if ! grep -qx "$name" "$list_file"; then
    echo "fuzz: $src is not a target in fuzz/CMakeLists.txt" >&2
    exit 1
  fi
done
mkdir -p "$corpus_root" "$logs" "$(dirname "$results")"
: > "$results"

failed=0
n_total="$(wc -w <<<"$targets")"
n=0
for t in $targets; do
  n=$((n + 1))
  printf 'fuzz [%d/%d] %s: running (30s)\n' "$n" "$n_total" "$t"
  corpus="$corpus_root/$t"
  mkdir -p "$corpus"
  args=(-timeout=5 -max_total_time=30 -print_final_stats=1)
  [ -z "$artifact_prefix" ] || args+=("-artifact_prefix=$artifact_prefix")
  args+=("$corpus")

  start=$SECONDS
  if [ "${QUIET:-0}" = 1 ]; then
    if "$fuzz_dir/$t" "${args[@]}" > "$logs/$t.log" 2>&1; then
      outcome=success
    else
      outcome=failure
    fi
  elif "$fuzz_dir/$t" "${args[@]}" 2>&1 | tee "$logs/$t.log"; then
    outcome=success
  else
    outcome=failure
  fi
  duration=$((SECONDS - start))

  printf '%s %s %ss\n' "$t" "$outcome" "$duration" >> "$results"
  printf 'fuzz [%d/%d] %-16s %s (%ss)\n' "$n" "$n_total" "$t" "$outcome" "$duration"
  [ "$outcome" = success ] || failed=1
done

exit "$failed"
