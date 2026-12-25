#!/usr/bin/env bash
# Run all four CI gates locally, in sequence (PARALLEL=1: partly at once, see
# below). Each gate's full output streams to the terminal and is also kept in
# test/ci/artifacts/logs/<gate>-console.log; a table at the end sums up. Every
# gate runs even if an earlier one failed.
set -uo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
artifacts="$root/test/ci/artifacts"
logs="$artifacts/logs"
summary="$artifacts/summary.md"

# Ctrl+C (or a TERM) stops the whole run, not just the current gate. The gate's
# make and container get the signal too (the containers run with --init).
trap 'echo; echo "run-tests: interrupted" >&2; exit 130' INT TERM

mkdir -p "$logs"
rm -f "$summary" "$artifacts/unit.xml" "$artifacts/fuzz-results.txt"

rows=()
failed=0
started=$SECONDS

# Run one gate: output to the terminal and the per-gate log. Sets `outcome`.
outcome=
gate() {
  local name=$1 target=$2
  make -C "$root" "$target" 2>&1 | tee "$logs/$name-console.log"
  if [ "${PIPESTATUS[0]}" -eq 0 ]; then
    outcome=success
  else
    outcome=failure
  fi
}

record() {
  printf '%-5s %-7s %s\n' "$1" "$2" "$3"
  rows+=("$1 $2 $3")
}

# The outcome of each gate, filled in by the sequential or the parallel run.
declare -A result=()

if [ "${PARALLEL:-0}" != 1 ]; then
  gates=(unit:run-unit e2e:run-e2e fuzz:run-fuzz tidy:run-tidy)
  n=0
  for g in "${gates[@]}"; do
    n=$((n + 1))
    t0=$SECONDS
    echo "== gate [$n/${#gates[@]}] ${g%%:*} =="
    gate "${g%%:*}" "${g#*:}"
    result[${g%%:*}]=$outcome
    echo "== gate [$n/${#gates[@]}] ${g%%:*}: $outcome in $((SECONDS - t0))s (total $((SECONDS - started))s) =="
  done
else
  # PARALLEL=1. Phase 1: the four builds at once (and tidy's check, which is
  # only CPU), the cores split between them. Phase 2: the e2e gates, which wait
  # on timeouts and must not compete with compilers, beside the unit tests and
  # the fuzz targets. Each line on the terminal is prefixed with its gate; the
  # per-gate logs are the same as in a sequential run.
  cores="$(nproc)"
  per="${JOBS:-$(( cores / 4 > 0 ? cores / 4 : 1 ))}"
  # tidy compiles nothing but OpenSSL and its check is the longest part of
  # phase 1, so it gets half the cores (the CPU is then shared a little over
  # its count until the three builds finish).
  tidy_jobs="${JOBS:-$(( cores / 2 > 0 ? cores / 2 : 1 ))}"
  state="$(mktemp -d)"
  trap 'trap - INT TERM; echo; echo "run-tests: interrupted" >&2; kill 0; exit 130' INT TERM
  for g in unit e2e fuzz tidy; do : > "$logs/$g-console.log"; done

  # bg <gate> <make target> [VAR=value...]: run in the background; its exit
  # code lands in $state/<gate>.
  bg() {
    local name=$1 target=$2
    shift 2
    rm -f "$state/$name"
    (
      env "$@" make -C "$root" "$target" 2>&1 | tee -a "$logs/$name-console.log" \
        | sed -u "s/^/[$name] /"
      echo "${PIPESTATUS[0]}" > "$state/$name"
    ) &
  }
  rc() { cat "$state/$1" 2>/dev/null || echo 1; }

  # wait_progress <phase> <gate...>: wait for the background gates, and every
  # 30s print each one's state: done (and how) or running, with the last line
  # of its log.
  wait_progress() {
    local phase=$1 t0=$SECONDS g i last
    shift
    while [ -n "$(jobs -rp)" ]; do
      for ((i = 0; i < 30; i++)); do
        [ -n "$(jobs -rp)" ] || break
        sleep 1
      done
      [ -n "$(jobs -rp)" ] || break
      echo "-- $phase: $((SECONDS - t0))s (total $((SECONDS - started))s) --"
      for g in "$@"; do
        if [ -f "$state/$g" ]; then
          [ "$(rc "$g")" -eq 0 ] && echo "   $g: done" || echo "   $g: FAILED"
        else
          # Where the gate is overall (its last "[N/M]" marker: e2e script,
          # fuzz target, ctest test, ninja step), then its last line.
          at="$(grep -oE '(e2e|fuzz) \[[0-9]+/[0-9]+\] [^ :]+|^ *[0-9]+/[0-9]+ Test +#[0-9]+: [^ ]+|^\[[0-9]+/[0-9]+\]' \
            "$logs/$g-console.log" 2>/dev/null | tail -n1 | sed 's/^ *//')"
          last="$(grep -v '^[[:space:]]*$' "$logs/$g-console.log" 2>/dev/null | tail -n1 | cut -c1-140)"
          echo "   $g: running${at:+ [$at]} - ${last:-(no output yet)}"
        fi
      done
    done
    wait
  }

  # The CI images first, once: three gates building the same image at once
  # would race on it.
  echo "== CI images =="
  if ! make -C "$root" ci-images 2>&1 | tee "$logs/images-console.log"; then
    echo "run-tests: the CI images did not build" >&2
    exit 1
  fi

  echo "== phase 1/2: builds at once ($per jobs each), tidy's check ($tidy_jobs jobs) =="
  bg unit run-unit PHASE=build JOBS="$per"
  bg e2e run-e2e-bins JOBS="$per"
  bg fuzz run-fuzz PHASE=build JOBS="$per"
  bg tidy run-tidy JOBS="$tidy_jobs"
  wait_progress "phase 1/2" unit e2e fuzz tidy
  for g in unit e2e fuzz tidy; do
    [ "$(rc "$g")" -eq 0 ] && result[$g]=success || result[$g]=failure
    echo "== phase 1/2: $g ${result[$g]} =="
  done

  echo "== phase 2/2: e2e beside the unit tests and the fuzz targets =="
  phase2=()
  [ "${result[e2e]}" = success ] && { bg e2e run-e2e; phase2+=(e2e); }
  [ "${result[unit]}" = success ] && { bg unit run-unit PHASE=test JOBS="$per"; phase2+=(unit); }
  [ "${result[fuzz]}" = success ] && { bg fuzz run-fuzz PHASE=test; phase2+=(fuzz); }
  [ "${#phase2[@]}" -eq 0 ] || wait_progress "phase 2/2" "${phase2[@]}"
  for g in "${phase2[@]}"; do
    [ "$(rc "$g")" -eq 0 ] || result[$g]=failure
    echo "== phase 2/2: $g ${result[$g]} =="
  done
  rm -rf "$state"
fi

for g in unit e2e fuzz tidy; do
  [ "${result[$g]}" = success ] || failed=1
done

outcome=${result[unit]}
if [ "$outcome" = success ]; then
  detail="$(python3 "$root/test/ci/junit-summary.py" "$artifacts/unit.xml" 2>/dev/null || echo 'see artifacts/logs/unit-console.log')"
else
  detail='see artifacts/logs/unit-console.log'
fi
record unit "$outcome" "$detail"

record e2e "${result[e2e]}" 'mesh gates'

ok="$(awk '$2 == "success" { n++ } END { print n+0 }' "$artifacts/fuzz-results.txt" 2>/dev/null || echo 0)"
total="$(wc -l < "$artifacts/fuzz-results.txt" 2>/dev/null || echo 0)"
record fuzz "${result[fuzz]}" "$ok/$total targets"

if [ "${result[tidy]}" = success ]; then
  detail='0 findings'
else
  detail='see artifacts/logs/tidy-console.log'
fi
record tidy "${result[tidy]}" "$detail"

{
  echo '## Local CI gates'
  printf '%s\n' "${rows[@]}" | bash "$root/test/ci/summary-gates.sh"
} > "$summary"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  cat "$summary" >> "$GITHUB_STEP_SUMMARY"
fi

printf '\n'
cat "$summary"
printf '\nTotal: %ss\n' "$((SECONDS - started))"
printf 'Full logs: test/ci/artifacts/logs/\n'
exit "$failed"
