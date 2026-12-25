#!/usr/bin/env bash
# Run the e2e gates (test/net/e2e*.sh) all at once, as the GitHub e2e matrix
# does. The binaries and both runtime images (tier-localnet, tier-agent-localnet)
# are staged once first; the scripts then run with E2E_STAGED=1 and skip their
# own staging (each script alone stages for itself, and nine of them doing it at
# once would overwrite one another's test/net/bin and image tags). Every script
# has its own compose project, container names, subnets and work dir.
#
# Env:
#   E2E_SCRIPTS  the scripts to run (space-separated; required)
#   E2E_BIN      the build tree with apps/{node,cli,agent,tier}/ binaries
#   E2E_JOBS     scripts at once (default: all of them)
#
# Each script's output streams to the terminal, every line prefixed with the
# script, and to test/ci/artifacts/logs/<script>.log (e2e-wallet.log). A
# failure does not stop the others; at the end each failed script's full log is
# printed again (on the terminal its lines are interleaved with the others').
set -uo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
net="$root/test/net"
logs="$root/test/ci/artifacts/logs"
: "${E2E_SCRIPTS:?E2E_SCRIPTS is not set}"
: "${E2E_BIN:?E2E_BIN is not set}"
read -r -a scripts <<< "$E2E_SCRIPTS"
total=${#scripts[@]}
jobs_max="${E2E_JOBS:-$total}"
if ! [[ "$jobs_max" =~ ^[1-9][0-9]*$ ]]; then
  echo "run-e2e: E2E_JOBS must be a positive number, got '$jobs_max'" >&2
  exit 2
fi
mkdir -p "$logs"

export TIERD_BIN="$E2E_BIN/apps/node/tierd"
export TIERCTL_BIN="$E2E_BIN/apps/cli/tierctl"
export TIER_AGENT_BIN="$E2E_BIN/apps/agent/tier-agent"
export TIER_BIN="$E2E_BIN/apps/tier/tier"

started=$SECONDS
echo "== e2e: staging binaries and runtime images =="
if ! "$net/build.sh"; then
  echo "run-e2e: staging tier-localnet failed" >&2
  exit 1
fi
if ! cp "$TIER_AGENT_BIN" "$net/bin/tier-agent" ||
   ! docker build -t tier-agent-localnet:latest -f "$net/Dockerfile.agent" "$net"; then
  echo "run-e2e: staging tier-agent-localnet failed" >&2
  exit 1
fi
export E2E_STAGED=1

state="$(mktemp -d)"
trap 'trap - INT TERM; echo; echo "run-e2e: interrupted" >&2; kill 0; exit 130' INT TERM

declare -A pid_of=() start_of=()
running=()
done_n=0
failed=()

# launch <script>: run it in the background; its exit code lands in $state.
launch() {
  local t=$1
  start_of[$t]=$SECONDS
  (
    "$net/$t" 2>&1 | tee "$logs/${t%.sh}.log" | sed -u "s/^/[$t] /"
    echo "${PIPESTATUS[0]}" > "$state/$t"
  ) &
  pid_of[$t]=$!
  running+=("$t")
  echo "== e2e: started $t (${#running[@]} running) =="
}

# reap: report every script that has finished since the last call.
reap() {
  local t rc keep=()
  for t in "${running[@]}"; do
    if [ -f "$state/$t" ]; then
      wait "${pid_of[$t]}" 2>/dev/null
      rc="$(cat "$state/$t")"
      done_n=$((done_n + 1))
      if [ "$rc" -eq 0 ]; then
        echo "== e2e [$done_n/$total] $t: ok in $((SECONDS - start_of[$t]))s (total $((SECONDS - started))s) =="
      else
        echo "== e2e [$done_n/$total] $t: FAILED in $((SECONDS - start_of[$t]))s (total $((SECONDS - started))s) =="
        failed+=("$t")
      fi
    else
      keep+=("$t")
    fi
  done
  running=("${keep[@]}")
}

# wait_slot <n>: wait until fewer than n scripts run; every 60s say which do.
wait_slot() {
  local n=$1 ticks=0
  while [ "${#running[@]}" -ge "$n" ]; do
    sleep 1
    reap
    ticks=$((ticks + 1))
    if [ $((ticks % 60)) -eq 0 ] && [ "${#running[@]}" -gt 0 ]; then
      echo "-- e2e: $done_n/$total done, running: ${running[*]} (total $((SECONDS - started))s) --"
    fi
  done
}

echo "== e2e: $total scripts, $jobs_max at once =="
for t in "${scripts[@]}"; do
  wait_slot "$jobs_max"
  launch "$t"
done
wait_slot 1
rm -rf "$state"

for t in "${failed[@]}"; do
  echo
  echo "== e2e: full log of failed $t (test/ci/artifacts/logs/${t%.sh}.log) =="
  cat "$logs/${t%.sh}.log"
done
echo
echo "== e2e: $((total - ${#failed[@]}))/$total passed in $((SECONDS - started))s${failed[*]:+, failed: ${failed[*]}} =="
[ "${#failed[@]}" -eq 0 ]
