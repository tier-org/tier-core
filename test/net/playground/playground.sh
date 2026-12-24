#!/usr/bin/env bash
# Local mainnet-like playground (see README.md for the walk-through).
#
#   playground.sh up          build the image, write configs, start 4 validators
#                             + alice + bob with the fixed genesis (keys/,
#                             genesis/), import the signer and user identities,
#                             wait until payments and the shard are active
#   playground.sh tmux        tmux session "tier-pg": a pane per validator, a
#                             window with alice and bob, a host shell; panes
#                             reconnect by themselves after down/up
#   playground.sh sh <node>   a shell on one node (val1..val4, alice, bob)
#   playground.sh addrs       tier addresses of the signers, users, multisig
#   playground.sh status      peers, payments and shard state of every node
#   playground.sh logs [node] follow daemon logs
#   playground.sh down        stop (state and keys are kept)
#   playground.sh reset       stop and delete all state (coins, history); the
#                             next `up` starts from genesis with the same keys
#
# Env: TIERD_BIN/TIERCTL_BIN/TIER_BIN reuse prebuilt binaries (see ../build.sh),
# e.g. from `make run-e2e-bins`: build-ci/e2e/apps/{node/tierd,cli/tierctl,tier/tier}.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../../.." && pwd)"
cd "$here"
work="$here/.work"
vals="val1 val2 val3 val4"
nodes="$vals alice bob"
seeds='["10.81.0.11:7777", "10.81.0.12:7777", "10.81.0.13:7777", "10.81.0.14:7777"]'
# Passphrase of the identities imported from keys/ (keys/README.md).
pass=playground
session=tier-pg

compose() { docker compose -p tier-playground -f "$here/docker-compose.yml" "$@"; }

write_configs() {
  mkdir -p "$work"
  # The packaged layout: roles + network + seeds, nothing about payments. The
  # validators take the "validator" preset's roles plus keeper (they keep the
  # multisig's coins and parcels).
  cat >"$work/validator.toml" <<EOF
roles = ["client", "validator", "transmitter", "communicator", "keeper"]
network = "localnet"
seeds = $seeds
EOF
  cat >"$work/client.toml" <<EOF
preset = "client"
network = "localnet"
seeds = $seeds
EOF
}

wait_log() {  # $1 = node, $2 = pattern, $3 = timeout s
  local deadline=$(( $(date +%s) + $3 ))
  while [ "$(date +%s)" -lt "$deadline" ]; do
    compose logs --since 2m "$1" 2>/dev/null | grep -q -- "$2" && return 0
    sleep 1
  done
  return 1
}

# Import a seed from keys/ as an identity unless the label already exists. An
# existing one must be that key: a different key under the label (left from a
# playground older than keys/) is reported, never overwritten.
# $1 = node, $2 = "wallet" or "" (messenger), $3 = label, $4 = seed in container
stale_ids=0
ensure_id() {
  local n="$1" label="$3" seed="$4" scope=() have want
  [ -n "$2" ] && scope=("$2")
  if have="$(compose exec -T "$n" tier "${scope[@]}" id show "$label" 2>/dev/null)"; then
    # The seed's address: import it into a throwaway home and read it back.
    want="$(compose exec -T -e TIER_PASSPHRASE="$pass" "$n" sh -c \
      'd="$(mktemp -d)"; TIER_HOME="$d" "$@"; rc=$?; rm -rf "$d"; exit "$rc"' sh \
      tier "${scope[@]}" id import probe "$seed" 2>/dev/null | tail -n 1)" || want=""
    if [ -n "$want" ] && [ "$have" != "$want" ]; then
      echo "$n: ${2:-messenger} identity '$label' is $have," >&2
      echo "      not the playground key $want" >&2
      stale_ids=1
    fi
    return 0
  fi
  if ! compose exec -T -e TIER_PASSPHRASE="$pass" "$n" \
       tier "${scope[@]}" id import "$label" "$seed" >/dev/null; then
    echo "$n: could not import ${2:-messenger} identity '$label'" >&2
    return 1
  fi
  echo "$n: ${2:-messenger} identity '$label' imported"
}

provision() {
  local v n
  for v in $vals; do
    ensure_id "$v" wallet signer /etc/tier/keys/signer.seed
  done
  for n in alice bob; do
    ensure_id "$n" wallet "$n" "/etc/tier/keys/$n.seed"
    ensure_id "$n" "" "$n" "/etc/tier/keys/$n.seed"
  done
  if [ "$stale_ids" = 1 ]; then
    echo "identities above are left from an older playground (not in genesis):" >&2
    echo "make playground-reset, then make playground-up" >&2
  fi
}

# Connect every identity once, so the network can find it before anyone pays
# or writes to it (what a user does on first start).
announce() {
  local v n
  for v in $vals; do
    compose exec -T -e TIER_PASSPHRASE="$pass" "$v" \
      tier wallet receive signer --wait 1 >/dev/null 2>&1 \
      || echo "$v: signer did not connect (try: tier wallet receive signer --wait 1)"
  done
  for n in alice bob; do
    compose exec -T -e TIER_PASSPHRASE="$pass" "$n" \
      tier wallet receive "$n" --wait 1 >/dev/null 2>&1 \
      || echo "$n: wallet did not connect (try: tier wallet receive $n --wait 1)"
    compose exec -T -e TIER_PASSPHRASE="$pass" "$n" \
      tier msg recv "$n" >/dev/null 2>&1 \
      || echo "$n: messenger did not connect (try: tier msg recv $n)"
  done
}

cmd_up() {
  if [ -n "${TIERD_BIN:-}" ] && [ -z "${TIER_BIN:-}" ]; then
    echo "set TIER_BIN too (the playground drives the tier client)" >&2
    exit 1
  fi
  "$here/../build.sh"
  write_configs
  compose up -d
  provision
  local v ok=1
  for v in $vals; do
    if wait_log "$v" "payments: validator active" 30 &&
       wait_log "$v" "shard: multisig registry active" 30 &&
       wait_log "$v" "keeper: storing records" 30; then
      echo "$v: payments, registry and keeper active"
    else
      echo "$v: NOT active - see ./playground.sh logs $v"; ok=0
    fi
  done
  [ "$ok" = 1 ] && announce
  echo
  cmd_addrs
  echo
  [ "$ok" = 1 ] && echo "up. next: make playground-tmux, then README.md step 2."
}

cmd_addrs() {
  local v n a
  for v in $vals; do
    a="$(compose exec -T "$v" tier wallet id show signer 2>/dev/null || echo '?')"
    printf '%-6s signer  %s\n' "$v" "$a"
  done
  for n in alice bob; do
    a="$(compose exec -T "$n" tier wallet id show "$n" 2>/dev/null || echo '?')"
    printf '%-6s         %s\n' "$n" "$a"
  done
  compose exec -T val1 tier wallet multisig ls 2>/dev/null | sed -n '2,$p' \
    | sed 's/^ */multisig /' || true
}

# One tmux pane: a shell on the node, reopened whenever the container comes
# back, so the session outlives `down`/`up` and `reset`. Ctrl-b x closes it.
cmd_pane() {
  local n="${1:?node name}" said=0
  while :; do
    if [ -n "$(compose ps -q --status running "$n" 2>/dev/null)" ]; then
      said=0
      compose exec -it -w /root "$n" bash -l || true
      sleep 1
    else
      [ "$said" = 1 ] || echo "$n is not running; waiting for it (make playground-up)"
      said=1
      sleep 2
    fi
  done
}

cmd_tmux() {
  command -v tmux >/dev/null || { echo "tmux is not installed" >&2; exit 1; }
  local s="$session" p="$here/playground.sh pane"
  if ! tmux has-session -t "$s" 2>/dev/null; then
    tmux new-session -d -s "$s" -c "$root" -n validators "$p val1"
    tmux split-window -t "$s:validators" -h "$p val2"
    tmux split-window -t "$s:validators.0" -v "$p val3"
    tmux split-window -t "$s:validators.1" -v "$p val4"
    tmux select-layout -t "$s:validators" tiled
    tmux new-window -t "$s" -n clients "$p alice"
    tmux split-window -t "$s:clients" -h "$p bob"
    tmux new-window -t "$s" -n host -c "$root" "bash"
    tmux select-window -t "$s:validators"
  fi
  if [ -n "${TMUX:-}" ]; then
    exec tmux switch-client -t "$s"
  fi
  exec tmux attach -t "$s"
}

cmd_sh() {
  local n="${1:?node name: val1..val4, alice, bob}"
  exec docker compose -p tier-playground -f "$here/docker-compose.yml" \
    exec -it -w /root "$n" bash -l
}

cmd_status() {
  local n
  for n in $nodes; do
    echo "== $n =="
    compose exec -T "$n" tierctl peers 2>/dev/null | head -n 2 || echo "(down)"
    compose logs "$n" 2>/dev/null \
      | grep -E "payments: |shard: (active|foundation)" | tail -n 2 || true
  done
}

case "${1:-}" in
  up) cmd_up ;;
  tmux) cmd_tmux ;;
  pane) shift; cmd_pane "$@" ;;
  sh) shift; cmd_sh "$@" ;;
  addrs) cmd_addrs ;;
  status) cmd_status ;;
  logs) shift; compose logs -f "$@" ;;
  down) compose down ;;
  reset) compose down -v --remove-orphans; rm -rf "$work" ;;
  *) sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
