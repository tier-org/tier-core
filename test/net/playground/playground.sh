#!/usr/bin/env bash
# Local mainnet-like playground (see README.md for the walk-through).
#
#   playground.sh up          build the image, write configs, start 4 validators
#                             + alice + bob (no genesis yet: payments off)
#   playground.sh tmux        tmux session "tier-pg": a pane per validator, a
#                             second window with alice and bob
#   playground.sh sh <node>   a shell on one node (val1..val4, alice, bob)
#   playground.sh genesis [entry-file]
#                             build genesis/localnet.json from the 4 validator
#                             keys + the multisig entry printed by
#                             `tier wallet multisig create` (file, or paste on
#                             stdin and press Ctrl-D), install it at the packaged
#                             path on every node, restart them
#   playground.sh status      peers, payments and shard state of every node
#   playground.sh logs [node] follow daemon logs
#   playground.sh down        stop (state and keys are kept)
#   playground.sh reset       stop and delete everything (keys, coins, genesis)
#
# Env: TIERD_BIN/TIERCTL_BIN/TIER_BIN reuse prebuilt binaries (see ../build.sh),
# e.g. from `make run-e2e-bins`: build-ci/e2e/apps/{node/tierd,cli/tierctl,tier/tier}.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$here"
work="$here/.work"
vals="val1 val2 val3 val4"
nodes="$vals alice bob"
seeds='["10.81.0.11:7777", "10.81.0.12:7777", "10.81.0.13:7777", "10.81.0.14:7777"]'
emission=1000000000000000000

compose() { docker compose -p tier-playground -f "$here/docker-compose.yml" "$@"; }

write_configs() {
  mkdir -p "$work/genesis"
  # The packaged layout: preset + network + seeds, nothing about payments.
  cat >"$work/validator.toml" <<EOF
preset = "validator"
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

cmd_up() {
  if [ -n "${TIERD_BIN:-}" ] && [ -z "${TIER_BIN:-}" ]; then
    echo "set TIER_BIN too (the playground drives the tier client)" >&2
    exit 1
  fi
  "$here/../build.sh"
  write_configs
  compose up -d
  echo
  echo "up. next: ./playground.sh tmux   (or: ./playground.sh sh val1)"
  echo "then follow README.md from step 2."
}

cmd_tmux() {
  command -v tmux >/dev/null || { echo "tmux is not installed" >&2; exit 1; }
  local s=tier-pg
  if tmux has-session -t "$s" 2>/dev/null; then
    exec tmux attach -t "$s"
  fi
  tmux new-session -d -s "$s" -n validators "$here/playground.sh sh val1"
  tmux split-window -t "$s:validators" -h "$here/playground.sh sh val2"
  tmux split-window -t "$s:validators.0" -v "$here/playground.sh sh val3"
  tmux split-window -t "$s:validators.1" -v "$here/playground.sh sh val4"
  tmux select-layout -t "$s:validators" tiled
  tmux new-window -t "$s" -n clients "$here/playground.sh sh alice"
  tmux split-window -t "$s:clients" -h "$here/playground.sh sh bob"
  tmux new-window -t "$s" -n host "bash"
  tmux select-window -t "$s:validators"
  exec tmux attach -t "$s"
}

cmd_sh() {
  local n="${1:?node name: val1..val4, alice, bob}"
  exec docker compose -p tier-playground -f "$here/docker-compose.yml" \
    exec -it -w /root "$n" bash -l
}

cmd_genesis() {
  local entry
  if [ -n "${1:-}" ]; then
    entry="$(cat "$1")"
  else
    echo "paste the modules[] entry printed by 'tier wallet multisig create'"
    echo "(the { \"type\": 1, \"salt\": ... } object), then press Ctrl-D:"
    entry="$(cat)"
  fi
  if ! printf '%s' "$entry" | grep -q '"salt"'; then
    echo "that does not look like a multisig entry (no \"salt\")" >&2
    exit 1
  fi

  # Committee = the validators' public keys (`tierctl id`; on mainnet the same
  # key comes from each operator's signed validator-register entry, which needs
  # a public address and so does not work on this private bridge).
  local keys=() k v
  for v in $vals; do
    k="$(compose exec -T "$v" tierctl id 2>/dev/null \
          | sed -n 's/^public_key \([0-9a-f]\{64\}\)$/\1/p' | head -n1)"
    if [ -z "$k" ]; then
      echo "could not read the public key of $v (is it running?)" >&2
      exit 1
    fi
    echo "$v public_key=$k"
    keys+=("$k")
  done

  local tmp="$work/genesis/.localnet.json.new"
  {
    echo '{'
    echo '  "network": "localnet",'
    echo '  "committee": ['
    echo "    { \"key\": \"${keys[0]}\", \"weight\": 1 },"
    echo "    { \"key\": \"${keys[1]}\", \"weight\": 1 },"
    echo "    { \"key\": \"${keys[2]}\", \"weight\": 1 },"
    echo "    { \"key\": \"${keys[3]}\", \"weight\": 1 }"
    echo '  ],'
    echo '  "modules": ['
    printf '    %s\n' "$entry"
    echo '  ],'
    echo '  "coins": ['
    echo "    { \"module\": 0, \"asset\": 0, \"amount\": $emission }"
    echo '  ]'
    echo '}'
  } >"$tmp"
  # Check it with the real parser before any node sees it.
  if ! compose exec -T val1 tierctl genesis show /usr/share/tier/genesis/.localnet.json.new \
       --network localnet; then
    echo "genesis does not parse; nothing installed" >&2
    rm -f "$tmp"
    exit 1
  fi
  mv "$tmp" "$work/genesis/localnet.json"
  echo "installed at /usr/share/tier/genesis/localnet.json on every node; restarting"
  compose restart
  local ok=1
  for v in $vals; do
    if wait_log "$v" "payments: validator active" 30 && wait_log "$v" "shard: active" 30; then
      echo "$v: payments + shard active"
    else
      echo "$v: NOT active - see ./playground.sh logs $v"; ok=0
    fi
  done
  [ "$ok" = 1 ] && echo "genesis live. continue with README.md step 4."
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
  sh) shift; cmd_sh "$@" ;;
  genesis) shift; cmd_genesis "$@" ;;
  status) cmd_status ;;
  logs) shift; compose logs -f "$@" ;;
  down) compose down ;;
  reset) compose down -v --remove-orphans; rm -rf "$work" ;;
  *) sed -n '2,23p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
