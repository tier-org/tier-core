#!/usr/bin/env bash
# Multisig gate: the genesis 2-of-4 multisig spent through the live committee
# and its shard, with the `tier` client, as on mainnet.
#
#   1. signer 1 proposes a payment to bob, signer 2 approves: the shard
#      authorizes it, the spend commits, bob receives it.
#   2. the committed spend is settled: once the signers report it, it leaves
#      the shard state ("authorized spends so far: 0"), so the state does not
#      grow with the number of spends.
#   3. while a proposal holds the multisig's only coin, another signer cannot
#      start a second spend of it (one spend per coin); signer 2 approves the
#      first, it commits.
#   4. bob pays into the multisig; the multisig then pays more than either of
#      its two coins holds - one transfer with TWO INPUTS, approved by signer 4.
#   5. a shard state larger than one peer frame (64 KiB): 32 open set-config
#      proposals of 64 members each (~66 KB). Every read of the state is then
#      served in chunks; show, propose, approve and settle still work.
#
# Topology (docker-compose.multisig.yml): four validators on the packaged
# "validator" preset and one client node, bob. Keys and genesis are the
# playground's committed test fixtures (playground/keys, playground/genesis).
#
# Env:
#   READY_TIMEOUT    seconds to wait for validators / shard / bob (default 60).
#   SETTLE_SECONDS   seconds to let directory enrollments propagate (default 10).
#   DELIVERY_TIMEOUT seconds to wait for a coin to arrive (default 40).
#   TIERD_BIN/TIERCTL_BIN/TIER_BIN  reuse prebuilt binaries (see build.sh);
#                    TIER_BIN is required with them, the gate drives `tier`.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$here"

project="tier-multisig-e2e"
compose_file="docker-compose.multisig.yml"
ready_timeout="${READY_TIMEOUT:-60}"
settle_seconds="${SETTLE_SECONDS:-10}"
delivery_timeout="${DELIVERY_TIMEOUT:-40}"
work="$here/.work-multisig"
pass="e2e-pass"
signers="val1 val2 val3 val4"
ms=foundation

compose() { docker compose -p "$project" -f "$compose_file" "$@"; }

cleanup() {
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

"$here/build.sh"
if [ ! -x "$here/bin/tier" ]; then
  echo "FAIL: no tier client staged (set TIER_BIN with TIERD_BIN/TIERCTL_BIN)"
  exit 1
fi

emission=1000000000000000000  # the genesis coin of the multisig
pay1=$((emission - 1000))     # multisig -> bob, leaves 1000
pay2=100                      # multisig -> bob, leaves 900
back=600                      # bob -> multisig: a second coin
pay3=1400                     # multisig -> bob from both coins (900 + 600)
back2=600                     # bob -> multisig again (coins 100 + 600)
pay4=650                      # multisig -> bob over the large state
big_proposals=32              # x (64 members x 32 B + headers) > 64 KiB

echo "== staging the node configs =="
rm -rf "$work"; mkdir -p "$work"
seeds='["10.79.4.11:7777", "10.79.4.12:7777", "10.79.4.13:7777", "10.79.4.14:7777"]'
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

# `tier` in a container, non-interactive (passphrase from env).
t() {  # $1 = service, rest = tier args
  local svc="$1"; shift
  compose exec -T -e TIER_PASSPHRASE="$pass" "$svc" tier "$@"
}

failures=0
ok()  { echo "PASS: $1"; }
bad() { echo "FAIL: $1"; failures=$((failures + 1)); }

count_logs() {  # $1 = pattern -> how many validators logged it
  local n=0 s
  for s in $signers; do
    if compose logs "$s" 2>/dev/null | grep -q -- "$1"; then
      n=$((n + 1))
    fi
  done
  echo "$n"
}

wait_logs() {  # $1 = pattern, $2 = what
  local start n
  start=$(date +%s)
  while :; do
    n="$(count_logs "$1")"
    [ "$n" -ge 4 ] && { echo "$2 on all 4 validators"; return 0; }
    if [ "$(( $(date +%s) - start ))" -ge "$ready_timeout" ]; then
      echo "FAIL: $2 on $n of 4 validators"; compose logs --tail=60 || true
      return 1
    fi
    sleep 1
  done
}

connected_count() {  # $1 = service -> its connected peer count
  compose exec -T "$1" tierctl peers 2>/dev/null \
    | sed -n 's/.*connected=\([0-9]*\).*/\1/p' | head -n1
}

# Spendable asset-0 of a wallet identity / of the multisig as one signer's
# wallet sees it (0 if none).
wallet_balance() {  # $1 = service, $2 = label
  local v
  v="$(t "$1" wallet balance "$2" 2>/dev/null | sed -n 's/^asset 0: \([0-9]*\).*/\1/p' | head -n1)"
  echo "${v:-0}"
}
ms_balance() {  # $1 = service -> "amount coins"
  local line
  line="$(t "$1" wallet multisig balance "$ms" 2>/dev/null \
    | sed -n 's/^asset 0: \([0-9]*\) in \([0-9]*\) coin(s)/\1 \2/p' | head -n1)"
  echo "${line:-0 0}"
}

# Every signer takes in the parcels it was sent (multisig coins, settle).
sync_signers() {
  local s
  for s in $signers; do
    t "$s" wallet receive signer --wait 2 >/dev/null 2>&1 || true
  done
}

receive_until() {  # $1 svc, $2 label, $3 want
  local deadline got
  deadline=$(( $(date +%s) + delivery_timeout ))
  while :; do
    t "$1" wallet receive "$2" --wait 3 >/dev/null 2>&1 || true
    got="$(wallet_balance "$1" "$2")"
    [ "$got" = "$3" ] && return 0
    [ "$(date +%s)" -ge "$deadline" ] && { echo "  (balance=$got want=$3)"; return 1; }
  done
}

authorized_in_state() {  # -> the shard's count of authorized, unsettled spends
  t val1 wallet multisig show "$ms" 2>/dev/null \
    | sed -n 's/^  authorized spends so far: \([0-9]*\)/\1/p' | head -n1
}

# The signers sync until the multisig shows `amount` in `coins` coins to
# signer 1 and the shard state holds no authorized spend (all settled).
wait_ms_state() {  # $1 = amount, $2 = coins
  local deadline amount coins auth
  deadline=$(( $(date +%s) + delivery_timeout ))
  while :; do
    sync_signers
    read -r amount coins <<<"$(ms_balance val1)"
    auth="$(authorized_in_state)"
    if [ "$amount" = "$1" ] && [ "$coins" = "$2" ] && [ "${auth:-x}" = 0 ]; then
      return 0
    fi
    if [ "$(date +%s)" -ge "$deadline" ]; then
      echo "  (multisig $amount in $coins coin(s), want $1 in $2; authorized in state: ${auth:-?}, want 0)"
      return 1
    fi
  done
}

open_proposals() {  # -> the shard's count of open proposals ("" if unreadable)
  t val1 wallet multisig show "$ms" 2>/dev/null \
    | sed -n 's/^  open proposals: \([0-9]*\)/\1/p' | head -n1
}

# Propose on $1 (signer) a payment of $2 to $3; prints the output, sets
# `proposal` to the tx hash.
proposal=""
propose() {
  local out
  out="$(t "$1" wallet multisig send signer "$ms" "$3" "$2" 2>&1)" || {
    printf '%s\n' "$out"; proposal=""; return 1; }
  printf '%s\n' "$out"
  proposal="$(printf '%s\n' "$out" | sed -n 's/^proposal \([0-9a-f]\{64\}\) .*/\1/p' | head -n1)"
  [ -n "$proposal" ]
}

echo "== bringing up 4 validators + bob =="
compose up -d
wait_logs "payments: validator active" "payments active" || exit 1
wait_logs "shard: active" "multisig shard active" || exit 1

echo "== waiting up to ${ready_timeout}s for bob to attach =="
start=$(date +%s)
until [ "$(connected_count bob)" -ge 1 ] 2>/dev/null; do
  if [ "$(( $(date +%s) - start ))" -ge "$ready_timeout" ]; then
    echo "FAIL: bob did not attach"; compose logs --tail=40 bob || true; exit 1
  fi
  sleep 1
done

echo "== importing the signer and bob identities =="
for s in $signers; do
  a="$(t "$s" wallet id import signer /etc/tier/keys/signer.seed | tail -n1)"
  echo "$s signer=$a"
done
bob_addr="$(t bob wallet id import bob /etc/tier/keys/bob.seed | tail -n1)"
echo "bob=$bob_addr"
if ! [[ "$bob_addr" =~ ^[02-9ac-hj-np-z]{58}$ ]]; then
  echo "FAIL: could not import bob"; exit 1
fi
ms_addr="$(t val1 wallet multisig show "$ms" | sed -n 's/^  address: //p' | head -n1)"
echo "multisig $ms=$ms_addr"
if [ -z "$ms_addr" ]; then
  echo "FAIL: the genesis multisig is not tracked as '$ms'"; exit 1
fi

# First connect: each identity delegates to its node and publishes its record.
echo "== first connect of every identity =="
sync_signers
t bob wallet receive bob --wait 1 >/dev/null 2>&1 || true
echo "== letting directory enrollments settle (${settle_seconds}s) =="
sleep "$settle_seconds"

echo
echo "== 1. signer 1 proposes $pay1 to bob, signer 2 approves =="
if propose val1 "$pay1" "$bob_addr"; then
  ok "signer 1 opened proposal $proposal"
else
  bad "signer 1 could not propose"
fi
if [ -n "$proposal" ]; then
  out="$(t val2 wallet multisig approve signer "$ms" "$proposal" --yes 2>&1 || true)"
  printf '%s\n' "$out"
  if printf '%s\n' "$out" | grep -q "^committed tx $proposal"; then
    ok "signer 2's approval authorized it and the spend committed"
  else
    bad "the approved spend did not commit"
  fi
fi
if receive_until bob bob "$pay1"; then
  ok "bob received $pay1"
else
  bad "bob did not receive the multisig payment"
fi

echo
echo "== 2. the committed spend leaves the shard state (settle) =="
if wait_ms_state 1000 1; then
  ok "multisig keeps one change coin of 1000; the spend is settled (none authorized in state)"
else
  bad "multisig change or settle wrong after spend 1"
fi

echo
echo "== 3. one spend per coin: a second proposal on the held coin is refused =="
if propose val1 "$pay2" "$bob_addr"; then
  ok "signer 1 opened proposal $proposal"
else
  bad "signer 1 could not propose"
fi
held="$proposal"
if out="$(t val3 wallet multisig send signer "$ms" "$bob_addr" 50 2>&1)"; then
  printf '%s\n' "$out"
  bad "signer 3 started a second spend of the held coin"
else
  printf '%s\n' "$out"
  if printf '%s\n' "$out" | grep -q "are skipped"; then
    ok "signer 3's spend refused: the only coin is held by the open proposal"
  else
    bad "signer 3's spend failed for another reason"
  fi
fi
if [ -n "$held" ]; then
  out="$(t val2 wallet multisig approve signer "$ms" "$held" --yes 2>&1 || true)"
  printf '%s\n' "$out"
  if printf '%s\n' "$out" | grep -q "^committed tx $held"; then
    ok "the first proposal committed"
  else
    bad "the first proposal did not commit"
  fi
fi
want_bob=$((pay1 + pay2))
if receive_until bob bob "$want_bob"; then
  ok "bob received $pay2 (balance $want_bob)"
else
  bad "bob did not receive the second multisig payment"
fi

echo
echo "== 4. a two-input multisig spend =="
out="$(t bob wallet pay bob "$ms_addr" "$back" 2>&1 || true)"
printf '%s\n' "$out"
if printf '%s\n' "$out" | grep -q "^committed tx"; then
  ok "bob paid $back into the multisig"
else
  bad "bob's payment into the multisig failed"
fi
want_bob=$((want_bob - back))
if wait_ms_state $((900 + back)) 2; then
  ok "multisig holds two coins (900 + $back); spend 2 settled"
else
  bad "multisig coins or settle wrong before the two-input spend"
fi
if propose val1 "$pay3" "$bob_addr"; then
  if printf '%s\n' "$(t val1 wallet multisig show "$ms" 2>/dev/null)" | grep -q "$proposal"; then
    ok "signer 1 opened proposal $proposal"
  else
    bad "proposal $proposal is not in the shard state"
  fi
else
  bad "signer 1 could not propose $pay3 from two coins"
fi
if [ -n "$proposal" ]; then
  out="$(t val4 wallet multisig approve signer "$ms" "$proposal" --yes 2>&1 || true)"
  printf '%s\n' "$out"
  if printf '%s\n' "$out" | grep -q "^committed tx $proposal"; then
    ok "signer 4's approval committed the two-input spend"
  else
    bad "the two-input spend did not commit"
  fi
fi
want_bob=$((want_bob + pay3))
if receive_until bob bob "$want_bob"; then
  ok "bob received $pay3 (balance $want_bob)"
else
  bad "bob did not receive the two-input payment"
fi
if wait_ms_state 100 1; then
  ok "multisig keeps one change coin of 100; all three spends settled"
else
  bad "multisig change or settle wrong after the two-input spend"
fi

echo
echo "== 5. a shard state larger than one peer frame =="
# Rotations nobody approves: each carries 64 member keys (2 KiB) in the state.
# The keys need not be real; a proposal is only stored until it is approved.
opened=0
for p in $(seq 1 "$big_proposals"); do
  args=()
  for i in $(seq 1 64); do
    args+=(--member "$(printf '%02x%062x' "$p" "$i")")
  done
  if t val1 wallet multisig set-config signer "$ms" --threshold 1 "${args[@]}" \
      >/dev/null 2>&1; then
    opened=$((opened + 1))
  fi
done
deadline=$(( $(date +%s) + delivery_timeout ))
n=""
while :; do
  n="$(open_proposals)"
  [ "${n:-0}" -ge "$big_proposals" ] && break
  [ "$(date +%s)" -ge "$deadline" ] && break
  sleep 1
done
if [ "$opened" -eq "$big_proposals" ] && [ "${n:-0}" -ge "$big_proposals" ]; then
  ok "$big_proposals large proposals open; the state (>64 KiB) is read in chunks"
else
  bad "large proposals: $opened submitted, ${n:-unreadable} open in the state"
fi
out="$(t bob wallet pay bob "$ms_addr" "$back2" 2>&1 || true)"
printf '%s\n' "$out"
if printf '%s\n' "$out" | grep -q "^committed tx"; then
  ok "bob paid $back2 into the multisig"
else
  bad "bob's second payment into the multisig failed"
fi
want_bob=$((want_bob - back2))
if wait_ms_state $((100 + back2)) 2; then
  ok "multisig holds two coins (100 + $back2) over the large state"
else
  bad "multisig coins or settle wrong over the large state"
fi
if propose val1 "$pay4" "$bob_addr"; then
  ok "signer 1 opened proposal $proposal over the large state"
else
  bad "signer 1 could not propose over the large state"
fi
if [ -n "$proposal" ]; then
  out="$(t val3 wallet multisig approve signer "$ms" "$proposal" --yes 2>&1 || true)"
  printf '%s\n' "$out"
  if printf '%s\n' "$out" | grep -q "^committed tx $proposal"; then
    ok "signer 3's approval committed the spend over the large state"
  else
    bad "the spend over the large state did not commit"
  fi
fi
want_bob=$((want_bob + pay4))
if receive_until bob bob "$want_bob"; then
  ok "bob received $pay4 (balance $want_bob)"
else
  bad "bob did not receive the payment over the large state"
fi
if wait_ms_state $((100 + back2 - pay4)) 1; then
  ok "multisig keeps one change coin of $((100 + back2 - pay4)); settled over the large state"
else
  bad "multisig change or settle wrong over the large state"
fi

echo
if [ "$failures" -eq 0 ]; then
  echo "multisig e2e OK: propose/approve/commit, settle, one spend per coin, a"
  echo "two-input spend and a state larger than a peer frame all held through"
  echo "the live committee and shard"
  exit 0
fi
echo "multisig e2e FAILED: $failures check(s) failed"
compose logs --tail=80 || true
exit 1
