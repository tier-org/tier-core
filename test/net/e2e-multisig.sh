#!/usr/bin/env bash
# Multisig gate: the genesis 2-of-4 multisig driven through the live committee
# with the `tier` client, as on mainnet. The network keeps per multisig only
# its signer set and its executor (the registry shard); its coins are kept by
# the validators that announce the keeper role; proposals and votes travel
# between the signers' wallets (and through keepers with --keep).
#
#   1. signer 1 claims the executor; the keepers hold the genesis coin.
#   2. signer 2 proposes a payment to bob, signer 1 (the executor) approves:
#      it pays out at once; bob receives it; the change is with the keepers.
#   3. bob pays into the multisig: the keepers keep the coin by themselves.
#   4. a payout list of 1000 payments (CSV) left with keepers (--keep): the
#      executor finds it there, approves and pays it out in many parts.
#   5. withdraw: a withdrawn proposal is not executed.
#   6. executor handover: signer 1 releases, signer 2 claims and executes.
#   7. a signer change (threshold 3), address unchanged: an open proposal of
#      the old set is stale, two approvals no longer pass, three do.
#   8. cancel: an empty payout in the same slot, once executed, makes the
#      original impossible to pay.
#   9. the background executor (`multisig run --once`) pays an approved payout
#      it found with keepers, and skips the cancelled, stale and withdrawn ones.
#  10. a message to bob while bob's node is down is left with keepers by the
#      sender's node; bob takes it when he is back.
#
# Topology (docker-compose.multisig.yml): four validators (validator roles plus
# keeper) and one client node, bob. Keys and genesis are the playground's
# committed test fixtures (playground/keys, playground/genesis).
#
# Env:
#   READY_TIMEOUT    seconds to wait for validators / shard / bob (default 60).
#   SETTLE_SECONDS   seconds to let directory enrollments propagate (default 10).
#   DELIVERY_TIMEOUT seconds to wait for a coin to arrive (default 90).
#   TIERD_BIN/TIERCTL_BIN/TIER_BIN  reuse prebuilt binaries (see build.sh);
#                    TIER_BIN is required with them, the gate drives `tier`.
set -euo pipefail

# step <title>: a numbered step header, "N/total" with the total counted from
# this script's own `step` lines, so it cannot go stale when steps change.
step_total="$(grep -c '^step ' "${BASH_SOURCE[0]}")"
step_n=0
step() { step_n=$((step_n + 1)); echo "== $step_n/$step_total. $* =="; }

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$here"

project="tier-multisig-e2e"
compose_file="docker-compose.multisig.yml"
ready_timeout="${READY_TIMEOUT:-60}"
settle_seconds="${SETTLE_SECONDS:-10}"
delivery_timeout="${DELIVERY_TIMEOUT:-90}"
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
pay1=$((emission - 10))       # multisig -> bob, leaves 10
deposit=5000                  # bob -> multisig
payout_n=1000                 # payments in one payout list
payout_each=3

echo "== staging the node configs =="
rm -rf "$work"; mkdir -p "$work"
seeds='["10.79.4.11:7777", "10.79.4.12:7777", "10.79.4.13:7777", "10.79.4.14:7777"]'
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

# Every `tier` run since the last PASS/FAIL, with its full stdout and stderr:
# printed whole under a FAIL, so the cause is visible even where a step
# discards the output (>/dev/null) or only greps it.
check_log="$work/check.log"
: >"$check_log"

# `tier` in a container, non-interactive (passphrase from env). Output goes to
# the caller as usual and to check_log.
t() {  # $1 = service, rest = tier args
  # tee -p: a reader that stops early (grep -q) must not fail the run.
  local svc="$1"; shift
  printf '$ [%s] tier %s\n' "$svc" "$*" >>"$check_log"
  local rc=0 err="$work/t.err"
  compose exec -T -e TIER_PASSPHRASE="$pass" "$svc" tier "$@" 2>"$err" \
    | tee -p -a "$check_log" || rc="${PIPESTATUS[0]}"
  if [ -s "$err" ]; then
    sed 's/^/[stderr] /' "$err" >>"$check_log"
    cat "$err" >&2
  fi
  return "$rc"
}

failures=0
ok()  { echo "PASS: $1"; : >"$check_log"; }
bad() {
  echo "FAIL: $1"
  if [ -s "$check_log" ]; then
    echo "  --- tier runs since the last check (full output):"
    sed 's/^/  | /' "$check_log"
    echo "  ---"
  fi
  : >"$check_log"
  failures=$((failures + 1))
}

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

# Spendable asset-0 of a wallet identity (0 if none).
wallet_balance() {  # $1 = service, $2 = label
  local v
  v="$(t "$1" wallet balance "$2" 2>/dev/null | sed -n 's/^asset 0: \([0-9]*\).*/\1/p' | head -n1)"
  echo "${v:-0}"
}
# The multisig's spendable asset 0 as the keepers hold it (0 if none).
ms_free() {
  local v
  v="$(t val1 wallet multisig balance signer "$ms" 2>/dev/null \
    | sed -n 's/^asset 0: \([0-9]*\)$/\1/p' | head -n1)"
  echo "${v:-0}"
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

wait_ms_free() {  # $1 = want
  local deadline got
  deadline=$(( $(date +%s) + delivery_timeout ))
  while :; do
    got="$(ms_free)"
    [ "$got" = "$1" ] && return 0
    if [ "$(date +%s)" -ge "$deadline" ]; then
      echo "  (multisig spendable=$got want=$1)"
      t val1 wallet multisig balance signer "$ms" 2>&1 || true
      return 1
    fi
    sleep 2
  done
}

# Every signer takes in what it was sent (proposals, votes, anchors).
receive_signers() {
  local s
  for s in $signers; do
    t "$s" wallet receive signer --wait 2 >/dev/null 2>&1 || true
  done
}

# Propose on $1 (signer svc) the rest of the args; sets `proposal` to its id
# (8 hex) and prints the output's tail.
proposal=""
propose() {
  local svc="$1" out; shift
  out="$(t "$svc" wallet multisig propose signer "$ms" "$@" 2>&1)" || {
    printf '%s\n' "$out"; proposal=""; return 1; }
  printf '%s
' "$out"
  proposal="$(printf '%s\n' "$out" | sed -n 's/^proposal \([0-9a-f]\{8\}\) .*/\1/p' | tail -n1)"
  [ -n "$proposal" ]
}
vote() {  # $1 = signer svc, $2 = approve|reject, $3 = id, rest = flags
  local svc="$1" how="$2" id="$3"; shift 3
  t "$svc" wallet multisig "$how" signer "$ms" "$id" "$@" 2>&1
}
# says <pattern> <cmd...>: the command's output (stdout + stderr) matches,
# whatever its exit code - for refusals, which exit non-zero by design.
says() {
  local pat="$1" out; shift
  out="$("$@" 2>&1)" || true
  grep -q -- "$pat" <<<"$out"
}

echo "== bringing up 4 validators + bob =="
compose up -d
wait_logs "payments: validator active" "payments active" || exit 1
wait_logs "shard: multisig registry active" "multisig registry active" || exit 1
wait_logs "keeper: storing records" "keeper role active" || exit 1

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
  echo "FAIL: the genesis multisig is not in the registry or not tracked as '$ms'"
  t val1 wallet multisig show "$ms" || true
  exit 1
fi

echo "== first connect of every identity =="
receive_signers
t bob wallet receive bob --wait 1 >/dev/null 2>&1 || true
echo "== letting directory enrollments settle (${settle_seconds}s) =="
sleep "$settle_seconds"

echo
step "executor and coins"
out="$(t val1 wallet multisig executor claim signer "$ms" 2>&1 || true)"
printf '%s
' "$out"
if t val1 wallet multisig show "$ms" | grep -q "^  executor: \["; then
  ok "signer 1 is the executor (registry)"
else
  bad "the executor claim did not reach the registry"
fi
if t val2 wallet multisig executor claim signer "$ms" >/dev/null 2>&1; then
  bad "a second claim was accepted while signer 1 holds it"
else
  ok "a second claim is refused"
fi
if wait_ms_free "$emission"; then
  ok "the keepers hold the genesis coin ($emission)"
else
  bad "the genesis coin is not with the keepers"
fi

echo
step "signer 2 proposes $pay1 to bob, the executor approves"
if propose val2 "$bob_addr" "$pay1"; then
  ok "signer 2 proposed $proposal"
else
  bad "signer 2 could not propose"
fi
first="$proposal"
if [ -n "$first" ]; then
  t val1 wallet receive signer --wait 3 >/dev/null 2>&1 || true
  out="$(vote val1 approve "$first" || true)"
  printf '%s
' "$out"
  if printf '%s\n' "$out" | grep -q "^payout $first done"; then
    ok "the executor's approval paid it out"
  else
    bad "the approved payout was not paid"
  fi
fi
if receive_until bob bob "$pay1"; then
  ok "bob received $pay1"
else
  bad "bob did not receive the multisig payment"
fi
if wait_ms_free 10; then
  ok "the change (10) is with the keepers"
else
  bad "multisig change wrong after payment 1"
fi
if vote val1 approve "$first" 2>&1 | grep -q "^payout $first done (0 payment"; then
  ok "approving again pays nothing twice"
else
  bad "a second approval did not resume cleanly"
fi
want_bob="$pay1"

echo
step "bob pays $deposit into the multisig"
out="$(t bob wallet pay bob "$ms_addr" "$deposit" 2>&1 || true)"
printf '%s
' "$out"
if printf '%s\n' "$out" | grep -q "^committed tx"; then
  ok "bob paid $deposit into the multisig"
else
  bad "bob's payment into the multisig failed"
fi
want_bob=$((want_bob - deposit))
ms_want=$((10 + deposit))
if wait_ms_free "$ms_want"; then
  ok "the keepers kept the deposit by themselves"
else
  bad "the deposit is not with the keepers"
fi

echo
step "a payout list of $payout_n payments, left with keepers"
csv="$work/payout.csv"
: >"$csv"
for i in $(seq 1 "$payout_n"); do
  echo "$bob_addr,$payout_each" >>"$csv"
done
compose cp "$csv" val2:/tmp/payout.csv
if propose val2 --csv /tmp/payout.csv --memo payroll --keep; then
  ok "one proposal $proposal holds $payout_n payments"
else
  bad "the payout list was not proposed"
fi
big="$proposal"
if [ -n "$big" ]; then
  # The executor has not received the parcels: approve finds them with keepers.
  out="$(vote val1 approve "$big" --keep || true)"
  printf '%s
' "$out"
  if printf '%s\n' "$out" | grep -q "^payout $big done ($payout_n payment"; then
    ok "the executor found it with keepers and paid it out"
  else
    bad "the payout list was not paid out"
  fi
fi
want_bob=$((want_bob + payout_n * payout_each))
ms_want=$((ms_want - payout_n * payout_each))
if receive_until bob bob "$want_bob"; then
  ok "bob received all $payout_n payments"
else
  bad "bob did not receive the whole payout"
fi
if wait_ms_free "$ms_want"; then
  ok "the multisig keeps the exact rest ($ms_want)"
else
  bad "multisig balance wrong after the payout"
fi

echo
step "withdraw"
propose val2 "$bob_addr" 1 >/dev/null || true
wd="$proposal"
t val2 wallet multisig withdraw signer "$ms" "$wd" >/dev/null 2>&1 || true
receive_signers
# The executor (val1) must hold the proposal and its withdrawal before it can
# refuse it: take in what arrives until then, and say how long that took.
start=$(date +%s)
deadline=$(( start + delivery_timeout ))
until t val1 wallet multisig show "$ms" 2>/dev/null | grep -q "^  $wd .*\[withdrawn\]"; do
  if [ "$(date +%s)" -ge "$deadline" ]; then
    echo "  (val1 did not get proposal $wd and its withdrawal in ${delivery_timeout}s)"
    break
  fi
  t val1 wallet receive signer --wait 3 >/dev/null 2>&1 || true
done
[ "$(date +%s)" -lt "$deadline" ] \
  && echo "  (val1 held proposal $wd and its withdrawal after $(( $(date +%s) - start ))s)"
if says "withdrawn" vote val1 approve "$wd"; then
  ok "the executor does not pay a withdrawn proposal"
else
  bad "a withdrawn proposal was not refused"
  echo "  --- val1 multisig state:"
  t val1 wallet multisig show "$ms" 2>&1 | sed 's/^/  | /' || true
  echo "  --- val2, val1 tierd: client-message delivery lines"
  compose logs val2 val1 2>&1 \
    | grep -E "node: a client message|keeper: (keeping|the undelivered|an undelivered)" \
    | sed 's/^/  | /' || true
fi

echo
step "executor handover"
t val1 wallet multisig executor release signer "$ms" >/dev/null 2>&1 || true
if t val2 wallet multisig executor claim signer "$ms" 2>&1 | grep -q "is the executor"; then
  ok "signer 1 released, signer 2 claimed"
else
  bad "the executor handover failed"
fi
propose val3 "$bob_addr" 7 >/dev/null || true
ho="$proposal"
receive_signers
vote val4 approve "$ho" >/dev/null || true
receive_signers
if t val2 wallet multisig execute signer "$ms" "$ho" 2>&1 | grep -q "^payout $ho done (1 payment"; then
  ok "the new executor paid it"
else
  bad "the new executor could not pay"
fi
want_bob=$((want_bob + 7))
ms_want=$((ms_want - 7))
if t val1 wallet multisig execute signer "$ms" "$ho" >/dev/null 2>&1; then
  bad "the former executor could still execute"
else
  ok "the former executor is refused"
fi
if receive_until bob bob "$want_bob" && wait_ms_free "$ms_want"; then
  ok "bob got 7, the multisig keeps $ms_want"
else
  bad "balances wrong after the handover payment"
fi

echo
step "signer change: threshold 3, same address"
propose val3 "$bob_addr" 1 >/dev/null || true
old="$proposal"
members=()
for s in $signers; do
  members+=(--member "$(t "$s" wallet id show signer | tail -n1)")
done
out="$(t val1 wallet multisig set-config signer "$ms" --threshold 3 "${members[@]}" 2>&1 || true)"
printf '%s
' "$out"
cfgp="$(printf '%s\n' "$out" | sed -n 's/^proposal \([0-9a-f]\{8\}\) .*/\1/p' | head -n1)"
receive_signers
if [ -n "$cfgp" ] && vote val2 approve "$cfgp" 2>&1 | grep -q "^signer set changed"; then
  ok "the signer change is applied"
else
  bad "the signer change was not applied"
fi
if t val1 wallet multisig show "$ms" | grep -q "^  address: $ms_addr"; then
  ok "the address is unchanged"
else
  bad "the address changed"
fi
receive_signers
vote val4 approve "$old" >/dev/null 2>&1 || true
if says "stale" t val2 wallet multisig execute signer "$ms" "$old"; then
  ok "the old set's proposal is stale"
else
  bad "the old set's proposal is not stale"
fi
propose val3 "$bob_addr" 2 >/dev/null || true
three="$proposal"
receive_signers
vote val4 approve "$three" >/dev/null 2>&1 || true
receive_signers
if says "not approved yet" t val2 wallet multisig execute signer "$ms" "$three"; then
  ok "two approvals no longer pass"
else
  bad "two approvals passed under threshold 3"
fi
if vote val2 approve "$three" 2>&1 | grep -q "^payout $three done (1 payment"; then
  ok "the third approval (the executor's) pays it"
else
  bad "three approvals did not pay"
fi
want_bob=$((want_bob + 2))
ms_want=$((ms_want - 2))

echo
step "cancel"
propose val3 "$bob_addr" 4 >/dev/null || true
orig="$proposal"
receive_signers
vote val4 approve "$orig" >/dev/null 2>&1 || true
vote val1 approve "$orig" >/dev/null 2>&1 || true
out="$(t val3 wallet multisig cancel signer "$ms" "$orig" 2>&1 || true)"
printf '%s
' "$out"
cancel="$(printf '%s\n' "$out" | sed -n 's/^proposal \([0-9a-f]\{8\}\) .*/\1/p' | head -n1)"
receive_signers
vote val4 approve "$cancel" >/dev/null 2>&1 || true
receive_signers
if [ -n "$cancel" ] && vote val2 approve "$cancel" 2>&1 | grep -q "^payout $cancel done (0 payment"; then
  ok "the cancel took the slot"
else
  bad "the cancel was not executed"
fi
if t val2 wallet multisig execute signer "$ms" "$orig" >/dev/null 2>&1; then
  bad "the cancelled payout was still paid"
else
  ok "the cancelled payout can no longer be paid"
fi
if receive_until bob bob "$want_bob" && wait_ms_free "$ms_want"; then
  ok "nothing moved: bob $want_bob, the multisig $ms_want"
else
  bad "balances moved after the cancel"
fi

echo
step "the background executor"
propose val3 "$bob_addr" 5 --keep >/dev/null || true
bg="$proposal"
receive_signers
vote val4 approve "$bg" --keep >/dev/null 2>&1 || true
vote val1 approve "$bg" --keep >/dev/null 2>&1 || true
out="$(t val2 wallet multisig run signer "$ms" --once 2>&1 || true)"
printf '%s
' "$out"
if printf '%s\n' "$out" | grep -q "^payout $bg done (1 payment"; then
  ok "run took the votes and paid the approved payout"
else
  bad "run did not pay the approved payout"
fi
if printf '%s\n' "$out" | grep -q "paying out $orig"; then
  bad "run tried the cancelled payout"
else
  ok "run skipped the cancelled payout"
fi
want_bob=$((want_bob + 5))
ms_want=$((ms_want - 5))
if receive_until bob bob "$want_bob" && wait_ms_free "$ms_want"; then
  ok "bob got 5, the multisig keeps $ms_want"
else
  bad "balances wrong after the background payout"
fi

echo
step "a message while the recipient's node is down"
t bob messenger id import bobm /etc/tier/keys/bob.seed >/dev/null 2>&1 || true
t val1 messenger id import v1 /etc/tier/keys/signer.seed >/dev/null 2>&1 || true
t bob messenger recv bobm --wait 1 >/dev/null 2>&1 || true
# While bob is up: tierd on val1 learns bob's keys (cached for 10 minutes).
t val1 messenger send v1 "$bob_addr" online-hello >/dev/null 2>&1 || true
t bob messenger recv bobm --wait 3 >/dev/null 2>&1 || true
kept_before="$(compose logs val1 2>&1 | grep -c "keeper: the undelivered message is kept" || true)"
compose stop bob >/dev/null 2>&1
out="$(t val1 messenger send v1 "$bob_addr" offline-hello 2>&1 || true)"
printf '%s\n' "$out"
echo "  (waiting for the undelivered message to reach the keepers)"
start=$(date +%s)
until [ "$(compose logs val1 2>&1 | grep -c "keeper: the undelivered message is kept" || true)" \
        -gt "$kept_before" ]; do
  if [ "$(( $(date +%s) - start ))" -ge "$delivery_timeout" ]; then
    echo "  (val1 did not report the message kept in ${delivery_timeout}s)"
    break
  fi
  sleep 2
done
echo "  ($(( $(date +%s) - start ))s after the send)"
compose start bob >/dev/null 2>&1
start=$(date +%s)
until [ "$(connected_count bob)" -ge 1 ] 2>/dev/null; do
  [ "$(( $(date +%s) - start ))" -ge "$ready_timeout" ] && break
  sleep 1
done
out=""
deadline=$(( $(date +%s) + delivery_timeout ))
while [ "$(date +%s)" -lt "$deadline" ]; do
  out="$(t bob messenger recv bobm --wait 3 2>&1 || true)"
  printf '%s\n' "$out" | grep -q "offline-hello" && break
  sleep 2
done
printf '%s\n' "$out" | grep "offline-hello" || true
if printf '%s\n' "$out" | grep "offline-hello" | grep -q "kept by keepers"; then
  ok "bob took the message the keepers kept while his node was down"
else
  bad "the message sent while bob was down did not arrive through keepers"
  echo "  --- val1 tierd: delivery and keeper lines (none: tierd never saw it undelivered)"
  compose logs val1 2>&1 \
    | grep -E "node: a client message|keeper: (keeping|the undelivered|an undelivered)" \
    | sed 's/^/  | /' || true
fi

echo
if [ "$failures" -eq 0 ]; then
  echo "multisig e2e OK: executor lease, keepers' coins, deposits, a 1000-payment"
  echo "payout through keepers, withdraw, handover, a signer change, a cancel, the"
  echo "background executor and an offline message all held through the live"
  echo "committee, registry and keepers"
  exit 0
fi
echo "multisig e2e FAILED: $failures check(s) failed"
compose logs --tail=80 || true
exit 1
