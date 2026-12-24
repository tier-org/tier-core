#!/usr/bin/env bash
# Multisig gate: the genesis 2-of-4 multisig (v2: on-chain proposals, the
# shard executes) driven through the live committee with the `tier` client,
# as on mainnet. Nobody but the voters acts: the validators submit the
# transfers the shard authorizes and report the commits back.
#
#   1. signer 1 proposes a payment to bob, signer 2 approves: the shard
#      executes it, bob receives it; the change is back in the multisig.
#   2. ten tokens, twenty approved proposals of one token: ten execute, ten
#      fail for funds; nothing is paid twice and nothing hangs.
#   3. reject: three signers against (more than n - t) end a proposal.
#   4. withdraw: the creator withdraws, a later vote is refused.
#   5. bob pays into the multisig: the shard takes it in by itself.
#   6. a payout list of 1000 payments (CSV): one proposal, executed with
#      fan-out across many transfers, every payment delivered.
#   7. a signer change (threshold 3): an open proposal of the old set turns
#      stale, the next spend needs three approvals.
#
# Topology (docker-compose.multisig.yml): four validators on the packaged
# "validator" preset and one client node, bob. Keys and genesis are the
# playground's committed test fixtures (playground/keys, playground/genesis).
#
# Env:
#   READY_TIMEOUT    seconds to wait for validators / shard / bob (default 60).
#   SETTLE_SECONDS   seconds to let directory enrollments propagate (default 10).
#   DELIVERY_TIMEOUT seconds to wait for a coin to arrive (default 60).
#   TIERD_BIN/TIERCTL_BIN/TIER_BIN  reuse prebuilt binaries (see build.sh);
#                    TIER_BIN is required with them, the gate drives `tier`.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$here"

project="tier-multisig-e2e"
compose_file="docker-compose.multisig.yml"
ready_timeout="${READY_TIMEOUT:-60}"
settle_seconds="${SETTLE_SECONDS:-10}"
delivery_timeout="${DELIVERY_TIMEOUT:-60}"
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
small=20                      # proposals of 1 token over a balance of 10
deposit=5000                  # bob -> multisig
payout_n=1000                 # payments in one payout list
payout_each=3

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
ms_free() {  # -> the multisig's spendable asset 0 (as the shard holds it)
  local v
  v="$(t val1 wallet multisig balance "$ms" 2>/dev/null \
    | sed -n 's/^  asset 0: \([0-9]*\) spendable.*/\1/p' | head -n1)"
  echo "${v:-0}"
}
ms_settled() {  # -> 1 when no change is on its way back and nothing is owed
  if t val1 wallet multisig balance "$ms" 2>/dev/null | grep -q "on its way back\|owed to"; then
    echo 0
  else
    echo 1
  fi
}

# Every signer takes in what it was sent (directory enrollments on first use).
sync_signers() {
  local s
  for s in $signers; do
    t "$s" wallet receive signer --wait 1 >/dev/null 2>&1 || true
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

# Wait until the multisig holds `want` spendable with nothing in flight.
wait_ms_free() {  # $1 = want
  local deadline got
  deadline=$(( $(date +%s) + delivery_timeout ))
  while :; do
    got="$(ms_free)"
    [ "$got" = "$1" ] && [ "$(ms_settled)" = 1 ] && return 0
    if [ "$(date +%s)" -ge "$deadline" ]; then
      echo "  (multisig spendable=$got want=$1)"
      t val1 wallet multisig balance "$ms" 2>&1 || true
      return 1
    fi
    sleep 1
  done
}

status_of() {  # $1 = proposal id -> its status word
  t val1 wallet multisig proposal "$ms" "$1" 2>/dev/null \
    | sed -n 's/^  #[0-9]* *\([a-z]*\) .*/\1/p' | head -n1
}

wait_status() {  # $1 = id, $2 = status
  local deadline st
  deadline=$(( $(date +%s) + delivery_timeout ))
  while :; do
    st="$(status_of "$1")"
    [ "$st" = "$2" ] && return 0
    [ "$(date +%s)" -ge "$deadline" ] && { echo "  (#$1 is ${st:-unreadable}, want $2)"; return 1; }
    sleep 1
  done
}

wait_ended() {  # $1 = id: until it is neither open nor executing
  local deadline st
  deadline=$(( $(date +%s) + delivery_timeout ))
  while :; do
    st="$(status_of "$1")"
    case "$st" in
      executed|failed|rejected|withdrawn|stale) return 0 ;;
    esac
    [ "$(date +%s)" -ge "$deadline" ] && { echo "  (#$1 is ${st:-unreadable})"; return 1; }
    sleep 1
  done
}

# Propose on $1 (signer) a payment of $2 to $3 (or "--csv <file>" as $2 $3);
# prints the output, sets `proposal` to its number.
proposal=""
propose() {
  local out
  out="$(t "$1" wallet multisig propose signer "$ms" "$3" "$2" 2>&1)" || {
    printf '%s\n' "$out"; proposal=""; return 1; }
  printf '%s\n' "$out" | tail -n 3
  proposal="$(printf '%s\n' "$out" | sed -n 's/^proposal #\([0-9]*\): .*/\1/p' | tail -n1)"
  [ -n "$proposal" ]
}
propose_csv() {  # $1 = signer, $2 = file inside the container
  local out
  out="$(t "$1" wallet multisig propose signer "$ms" --csv "$2" 2>&1)" || {
    printf '%s\n' "$out"; proposal=""; return 1; }
  printf '%s\n' "$out" | tail -n 3
  proposal="$(printf '%s\n' "$out" | sed -n 's/^proposal #\([0-9]*\): .*/\1/p' | tail -n1)"
  [ -n "$proposal" ]
}
vote() {  # $1 = signer svc, $2 = approve|reject, $3 = id
  t "$1" wallet multisig "$2" signer "$ms" "$3" --yes 2>&1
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

echo "== first connect of every identity =="
sync_signers
t bob wallet receive bob --wait 1 >/dev/null 2>&1 || true
echo "== letting directory enrollments settle (${settle_seconds}s) =="
sleep "$settle_seconds"

echo
echo "== 1. signer 1 proposes $pay1 to bob, signer 2 approves =="
if propose val1 "$pay1" "$bob_addr"; then
  ok "signer 1 opened proposal #$proposal"
else
  bad "signer 1 could not propose"
fi
first="$proposal"
if [ -n "$first" ]; then
  out="$(vote val2 approve "$first" || true)"
  printf '%s\n' "$out" | tail -n 3
  if wait_status "$first" executed; then
    ok "signer 2's approval executed it (no client submitted anything)"
  else
    bad "the approved proposal did not execute"
  fi
  if ! printf '%s\n' "$out" | grep -q "^delivered"; then
    t val2 wallet multisig deliver signer "$ms" "$first" || true
  fi
fi
if receive_until bob bob "$pay1"; then
  ok "bob received $pay1"
else
  bad "bob did not receive the multisig payment"
fi
if wait_ms_free 10; then
  ok "the change (10) is back in the multisig"
else
  bad "multisig change wrong after payment 1"
fi

echo
echo "== 2. $small approved proposals of 1 over a balance of 10 =="
ids=()
for i in $(seq 1 "$small"); do
  if propose val1 1 "$bob_addr" >/dev/null; then
    ids+=("$proposal")
  fi
done
if [ "${#ids[@]}" -eq "$small" ]; then
  ok "$small proposals open (no pending limit)"
else
  bad "only ${#ids[@]} of $small proposals opened"
fi
for id in "${ids[@]}"; do
  vote val2 approve "$id" >/dev/null || true
done
executed=0; failed=0
for id in "${ids[@]}"; do
  wait_ended "$id" || true
  case "$(status_of "$id")" in
    executed) executed=$((executed + 1)) ;;
    failed) failed=$((failed + 1)) ;;
  esac
done
if [ "$executed" -eq 10 ] && [ "$failed" -eq 10 ]; then
  ok "ten executed, ten failed for funds"
else
  bad "executed=$executed failed=$failed (want 10 and 10)"
fi
for id in "${ids[@]}"; do
  t val2 wallet multisig deliver signer "$ms" "$id" >/dev/null 2>&1 || true
done
want_bob=$((pay1 + 10))
if receive_until bob bob "$want_bob"; then
  ok "bob received exactly 10 more"
else
  bad "bob's balance after the ten payments is wrong"
fi
if wait_ms_free 0; then
  ok "the multisig is drained to 0, nothing in flight"
else
  bad "multisig balance wrong after the ten payments"
fi

echo
echo "== 3. reject: three against =="
propose val1 1 "$bob_addr" >/dev/null || true
rej="$proposal"
vote val2 reject "$rej" >/dev/null || true
vote val3 reject "$rej" >/dev/null || true
if [ "$(status_of "$rej")" = active ]; then
  ok "two against (n - t) keep it open"
else
  bad "#$rej is $(status_of "$rej") after two against"
fi
vote val4 reject "$rej" >/dev/null || true
if wait_status "$rej" rejected; then
  ok "three against reject it"
else
  bad "#$rej was not rejected"
fi

echo
echo "== 4. withdraw =="
propose val1 1 "$bob_addr" >/dev/null || true
wd="$proposal"
if t val1 wallet multisig withdraw signer "$ms" "$wd" && wait_status "$wd" withdrawn; then
  ok "the creator withdrew #$wd"
else
  bad "withdraw of #$wd failed"
fi
if vote val2 approve "$wd" >/dev/null; then
  bad "a vote on a withdrawn proposal was accepted"
else
  ok "a vote on the withdrawn proposal is refused"
fi

echo
echo "== 5. bob pays $deposit into the multisig =="
out="$(t bob wallet pay bob "$ms_addr" "$deposit" 2>&1 || true)"
printf '%s\n' "$out"
if printf '%s\n' "$out" | grep -q "^committed tx"; then
  ok "bob paid $deposit into the multisig"
else
  bad "bob's payment into the multisig failed"
fi
want_bob=$((want_bob - deposit))
if wait_ms_free "$deposit"; then
  ok "the shard took the deposit in by itself"
else
  bad "the deposit did not reach the multisig balance"
fi

echo
echo "== 6. a payout list of $payout_n payments =="
csv="$work/payout.csv"
: >"$csv"
for i in $(seq 1 "$payout_n"); do
  echo "$bob_addr,$payout_each" >>"$csv"
done
compose cp "$csv" val1:/tmp/payout.csv
if propose_csv val1 /tmp/payout.csv; then
  ok "one proposal #$proposal holds $payout_n payments"
else
  bad "the payout list was not proposed"
fi
big="$proposal"
if [ -n "$big" ]; then
  vote val3 approve "$big" | tail -n 2 || true
  if wait_status "$big" executed; then
    ok "the payout executed"
  else
    bad "the payout did not execute"
  fi
  out="$(t val3 wallet multisig deliver signer "$ms" "$big" 2>&1 || true)"
  printf '%s\n' "$out"
fi
want_bob=$((want_bob + payout_n * payout_each))
if receive_until bob bob "$want_bob"; then
  ok "bob received all $payout_n payments"
else
  bad "bob did not receive the whole payout"
fi
if wait_ms_free $((deposit - payout_n * payout_each)); then
  ok "the multisig keeps the exact rest"
else
  bad "multisig balance wrong after the payout"
fi

echo
echo "== 7. signer change: threshold 3 =="
propose val1 1 "$bob_addr" >/dev/null || true
old="$proposal"
members=()
for s in $signers; do
  members+=(--member "$(t "$s" wallet id show signer | tail -n1)")
done
out="$(t val1 wallet multisig set-config signer "$ms" --threshold 3 "${members[@]}" 2>&1 || true)"
printf '%s\n' "$out" | tail -n 3
cfg="$(printf '%s\n' "$out" | sed -n 's/^  proposal #\([0-9]*\);.*/\1/p' | head -n1)"
if [ -n "$cfg" ]; then
  vote val2 approve "$cfg" >/dev/null || true
fi
if [ -n "$cfg" ] && wait_status "$cfg" executed; then
  ok "the signer change is applied"
else
  bad "the signer change was not applied"
fi
if wait_status "$old" stale; then
  ok "the old set's open proposal is stale"
else
  bad "#$old is not stale"
fi
propose val1 1 "$bob_addr" >/dev/null || true
three="$proposal"
vote val2 approve "$three" >/dev/null || true
if [ "$(status_of "$three")" = active ]; then
  ok "two approvals no longer pass"
else
  bad "#$three is $(status_of "$three") after two approvals"
fi
vote val3 approve "$three" >/dev/null || true
if wait_status "$three" executed; then
  ok "the third approval executes it"
else
  bad "#$three did not execute with three approvals"
fi

echo
if [ "$failures" -eq 0 ]; then
  echo "multisig e2e OK: execute without clients, failed-for-funds, reject,"
  echo "withdraw, deposits, a 1000-payment payout and a signer change all held"
  echo "through the live committee and shard"
  exit 0
fi
echo "multisig e2e FAILED: $failures check(s) failed"
compose logs --tail=80 || true
exit 1
