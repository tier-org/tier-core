#!/usr/bin/env bash
# Owned-object payments safety gate (payments-v0). Generates a committee of FOUR
# equal-weight validators (strict >2/3 quorum = 3, so f=1) and four genesis
# coins owned by a payer, brings the validators up with that bootstrap file and
# a durable coin store, then exercises the full fast-path safety matrix. Each
# test spends its own coin, so the tests do not interfere.
#
#   1. spend coin 0 -> payee1 and assert it COMMITS (4/4 vote, certificate
#      accepted);
#   2. spend coin 0 AGAIN -> payee2 and assert it is REJECTED (already spent, no
#      validator votes, no quorum) - sequential double-spend;
#   3. durability: spend coin 1 -> payee1 (commit), RESTART every validator,
#      wait for them to go active again, then re-spend coin 1 and assert it is
#      REJECTED - the spent state survived the restart (LMDB store);
#   4. fault tolerance: stop val4, spend coin 2 -> payee1 with only three
#      validators reachable and assert it COMMITS (3 of 4 is quorum), then bring
#      val4 back;
#   5. concurrent conflicting double-spend: race two spends of coin 3 (-> payee1
#      and -> payee2) at the same time and assert AT MOST ONE commits (first
#      lock wins per validator; a 2:2 split leaves the coin frozen). Then spend
#      coin 3 -> payee3 and assert it is REJECTED (the coin is spent or locked
#      either way).
#
# Together these prove: the fast path (build -> vote -> certificate -> commit),
# that double-spend is prevented by the per-coin lock/spent store both
# sequentially and concurrently, that the store is durable across a restart, and
# that the committee tolerates one offline member.
#
# The committee and payer are committed, fixed fixtures (test/net/fixtures/*.seed)
# whose public keys are the ones in the committed genesis (genesis/localnet.json);
# both are copied into ./.work-payments and bind-mounted read-only into every
# container at /boot, so every run and every validator uses the identical
# bootstrap. Only the payees (not part of genesis) are minted per run with
# `tierctl keygen`. Non-zero exit means a safety property did not hold.
#
# Env:
#   READY_TIMEOUT      seconds to wait for validators to go active (default 40).
#   TIERD_BIN/TIERCTL_BIN  reuse prebuilt binaries (passed through to build.sh).
set -euo pipefail

# step <title>: a numbered step header, "N/total" with the total counted from
# this script's own `step` lines, so it cannot go stale when steps change.
step_total="$(grep -c '^step ' "${BASH_SOURCE[0]}")"
step_n=0
step() { step_n=$((step_n + 1)); echo "== $step_n/$step_total. $* =="; }

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$here"

project="tier-payments-e2e"
compose_file="docker-compose.payments.yml"
ready_timeout="${READY_TIMEOUT:-40}"
work="$here/.work-payments"

compose() { docker compose -p "$project" -f "$compose_file" "$@"; }

cleanup() {
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

"$here/build.sh"

tierctl="$here/bin/tierctl"
repo_root="$(cd "$here/../.." && pwd)"
amount=400000

echo "== staging committed genesis + fixed committee/payer keys, minting payees =="
rm -rf "$work"
mkdir -p "$work"

# The committee and payer are fixed, committed fixtures whose public keys are
# the ones in the committed genesis file - no key generation or genesis building
# happens here, so every run (and every validator) uses the identical bootstrap,
# exactly as a real network does.
cp "$here/fixtures/v1.seed" "$here/fixtures/v2.seed" "$here/fixtures/v3.seed" \
   "$here/fixtures/v4.seed" "$here/fixtures/payer.seed" "$work/"
cp "$repo_root/genesis/localnet.json" "$work/genesis.json"

# Recipients are not part of genesis (a coin can be sent to any key), so mint
# fresh payee keys here. Four genesis coins (output indices 0..3), all owned by
# the payer, one per independent test so the tests never contend for one coin.
payee1="$("$tierctl" keygen "$work/payee1.seed")"
payee2="$("$tierctl" keygen "$work/payee2.seed")"
payee3="$("$tierctl" keygen "$work/payee3.seed")"

cat >"$work/tierd.toml" <<'EOF'
# Validator payment layer: a durable coin store inside the container. Committee 0
# and the genesis coins come from the bootstrap file (TIER_GENESIS), not here.
[payments]
store = "/var/lib/tier/coins"
EOF

validators=(--validator 10.79.6.11:7777 --validator 10.79.6.12:7777 \
            --validator 10.79.6.13:7777 --validator 10.79.6.14:7777)
all_vals="val1 val2 val3 val4"

# Cumulative count of "validator active" log lines we expect across all
# validators. A fresh boot adds one per validator; every (re)start adds more,
# and `docker compose logs` keeps the full history, so we wait for the running
# total rather than a per-instance flag.
active_want=0

wait_active() {  # $1 = required cumulative count across val1..val4
  local want="$1" start now n c s
  start=$(date +%s)
  while :; do
    n=0
    for s in $all_vals; do
      c=$(compose logs "$s" 2>/dev/null | grep -c "payments: validator active" || true)
      n=$((n + c))
    done
    if [ "$n" -ge "$want" ]; then
      echo "validators active (cumulative $n >= $want) in $(( $(date +%s) - start ))s"
      return 0
    fi
    now=$(date +%s)
    if [ "$((now - start))" -ge "$ready_timeout" ]; then
      echo "FAIL: cumulative active=$n, want >=$want"
      compose logs --tail=60 || true
      return 1
    fi
    sleep 1
  done
}

# Run `tierctl pay` from the payer container. Args: <coin> <payee-hex>.
pay() {
  compose exec -T payer tierctl pay \
    --key /boot/payer.seed --coin "$1" --to "$2" \
    --amount "$amount" --fee 0 "${validators[@]}"
}

echo "== bringing up 4 validators + a payer =="
compose up -d
active_want=4
echo "== waiting up to ${ready_timeout}s for all validators to go active =="
wait_active "$active_want" || exit 1
# Let the QUIC listeners settle before the client dials.
sleep 2

failures=0
ok()   { echo "PASS: $1"; }
bad()  { echo "FAIL: $1"; failures=$((failures + 1)); }

echo
step "spend coin 0 -> payee1 (expect COMMIT)"
if pay 0 "$payee1"; then ok "transfer committed"
else bad "first spend did not commit"; fi

echo
step "spend the SAME coin 0 -> payee2 (expect REJECT: sequential double-spend)"
if pay 0 "$payee2"; then bad "sequential double-spend was accepted"
else ok "sequential double-spend rejected"; fi

echo
step "durability: spend coin 1 -> payee1, restart all validators, re-spend (expect REJECT)"
if pay 1 "$payee1"; then ok "coin 1 committed before restart"
else bad "coin 1 spend did not commit before restart"; fi
echo "-- restarting every validator --"
compose restart $all_vals
active_want=$((active_want + 4))
wait_active "$active_want" || exit 1
sleep 2
if pay 1 "$payee2"; then bad "spent coin was spendable after restart (store not durable)"
else ok "spent coin still rejected after restart (store durable)"; fi

echo
step "fault tolerance: stop val4, spend coin 2 -> payee1 with 3/4 reachable (expect COMMIT)"
compose stop val4
sleep 1
if pay 2 "$payee1"; then ok "quorum of 3 of 4 committed with one validator offline"
else bad "spend did not commit with 3 of 4 validators (quorum should hold)"; fi
echo "-- bringing val4 back --"
compose start val4
active_want=$((active_want + 1))
wait_active "$active_want" || exit 1
sleep 2

echo
step "concurrent conflicting double-spend: race coin 3 -> payee1 vs payee2 (expect <=1 commit)"
r1="$work/race1.out"; r2="$work/race2.out"
pay 3 "$payee1" >"$r1" 2>&1 & p1=$!
pay 3 "$payee2" >"$r2" 2>&1 & p2=$!
rc1=0; wait "$p1" || rc1=$?
rc2=0; wait "$p2" || rc2=$?
echo "-- race 1 (payee1) rc=$rc1 --"; sed 's/^/   /' "$r1" || true
echo "-- race 2 (payee2) rc=$rc2 --"; sed 's/^/   /' "$r2" || true
commits=0
[ "$rc1" -eq 0 ] && commits=$((commits + 1))
[ "$rc2" -eq 0 ] && commits=$((commits + 1))
if [ "$commits" -le 1 ]; then
  ok "at most one of the racing spends committed ($commits/2)"
else
  bad "both racing spends committed - the coin was spent twice"
fi
echo "-- follow-up: spend coin 3 -> payee3 (expect REJECT: spent or frozen) --"
if pay 3 "$payee3"; then bad "coin 3 was spendable after the conflicting race"
else ok "coin 3 rejected after the race (spent or locked)"; fi

echo
if [ "$failures" -eq 0 ]; then
  echo "payments e2e OK: commit, sequential + concurrent double-spend, durability, and quorum fault tolerance all held"
  exit 0
fi
echo "payments e2e FAILED: $failures check(s) failed"
exit 1
