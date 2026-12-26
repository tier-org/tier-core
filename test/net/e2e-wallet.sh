#!/usr/bin/env bash
# Owned-object wallet + payment-delivery gate (payments-v0 P3/P4). Proves the
# persistent wallet and over-the-wire payment delivery end to end:
#
#   1. payer spends a GENESIS coin to bob and delivers the parcel over the
#      messaging path; bob's `wallet receive` ingests it and `wallet balance`
#      shows the coin (DELIVERY + INGEST).
#   2. bob spends the coin he RECEIVED (a transaction input, not genesis) to
#      carol and delivers it; carol ingests it, and bob keeps the change
#      (MULTI-HOP spend of a non-genesis coin).
#   3. a stale copy of bob's wallet (taken before hop 2) tries to spend the same
#      received coin again in a different transfer (another amount; the very
#      same transfer would just replay hop 2's tx); the validators reject it -
#      the coin is already spent
#      (DOUBLE-SPEND of a received coin is refused, same guard as the safety
#      gate, now reached through the wallet).
#   4. bob pays carol again while carol is OFFLINE; the parcel is dropped on the
#      wire (no keeper/queue in v0) and held in bob's outgoing queue. carol comes
#      back online and `wallet resend` re-delivers it (OFFLINE + SENDER RETRY).
#
# Four validators (committee 0, strict >2/3 quorum = 3) double as communicators
# so the client nodes resolve each other's user ids. In v0 the spend key is the
# node identity key, so a recipient's user id equals its coin-owner id: `wallet
# pay --to <user-id>` both routes the parcel and names the coin owner.
#
# The committee + payer are committed fixtures (test/net/fixtures/*.seed) whose
# public keys are in the committed genesis (genesis/localnet.json). bob and carol
# get fresh keys minted here (they are not in genesis - they receive coins over
# the wire). Non-zero exit means delivery, multi-hop, or the double-spend guard
# failed.
#
# Env:
#   READY_TIMEOUT   seconds to wait for validators to go active (default 40).
#   SETTLE_SECONDS  seconds to let user enrollments propagate (default 12).
#   INGEST_TIMEOUT  seconds to wait for a delivered coin to appear (default 30).
#   TIERD_BIN/TIERCTL_BIN  reuse prebuilt binaries (passed through to build.sh).
set -euo pipefail

# step <title>: a numbered step header, "N/total" with the total counted from
# this script's own `step` lines, so it cannot go stale when steps change.
step_total="$(grep -c '^step ' "${BASH_SOURCE[0]}")"
step_n=0
step() { step_n=$((step_n + 1)); echo "== $step_n/$step_total. $* =="; }

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$here"

project="tier-wallet-e2e"
compose_file="docker-compose.wallet.yml"
ready_timeout="${READY_TIMEOUT:-40}"
settle_seconds="${SETTLE_SECONDS:-12}"
ingest_timeout="${INGEST_TIMEOUT:-30}"
work="$here/.work-wallet"

compose() { docker compose -p "$project" -f "$compose_file" "$@"; }

cleanup() {
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

"$here/build.sh"

tierctl="$here/bin/tierctl"
repo_root="$(cd "$here/../.." && pwd)"
all_vals="val1 val2 val3 val4"
validators=(--validator 10.79.1.11:7777 --validator 10.79.1.12:7777 \
            --validator 10.79.1.13:7777 --validator 10.79.1.14:7777)
coin_amount=1000000
hop1=400000   # payer -> bob
hop2=150000   # bob -> carol (bob keeps hop1 - hop2 change)
hop3=50000    # bob -> carol again while carol is OFFLINE (resent later)

echo "== staging committed genesis + committee/payer keys, minting bob/carol =="
rm -rf "$work"; mkdir -p "$work"
cp "$here/fixtures/v1.seed" "$here/fixtures/v2.seed" "$here/fixtures/v3.seed" \
   "$here/fixtures/v4.seed" "$here/fixtures/payer.seed" "$work/"
cp "$repo_root/genesis/localnet.json" "$work/genesis.json"
cat >"$work/tierd.toml" <<'EOF'
[payments]
store = "/var/lib/tier/coins"
EOF

# A 32-byte Ed25519 seed written as a binary file (for --key) whose hex is
# printed (for `tierctl user add`). bob and carol are born here.
mk_seed() {  # $1 = binary outfile -> prints 64-hex seed
  head -c 32 /dev/urandom >"$1"
  od -An -v -tx1 "$1" | tr -d ' \n'
}
bob_seed_hex="$(mk_seed "$work/bob.seed")"
carol_seed_hex="$(mk_seed "$work/carol.seed")"
# The payer's user identity is its committed seed; its user id is the genesis
# coin owner (31adec... in genesis/localnet.json).
payer_seed_hex="$(od -An -v -tx1 "$work/payer.seed" | tr -d ' \n')"

wait_active() {  # $1 = required cumulative "validator active" count
  local want="$1" start n c s
  start=$(date +%s)
  while :; do
    n=0
    for s in $all_vals; do
      c=$(compose logs "$s" 2>/dev/null | grep -c "payments: validator active" || true)
      n=$((n + c))
    done
    [ "$n" -ge "$want" ] && { echo "validators active ($n>=$want)"; return 0; }
    [ "$(( $(date +%s) - start ))" -ge "$ready_timeout" ] && {
      echo "FAIL: active=$n want>=$want"; compose logs --tail=60 || true; return 1; }
    sleep 1
  done
}

# `tierctl user add <seed-hex>` on a service, returning the hosted user id.
add_user() {  # $1 = service, $2 = seed hex
  compose exec -T "$1" tierctl user add "$2" 2>/dev/null \
    | sed -n 's/^user \([0-9a-f]\{64\}\).*/\1/p' | head -n1
}

# Spendable TIER total a wallet reports (0 if none).
balance0() {  # $1 = service, $2 = seed path, $3 = db path
  compose exec -T "$1" tierctl wallet balance --key "$2" --wallet "$3" \
    2>/dev/null | sed -n 's/^asset TIER: \([0-9]*\)/\1/p' | head -n1
}

poll_balance0() {  # $1 svc, $2 seed, $3 db, $4 want -> 0 if reached
  local deadline got
  deadline=$(( $(date +%s) + ingest_timeout ))
  while :; do
    got="$(balance0 "$1" "$2" "$3")"
    [ "${got:-0}" = "$4" ] && return 0
    [ "$(date +%s)" -ge "$deadline" ] && { echo "  (balance=$got want=$4)"; return 1; }
    sleep 1
  done
}

start_receive() {  # $1 svc, $2 seed, $3 db, $4 user
  compose exec -d "$1" sh -c \
    "tierctl wallet receive --key $2 --wallet $3 --user $4 > /tmp/recv.log 2>&1"
}
stop_receive() { compose exec -T "$1" pkill -f 'wallet receive' >/dev/null 2>&1 || true; }

connected_count() {  # $1 = service -> prints its connected peer count
  compose exec -T "$1" tierctl peers 2>/dev/null \
    | sed -n 's/.*connected=\([0-9]*\).*/\1/p' | head -n1
}

echo "== bringing up 4 validators + payer + bob + carol =="
compose up -d
echo "== waiting up to ${ready_timeout}s for validators to go active =="
wait_active 4 || exit 1

# Delivery rides the messaging mesh, so the clients must actually attach to the
# backbone before any user is hosted or any parcel is sent.
echo "== waiting up to ${ready_timeout}s for payer/bob/carol to attach =="
astart=$(date +%s)
while :; do
  pc="$(connected_count payer)"; bc="$(connected_count bob)"; cc="$(connected_count carol)"
  if [ "${pc:-0}" -ge 1 ] && [ "${bc:-0}" -ge 1 ] && [ "${cc:-0}" -ge 1 ]; then
    echo "clients attached (payer=$pc bob=$bc carol=$cc) in $(( $(date +%s) - astart ))s"
    break
  fi
  if [ "$(( $(date +%s) - astart ))" -ge "$ready_timeout" ]; then
    echo "FAIL: clients did not attach (payer=${pc:-0} bob=${bc:-0} carol=${cc:-0})"
    compose logs --tail=40 || true
    exit 1
  fi
  sleep 1
done
sleep 2

failures=0
ok()  { echo "PASS: $1"; }
bad() { echo "FAIL: $1"; failures=$((failures + 1)); }

echo "== hosting user identities =="
payer_user="$(add_user payer "$payer_seed_hex")"
bob_user="$(add_user bob "$bob_seed_hex")"
carol_user="$(add_user carol "$carol_seed_hex")"
echo "payer_user=$payer_user"
echo "bob_user=$bob_user"
echo "carol_user=$carol_user"
if [ -z "$payer_user" ] || [ -z "$bob_user" ] || [ -z "$carol_user" ]; then
  echo "FAIL: could not host a user identity"; exit 1
fi

# bob and carol subscribe + ingest; enrollment must settle before the first send.
start_receive bob /boot/bob.seed /tmp/bob.db "$bob_user"
start_receive carol /boot/carol.seed /tmp/carol.db "$carol_user"
echo "== letting user enrollments settle (${settle_seconds}s) =="
sleep "$settle_seconds"

echo
step "payer spends a genesis coin -> bob, delivered over the wire"
if compose exec -T payer tierctl wallet pay \
     --key /boot/payer.seed --wallet /tmp/payer.db \
     --from-user "$payer_user" --to "$bob_user" \
     --amount "$hop1" --fee 0 "${validators[@]}"; then
  ok "payer committed the spend"
else
  bad "payer could not commit the spend"
fi
if poll_balance0 bob /boot/bob.seed /tmp/bob.db "$hop1"; then
  ok "bob received and ingested the coin ($hop1)"
else
  bad "bob did not receive the coin"
fi

# Freeze bob's wallet so the DB is quiescent for the copy and the next spend.
stop_receive bob
sleep 1
echo "-- snapshotting bob's wallet BEFORE he spends (for the stale double-spend) --"
# The wallet DB is SQLite in WAL mode and `receive` was killed, not closed, so
# the received coin may still sit in bob.db-wal: copy it (and -shm) with the
# DB, or the snapshot has no coin and step 3 fails locally for the wrong reason.
compose exec -T bob sh -c 'cp /tmp/bob.db /tmp/bob-stale.db &&
  for s in -wal -shm; do
    if [ -f "/tmp/bob.db$s" ]; then cp "/tmp/bob.db$s" "/tmp/bob-stale.db$s"; fi
  done'
stale_balance="$(balance0 bob /boot/bob.seed /tmp/bob-stale.db)"
if [ "${stale_balance:-0}" = "$hop1" ]; then
  ok "stale snapshot holds the received coin ($hop1)"
else
  bad "stale snapshot lacks the received coin (balance ${stale_balance:-0}, want $hop1)"
fi

echo
step "bob spends the RECEIVED coin -> carol (multi-hop), delivered"
if compose exec -T bob tierctl wallet pay \
     --key /boot/bob.seed --wallet /tmp/bob.db \
     --from-user "$bob_user" --to "$carol_user" \
     --amount "$hop2" --fee 0 "${validators[@]}"; then
  ok "bob committed the multi-hop spend"
else
  bad "bob could not spend the received coin"
fi
if poll_balance0 carol /boot/carol.seed /tmp/carol.db "$hop2"; then
  ok "carol received and ingested the coin ($hop2)"
else
  bad "carol did not receive the coin"
fi
stop_receive carol
sleep 1
bob_change=$((hop1 - hop2))
got_change="$(balance0 bob /boot/bob.seed /tmp/bob.db)"
if [ "${got_change:-0}" = "$bob_change" ]; then
  ok "bob keeps the change ($bob_change)"
else
  bad "bob change wrong (got ${got_change:-0}, want $bob_change)"
fi

echo
step "stale copy of bob's wallet re-spends the same received coin (expect REJECT)"
# A DIFFERENT transfer of the same coin (another amount, so another tx hash):
# re-sending the identical hop-2 transfer would only replay the already
# committed tx, which validators re-vote idempotently - no new coins, and not a
# double spend. The refusal must come from the validators, not from the wallet
# itself (a snapshot without the coin fails locally with "no single spendable
# coin").
if stale_out="$(compose exec -T bob tierctl wallet pay \
     --key /boot/bob.seed --wallet /tmp/bob-stale.db \
     --from-user "$bob_user" --to "$carol_user" \
     --amount "$((hop2 + 1))" --fee 0 "${validators[@]}" 2>&1)"; then
  echo "$stale_out"
  bad "stale wallet re-spent an already-spent coin"
else
  echo "$stale_out"
  if printf '%s\n' "$stale_out" | grep -q 'no single spendable coin'; then
    bad "stale spend refused by the wallet itself, the validators were not asked"
  else
    ok "stale double-spend of the received coin rejected by the validators"
  fi
fi

echo
step "bob pays carol while carol is OFFLINE, then resends when she returns"
# carol's `wallet receive` is already stopped (step 2). In v0 there is no keeper
# and no offline queue, so a parcel sent now is dropped on the wire; the sender
# holds it in its outgoing queue and must resend. bob is the sender (his receive
# is stopped too, which does not matter - sending needs only a hosted user).
carol_before="$(balance0 carol /boot/carol.seed /tmp/carol.db)"
if compose exec -T bob tierctl wallet pay \
     --key /boot/bob.seed --wallet /tmp/bob.db \
     --from-user "$bob_user" --to "$carol_user" \
     --amount "$hop3" --fee 0 "${validators[@]}"; then
  ok "bob committed the spend to the offline recipient"
else
  bad "bob could not commit the spend to the offline recipient"
fi
sleep 3
carol_after_pay="$(balance0 carol /boot/carol.seed /tmp/carol.db)"
if [ "${carol_after_pay:-0}" = "${carol_before:-0}" ]; then
  ok "offline recipient did not receive yet (balance still ${carol_before:-0})"
else
  bad "offline recipient balance changed without resend (${carol_before:-0} -> ${carol_after_pay:-0})"
fi

# carol comes back online; let her re-enroll, then bob resends from his queue.
start_receive carol /boot/carol.seed /tmp/carol.db "$carol_user"
echo "== carol back online; letting her re-enroll (${settle_seconds}s) =="
sleep "$settle_seconds"
if compose exec -T bob tierctl wallet resend \
     --key /boot/bob.seed --wallet /tmp/bob.db | grep -q "delivered"; then
  ok "bob resent the pending parcel"
else
  bad "bob resend did not report a delivery"
fi
carol_final=$((hop2 + hop3))
if poll_balance0 carol /boot/carol.seed /tmp/carol.db "$carol_final"; then
  ok "carol received the resent coin (total $carol_final)"
else
  bad "carol did not receive the resent coin"
fi
stop_receive carol

echo
if [ "$failures" -eq 0 ]; then
  echo "wallet e2e OK: over-the-wire delivery, multi-hop spend of a received coin,"
  echo "double-spend rejection of a received coin, and offline-then-resend delivery"
  echo "all held"
  exit 0
fi
echo "wallet e2e FAILED: $failures check(s) failed"
exit 1
