#!/usr/bin/env bash
# Cross-node thin-client gate: `tier messenger` and `tier wallet` between clients that
# sit on DIFFERENT tierd nodes. Each client talks only to its own node's gateway
# socket; the nodes find each other's clients through the user directory
# (client-signed delegation -> enrollment -> lookup of the home node) and carry
# the sealed blob node-to-node. Nothing here hosts a user on a node.
#
#   1. alice -> bob text while bob has no session: queued in bob's home mailbox,
#      `tier messenger recv` picks it up later (OFFLINE delivery across nodes).
#   2. bob's receipt travels back to alice across nodes.
#   3. bob -> carol text while carol runs `tier messenger recv --follow` (LIVE push).
#   4. alice pays bob from a genesis coin (`tier wallet pay`): committed through
#      the committee, parcel delivered to bob's home node, bob's `wallet receive`
#      ingests it; alice keeps the change.
#   5. bob pays carol from the coin he received (MULTI-HOP); carol ingests it,
#      bob keeps the change.
#   6. alice pays bob again; bob pays carol more than either of his two coins
#      holds - one transfer with TWO INPUTS, committed by the committee.
#   7. carol, now holding two coins, merges them (`tier wallet consolidate`).
#
# Every identity is shown and addressed by its tier address (bech32m of the
# pubkey); `messenger send`, `wallet pay` and the "from" lines all use it.
#
# Topology (docker-compose.clients.yml): four validators that are also the
# communicators (directory holders); client nodes alice/bob/carol each seed a
# different validator. alice's wallet identity is the committed payer fixture
# (owner of the four genesis coins in genesis/localnet.json); every other
# identity is created fresh in the container's keystore.
#
# Env:
#   READY_TIMEOUT    seconds to wait for validators / client attach (default 60).
#   SETTLE_SECONDS   seconds to let directory enrollments propagate (default 10).
#   DELIVERY_TIMEOUT seconds to wait for a message or coin to arrive (default 40).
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

project="tier-clients-e2e"
compose_file="docker-compose.clients.yml"
ready_timeout="${READY_TIMEOUT:-60}"
settle_seconds="${SETTLE_SECONDS:-10}"
delivery_timeout="${DELIVERY_TIMEOUT:-40}"
work="$here/.work-clients"
pass="e2e-pass"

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

repo_root="$(cd "$here/../.." && pwd)"
all_vals="val1 val2 val3 val4"
coin=1000000        # each genesis coin of the payer
pay1=400000         # alice -> bob
pay2=150000         # bob -> carol
pay3=300000         # alice -> bob again
pay4=500000         # bob -> carol from both of bob's coins (250000 + 300000)

echo "== staging committed genesis + committee/payer keys =="
rm -rf "$work"; mkdir -p "$work"
cp "$here/fixtures/v1.seed" "$here/fixtures/v2.seed" "$here/fixtures/v3.seed" \
   "$here/fixtures/v4.seed" "$here/fixtures/payer.seed" "$work/"
chmod 0644 "$work"/*.seed  # read by root in the container from a ro bind
cp "$repo_root/genesis/localnet.json" "$work/genesis.json"
cat >"$work/tierd.toml" <<'EOF'
[payments]
store = "/var/lib/tier/coins"
EOF

# `tier` inside a client container, non-interactive (passphrase from env).
t() {  # $1 = service, rest = tier args
  local svc="$1"; shift
  compose exec -T -e TIER_PASSPHRASE="$pass" "$svc" tier "$@"
}

failures=0
ok()  { echo "PASS: $1"; }
bad() { echo "FAIL: $1"; failures=$((failures + 1)); }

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

connected_count() {  # $1 = service -> its connected peer count
  compose exec -T "$1" tierctl peers 2>/dev/null \
    | sed -n 's/.*connected=\([0-9]*\).*/\1/p' | head -n1
}

# Run a tier command until its output matches a pattern or the deadline passes.
# Prints the last output. Used where the first try may race directory
# enrollment (the recipient's home node is not resolvable yet).
retry_until() {  # $1 = pattern, $2 = timeout s, rest = t args
  local pat="$1" timeout="$2"; shift 2
  local deadline out
  deadline=$(( $(date +%s) + timeout ))
  while :; do
    out="$(t "$@" 2>&1 || true)"
    if printf '%s\n' "$out" | grep -q -- "$pat"; then
      printf '%s\n' "$out"; return 0
    fi
    if [ "$(date +%s)" -ge "$deadline" ]; then
      printf '%s\n' "$out"; return 1
    fi
    sleep 2
  done
}

wallet_balance() {  # $1 = service, $2 = label -> asset-0 spendable (0 if none)
  local v
  v="$(t "$1" wallet balance "$2" 2>/dev/null | sed -n 's/^asset 0: \([0-9]*\)/\1/p' | head -n1)"
  echo "${v:-0}"
}

spendable_coins() {  # $1 = service, $2 = label -> number of spendable coins
  t "$1" wallet list "$2" 2>/dev/null | grep -c ' spendable$' || true
}

# Pull payments for a wallet until its balance reaches `want`.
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

# Commit a payment and make sure the parcel reached tierd for the recipient;
# if the recipient was not resolvable at pay time, resend until it is.
pay() {  # $1 svc, $2 label, $3 to-pubkey, $4 amount
  local out
  if ! out="$(t "$1" wallet pay "$2" "$3" "$4" 2>&1)"; then
    printf '%s\n' "$out"; return 1
  fi
  printf '%s\n' "$out"
  if printf '%s\n' "$out" | grep -q "run \`tier wallet resend\` for the rest"; then
    echo "  parcel pending at pay time; resending"
    retry_until "^resent " "$delivery_timeout" "$1" wallet resend "$2" || return 1
  fi
  return 0
}

echo "== bringing up 4 validators + alice/bob/carol client nodes =="
compose up -d
wait_active 4 || exit 1

echo "== waiting up to ${ready_timeout}s for the client nodes to attach =="
astart=$(date +%s)
while :; do
  ac="$(connected_count alice)"; bc="$(connected_count bob)"; cc="$(connected_count carol)"
  if [ "${ac:-0}" -ge 1 ] && [ "${bc:-0}" -ge 1 ] && [ "${cc:-0}" -ge 1 ]; then
    echo "clients attached (alice=$ac bob=$bc carol=$cc)"
    break
  fi
  if [ "$(( $(date +%s) - astart ))" -ge "$ready_timeout" ]; then
    echo "FAIL: clients did not attach (alice=${ac:-0} bob=${bc:-0} carol=${cc:-0})"
    compose logs --tail=40 || true
    exit 1
  fi
  sleep 1
done

echo "== creating identities (messenger + wallet keystores) =="
alice_pk="$(t alice messenger id new alice | tail -n1)"
bob_pk="$(t bob messenger id new bob | tail -n1)"
carol_pk="$(t carol messenger id new carol | tail -n1)"
alice_wpk="$(t alice wallet id import alice /boot/payer.seed | tail -n1)"
bob_wpk="$(t bob wallet id new bob | tail -n1)"
carol_wpk="$(t carol wallet id new carol | tail -n1)"
for v in alice_pk bob_pk carol_pk alice_wpk bob_wpk carol_wpk; do
  echo "$v=${!v}"
  if ! [[ "${!v}" =~ ^[02-9ac-hj-np-z]{58}$ ]]; then  # tier address (bech32m)
    echo "FAIL: could not create identity $v"; exit 1
  fi
done

# Each identity connects once: authenticates, delegates to its node, publishes
# its record. After that it can be offline - its node keeps it enrolled.
echo "== first connect of every identity (delegate + register) =="
for pair in "alice alice" "bob bob" "carol carol"; do
  set -- $pair
  t "$1" messenger recv "$2" --wait 1 >/dev/null 2>&1 || true
  t "$1" wallet receive "$2" --wait 1 >/dev/null 2>&1 || true
done
echo "== letting directory enrollments settle (${settle_seconds}s) =="
sleep "$settle_seconds"

echo
step "alice -> bob (bob offline), queued at bob's node"
text1="hello-bob-$RANDOM$RANDOM"
if retry_until "^sent " "$delivery_timeout" alice messenger send alice "$bob_pk" "$text1"; then
  ok "alice's node accepted the message for bob"
else
  bad "alice could not send to bob (recipient not resolved across nodes)"
fi
got=""
deadline=$(( $(date +%s) + delivery_timeout ))
while [ "$(date +%s)" -lt "$deadline" ]; do
  out="$(t bob messenger recv bob --wait 3 2>/dev/null || true)"
  got="$got$out"
  printf '%s\n' "$got" | grep -q "from $alice_pk .*: $text1" && break
done
if printf '%s\n' "$got" | grep -q "from $alice_pk .*: $text1"; then
  ok "bob received alice's message from his mailbox"
else
  bad "bob did not receive alice's message"
fi

echo
step "bob's receipt reaches alice"
if retry_until "receipt from $bob_pk" "$delivery_timeout" alice messenger recv alice --wait 3 >/dev/null; then
  ok "alice got bob's delivery receipt"
else
  bad "alice did not get bob's receipt"
fi

echo
step "bob -> carol while carol is online (--follow)"
compose exec -d -e TIER_PASSPHRASE="$pass" carol sh -c \
  "tier messenger recv carol --follow > /tmp/carol-msg.log 2>&1"
sleep 2
text3="hello-carol-$RANDOM$RANDOM"
if retry_until "^sent " "$delivery_timeout" bob messenger send bob "$carol_pk" "$text3" >/dev/null; then
  ok "bob's node accepted the message for carol"
else
  bad "bob could not send to carol"
fi
deadline=$(( $(date +%s) + delivery_timeout ))
live=0
while [ "$(date +%s)" -lt "$deadline" ]; do
  if compose exec -T carol grep -q "from $bob_pk .*: $text3" /tmp/carol-msg.log 2>/dev/null; then
    live=1; break
  fi
  sleep 1
done
if [ "$live" = 1 ]; then
  ok "carol's live session got bob's message"
else
  bad "carol's live session did not get bob's message"
  compose exec -T carol cat /tmp/carol-msg.log 2>/dev/null || true
fi
compose exec -T carol pkill -f 'messenger recv' >/dev/null 2>&1 || true

echo
step "alice pays bob from a genesis coin"
alice_start="$(wallet_balance alice alice)"
echo "alice balance: $alice_start"
if [ "$alice_start" -lt "$coin" ]; then
  bad "alice's wallet does not see the genesis coins (balance $alice_start)"
fi
if pay alice alice "$bob_wpk" "$pay1"; then
  ok "alice committed the payment and handed the parcel to tierd"
else
  bad "alice's payment failed"
fi
if receive_until bob bob "$pay1"; then
  ok "bob received and ingested $pay1"
else
  bad "bob did not receive the payment"
fi
want_alice=$((alice_start - pay1))
got_alice="$(wallet_balance alice alice)"
if [ "$got_alice" = "$want_alice" ]; then
  ok "alice keeps the change (balance $want_alice)"
else
  bad "alice balance wrong (got $got_alice, want $want_alice)"
fi

echo
step "bob pays carol from the coin he received"
if pay bob bob "$carol_wpk" "$pay2"; then
  ok "bob committed the multi-hop payment"
else
  bad "bob's payment failed"
fi
if receive_until carol carol "$pay2"; then
  ok "carol received and ingested $pay2"
else
  bad "carol did not receive the payment"
fi
want_bob=$((pay1 - pay2))
got_bob="$(wallet_balance bob bob)"
if [ "$got_bob" = "$want_bob" ]; then
  ok "bob keeps the change (balance $want_bob)"
else
  bad "bob balance wrong (got $got_bob, want $want_bob)"
fi

echo
step "a two-input payment: bob pays carol from both of his coins"
if pay alice alice "$bob_wpk" "$pay3"; then
  ok "alice paid bob again"
else
  bad "alice's second payment failed"
fi
want_bob=$((pay1 - pay2 + pay3))
if receive_until bob bob "$want_bob"; then
  ok "bob holds two coins ($((pay1 - pay2)) + $pay3)"
else
  bad "bob did not receive the second payment"
fi
if out="$(pay bob bob "$carol_wpk" "$pay4")"; then
  printf '%s\n' "$out"
  ok "bob committed a payment of $pay4 from two coins"
else
  printf '%s\n' "$out"
  bad "bob's two-input payment failed"
fi
want_carol=$((pay2 + pay4))
if receive_until carol carol "$want_carol"; then
  ok "carol received $pay4 (balance $want_carol)"
else
  bad "carol did not receive the two-input payment"
fi
want_bob=$((want_bob - pay4))
got_bob="$(wallet_balance bob bob)"
if [ "$got_bob" = "$want_bob" ] && [ "$(spendable_coins bob bob)" = 1 ]; then
  ok "bob: both coins spent, one change coin of $want_bob"
else
  bad "bob after the two-input payment: balance $got_bob (want $want_bob), $(spendable_coins bob bob) coin(s) (want 1)"
fi

echo
step "carol merges her two coins into one"
if [ "$(spendable_coins carol carol)" != 2 ]; then
  bad "carol should hold two coins before the merge (has $(spendable_coins carol carol))"
fi
if t carol wallet consolidate carol; then
  ok "carol's merge committed"
else
  bad "carol's merge failed"
fi
got_carol="$(wallet_balance carol carol)"
if [ "$got_carol" = "$want_carol" ] && [ "$(spendable_coins carol carol)" = 1 ]; then
  ok "carol holds one coin of $want_carol"
else
  bad "carol after the merge: balance $got_carol (want $want_carol), $(spendable_coins carol carol) coin(s) (want 1)"
fi

echo
if [ "$failures" -eq 0 ]; then
  echo "clients e2e OK: messages (offline + live), receipts and payments"
  echo "(genesis, multi-hop, two-input, merge) all crossed nodes"
  exit 0
fi
echo "clients e2e FAILED: $failures check(s) failed"
compose logs --tail=80 alice bob carol || true
exit 1
