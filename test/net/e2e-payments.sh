#!/usr/bin/env bash
# Owned-object payments gate (payments-v0). Generates a committee of three
# validators and a genesis coin owned by a payer, brings the validators up with
# that bootstrap file and a durable coin store, then:
#   1. spends the coin to a payee and asserts the transfer COMMITS (a quorum of
#      validators voted and the certificate was accepted);
#   2. spends the SAME coin again to a different payee and asserts it is
#      REJECTED (no quorum) - the coin is already spent, so no validator votes.
# Together these prove the fast-path (build -> vote -> certificate -> commit) and
# that double-spend is prevented by the validators' lock/spent store.
#
# Keys and the genesis file are generated offline with `tierctl keygen` and
# `tierctl gen-genesis` (the staged harness binary) into ./.work-payments, which
# is bind-mounted read-only into every container at /boot. Non-zero exit means
# the spend failed or the double-spend was NOT rejected.
#
# Env:
#   READY_TIMEOUT      seconds to wait for all validators to go active (default 40).
#   TIERD_BIN/TIERCTL_BIN  reuse prebuilt binaries (passed through to build.sh).
set -euo pipefail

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
network="localnet"
coin_value=1000000

echo "== generating validator keys, payer/payee keys, and the genesis file =="
rm -rf "$work"
mkdir -p "$work"

v1="$("$tierctl" keygen "$work/v1.seed")"
v2="$("$tierctl" keygen "$work/v2.seed")"
v3="$("$tierctl" keygen "$work/v3.seed")"
payer="$("$tierctl" keygen "$work/payer.seed")"
payee1="$("$tierctl" keygen "$work/payee1.seed")"
payee2="$("$tierctl" keygen "$work/payee2.seed")"

"$tierctl" gen-genesis --out "$work/genesis" --network "$network" \
  --validator "$v1" --validator "$v2" --validator "$v3" \
  --coin "$payer:$coin_value"

cat >"$work/tierd.toml" <<'EOF'
# Validator payment layer: a durable coin store inside the container. Committee 0
# and the genesis coins come from the bootstrap file (TIER_GENESIS), not here.
[payments]
store = "/var/lib/tier/coins"
EOF

echo "== bringing up 3 validators + a payer =="
compose up -d

echo "== waiting up to ${ready_timeout}s for all validators to go active =="
start=$(date +%s)
while :; do
  active=0
  for s in val1 val2 val3; do
    if compose logs "$s" 2>/dev/null | grep -q "payments: validator active"; then
      active=$((active + 1))
    fi
  done
  if [ "$active" -eq 3 ]; then
    echo "all 3 validators active in $(( $(date +%s) - start ))s"
    break
  fi
  if [ "$(( $(date +%s) - start ))" -ge "$ready_timeout" ]; then
    echo "FAIL: only $active/3 validators went active"
    compose logs --tail=40 || true
    exit 1
  fi
  sleep 1
done
# Let the QUIC listeners settle before the client dials.
sleep 2

validators=(--validator 10.79.0.11:7777 --validator 10.79.0.12:7777 \
            --validator 10.79.0.13:7777)
failures=0

echo
echo "== 1. spend coin 0 ($coin_value) -> payee1 (expect COMMIT) =="
if compose exec -T payer tierctl pay \
     --key /boot/payer.seed --coin 0 --to "$payee1" \
     --amount 400000 --fee 0 "${validators[@]}"; then
  echo "PASS: transfer committed"
else
  echo "FAIL: first spend did not commit"
  failures=$((failures + 1))
fi

echo
echo "== 2. spend the SAME coin 0 -> payee2 (expect REJECT: double-spend) =="
if compose exec -T payer tierctl pay \
     --key /boot/payer.seed --coin 0 --to "$payee2" \
     --amount 500000 --fee 0 "${validators[@]}"; then
  echo "FAIL: double-spend was accepted - the coin was spent twice"
  failures=$((failures + 1))
else
  echo "PASS: double-spend rejected (no quorum on an already-spent coin)"
fi

echo
if [ "$failures" -eq 0 ]; then
  echo "payments e2e OK: spend committed and double-spend rejected"
  exit 0
fi
echo "payments e2e FAILED: $failures check(s) failed"
exit 1
