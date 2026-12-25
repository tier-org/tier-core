#!/usr/bin/env bash
# Instruments gate: a token's full life through the live committee with the
# `tier` client, as on mainnet. The instrument lives in the registry shard;
# its coins move by ordinary transfers the validators check against it.
#
#   1. an issuer creates an instrument (freezable, seizable, pausable, capped);
#      `show` reads it back from the registry.
#   2. the first mint to bob: recorded in the registry, delivered by a transfer.
#   3. bob pays part of it on (--asset; a fee is refused: fees are TIER).
#   4. an additional mint from a CSV list; a mint over the cap is refused.
#   5. freeze: bob's payment is refused; thaw: the held spend commits.
#   6. pause: bob's payment is refused; only the freeze authority may pause;
#      unpause: the held spend commits.
#   7. the update authority changes the metadata.
#   8. bob burns some (sent to the burn address).
#   9. the mint authority handed to the genesis multisig: a signer's mint is a
#      proposal, another signer's approval applies and delivers it.
#  10. a seizure by the issuer's key of a frozen bob's coin, with the coin's
#      commit bob exported.
#  11. the freeze authority handed to the multisig: a seizure and a thaw, each
#      proposed by one signer and applied by another's approval.
#  12. the update authority renounced (only with --yes): no update after it.
#
# Topology (docker-compose.instruments.yml): four validators (validator roles
# plus keeper) and one client node, bob. Keys and genesis are the playground's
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

project="tier-instruments-e2e"
compose_file="docker-compose.instruments.yml"
ready_timeout="${READY_TIMEOUT:-60}"
settle_seconds="${SETTLE_SECONDS:-10}"
delivery_timeout="${DELIVERY_TIMEOUT:-90}"
work="$here/.work-instruments"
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

cap=1000000

echo "== staging the node configs =="
rm -rf "$work"; mkdir -p "$work"
seeds='["10.79.7.11:7777", "10.79.7.12:7777", "10.79.7.13:7777", "10.79.7.14:7777"]'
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

# Every `tier` run since the last PASS/FAIL, with its full stdout and stderr:
# printed whole under a FAIL, so the cause is visible even where a step
# discards the output or only greps it.
check_log="$work/check.log"
: >"$check_log"

t() {  # $1 = service, rest = tier args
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

# run <cmd...>: the command's output (stdout + stderr) in $out, printed;
# true when it exited 0.
out=""
run() {
  local rc=0
  out="$("$@" 2>&1)" || rc=$?
  printf '%s\n' "$out"
  return "$rc"
}
has() { grep -q -- "$1" <<<"$out"; }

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

# Spendable amount of the instrument of a wallet identity (0 if none).
held() {  # $1 = service, $2 = label
  local v
  v="$(t "$1" wallet balance "$2" 2>/dev/null \
    | sed -n "s/^asset $asset: \([0-9]*\).*/\1/p" | head -n1)"
  echo "${v:-0}"
}

receive_until() {  # $1 svc, $2 label, $3 want
  local deadline got
  deadline=$(( $(date +%s) + delivery_timeout ))
  while :; do
    t "$1" wallet receive "$2" --wait 3 >/dev/null 2>&1 || true
    got="$(held "$1" "$2")"
    [ "$got" = "$3" ] && return 0
    [ "$(date +%s)" -ge "$deadline" ] && { echo "  (held=$got want=$3)"; return 1; }
  done
}

# A spendable coin of the instrument bob holds with this amount.
bob_coin() {  # $1 = amount
  t bob wallet list bob 2>/dev/null \
    | awk -v a="asset=$asset" -v m="amount=$1" '$2 == a && $3 == m && /spendable/ {print $1; exit}'
}

# The proposal id (8 hex) in $out.
proposal_id() { sed -n 's/^proposal \([0-9a-f]\{8\}\) .*/\1/p' <<<"$out" | tail -n1; }

echo "== bringing up 4 validators + bob =="
compose up -d
wait_logs "payments: validator active" "payments active" || exit 1
wait_logs "shard: multisig registry active" "registry shard active" || exit 1
wait_logs "keeper: storing records" "keeper role active" || exit 1

echo "== waiting up to ${ready_timeout}s for bob to attach =="
start=$(date +%s)
until [ "$(connected_count bob)" -ge 1 ] 2>/dev/null; do
  if [ "$(( $(date +%s) - start ))" -ge "$ready_timeout" ]; then
    echo "FAIL: bob did not attach"; compose logs --tail=40 bob || true; exit 1
  fi
  sleep 1
done

echo "== identities: the signers, the issuer (val1), bob =="
for s in $signers; do
  a="$(t "$s" wallet id import signer /etc/tier/keys/signer.seed | tail -n1)"
  echo "$s signer=$a"
done
issuer_addr="$(t val1 wallet id new issuer | tail -n1)"
bob_addr="$(t bob wallet id import bob /etc/tier/keys/bob.seed | tail -n1)"
echo "issuer=$issuer_addr bob=$bob_addr"
for a in "$issuer_addr" "$bob_addr"; do
  if ! [[ "$a" =~ ^[02-9ac-hj-np-z]{58}$ ]]; then
    echo "FAIL: could not set up the identities"; exit 1
  fi
done

echo "== first connect of every identity =="
for s in $signers; do
  t "$s" wallet receive signer --wait 1 >/dev/null 2>&1 || true
done
t val1 wallet receive issuer --wait 1 >/dev/null 2>&1 || true
t bob wallet receive bob --wait 1 >/dev/null 2>&1 || true
echo "== letting directory enrollments settle (${settle_seconds}s) =="
sleep "$settle_seconds"

echo
step "create and show"
asset=""
if run t val1 wallet instrument create issuer USDX --decimals 6 --name "X Dollar" \
     --uri https://example.org/usdx.json --max-supply "$cap" --freezable --seizable --pausable; then
  asset="$(sed -n 's/^instrument USDX created: asset \([0-9]*\)$/\1/p' <<<"$out")"
fi
if [ -n "$asset" ] && [ "$asset" -ge 1 ]; then
  ok "the issuer created USDX: asset $asset"
else
  bad "the instrument was not created"
  echo "FAIL: cannot go on without the instrument"; exit 1
fi
run t bob wallet instrument show "$asset" || true
if has "^asset $asset: USDX$" && has "^  name: X Dollar$" && has "^  decimals: 6 " \
   && has "^  capabilities: freezable, seizable, pausable$" && has "^  max supply: $cap$" \
   && has "^  minted: 0$" && has "^  mint authority: $issuer_addr$" \
   && has "^  freeze authority: $issuer_addr$" && has "^  update authority: $issuer_addr$"; then
  ok "show: metadata, capabilities, cap and the issuer's authorities"
else
  bad "show does not match what was created"
fi

echo
step "the first mint: 1000 to bob"
if run t val1 wallet instrument mint issuer "$asset" "$bob_addr" 1000 \
   && has "^asset $asset: mint of 1000 recorded" && has "^committed tx"; then
  ok "the mint was recorded and delivered"
else
  bad "the first mint failed"
fi
if receive_until bob bob 1000; then
  ok "bob holds 1000"
else
  bad "bob did not receive the mint"
fi

echo
step "bob pays 100 of it to the issuer"
if run t bob wallet pay bob "$issuer_addr" 1 --asset "$asset" --fee 1; then
  bad "a payment of the instrument with a TIER fee was accepted"
elif has "fee 0"; then
  ok "a fee on an instrument payment is refused"
else
  bad "the fee refusal did not say why"
fi
if run t bob wallet pay bob "$issuer_addr" 100 --asset "$asset" && has "^committed tx"; then
  ok "bob paid 100"
else
  bad "bob's payment of the instrument failed"
fi
if receive_until val1 issuer 100 && [ "$(held bob bob)" = 900 ]; then
  ok "the issuer holds 100, bob 900"
else
  bad "balances wrong after bob's payment"
fi

echo
step "an additional mint from a list; over the cap refused"
printf '%s,500\n%s,7\n' "$bob_addr" "$issuer_addr" >"$work/mint.csv"
compose cp "$work/mint.csv" val1:/tmp/mint.csv
if run t val1 wallet instrument mint issuer "$asset" --csv /tmp/mint.csv \
   && has "mint of 507 recorded (minted in all: 1507)"; then
  ok "the additional mint of 507 was recorded"
else
  bad "the additional mint failed"
fi
if receive_until bob bob 1400 && receive_until val1 issuer 107; then
  ok "bob holds 1400, the issuer 107"
else
  bad "the additional mint did not arrive"
fi
if run t val1 wallet instrument mint issuer "$asset" "$bob_addr" "$cap"; then
  bad "a mint over the cap was accepted"
elif has "over the max supply"; then
  ok "a mint over the cap is refused"
else
  bad "the cap refusal did not say why"
fi

echo
step "freeze and thaw bob"
if run t val1 wallet instrument freeze issuer "$asset" "$bob_addr" && has " frozen$"; then
  ok "bob is frozen"
else
  bad "freeze failed"
fi
if run t bob wallet pay bob "$issuer_addr" 10 --asset "$asset"; then
  bad "a frozen owner's payment committed"
else
  ok "a frozen owner's payment is refused (held as unconfirmed)"
fi
if run t val1 wallet instrument thaw issuer "$asset" "$bob_addr" && has " thawed$"; then
  ok "bob is thawed"
else
  bad "thaw failed"
fi
if run t bob wallet retry bob && has "^committed tx" && receive_until val1 issuer 117 \
   && [ "$(held bob bob)" = 1390 ]; then
  ok "after the thaw the held payment commits: issuer 117, bob 1390"
else
  bad "the held payment did not commit after the thaw"
fi

echo
step "pause and unpause"
if run t val2 wallet instrument pause signer "$asset"; then
  bad "someone else paused the instrument"
elif has "not the freeze authority"; then
  ok "only the freeze authority may pause"
else
  bad "the pause refusal did not say why"
fi
if run t val1 wallet instrument pause issuer "$asset" && has "^asset $asset: paused$"; then
  ok "paused"
else
  bad "pause failed"
fi
if run t bob wallet pay bob "$issuer_addr" 10 --asset "$asset"; then
  bad "a payment of a paused instrument committed"
else
  ok "a payment of a paused instrument is refused (held as unconfirmed)"
fi
if run t val1 wallet instrument unpause issuer "$asset" && has "^asset $asset: unpaused$"; then
  ok "unpaused"
else
  bad "unpause failed"
fi
if run t bob wallet retry bob && has "^committed tx" && receive_until val1 issuer 127 \
   && [ "$(held bob bob)" = 1380 ]; then
  ok "after unpausing the held payment commits: issuer 127, bob 1380"
else
  bad "the held payment did not commit after unpausing"
fi

echo
step "the metadata changes"
if run t val1 wallet instrument update issuer "$asset" --name "X Dollar v2" \
     --uri https://example.org/v2.json && has "^asset $asset: metadata updated$"; then
  ok "the update authority changed the metadata"
else
  bad "update failed"
fi
if run t bob wallet instrument show "$asset" && has "^  name: X Dollar v2$" \
   && has "^  uri: https://example.org/v2.json$" && has "^asset $asset: USDX$"; then
  ok "show has the new name and uri, the ticker unchanged"
else
  bad "the metadata did not change"
fi

echo
step "bob burns 10"
if run t bob wallet instrument burn bob "$asset" 10 && has "burned 10 of asset $asset" \
   && [ "$(held bob bob)" = 1370 ]; then
  ok "bob burned 10: holds 1370"
else
  bad "burn failed"
fi

echo
step "the mint authority to the multisig: propose, approve, delivered"
if run t val1 wallet instrument authority issuer "$asset" mint "$ms" \
   && has "mint authority is now multisig"; then
  ok "the mint authority is the multisig"
else
  bad "handing the mint authority to the multisig failed"
fi
id=""
if run t val2 wallet instrument mint signer "$asset" "$bob_addr" 50 \
   && has "(instrument), with your approval"; then
  id="$(proposal_id)"
  ok "signer 2 proposed the mint ($id)"
else
  bad "signer 2 could not propose the mint"
fi
if [ -n "$id" ]; then
  t val3 wallet receive signer --wait 3 >/dev/null 2>&1 || true
  run t val3 wallet multisig proposal "$ms" "$id" || true
  if has "mint 50 to 1 recipient"; then
    ok "signer 3 sees what it is asked to approve"
  else
    bad "the proposal does not show the mint"
  fi
  if run t val3 wallet multisig approve signer "$ms" "$id" \
     && has "mint of 50 recorded (minted in all: 1557)" && has "^committed tx"; then
    ok "signer 3's approval applied and delivered the mint"
  else
    bad "the approved mint was not applied"
  fi
fi
if receive_until bob bob 1420; then
  ok "bob holds 1420"
else
  bad "the multisig's mint did not reach bob"
fi
if run t val1 wallet instrument mint issuer "$asset" "$bob_addr" 1; then
  bad "the old mint authority still mints"
elif has "is multisig"; then
  ok "the issuer's own key no longer mints (its mint is a proposal it cannot make)"
else
  bad "the old mint authority's refusal did not say why"
fi

echo
step "a seizure by the issuer's key"
coin900="$(bob_coin 900)"
if [ -n "$coin900" ] && t bob wallet coin export bob "$coin900" >"$work/c900.hex" \
   && [ -s "$work/c900.hex" ]; then
  ok "bob exported the commit of his coin of 900"
else
  bad "bob could not export his coin of 900 (coin=$coin900)"
fi
compose cp "$work/c900.hex" val1:/tmp/c900.hex
if run t val1 wallet instrument seize issuer "$asset" "$coin900" --to "$issuer_addr" \
     --commit /tmp/c900.hex; then
  bad "a coin of an owner not frozen was seized"
elif has "not frozen"; then
  ok "a coin of an owner not frozen is not seized"
else
  bad "the seizure refusal did not say why"
fi
run t val1 wallet instrument freeze issuer "$asset" "$bob_addr" >/dev/null || true
if run t val1 wallet instrument seize issuer "$asset" "$coin900" --to "$issuer_addr" \
     --commit /tmp/c900.hex && has "^asset $asset: seized 900 from 1 coin(s)$" \
   && [ "$(held val1 issuer)" = 1027 ]; then
  ok "the issuer seized 900 of frozen bob: holds 1027"
else
  bad "the seizure by key failed"
fi

echo
step "the freeze authority to the multisig: seize and thaw by proposal"
if run t val1 wallet instrument authority issuer "$asset" freeze "$ms" \
   && has "freeze authority is now multisig"; then
  ok "the freeze authority is the multisig"
else
  bad "handing the freeze authority to the multisig failed"
fi
coin470="$(bob_coin 470)"
if [ -n "$coin470" ] && t bob wallet coin export bob "$coin470" >"$work/c470.hex"; then
  compose cp "$work/c470.hex" val2:/tmp/c470.hex
fi
id=""
if run t val2 wallet instrument seize signer "$asset" "$coin470" --to "$issuer_addr" \
     --commit /tmp/c470.hex && has "(seize), with your approval"; then
  id="$(proposal_id)"
  ok "signer 2 proposed the seizure ($id)"
else
  bad "signer 2 could not propose the seizure (coin=$coin470)"
fi
if [ -n "$id" ]; then
  t val3 wallet receive signer --wait 3 >/dev/null 2>&1 || true
  if run t val3 wallet multisig approve signer "$ms" "$id" \
     && has "^asset $asset: seized 470 from 1 coin(s)$"; then
    ok "signer 3's approval applied the seizure"
  else
    bad "the approved seizure was not applied"
  fi
fi
if receive_until val1 issuer 1497; then
  ok "the seized 470 reached the issuer (keepers): holds 1497"
else
  bad "the multisig's seizure did not reach the issuer"
fi
id=""
if run t val2 wallet instrument thaw signer "$asset" "$bob_addr" \
   && has "(instrument), with your approval"; then
  id="$(proposal_id)"
fi
if [ -n "$id" ]; then
  t val3 wallet receive signer --wait 3 >/dev/null 2>&1 || true
  if run t val3 wallet multisig approve signer "$ms" "$id" && has " thawed$"; then
    ok "bob thawed by the multisig"
  else
    bad "the approved thaw was not applied"
  fi
else
  bad "signer 2 could not propose the thaw"
fi

echo
step "the update authority renounced"
if run t val1 wallet instrument authority issuer "$asset" update none; then
  bad "renouncing without --yes was accepted"
elif has "is final"; then
  ok "renouncing needs --yes"
else
  bad "the renounce refusal did not say why"
fi
if run t val1 wallet instrument authority issuer "$asset" update none --yes \
   && has "update authority is now none (renounced)"; then
  ok "the update authority is renounced"
else
  bad "renouncing failed"
fi
if run t val1 wallet instrument update issuer "$asset" --name "again"; then
  bad "the metadata changed after the renounce"
elif has "no update authority"; then
  ok "no update after the renounce"
else
  bad "the update refusal did not say why"
fi

echo
if [ "$failures" -eq 0 ]; then
  echo "== instruments gate: all checks passed =="
  exit 0
fi
echo "== instruments gate: $failures check(s) FAILED =="
exit 1
