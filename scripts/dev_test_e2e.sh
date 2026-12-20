#!/usr/bin/env bash
#
# Run the Docker e2e gates (test/net/e2e-*.sh) one after another, keep going
# past a failure, and print a summary table. Each gate brings up its own
# isolated Docker network: nothing touches the public network.
#
# Binaries come from the clean-room Ubuntu 22.04 build (test/net/build.sh), as
# in CI; host binaries would link a newer glibc and fail in the 22.04 images.
#
# Usage:
#   scripts/dev_test_e2e.sh                  # the CI gates
#   scripts/dev_test_e2e.sh all              # CI gates + wallet
#   scripts/dev_test_e2e.sh payments wallet  # selected gates
#
# Gates: mesh roles multi allroles agent payments (= ci), wallet (not in CI).
# Some gates need Docker IPv6 enabled once: make docker-ipv6.
#
# Environment:
#   JOBS     build parallelism of the clean-room build (default: 4)
# Logs: test/ci/artifacts/logs/e2e-<gate>.log
set -uo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
export JOBS="${JOBS:-4}"
logs="$root/test/ci/artifacts/logs"
mkdir -p "$logs"

declare -A script=(
  [mesh]=e2e.sh [roles]=e2e-roles.sh [multi]=e2e-multi.sh
  [allroles]=e2e-mesh.sh [agent]=e2e-agent.sh [payments]=e2e-payments.sh
  [wallet]=e2e-wallet.sh
)
ci_gates=(mesh roles multi allroles agent payments)

gates=()
for a in "$@"; do
  case "$a" in
    -h|--help) sed -n '2,21p' "$0"; exit 0 ;;
    ci) gates+=("${ci_gates[@]}") ;;
    all) gates+=("${ci_gates[@]}" wallet) ;;
    *)
      if [ -z "${script[$a]+x}" ]; then
        echo "dev_test_e2e: unknown gate '$a' (see --help)" >&2
        exit 2
      fi
      gates+=("$a")
      ;;
  esac
done
[ "${#gates[@]}" -gt 0 ] || gates=("${ci_gates[@]}")

if ! docker info >/dev/null 2>&1; then
  echo "dev_test_e2e: docker is not reachable (daemon down, or no access)" >&2
  exit 1
fi

rows=()
failed=0
for g in "${gates[@]}"; do
  echo "== e2e $g (${script[$g]}) =="
  t0=$SECONDS
  if "$root/test/net/${script[$g]}" 2>&1 | tee "$logs/e2e-$g.log"; then
    rows+=("$(printf '%-9s %-4s %5ss' "$g" ok "$((SECONDS - t0))")")
  else
    rows+=("$(printf '%-9s %-4s %5ss  log: test/ci/artifacts/logs/e2e-%s.log' \
      "$g" FAIL "$((SECONDS - t0))" "$g")")
    failed=1
  fi
done

echo
echo "== e2e summary =="
printf '%s\n' "${rows[@]}"
exit "$failed"
