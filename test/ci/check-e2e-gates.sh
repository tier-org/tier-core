#!/usr/bin/env bash
# Every e2e script must actually run: each test/net/e2e*.sh has to be in the
# local gate list (E2E_SCRIPTS in the Makefile) and in the matrix of the GitHub
# e2e job (.github/workflows/ci.yml), and every listed script has to exist. A test
# that is written but never run fails here, locally and in CI.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
makefile="$root/Makefile"
workflow="$root/.github/workflows/ci.yml"

listed="$(sed -n 's/^E2E_SCRIPTS ?= *//p' "$makefile")"
if [ -z "$listed" ]; then
  echo "e2e gates: no E2E_SCRIPTS default in $makefile" >&2
  exit 1
fi

failed=0
for path in "$root"/test/net/e2e*.sh; do
  name="$(basename "$path")"
  if ! printf ' %s ' "$listed" | grep -q " $name "; then
    echo "e2e gates: $name is not in E2E_SCRIPTS (Makefile)" >&2
    failed=1
  fi
  if ! grep -qE "^[[:space:]]+- ${name//./\\.}[[:space:]]*\$" "$workflow"; then
    echo "e2e gates: $name is not in the matrix of the e2e job (ci.yml)" >&2
    failed=1
  fi
done
for name in $listed; do
  if [ ! -f "$root/test/net/$name" ]; then
    echo "e2e gates: E2E_SCRIPTS names $name, which does not exist" >&2
    failed=1
  fi
done
if [ "$failed" -ne 0 ]; then
  exit 1
fi
echo "e2e gates: all $(echo "$listed" | wc -w) scripts are run locally and in CI"
