#!/usr/bin/env bash
# Render "NAME OUTCOME DETAIL" lines from stdin as a Markdown table. Outcome is
# a GitHub step outcome (success/failure/skipped); DETAIL takes the rest of the
# line. Shared by the CI summaries and the local `make run-tests` report.
set -euo pipefail

printf '| Gate | Result | Detail |\n|---|---|---|\n'
while read -r name outcome detail; do
  [ -n "${name:-}" ] || continue
  case "$outcome" in
    success) mark='passed' ;;
    failure) mark='failed' ;;
    skipped) mark='skipped' ;;
    *) mark="$outcome" ;;
  esac
  printf '| %s | %s | %s |\n' "$name" "$mark" "${detail:--}"
done
