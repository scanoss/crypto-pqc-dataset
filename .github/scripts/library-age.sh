#!/usr/bin/env bash
# Checks the age of every entry of libraries.yaml, and fails when one is stale or the check did not
# run. The summary of the run says which; the step output "stale" is set only when entries are stale.
set -euo pipefail

log="$(mktemp)"
trap 'rm -f "$log"' EXIT

status=0
PQCDATASET_STALE=all "$(dirname "$0")/require-tests.sh" TestLibrariesNotStale \
  go test -count=1 -v -run '^TestLibrariesNotStale$' . 2>&1 | tee "$log" || status=$?

count="$(sed -nE 's/.*stale entries: ([0-9]+ of [0-9]+)$/\1/p' "$log")"
case "$count" in
  "") message="The age of the library entries could not be checked." ;;
  "0 of "*) message="No library entry is stale ($count)." ;;
  *)
    message="$count library entries were checked more than three months ago."
    echo "stale=$message" >> "$GITHUB_OUTPUT"
    ;;
esac
echo "$message" >> "$GITHUB_STEP_SUMMARY"
[ "$status" -eq 0 ] || echo "::warning title=libraries.yaml::$message"
exit "$status"
