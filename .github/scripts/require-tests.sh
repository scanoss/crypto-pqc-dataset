#!/usr/bin/env bash
# Runs a "go test -v" command and fails unless every named top-level test ran and passed. Go alone
# succeeds when -run matches nothing, as after a rename, and when a test is skipped.
#
#   require-tests.sh "TestA TestB" go test -v -run '^Test(A|B)$' .
set -euo pipefail

names="$1"
shift
log="$(mktemp)"
trap 'rm -f "$log"' EXIT

status=0
"$@" 2>&1 | tee "$log" || status=$?
for name in $names; do
  if ! grep -q "^--- PASS: $name (" "$log"; then
    echo "$name did not run and pass"
    [ "$status" -ne 0 ] || status=1
  fi
done
exit "$status"
