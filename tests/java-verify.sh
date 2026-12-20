#!/usr/bin/env bash
# Retry only Maven Central artifact throttling. Keep test failures terminal.
set -euo pipefail
log=$(mktemp)
trap 'rm -f "$log"' EXIT
cd "${1:?Java SDK checkout required}"
for delay in 0 30 90; do
    if (( delay )); then
        echo "Maven Central throttled an artifact transfer. Retrying in $delay seconds." >&2
        sleep "$delay"
    fi
    if mvn -B verify >"$log" 2>&1; then
        cat "$log"
        exit 0
    else
        status=$?
    fi
    if ! grep -Eq '^\[ERROR\].*Could not transfer artifact .* from/to central \(https://repo\.maven\.apache\.org/maven2/?\): HTTP Status: 429([^0-9]|$)' "$log"; then
        cat "$log" >&2
        exit "$status"
    fi
done
echo 'Maven Central remained rate limited after three attempts.' >&2
exit "$status"
