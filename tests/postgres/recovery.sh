#!/usr/bin/env bash
# Disposable synthetic drill only. No host database, ports or mounted data.
set -euo pipefail
cd "$(dirname "$0")/../.."
id=$(docker run --network none -d -e POSTGRES_PASSWORD=fixture-only postgres:17-alpine@sha256:84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325)
trap 'docker rm -fv "$id" >/dev/null' EXIT
for attempt in {1..60}; do
    if docker exec "$id" pg_isready -h 127.0.0.1 -U postgres >/dev/null; then
        break
    fi
    sleep 1
done
sql() {
    docker exec -i "$id" psql -X -U postgres -v ON_ERROR_STOP=1 "$@"
}
sql -c 'CREATE DATABASE original'
sql -d original < migrations/0001_realms.sql
sql -d original <<'SQL'
INSERT INTO realms (id,slug,state,version) VALUES
('20000000-0000-4000-8000-000000000001','east','active',1),
('20000000-0000-4000-8000-000000000002','west','disabled',2);
SQL
snapshot() {
    sql -d "$1" -Atc 'SELECT id,slug,state,version FROM realms ORDER BY id'
}
expected=$(snapshot original)
test "$(echo "$expected" | wc -l)" = 2
docker exec "$id" pg_dump -U postgres -Fc -f /tmp/fixture.dump original
sql -c 'CREATE DATABASE restored'
restore_archive() {
    docker exec -e LC_ALL=C "$id" pg_restore -U postgres --single-transaction -d restored "$1"
}

# Leave the archive catalog intact so failure occurs while loading table data.
docker exec "$id" sh -ec '
    size=$(wc -c < /tmp/fixture.dump)
    head -c "$((size - 32))" /tmp/fixture.dump > /tmp/interrupted.dump
    pg_restore --list /tmp/interrupted.dump >/dev/null
'
if failure=$(restore_archive /tmp/interrupted.dump 2>&1); then
    echo "Truncated backup unexpectedly restored" >&2
    exit 1
fi
if ! grep -Fq 'could not read from input file: end of file' <<<"$failure"; then
    echo "Unexpected restore failure: $failure" >&2
    exit 1
fi
test "$(sql -d restored -Atc "SELECT to_regclass('public.realms') IS NULL")" = t
test "$(snapshot original)" = "$expected"
echo "Truncated backup rejected, target rolled back and source unchanged"

# Recover into the same target to catch any partial state from the failed run.
start=$SECONDS
restore_archive /tmp/fixture.dump
test "$(snapshot restored)" = "$expected"
sql -d restored < tests/postgres/realm_schema.sql
test "$(snapshot restored)" = "$expected"
test "$(snapshot original)" = "$expected"
echo "Recovered two synthetic realms and checked constraints (elapsed seconds = $((SECONDS-start)))"
