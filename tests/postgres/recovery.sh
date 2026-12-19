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
sql -d original < migrations/0002_identities.sql
sql -d original <<'SQL'
INSERT INTO realms (id,slug,state,version) VALUES
('20000000-0000-4000-8000-000000000001','east','active',1),
('20000000-0000-4000-8000-000000000002','west','disabled',2);
-- Repeat user and client identifiers across realms to expose incorrect joins.
INSERT INTO users (realm_id,id,login,state)
SELECT id,'30000000-0000-4000-8000-000000000001','alice','active' FROM realms;
INSERT INTO users (realm_id,id,login,state)
SELECT id,'30000000-0000-4000-8000-000000000002','bob','disabled' FROM realms WHERE slug='east';
INSERT INTO public_clients (realm_id,client_id,state)
SELECT id,'web','active' FROM realms;
INSERT INTO public_clients (realm_id,client_id,state)
SELECT id,'legacy','disabled' FROM realms WHERE slug='east';
INSERT INTO client_redirects (realm_id,client_id,redirect_uri)
SELECT id,'web',CASE slug WHEN 'east' THEN 'https://app.example.test/callback'
                           ELSE 'https://west.example.test/callback' END FROM realms;
INSERT INTO client_redirects (realm_id,client_id,redirect_uri)
SELECT id,'legacy','https://legacy.example.test/callback' FROM realms WHERE slug='east';
SQL
snapshot() {
    sql -d "$1" -At <<'SQL'
SELECT 'realm', to_jsonb(r) FROM realms r ORDER BY id;
SELECT 'user', to_jsonb(u) FROM users u ORDER BY realm_id,id;
SELECT 'client', to_jsonb(c) FROM public_clients c ORDER BY realm_id,client_id;
SELECT 'redirect', to_jsonb(d) FROM client_redirects d ORDER BY realm_id,client_id,redirect_uri;
SELECT 'active', to_jsonb(a) FROM active_identities a ORDER BY realm_id,user_id,client_id,redirect_uri;
SQL
}
# The disabled realm, user and client must each independently fail closed.
visible=$(sql -d original -Atc 'SELECT realm_id,user_id,login,client_id,redirect_uri FROM active_identities')
test "$visible" = '20000000-0000-4000-8000-000000000001|30000000-0000-4000-8000-000000000001|alice|web|https://app.example.test/callback'
expected=$(snapshot original)
test "$(echo "$expected" | wc -l)" = 12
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
test "$(sql -d restored -Atc "SELECT NOT EXISTS (SELECT FROM pg_class WHERE relnamespace='public'::regnamespace)")" = t
test "$(snapshot original)" = "$expected"
echo "Truncated backup rejected, target rolled back and source unchanged"

# Recover into the same target to catch any partial state from the failed run.
start=$SECONDS
restore_archive /tmp/fixture.dump
test "$(snapshot restored)" = "$expected"
sql -d restored < tests/postgres/realm_schema.sql
test "$(snapshot restored)" = "$expected"
test "$(snapshot original)" = "$expected"
echo "Recovered realms, identities, exact redirects and active view with constraints (elapsed seconds = $((SECONDS-start)))"
