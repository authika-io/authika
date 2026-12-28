#!/usr/bin/env bash
# Disposable databases only. No host database connections or published ports.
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
    docker exec -i "$id" psql -X -U postgres -v ON_ERROR_STOP=1 -At -d "$@"
}
migrate() {
    local db=$1
    shift
    docker exec -e PGUSER=postgres -e PGDATABASE="$db" "$id" sh /tmp/tools/migrate.sh "$@"
}
expect_failure() {
    local message=$1 output
    shift
    if output=$(migrate "$@" 2>&1); then
        echo 'Migration unexpectedly succeeded' >&2
        exit 1
    fi
    grep -Fq "$message" <<<"$output" || { echo "$output" >&2; exit 1; }
}
docker exec "$id" mkdir /tmp/tools
docker cp tools/migrate.sh "$id:/tmp/tools/migrate.sh"
docker cp migrations "$id:/tmp/migrations"
sql postgres -c 'CREATE DATABASE fresh'
sql postgres -c 'CREATE DATABASE previous'
migrate fresh
ledger='SELECT version,sha256,applied_at FROM authika_migrations ORDER BY version'
before=$(sql fresh -c "$ledger")
migrate fresh
test "$(sql fresh -c "$ledger")" = "$before"
test "$(sql fresh -c 'SELECT count(*) FROM authika_migrations')" = 9
expect_failure 'Migration checksum, order or target mismatch' fresh 0001
docker exec "$id" sh -c 'echo "-- edited" >> /tmp/migrations/0001_realms.sql'
expect_failure 'Migration checksum, order or target mismatch' fresh
docker cp migrations/0001_realms.sql "$id:/tmp/migrations/0001_realms.sql"

migrate previous 0001
sql previous -c "INSERT INTO realms (id,slug,state) VALUES ('40000000-0000-4000-8000-000000000001','seed','disabled')"
prior=$(sql previous -c "$ledger")
check_previous() {
    test "$(sql previous -c "$ledger")" = "$prior"
    test "$(sql previous -c 'SELECT slug,state FROM realms')" = 'seed|disabled'
    test "$(sql previous -c "SELECT to_regclass('users') IS NULL AND to_regclass('active_identities') IS NULL")" = t
}
# Force a DDL error after users has been created.
sql previous -c 'CREATE TABLE public_clients (fixture integer)'
expect_failure 'relation "public_clients" already exists' previous
check_previous
sql previous -c 'DROP TABLE public_clients'

# Interrupt the disposable migration backend immediately before its final write.
docker exec "$id" sed -i '/^COMMIT;$/i SELECT pg_terminate_backend(pg_backend_pid());' /tmp/migrations/0002_identities.sql
expect_failure 'terminating connection due to administrator command' previous
check_previous
docker cp migrations/0002_identities.sql "$id:/tmp/migrations/0002_identities.sql"
migrate previous 0002
test "$(sql previous -c "SELECT to_regclass('auth_sessions') IS NULL")" = t
migrate previous 0003
test "$(sql previous -c "SELECT to_regclass('auth_sessions_open_user') IS NULL")" = t
migrate previous 0004
test "$(sql previous -c "SELECT to_regclass('auth_sessions_open_user') IS NOT NULL AND to_regclass('privacy_holds') IS NULL")" = t
migrate previous 0005
test "$(sql previous -c "SELECT to_regclass('privacy_holds') IS NOT NULL AND to_regclass('user_passwords') IS NULL")" = t
migrate previous 0006
test "$(sql previous -c "SELECT to_regclass('user_passwords') IS NOT NULL AND to_regclass('client_secrets') IS NULL")" = t
migrate previous 0007
test "$(sql previous -c "SELECT to_regclass('client_secrets') IS NOT NULL AND to_regclass('email_messages') IS NULL")" = t
migrate previous 0008
test "$(sql previous -c "SELECT to_regclass('email_messages') IS NOT NULL AND to_regclass('legacy_links') IS NULL")" = t
migrate previous
test "$(sql previous -c "SELECT to_regclass('legacy_links') IS NOT NULL")" = t
# Replacing the function must keep it closed to other roles.
test "$(sql previous -c "SELECT count(*) FROM pg_proc p, aclexplode(p.proacl) a WHERE p.proname='change_session' AND a.grantee=0")" = 0
test "$(sql previous -c 'SELECT slug,state FROM realms')" = 'seed|disabled'
versions='SELECT version,sha256 FROM authika_migrations ORDER BY version'
test "$(sql previous -c "$versions")" = "$(sql fresh -c "$versions")"
sql previous < tests/postgres/identities.sql
echo 'Fresh install, repeat, drift rejection, rollback, interruption and upgrade passed'
source tests/postgres/session-race.sh
source tests/postgres/notification-race.sh
