#!/usr/bin/env bash
# Separate disposable database, so other fixtures cannot hide an unknown table.
set -euo pipefail
cd "$(dirname "$0")/../.."
id=$(docker run -d -p 127.0.0.1::5432 -e POSTGRES_PASSWORD=fixture-only -e POSTGRES_DB=authika postgres:17-alpine@sha256:84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325)
trap 'docker rm -fv "$id" >/dev/null' EXIT
for attempt in {1..60}; do
    if docker exec "$id" pg_isready -h 127.0.0.1 -U postgres >/dev/null; then break; fi
    sleep 1
done
for file in migrations/*.sql examples/privacy/retention.sql; do
    docker exec -i "$id" psql -X -q -U postgres -d authika -v ON_ERROR_STOP=1 < "$file"
done
port=$(docker port "$id" 5432/tcp | sed 's/.*://')
export AUTHIKA_TEST_DATABASE_URL="postgres://postgres:fixture-only@127.0.0.1:$port/authika"
AUTHIKA_TEST_PROFILES=0 cargo test --locked -p iam-core --lib postgres::privacy::tests -- --ignored
docker exec -i "$id" psql -X -q -U postgres -d authika -v ON_ERROR_STOP=1 < examples/authentication/accounts.sql
AUTHIKA_TEST_PROFILES=1 cargo test --locked -p iam-core --lib postgres::privacy::tests -- --ignored
