#!/usr/bin/env bash
# Enable TLS on a disposable loopback PostgreSQL and run the review page tests.
set -euo pipefail
: "${AUTHIKA_TEST_DATABASE_URL:?set the disposable loopback database URL}"
: "${AUTHIKA_TEST_CONTAINER:?set the disposable PostgreSQL container}"
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=synthetic-ca \
  -addext basicConstraints=critical,CA:TRUE -keyout "$work/ca.key" -out "$work/ca.crt" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj /CN=127.0.0.1 \
  -keyout "$work/server.key" -out "$work/server.csr" 2>/dev/null
printf 'subjectAltName=IP:127.0.0.1\nbasicConstraints=CA:FALSE\n' > "$work/ext"
openssl x509 -req -in "$work/server.csr" -CA "$work/ca.crt" -CAkey "$work/ca.key" \
  -CAcreateserial -days 1 -extfile "$work/ext" -out "$work/server.crt" 2>/dev/null
for file in server.crt server.key; do
  docker exec -i -u postgres "$AUTHIKA_TEST_CONTAINER" \
    sh -c "umask 077; cat > \"\$PGDATA/$file\"" < "$work/$file"
done
psql "$AUTHIKA_TEST_DATABASE_URL" -X -q -v ON_ERROR_STOP=1 \
  -c 'ALTER SYSTEM SET ssl = on' -c 'SELECT pg_reload_conf()' > /dev/null
export AUTHIKA_TEST_TLS_DATABASE_URL="$AUTHIKA_TEST_DATABASE_URL?sslrootcert=$work/ca.crt"
cargo test --locked -p authika-server --example migration -- --include-ignored
