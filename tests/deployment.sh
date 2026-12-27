#!/usr/bin/env bash
# Disposable deployment on a private Docker network with verified TLS. No real secrets.
set -euo pipefail
cd "$(dirname "$0")/.."
image=${1:?Usage: tests/deployment.sh authika:IMAGE_TAG}
[[ $image == authika:* ]] || { echo 'Expected a local authika image' >&2; exit 2; }
umask 077
work=$(mktemp -d)
name=authika-deploy-$$
cleanup() {
    docker rm -fv "$name-server" "$name-db" >/dev/null 2>&1 || true
    docker network rm "$name" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT
password=$(openssl rand -hex 24)
for ca in trusted other; do
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=synthetic $ca CA" \
        -addext 'keyUsage=critical,keyCertSign' -keyout "$work/$ca.key" -out "$work/$ca.crt" 2>/dev/null
done
openssl req -newkey rsa:2048 -nodes -subj /CN=db.authika.test -keyout "$work/db.key" -out "$work/db.csr" 2>/dev/null
printf 'subjectAltName=DNS:db.authika.test\nextendedKeyUsage=serverAuth\n' > "$work/db.ext"
openssl x509 -req -in "$work/db.csr" -CA "$work/trusted.crt" -CAkey "$work/trusted.key" -CAcreateserial \
    -days 2 -extfile "$work/db.ext" -out "$work/db.crt" 2>/dev/null

docker network create "$name" >/dev/null
docker run -d --name "$name-db" --network "$name" --network-alias db.authika.test --network-alias wrong.authika.test \
    -e POSTGRES_PASSWORD="$(openssl rand -hex 24)" -e POSTGRES_DB=authika \
    postgres:17-alpine@sha256:84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325 >/dev/null
wait_db() {
    for _ in {1..120}; do
        if docker exec "$name-db" pg_isready -q -h 127.0.0.1 -U postgres; then return; fi
        sleep 0.5
    done
    echo 'Database did not start' >&2
    exit 1
}
wait_db
docker cp -q "$work/db.crt" "$name-db:/var/lib/postgresql/db.crt"
docker cp -q "$work/db.key" "$name-db:/var/lib/postgresql/db.key"
docker exec "$name-db" sh -ec '
    chown postgres:postgres /var/lib/postgresql/db.crt /var/lib/postgresql/db.key
    chmod 600 /var/lib/postgresql/db.key
    cat >> "$PGDATA/postgresql.conf" <<CONF
ssl = on
ssl_cert_file = '"'/var/lib/postgresql/db.crt'"'
ssl_key_file = '"'/var/lib/postgresql/db.key'"'
CONF
    printf "local all all trust\nhost all all 127.0.0.1/32 scram-sha-256\nhostssl authika authika_app,authika_retention all scram-sha-256\n" > "$PGDATA/pg_hba.conf"'
docker restart "$name-db" >/dev/null
wait_db
owner() {
    docker exec -i "$name-db" psql -X -q -U postgres -d authika -v ON_ERROR_STOP=1 "$@"
}
docker exec "$name-db" mkdir /tmp/tools
docker cp -q tools/migrate.sh "$name-db:/tmp/tools/migrate.sh"
docker cp -q migrations "$name-db:/tmp/migrations"
docker exec -e PGUSER=postgres -e PGDATABASE=authika "$name-db" sh /tmp/tools/migrate.sh >/dev/null
echo "CREATE ROLE authika_app LOGIN PASSWORD '$password'" | owner
owner -v app=authika_app < deploy/postgres/app-role.sql

app() {
    docker exec -i "$name-db" psql -X -q -U authika_app -d authika -v ON_ERROR_STOP=1 -At -c "$1"
}
app "INSERT INTO realms(id,slug) VALUES ('80000000-0000-4000-8000-000000000001','east')"
test "$(app 'SELECT slug FROM realms')" = east
for denied in 'DELETE FROM realms' 'CREATE TABLE extra(id int)' 'SELECT * FROM authika_migrations' \
              'DELETE FROM auth_sessions' 'ALTER TABLE users DISABLE TRIGGER ALL'; do
    if app "$denied" > "$work/log" 2>&1; then echo "Application role may run: $denied" >&2; exit 1; fi
    grep -Eq 'permission denied|must be owner' "$work/log"
done
# Tombstones must stop reuse even though the application cannot read them.
owner <<'SQL'
INSERT INTO privacy_tombstones(realm_id,user_id)
VALUES ('80000000-0000-4000-8000-000000000001','80000000-0000-4000-8000-000000000009');
SQL
if app "INSERT INTO users(realm_id,id,login) VALUES ('80000000-0000-4000-8000-000000000001','80000000-0000-4000-8000-000000000009','again')" > "$work/log" 2>&1; then
    echo 'Erased identifier reused' >&2
    exit 1
fi
grep -q 'erased identifier' "$work/log"
echo 'Application role limited to its tables'

mkdir -m 755 "$work/ca"
serve() {
    docker rm -f "$name-server" >/dev/null 2>&1 || true
    install -m 644 "$work/$1.crt" "$work/ca/ca.crt"
    # Keep the URL out of the process list. Remove the file with the drill.
    printf 'AUTHIKA_DATABASE_URL=postgres://authika_app:%s@%s:5432/authika?sslmode=verify-full\nSSL_CERT_FILE=/ca/ca.crt\n' \
        "$password" "$2" > "$work/server.env"
    docker run -d --name "$name-server" --network "$name" -p 127.0.0.1::8080 --env-file "$work/server.env" \
        --read-only --cap-drop ALL --security-opt no-new-privileges --memory 128m --pids-limit 64 \
        -v "$work/ca:/ca:ro" "$image" >/dev/null
    port=$(docker port "$name-server" 8080/tcp | sed 's/.*://')
    for _ in {1..50}; do
        if [[ $(status live) == 200 ]]; then return; fi
        sleep 0.2
    done
    docker logs "$name-server" >&2
    exit 1
}
status() {
    curl --noproxy '*' -s -o "$work/body" -w '%{http_code}' --max-time 10 "http://127.0.0.1:$port/health/$1" || true
}
expect() {
    local seen
    seen=$(status ready)
    [[ $seen == "$1" ]] || { echo "Readiness $seen instead of $1 with $2" >&2; exit 1; }
    [[ $(status live) == 200 ]]
    echo "Readiness $1 with $2"
}
# Two due accounts, one on hold, and one overdue session in a realm without an assignment.
sweeper=$(openssl rand -hex 24)
echo "CREATE ROLE authika_retention LOGIN PASSWORD '$sweeper'" | owner
owner -v retention=authika_retention < deploy/postgres/retention-role.sql
owner <<'SQL'
INSERT INTO realms(id,slug) VALUES ('80000000-0000-4000-8000-000000000002','west');
INSERT INTO public_clients(realm_id,client_id) SELECT id,'web' FROM realms;
INSERT INTO users(realm_id,id,login,state) SELECT r.id, u.id::uuid, u.login, 'disabled' FROM realms r,
    (VALUES ('80000000-0000-4000-8000-000000000003','due'),('80000000-0000-4000-8000-000000000004','held')) u(id,login);
INSERT INTO auth_sessions(realm_id,session_id,user_id,client_id,issued_at,last_activity,idle_seconds,expires_at)
SELECT realm_id, id, id, 'web', now()-interval '9 days', now()-interval '9 days', 60, now()-interval '8 days' FROM users;
INSERT INTO privacy_policies(realm_id,session_days,grace_days) SELECT id,1,1 FROM realms;
INSERT INTO privacy_erasures(realm_id,user_id,requested_by,requested_at,due_at)
SELECT realm_id, id, '80000000-0000-4000-8000-000000000005', now()-interval '3 days', now()-interval '1 day' FROM users;
INSERT INTO privacy_holds(realm_id,hold_id,user_id,placed_by)
SELECT id,'80000000-0000-4000-8000-000000000006','80000000-0000-4000-8000-000000000004','80000000-0000-4000-8000-000000000005' FROM realms;
INSERT INTO privacy_schedulers(realm_id,operator_id,assigned_by) VALUES
    ('80000000-0000-4000-8000-000000000001','80000000-0000-4000-8000-000000000007','80000000-0000-4000-8000-000000000005');
SQL
retention() {
    # Keep the URL out of the process list.
    printf 'AUTHIKA_DATABASE_URL=postgres://%s:%s@db.authika.test:5432/authika?sslmode=verify-full\nSSL_CERT_FILE=/ca/ca.crt\n' \
        "$1" "$2" > "$work/retention.env"
    docker run --rm --network "$name" --env-file "$work/retention.env" --read-only --cap-drop ALL \
        --security-opt no-new-privileges -v "$work/ca:/ca:ro" "$image" retention
}
install -m 644 "$work/trusted.crt" "$work/ca/ca.crt"
if retention authika_app "$password" > "$work/log" 2>&1; then echo 'Application role ran retention' >&2; exit 1; fi
test "$(owner -At -c 'SELECT count(*) FROM users')" = 4
test "$(retention authika_retention "$sweeper")" = '{"event":"retention","realms":1,"sessions":1,"accounts":1,"failed":[]}'
test "$(owner -At -c "SELECT string_agg(r.slug||' '||u.login, ',' ORDER BY r.slug,u.login) FROM users u JOIN realms r ON r.id=u.realm_id")" = 'east held,west due,west held'
test "$(owner -At -c 'SELECT count(*) FROM auth_sessions')" = 3
test "$(retention authika_retention "$sweeper")" = '{"event":"retention","realms":1,"sessions":0,"accounts":0,"failed":[]}'
# The demo profiles add a table that erasure must reach with the same role.
owner < examples/authentication/accounts.sql
owner -v retention=authika_retention < deploy/postgres/retention-role.sql
owner <<'SQL'
INSERT INTO demo_accounts(realm_id,user_id,destination,minimum,hashes)
SELECT realm_id, id, '80000000-0000-4000-8000-000000000008', 16, ARRAY['synthetic'] FROM users WHERE login='due';
INSERT INTO privacy_schedulers(realm_id,operator_id,assigned_by) VALUES
    ('80000000-0000-4000-8000-000000000002','80000000-0000-4000-8000-000000000007','80000000-0000-4000-8000-000000000005');
SQL
test "$(retention authika_retention "$sweeper")" = '{"event":"retention","realms":2,"sessions":1,"accounts":1,"failed":[]}'
test "$(owner -At -c 'SELECT count(*) FROM demo_accounts')" = 0
owner -c "DELETE FROM privacy_schedulers WHERE realm_id='80000000-0000-4000-8000-000000000002'"
owner -c 'DELETE FROM privacy_policies'
if retention authika_retention "$sweeper" > "$work/log" 2>&1; then echo 'Retention without a policy passed' >&2; exit 1; fi
grep -q '"failed":\["80000000-0000-4000-8000-000000000001"\]' "$work/log"
if grep -Fq "$sweeper" "$work/log"; then echo 'Credential in output' >&2; exit 1; fi
echo 'Scheduled retention respects assignments, holds and roles'

serve trusted db.authika.test
expect 200 'verified TLS and the application role'
test "$(owner -At -c "SELECT bool_and(ssl) FROM pg_stat_ssl JOIN pg_stat_activity USING (pid) WHERE usename='authika_app'")" = t
docker stop "$name-db" >/dev/null
expect 503 'a stopped database'
docker start "$name-db" >/dev/null
wait_db
expect 200 'a recovered database and no server restart'
serve other db.authika.test
expect 503 'an untrusted certificate authority'
serve trusted wrong.authika.test
expect 503 'a certificate for another host'
password=incorrect
serve trusted db.authika.test
expect 503 'a wrong password'
if docker logs "$name-server" 2>&1 | grep -Eq 'incorrect|authika_app'; then echo 'Credential in logs' >&2; exit 1; fi

if docker run --rm --network none -e AUTHIKA_DATABASE_URL=postgres://user:marker@db/authika?sslmode=disable "$image" > "$work/log" 2>&1; then
    echo 'Insecure database setting accepted' >&2
    exit 1
fi
grep -q AUTHIKA_DATABASE_URL "$work/log"
if grep -q marker "$work/log"; then echo 'Rejected setting printed' >&2; exit 1; fi
echo 'Disposable deployment passed'
