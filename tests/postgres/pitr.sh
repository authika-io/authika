#!/usr/bin/env bash
# Disposable point-in-time recovery, fencing and failback drill. Synthetic rows only.
set -euo pipefail
cd "$(dirname "$0")/../.."
id=$(docker run --network none -d --user postgres --entrypoint sleep postgres:17-alpine@sha256:84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325 1200)
trap 'docker rm -fv "$id" >/dev/null' EXIT
run() {
    docker exec -i "$id" "$@"
}
sql() {
    local port=$1
    shift
    run psql -X -h /tmp -p "$port" -d authika -v ON_ERROR_STOP=1 -At "$@"
}
now_ms() {
    date +%s%3N
}
start() {
    run pg_ctl -D "/tmp/$1" -l "/tmp/$1.log" -w -t 60 start >/dev/null
}
marker() {
    # Return the commit time recorded after the transaction, in database time.
    sql 5501 -c "INSERT INTO users(realm_id,id,login) VALUES ('70000000-0000-4000-8000-000000000001',gen_random_uuid(),'$1')" >/dev/null
    sql 5501 -c 'SELECT clock_timestamp()'
}

run sh -ec '
    mkdir /tmp/archive /tmp/tools
    initdb -D /tmp/primary --data-checksums --locale=C -A trust >/dev/null 2>&1
    cat >> /tmp/primary/postgresql.conf <<CONF
port = 5501
listen_addresses = '"''"'
unix_socket_directories = '"'/tmp'"'
wal_level = replica
archive_mode = on
archive_command = '"'test ! -f /tmp/archive/%f && cp %p /tmp/archive/.%f && sync /tmp/archive/.%f && mv /tmp/archive/.%f /tmp/archive/%f'"'
CONF
'
start primary
run createdb -h /tmp -p 5501 authika
docker cp -q tools/migrate.sh "$id:/tmp/tools/migrate.sh"
docker cp -q migrations "$id:/tmp/migrations"
docker exec -e PGHOST=/tmp -e PGPORT=5501 -e PGDATABASE=authika "$id" sh /tmp/tools/migrate.sh >/dev/null
sql 5501 -c "INSERT INTO realms(id,slug) VALUES ('70000000-0000-4000-8000-000000000001','east')" >/dev/null
marker before-backup >/dev/null
run pg_basebackup -h /tmp -p 5501 -D /tmp/base -X none -c fast 2>/dev/null
run pg_verifybackup -n /tmp/base >/dev/null

marker replayed >/dev/null
sleep 0.2
target=$(sql 5501 -c 'SELECT clock_timestamp()')
segment=$(sql 5501 -c 'SELECT pg_walfile_name(pg_current_wal_lsn())')
sleep 0.2
marker after-target >/dev/null
impact=$(now_ms)
sql 5501 -c 'DELETE FROM users' >/dev/null
sql 5501 -c 'SELECT pg_switch_wal()' >/dev/null
run sh -ec 'for i in $(seq 100); do
    [ "$(psql -X -h /tmp -p 5501 -At -d authika -c "SELECT count(*) > 0 AND max(last_failed_time) IS NULL FROM pg_stat_archiver WHERE last_archived_wal IS NOT NULL")" = t ] &&
    [ -z "$(ls /tmp/primary/pg_wal/archive_status | grep ready)" ] && exit 0
    sleep 0.1
done
exit 1'

# Fence the damaged writer before anything else accepts traffic.
run pg_ctl -D /tmp/primary -m fast -w stop >/dev/null
prepare() {
    run cp -r /tmp/base "/tmp/$1"
    run sh -ec "cat >> /tmp/$1/postgresql.conf <<CONF
port = $2
archive_mode = off
restore_command = 'cp /tmp/$3/%f %p'
recovery_target_time = '$4'
recovery_target_action = 'promote'
CONF
touch /tmp/$1/recovery.signal"
}

# A gap must stop recovery instead of silently opening an older state.
run sh -ec "cp -r /tmp/archive /tmp/gapped && rm /tmp/gapped/$segment"
prepare incomplete 5502 gapped "$target"
# The server may briefly serve read-only queries before it reaches the gap, so a
# successful start proves nothing. It must stop by itself and never open for writes.
start incomplete 2>/dev/null || true
for _ in {1..300}; do
    run pg_ctl -D /tmp/incomplete status >/dev/null 2>&1 || break
    sleep 0.1
done
if run pg_ctl -D /tmp/incomplete status >/dev/null 2>&1 ||
    run grep -Eq 'archive recovery complete|ready to accept connections' /tmp/incomplete.log; then
    echo 'Recovery opened despite a missing log segment' >&2
    exit 1
fi
run grep -Eq 'recovery ended before configured recovery target was reached|could not locate required checkpoint record' /tmp/incomplete.log
echo 'Missing log segment rejected'

prepare recovered 5503 archive "$target"
start recovered
for _ in {1..100}; do
    [[ $(sql 5503 -c 'SELECT pg_is_in_recovery()') == f ]] && break
    sleep 0.1
done
test "$(sql 5503 -c "SELECT string_agg(login, ',' ORDER BY login) FROM users")" = 'before-backup,replayed'
test "$(sql 5503 -c 'SELECT count(*) FROM authika_migrations')" = "$(find migrations -name '*.sql' | wc -l)"
sql 5503 -c "INSERT INTO users(realm_id,id,login) VALUES ('70000000-0000-4000-8000-000000000001',gen_random_uuid(),'accepted')" >/dev/null
recovery=$(($(now_ms) - impact))
gap=$(run grep -oE 'last completed transaction was at log time .*' /tmp/recovered.log | tail -n 1)
echo "Recovered to $target"
echo "Lost by design: one later marker and the destructive delete ($gap)"
echo "Milliseconds from impact to first accepted write: $recovery"

# Fail back: rebuild the former site from the current writer, then switch once.
run sh -ec "printf 'local replication all trust\n' >> /tmp/recovered/pg_hba.conf"
run pg_ctl -D /tmp/recovered reload >/dev/null
failback=$(now_ms)
run pg_basebackup -h /tmp -p 5503 -D /tmp/rebuilt -X stream -R -c fast 2>/dev/null
run sh -ec "sed -i 's/^recovery_target.*//; s/^restore_command.*//; s/^port = 5503/port = 5504/' /tmp/rebuilt/postgresql.conf"
start rebuilt
sql 5503 -c "INSERT INTO users(realm_id,id,login) VALUES ('70000000-0000-4000-8000-000000000001',gen_random_uuid(),'final-marker')" >/dev/null
if sql 5504 -c 'DELETE FROM users' >/dev/null 2>&1; then
    echo 'Two sites accepted writes' >&2
    exit 1
fi
switch=$(now_ms)
# A clean stop waits for the connected standby to receive all remaining log.
run pg_ctl -D /tmp/recovered -m fast -w stop >/dev/null
for _ in {1..100}; do
    [[ $(sql 5504 -c "SELECT count(*) FROM users WHERE login='final-marker'") == 1 ]] && break
    sleep 0.1
done
test "$(sql 5504 -c "SELECT string_agg(login, ',' ORDER BY login) FROM users")" = 'accepted,before-backup,final-marker,replayed'
run pg_ctl -D /tmp/rebuilt -w promote >/dev/null
sql 5504 -c "INSERT INTO users(realm_id,id,login) VALUES ('70000000-0000-4000-8000-000000000001',gen_random_uuid(),'after-failback')" >/dev/null
echo "Milliseconds to rebuild and fail back: $(($(now_ms) - failback)), of which without a writer: $(($(now_ms) - switch))"
echo 'Point-in-time recovery, gap rejection, fencing and failback passed'
