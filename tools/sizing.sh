#!/usr/bin/env bash
# Measure storage and session query baselines in a disposable PostgreSQL container.
set -euo pipefail
cd "$(dirname "$0")/.."
users=${1:-100000}
seconds=${2:-10}
[[ $users =~ ^[1-9][0-9]{2,6}$ && $seconds =~ ^[1-9][0-9]?$ ]] || { echo 'Usage: sizing.sh [USERS] [SECONDS]' >&2; exit 2; }
id=$(docker run --network none --cpus 2 --memory 1g --shm-size 256m -d -e POSTGRES_PASSWORD=fixture-only -e POSTGRES_DB=authika postgres:17-alpine@sha256:84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325)
trap 'docker rm -fv "$id" >/dev/null' EXIT
for _ in {1..120}; do
    if docker exec "$id" pg_isready -q -h 127.0.0.1 -U postgres; then break; fi
    sleep 0.5
done
sql() {
    docker exec -i "$id" psql -X -q -U postgres -d authika -v ON_ERROR_STOP=1 -At "$@"
}
for file in migrations/*.sql; do sql < "$file"; done
sql -v users="$users" <<'SQL'
INSERT INTO realms(id,slug) VALUES ('90000000-0000-4000-8000-000000000001','east');
INSERT INTO public_clients(realm_id,client_id) SELECT id,'web' FROM realms;
INSERT INTO users(realm_id,id,login)
SELECT r.id, md5('user'||n)::uuid, 'synthetic.user.'||n FROM realms r, generate_series(1,:users) n;
INSERT INTO auth_sessions(realm_id,session_id,user_id,client_id,issued_at,last_activity,idle_seconds,expires_at)
SELECT r.id, md5('session'||n)::uuid, md5('user'||n)::uuid, 'web', now(), now(), 3600, now()+interval '8 hours'
FROM realms r, generate_series(1,:users) n;
VACUUM ANALYZE;
SELECT 'bytes per user '||pg_total_relation_size('users')/:users;
SELECT 'bytes per session '||pg_total_relation_size('auth_sessions')/:users;
SQL
echo "rows $users users and $users sessions"
bench() {
    docker exec -i "$id" sh -c 'cat > /tmp/bench.sql'
    before=$(sql -c 'SELECT pg_current_wal_insert_lsn()')
    docker exec "$id" pgbench -n -U postgres -D users="$users" -M prepared -c 4 -j 2 -T "$seconds" -P "$seconds" -r -f /tmp/bench.sql authika \
        > /tmp/sizing.$$ 2>&1 || { cat /tmp/sizing.$$ >&2; rm -f /tmp/sizing.$$; exit 1; }
    awk -v name="$1" '/^latency average/ {l=$4} /^latency stddev/ {s=$4} /^tps/ {t=$3} /number of transactions actually/ {n=$NF}
        /failed transactions/ {f=$5} END {printf "%s: %.0f per second, %s ms average, %s ms deviation, %s completed, %s failed\n",name,t,l,s,n,f}' /tmp/sizing.$$
    grep -Eq 'failed transactions: 0 ' /tmp/sizing.$$ || { rm -f /tmp/sizing.$$; echo 'Discard this run' >&2; exit 1; }
    rm -f /tmp/sizing.$$
    echo "$1 WAL bytes: $(sql -c "SELECT pg_size_pretty(pg_wal_lsn_diff(pg_current_wal_insert_lsn(),'$before'))")"
}
bench 'session lookup' <<'SQL'
\set n random(1, :users)
SELECT version FROM active_sessions WHERE realm_id='90000000-0000-4000-8000-000000000001'
 AND session_id=md5('session'||:n)::uuid AND user_id=md5('user'||:n)::uuid AND client_id='web';
SQL
bench 'session refresh' <<'SQL'
\set n random(1, :users)
SELECT change_session(realm_id,session_id,user_id,client_id,version,false) FROM auth_sessions
 WHERE realm_id='90000000-0000-4000-8000-000000000001' AND session_id=md5('session'||:n)::uuid;
SQL
start=$(date +%s%3N)
bytes=$(docker exec "$id" sh -c 'pg_dump -U postgres -Fc authika | wc -c')
echo "logical dump: $bytes bytes in $(($(date +%s%3N) - start)) ms before encryption"
docker exec "$id" sh -c 'echo "database container peak memory: $(cat /sys/fs/cgroup/memory.peak 2>/dev/null || echo unavailable) bytes including page cache"'
