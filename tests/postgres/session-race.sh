# Source from upgrade.sh with its sql helper and disposable fresh database.
sql fresh < tests/postgres/sessions.sql
test "$(sql fresh -c 'SELECT count(*) FROM active_sessions')" = 1
binding="'50000000-0000-4000-8000-000000000001','50000000-0000-4000-8000-000000000003','50000000-0000-4000-8000-000000000002','web'"
# Hold an uncommitted revocation open until the competing writer has failed.
# psql flushes the marker only after acquiring the session row lock.
session_lock_recovery() {
    local holder_pid input output marker
    coproc HOLDER { sql fresh -q; }
    holder_pid=$HOLDER_PID
    input=${HOLDER[1]}
    output=${HOLDER[0]}
    printf 'BEGIN;\nSELECT change_session(%s,0,true);\n' "$binding" >&"$input"
    read -r -t 20 marker <&"$output"
    test "$marker" = t
    # Another connection still sees the committed version and cannot modify it.
    test "$(sql fresh -c 'SELECT version FROM active_sessions')" = 0
    sql fresh <<SQL
BEGIN;
SET LOCAL lock_timeout = '250ms';
DO \$\$
BEGIN
    PERFORM change_session($binding,0,false);
    RAISE EXCEPTION 'expected a blocked session writer';
EXCEPTION WHEN lock_not_available THEN NULL;
END \$\$;
ROLLBACK;
SQL
    printf 'ROLLBACK;\n\\q\n' >&"$input"
    wait "$holder_pid"
    test "$(sql fresh -c 'SELECT version FROM active_sessions')" = 0
}
session_lock_recovery
session_race() {
    local output p1 p2
    output=$(mktemp -d)
    sql fresh -c "SELECT change_session($binding,$1,false)" > "$output/a" &
    p1=$!
    sql fresh -c "SELECT change_session($binding,$1,$2)" > "$output/b" &
    p2=$!
    wait "$p1"
    wait "$p2"
    if [ "$2" = false ]; then
        test "$(sort "$output/a" "$output/b")" = $'f\nt'
    else
        test "$(cat "$output/b")" = t
    fi
    rm "$output/a" "$output/b"
    rmdir "$output"
}
session_race 0 false
test "$(sql fresh -c "SELECT change_session($binding,0,false)")" = f
test "$(sql fresh -c 'SELECT version FROM active_sessions')" = 1
session_race 1 true
test "$(sql fresh -c "SELECT change_session($binding,0,true)")" = t
test "$(sql fresh -c "SELECT change_session($binding,version,false) FROM auth_sessions WHERE revoked")" = f
test "$(sql fresh -c 'SELECT count(*) FROM active_sessions')" = 0
echo 'Scoped sessions, conflicting refreshes and terminal revocation passed'
