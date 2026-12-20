# Source from upgrade.sh with its sql helper and disposable fresh database.
sql fresh < tests/postgres/sessions.sql
test "$(sql fresh -c 'SELECT count(*) FROM active_sessions')" = 1
binding="'50000000-0000-4000-8000-000000000001','50000000-0000-4000-8000-000000000003','50000000-0000-4000-8000-000000000002','web'"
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
session_race 1 true
test "$(sql fresh -c "SELECT change_session($binding,0,true)")" = t
test "$(sql fresh -c "SELECT change_session($binding,version,false) FROM auth_sessions WHERE revoked")" = f
test "$(sql fresh -c 'SELECT count(*) FROM active_sessions')" = 0
echo 'Scoped sessions, conflicting refreshes and terminal revocation passed'
