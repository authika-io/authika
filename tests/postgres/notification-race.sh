# Sourced by upgrade.sh against its disposable PostgreSQL instance.
notification_race() {
    local east west subject event call first second
    east="'70000000-0000-4000-8000-000000000001'"
    west="'70000000-0000-4000-8000-000000000002'"
    subject="'70000000-0000-4000-8000-000000000003'"
    event="'70000000-0000-4000-8000-000000000004'"
    sql fresh < examples/notifications/outbox.sql
    sql fresh <<SQL
INSERT INTO realms(id,slug) VALUES ($east,'notice-east'),($west,'notice-west');
INSERT INTO users(realm_id,id,login) VALUES ($east,$subject,'example');
DO \$\$
BEGIN
    PERFORM notice_demo.record_login($west,$subject,$event);
    RAISE EXCEPTION 'foreign user accepted';
EXCEPTION WHEN insufficient_privilege THEN NULL;
END \$\$;
ALTER TABLE notice_demo.outbox ADD CONSTRAINT unavailable CHECK (false);
DO \$\$
BEGIN
    PERFORM notice_demo.record_login($east,$subject,$event);
    RAISE EXCEPTION 'outbox outage ignored';
EXCEPTION WHEN check_violation THEN NULL;
END \$\$;
ALTER TABLE notice_demo.outbox DROP CONSTRAINT unavailable;
SQL
    call="SELECT notice_demo.record_login($east,$subject,$event)"
    # Simulate a writer disconnect before commit.
    sql fresh -c "BEGIN; $call" >/dev/null
    test "$(sql fresh -c 'SELECT count(*) FROM notice_demo.logins')" = 0
    test "$(sql fresh -c 'SELECT count(*) FROM notice_demo.outbox')" = 0
    sql fresh -c "$call" >/dev/null & first=$!
    sql fresh -c "$call" >/dev/null & second=$!
    wait "$first"
    wait "$second"
    test "$(sql fresh -c "$call")" = f
    test "$(sql fresh -c 'SELECT count(*) FROM notice_demo.outbox')" = 1
    test "$(sql fresh -c "SELECT count(*) FROM notice_demo.claim($west)")" = 0
    sql fresh -c "UPDATE realms SET state='disabled' WHERE id=$east"
    test "$(sql fresh -c "SELECT count(*) FROM notice_demo.claim($east)")" = 0
    sql fresh -c "UPDATE realms SET state='active' WHERE id=$east"
    sql fresh -c "BEGIN; SELECT * FROM notice_demo.claim($east)" >/dev/null
    test "$(sql fresh -c "SELECT count(*) FROM notice_demo.claim($east)")" = 1
    # Worker died after committing its claim. A new connection cannot retry blindly.
    test "$(sql fresh -c "SELECT count(*) FROM notice_demo.claim($east)")" = 0
    test "$(sql fresh -c 'SELECT state FROM notice_demo.outbox')" = unknown
    echo 'Atomic login intent, rollback, concurrent duplicate and worker recovery passed'
}
notification_race
