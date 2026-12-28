# PostgreSQL migrations (#41)

Use PostgreSQL 17 with a dedicated database and a trusted schema owner.
Only the migration owner should have CREATE privileges in public. The runner
requires a POSIX shell, sha256sum, mktemp, sed, grep and psql. Review the
checkout before executing any SQL. Supply credentials with a protected libpq
password file. Use certificate and hostname verification for remote connections.

## Install or upgrade

Verify the destination and take a restorable backup before upgrading. For
the local Compose database, use the following commands after PostgreSQL starts.

```sh
export PGHOST=127.0.0.1 PGPORT=5432 PGUSER=authika PGDATABASE=authika
psql -X -w -c 'SELECT current_database(), current_user, inet_server_addr()'
sh tools/migrate.sh
psql -X -w -c 'TABLE public.authika_migrations'
```

The default target is 0009. For a test of the previous release, start with
an empty database and run `sh tools/migrate.sh 0008`. Run the default command
to upgrade it. All nine files must be present. The tool supports only these nine
reviewed scripts. It never adopts tables created by manually applying SQL.
For an untracked development schema, use a separate empty database. Keep the
original until a maintainer validates a data transition and recovery plan.

The runner snapshots and checksums all nine files. It removes the known
outer transaction wrapper from the working copies of 0002 through 0009 so all migrations
and the ledger commit together. Scripts must remain trusted, transactional SQL.
The wrapper checks do not parse arbitrary SQL. A transaction-scoped advisory
lock serializes cooperating runners. A lock wait beyond 30 seconds aborts.
The ledger rejects gaps, changed checksums and downgrades. It checks recorded
history and cannot detect arbitrary schema edits.

Migration 0004 adds a partial index on open sessions and replaces
`change_session`. Building the index blocks session writes until it finishes.
On 400,000 synthetic sessions the index is 2.6 MiB. Schedule the upgrade for
a quiet period.

Migration 0005 adds the [privacy](privacy.md) tables and a trigger that refuses an
erased user ID. It only adds objects, but creating the trigger briefly blocks
writes to `users`. The trigger function runs as the migration owner with a fixed
search path. Existing rows are unchanged.

Migration 0006 adds the [sign-in](sign-in-service.md) tables and a trigger that
ends browser sessions when an account is disabled. It only adds objects, but
creating the foreign keys and the trigger briefly blocks writes to `users`,
`auth_sessions` and `client_redirects`. Apply it and rerun both scripts in
`deploy/postgres` before starting a server or retention run of this version.

Migration 0007 adds [client secrets](sign-in-service.md) and sign-out addresses. It
adds two tables and an optional column to `session_grants`, which briefly
blocks writes to that table and `public_clients`. Rerun `deploy/postgres/app-role.sql` afterwards.

Migration 0008 adds four tables for [email](email-delivery.md). Creating the
foreign keys briefly blocks writes to `users` and `realms`. The server of this
version needs it even where email is off. Rerun `deploy/postgres/app-role.sql`
and, for scheduled retention, `retention-role.sql` before starting it.

Migration 0009 adds two tables for [first sign-in with an old password](first-login.md).
Creating the foreign keys briefly blocks writes to `users` and `realms`. The
server of this version needs it even where this is off. Rerun
`deploy/postgres/app-role.sql` before starting it.

## Failure and verification

Treat any nonzero exit as a failed or uncertain run. After an interruption,
reconnect, inspect the ledger and compare it with the original file checksums.
A disconnect during commit can leave a completed migration. Retry the same
reviewed checkout after resolving the cause. Never edit the ledger to bypass
a mismatch. For an incompatible committed upgrade, restore a verified backup
to a new database and validate the recovered data before redirecting traffic.

Run `bash tests/postgres/upgrade.sh` with Docker. It creates two disposable
databases inside an isolated PostgreSQL container. The drill checks an empty
install, unchanged timestamps on rerun, rejection of a downgrade and an
edited file, then a 0001 upgrade with a disabled realm. A DDL conflict and
a terminated migration connection must each leave 0001 data and history
intact. The final retry must match fresh checksums and pass the identity
constraints. Record the checkout commit, image digest, exit status and
output for review. Run the separate [recovery drill](security/release-review.md)
for backup restoration. Require human migration and security review before use.
