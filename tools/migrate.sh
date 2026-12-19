#!/bin/sh
# Forward-only installer for the two reviewed PostgreSQL migrations.
set -eu
: "${PGDATABASE:?Set PGDATABASE explicitly before migrating}"
target=${1-0002}
if [ "$#" -gt 1 ] || { [ "$target" != 0001 ] && [ "$target" != 0002 ]; }; then
    echo 'Usage: sh tools/migrate.sh [0001|0002]' >&2
    exit 2
fi
cd "$(dirname "$0")/.."
umask 077
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# Hash and run the same snapshot. Keep the original standalone scripts intact.
cp migrations/0001_realms.sql "$work/one"
cp migrations/0002_identities.sql "$work/two"
first=$(sha256sum "$work/one")
second=$(sha256sum "$work/two")
first=${first%% *}
second=${second%% *}
if [ "$(head -n 1 "$work/two")" != 'BEGIN;' ] || [ "$(tail -n 1 "$work/two")" != 'COMMIT;' ]; then
    echo 'Unexpected migration 0002 transaction wrapper' >&2
    exit 1
fi
sed '1d;$d' "$work/two" > "$work/body"
# Files are trusted repository SQL. Reject unexpected transaction boundaries.
if grep -Ei '^[[:space:]]*(begin|commit|rollback|end|start[[:space:]]+transaction)[[:space:];]' "$work/one" "$work/body"; then
    echo 'Unexpected transaction control in migration body' >&2
    exit 1
fi
{
    cat <<'SQL'
BEGIN;
SET LOCAL search_path = public, pg_temp;
SET LOCAL lock_timeout = '30s';
SELECT pg_advisory_xact_lock(1743241884, 41);
CREATE TABLE IF NOT EXISTS public.authika_migrations (
    version integer PRIMARY KEY,
    sha256 text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    applied_at timestamptz NOT NULL DEFAULT current_timestamp
);
SELECT (
    NOT EXISTS (SELECT FROM public.authika_migrations
                WHERE version NOT BETWEEN 1 AND :target
                   OR sha256 <> CASE version WHEN 1 THEN :'first' ELSE :'second' END)
    AND count(*) = coalesce(max(version), 0)
) AS valid,
count(*) = 0 AS install_realms,
count(*) < 2 AND :target = 2 AS install_identities
FROM public.authika_migrations
\gset
\if :valid
\else
DO $$ BEGIN RAISE EXCEPTION 'Migration checksum, order or target mismatch'; END $$;
\endif
\if :install_realms
SQL
    cat "$work/one"
    cat <<'SQL'

INSERT INTO public.authika_migrations(version, sha256) VALUES (1, :'first');
\endif
\if :install_identities
SQL
    cat "$work/body"
    cat <<'SQL'

INSERT INTO public.authika_migrations(version, sha256) VALUES (2, :'second');
\endif
SELECT version, sha256, applied_at FROM public.authika_migrations ORDER BY version;
COMMIT;
SQL
} > "$work/plan.sql"
psql -X -w -v ON_ERROR_STOP=1 -v target="$target" -v first="$first" -v second="$second" -f "$work/plan.sql"
