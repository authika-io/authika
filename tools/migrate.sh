#!/bin/sh
# Forward-only installer for the nine versioned PostgreSQL migrations.
set -eu
: "${PGDATABASE:?Set PGDATABASE explicitly before migrating}"
target=${1-0009}
if [ "$#" -gt 1 ] || { [ "$target" != 0001 ] && [ "$target" != 0002 ] && [ "$target" != 0003 ] && [ "$target" != 0004 ] && [ "$target" != 0005 ] && [ "$target" != 0006 ] && [ "$target" != 0007 ] && [ "$target" != 0008 ] && [ "$target" != 0009 ]; }; then
    echo 'Usage: sh tools/migrate.sh [0001|0002|0003|0004|0005|0006|0007|0008|0009]' >&2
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
cp migrations/0003_sessions.sql "$work/three"
third=$(sha256sum "$work/three")
third=${third%% *}
cp migrations/0004_session_access.sql "$work/four"
fourth=$(sha256sum "$work/four")
fourth=${fourth%% *}
cp migrations/0005_privacy.sql "$work/five"
fifth=$(sha256sum "$work/five")
fifth=${fifth%% *}
cp migrations/0006_sign_in.sql "$work/six"
sixth=$(sha256sum "$work/six")
sixth=${sixth%% *}
cp migrations/0007_client_access.sql "$work/seven"
seventh=$(sha256sum "$work/seven")
seventh=${seventh%% *}
cp migrations/0008_email.sql "$work/eight"
eighth=$(sha256sum "$work/eight")
eighth=${eighth%% *}
cp migrations/0009_first_login.sql "$work/nine"
ninth=$(sha256sum "$work/nine")
ninth=${ninth%% *}
for file in two three four five six seven eight nine; do
    if [ "$(head -n 1 "$work/$file")" != 'BEGIN;' ] || [ "$(tail -n 1 "$work/$file")" != 'COMMIT;' ]; then
        echo 'Unexpected migration transaction wrapper' >&2
        exit 1
    fi
    sed '1d;$d' "$work/$file" > "$work/$file.body"
done
# Files are trusted repository SQL. Reject unexpected transaction boundaries.
# Exclude only the exact PL/pgSQL block terminator from the transaction check.
sed '/^[[:space:]]*END IF;$/d' "$work/three.body" > "$work/three.check"
sed '/^[[:space:]]*END IF;$/d' "$work/four.body" > "$work/four.check"
sed '/^[[:space:]]*END IF;$/d' "$work/five.body" > "$work/five.check"
sed '/^[[:space:]]*END IF;$/d' "$work/six.body" > "$work/six.check"
sed '/^[[:space:]]*END IF;$/d' "$work/seven.body" > "$work/seven.check"
sed '/^[[:space:]]*END IF;$/d' "$work/eight.body" > "$work/eight.check"
sed '/^[[:space:]]*END IF;$/d' "$work/nine.body" > "$work/nine.check"
if grep -Ei '^[[:space:]]*(begin|commit|rollback|end|start[[:space:]]+transaction)[[:space:];]' "$work/one" "$work/two.body" "$work/three.check" "$work/four.check" "$work/five.check" "$work/six.check" "$work/seven.check" "$work/eight.check" "$work/nine.check"; then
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
                   OR sha256 <> CASE version WHEN 1 THEN :'first' WHEN 2 THEN :'second'
                                WHEN 3 THEN :'third' WHEN 4 THEN :'fourth' WHEN 5 THEN :'fifth' WHEN 6 THEN :'sixth' WHEN 7 THEN :'seventh' WHEN 8 THEN :'eighth' ELSE :'ninth' END)
    AND count(*) = coalesce(max(version), 0)
) AS valid,
count(*) = 0 AS install_realms,
count(*) < 2 AND :target >= 2 AS install_identities,
count(*) < 3 AND :target >= 3 AS install_sessions,
count(*) < 4 AND :target >= 4 AS install_session_access,
count(*) < 5 AND :target >= 5 AS install_privacy,
count(*) < 6 AND :target >= 6 AS install_sign_in,
count(*) < 7 AND :target >= 7 AS install_client_access,
count(*) < 8 AND :target >= 8 AS install_email,
count(*) < 9 AND :target = 9 AS install_first_login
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
    cat "$work/two.body"
    cat <<'SQL'

INSERT INTO public.authika_migrations(version, sha256) VALUES (2, :'second');
\endif
\if :install_sessions
SQL
    cat "$work/three.body"
    cat <<'SQL'

INSERT INTO public.authika_migrations(version, sha256) VALUES (3, :'third');
\endif
\if :install_session_access
SQL
    cat "$work/four.body"
    cat <<'SQL'

INSERT INTO public.authika_migrations(version, sha256) VALUES (4, :'fourth');
\endif
\if :install_privacy
SQL
    cat "$work/five.body"
    cat <<'SQL'

INSERT INTO public.authika_migrations(version, sha256) VALUES (5, :'fifth');
\endif
\if :install_sign_in
SQL
    cat "$work/six.body"
    cat <<'SQL'

INSERT INTO public.authika_migrations(version, sha256) VALUES (6, :'sixth');
\endif
\if :install_client_access
SQL
    cat "$work/seven.body"
    cat <<'SQL'

INSERT INTO public.authika_migrations(version, sha256) VALUES (7, :'seventh');
\endif
\if :install_email
SQL
    cat "$work/eight.body"
    cat <<'SQL'

INSERT INTO public.authika_migrations(version, sha256) VALUES (8, :'eighth');
\endif
\if :install_first_login
SQL
    cat "$work/nine.body"
    cat <<'SQL'

INSERT INTO public.authika_migrations(version, sha256) VALUES (9, :'ninth');
\endif
SELECT version, sha256, applied_at FROM public.authika_migrations ORDER BY version;
COMMIT;
SQL
} > "$work/plan.sql"
psql -X -w -v ON_ERROR_STOP=1 -v target="$target" -v first="$first" -v second="$second" -v third="$third" -v fourth="$fourth" -v fifth="$fifth" -v sixth="$sixth" -v seventh="$seventh" -v eighth="$eighth" -v ninth="$ninth" -f "$work/plan.sql"
