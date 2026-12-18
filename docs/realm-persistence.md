# Realm persistence implementation — M1
Maintainer approved PostgreSQL ADR 0002, SQLx and UUID identifiers on 2026-12-16. This first migration is proposed for review; no application connection or API is enabled.

UUIDs are supplied by the application; nil IDs are rejected. Slugs use C collation and the domain's canonical ASCII rules. Version starts at zero and is intended for compare-and-set updates. Identity immutability and authorization must be enforced by the repository and restricted database privileges; the schema alone does not enforce them. Deletion is not exposed. Child tables will use realm-scoped composite keys. RLS and retention remain separate review decisions.

Run only against a fresh disposable PostgreSQL database:
```sh
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/0001_realms.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f tests/postgres/realm_schema.sql
```

## Repository checks

After applying the migration above, run the following command using a disposable
database URL with host `127.0.0.1`. The test leaves synthetic rows in the
database. Discard the database after the run. Only the test helper allows
plaintext connections. The normal adapter requires full TLS verification.

```sh
AUTHIKA_TEST_DATABASE_URL="$DATABASE_URL" cargo test --locked -p iam-core postgres::tests::realm_lifecycle -- --ignored --exact
```

The test uses two independent pools for competing inserts and disables. It
checks creation, duplicate slug versus primary key errors, scope isolation,
stale updates, rollback, overflow, disabled resolution and closed pool failure.

## Caller responsibilities

The application must verify platform permission before creation. For reads and
disables, supply a realm scope derived from verified permissions separately from
the requested target. The constructor checks only for a non-nil ID. It cannot
establish the caller's authority. A mismatched scope yields the same empty
result as a missing row. Disable also returns an empty result for a stale
version, disabled state or exhausted version counter. Only a violation of the
named slug uniqueness constraint maps to a conflict.

Review scope construction, database grants, TLS rejection cases and session
revocation before integrating this adapter with any authentication service.
