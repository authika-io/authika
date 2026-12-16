# Realm persistence implementation — M1
Maintainer approved PostgreSQL ADR 0002, SQLx and UUID identifiers on 2026-12-16. This first migration is proposed for review; no application connection or API is enabled.

UUIDs are supplied by the application; nil IDs are rejected. Slugs use C collation and the domain's canonical ASCII rules. Version starts at zero and is intended for compare-and-set updates. Identity immutability and authorization must be enforced by the repository and restricted database privileges; the schema alone does not enforce them. Deletion is not exposed. Child tables will use realm-scoped composite keys. RLS and retention remain separate review decisions.

Run only against a fresh disposable PostgreSQL database:
```sh
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/0001_realms.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f tests/postgres/realm_schema.sql
```
Tests cover duplicate slug, invalid slug/state/version and nil UUID. They do not yet cover concurrency, cross-tenant access or repository authorization. Next: select verified SQLx and UUID crate versions, generate lockfile, implement typed repository and real PostgreSQL integration CI.
