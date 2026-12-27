# Realm identities and callback registration

Apply `migrations/0002_identities.sql` once after the realm migration in a
disposable PostgreSQL 17 database. Run
`psql "$DATABASE_URL" -X -v ON_ERROR_STOP=1 -f tests/postgres/identities.sql`.
The test rolls back synthetic rows and checks collisions, exact callbacks,
cross-realm joins and each lifecycle switch.

User IDs and public client IDs are scoped to a realm. Logins and client IDs
must start with an ASCII lowercase letter or digit and use at most 63 lowercase
letters, digits, dots, underscores or hyphens. Reject invalid input instead
of folding case. Distinct realms can reuse identifiers. Public clients have
no secret. Credentials and confidential clients remain out of scope.

Register one callback per row. The initial allowlist supports HTTPS with a
lowercase DNS name and explicit path, or HTTP on 127.0.0.1 with an explicit
port from 1 through 65535 and path for local development. Paths support ASCII
letters, digits, slash, dot, underscore, tilde and hyphen. Dot segments,
wildcards, userinfo, escapes, query strings and fragments are excluded.
Review domain ownership before registration. Compare the original callback
exactly under C collation. Never apply prefix matching or URL rewriting.

Query `active_identities` with a trusted realm ID, a verified subject, the
client ID and the exact callback. The view enumerates eligible registrations
and cannot establish consent, identity, authorization or scope. Avoid unbounded
reads because the view combines every active user with each active callback
in the realm. Recheck lifecycle state at exchange and refresh. Production
requires transaction coordination and revocation when disabling identities.
Restrict writes to reviewed operations and deny updates of identity keys
through database grants before exposing a service. Review grants, tenant
isolation and rollback procedures before deployment.

## Client registration (#81)

Use `postgres::clients::PublicClient::parse` with the target realm UUID,
explicit type and canonical identifier. The only supported type in this
schema is exactly `public`. Reject unknown and confidential types. Never
fall back to public registration when parsing fails. No credentials enter
the model. A trusted service must authorize the administrator separately
and pass a verified `RealmScope` to `RealmRepository::register_client`.
The public-only convenience method derives its target from that scope.

Foreign targets, missing realms and disabled realms yield `Unavailable`.
The existing single SQL statement registers the client and callback
atomically. An invalid callback rolls back the insert. Competing registrations
for the same key produce one success and one conflict. Do not retry a
conflict as an update. Database errors expose no SQL or input values.

Run `cargo test --locked -p iam-core postgres::clients` for parser and
scope checks. With both migrations applied to a disposable PostgreSQL 17
database on 127.0.0.1 and AUTHIKA_TEST_DATABASE_URL set, run
`cargo test --locked -p iam-core postgres::tests::identity_lifecycle -- --ignored --exact`
for concurrent writes, rollback, cross-realm reuse, inactive realms and
a closed pool. The persistence workflow also runs the SQL checks above.
Authorization, confidential client support and runtime exposure remain
subject to human security review.

## Revoking sessions on account disablement (#76)

Install through migration 0003 before running the account lifecycle tests.
The repository updates the user and permanently revokes every unrevoked
session for that realm and user in one transaction. Failure of either write
rolls back both. The client cannot choose which sessions survive. Repeated
disablement does not increment versions again. Reactivation requires fresh
authentication. Disablement never deletes the account. See [erasure](privacy.md).

Writers must lock the user and recheck active status during issuance. A
concurrent refresh can contend for the same locks. Treat deadlock or an
uncertain commit as failure, re-read authoritative state and retry the
authorized disablement if needed. Do not rely on cached state. Independently
issued bearer tokens require online revocation checks before runtime use.

Run the ignored `postgres::users::tests::account_lifecycle` test against a
disposable PostgreSQL 17 database. It exercises rollback on revision overflow,
concurrent disablement, reactivation and the same session ID in two realms.
