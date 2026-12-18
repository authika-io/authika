# Internal user search (#72)

Call `RealmRepository::search_users` only after verifying directory read
permission for the realm. Supply a trusted `RealmScope` on every page. Select
a non-nil exact user UUID or a literal login prefix using the 1–63 byte
[login syntax](identity-storage.md). Underscores match themselves. Empty
prefixes and wildcard expressions fail before database access.

Choose 1–100 results. Start with no cursor and pass the previous page's
`next.as_ref()` to continue until `next` is absent. A cursor belongs to one
realm and prefix. It cannot be used with an exact ID or another filter.
It is an in-process value with private fields. Never expose it directly on
the wire. A public API would need reviewed cursor protection, authorization,
rate limits and a privacy review.

The query reads only IDs and logins of active users in an active realm,
ordered by immutable UUID. One extra row determines whether more results
exist. Every page sees a new database snapshot. Concurrent changes may hide
rows or introduce new matches after the cursor. A newly inserted UUID before
the cursor requires a fresh search. Page size limits returned records, not
database scan cost. Review query plans against large tenants before rollout.

Run `cargo test --locked -p iam-core postgres::users` for invalid input tests.
Apply migrations 0001 and 0002 to a disposable database on 127.0.0.1 and set
`AUTHIKA_TEST_DATABASE_URL` as in the [repository guide](realm-persistence.md).
Run `cargo test --locked -p iam-core postgres::users::tests::scoped_user_search -- --ignored --exact`
for ordered pages, literal matching, tenant boundaries, disabled records and
a closed pool. Discard the database afterward.
