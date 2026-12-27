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

## Account disablement and retention (#76)

The trusted caller must verify account-management permission in the selected
realm. `disable_user` changes one active account in an active realm. It returns
true only for the winning update. Repeated attempts, missing accounts and
disabled realms return false. A nil ID or database failure returns an error.
After commit, new directory and registration checks exclude the user. Other
realms can reuse the same user ID without sharing state.

`deletion_block` is a read-only assessment. Active users
require disablement. Disabled users stay on retention hold, preserving their
login reservation and ID. Missing or inaccessible accounts yield no assessment.
No outcome permits erasure. Deletion runs only through the separate, synthetic
[retention path](privacy.md). No retention period is approved. Database privileges must also restrict direct deletes before deployment.

The repository cannot revoke existing tokens or sessions. The synthetic OIDC
exercise uses separate in-memory state. Before exposing this operation,
coordinate revocation and an audit record with the account change, verify
already issued sessions lose access, and review retention, legal holds,
backup expiry and anonymization. A previous successful eligibility lookup
cannot authorize a later action without rechecking state.

Run `cargo test --locked -p iam-core postgres::users::tests::account_lifecycle -- --ignored --exact`
using the disposable database above. It covers concurrent disablement, retry,
retained login collisions, cross-realm isolation, inactive realms, revoked
registration eligibility and unavailable storage.
