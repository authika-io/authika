# Realm repository contract (#6, #66)

The PostgreSQL adapter uses SQLx and UUIDs. It exposes no public endpoint.
An application service must verify the caller's authority before constructing
a realm scope. A typed ID alone proves no permission. In particular, reactivation
requires explicit lifecycle permission independent of disabled realm sessions.

## Operations

- Creation requires platform authorization, a non-nil ID and a validated slug.
  Return the persisted active record at version zero. Only the named duplicate
  slug constraint maps to a conflict.
- Active lookup uses the canonical slug. Both missing and disabled realms
  deny authentication. An authorized administrative read can still inspect
  a disabled realm within its verified scope.
- Disable and reactivate share a conditional update. Neither deletes, renames
  nor replaces the realm. Both return the persisted record on success.

| Starting state | Operation | Result for matching scope and version |
|---|---|---|
| Active | Disable | Disabled, version increases by one |
| Disabled | Reactivate | Active, version increases by one |
| Active | Reactivate | No mutation |
| Disabled | Disable | No mutation |

The database checks the expected version and source state in one update.
A stale or negative version, exhausted signed 64-bit counter, mismatched
scope, missing target or repeated transition returns `Ok(None)`. This prevents
retries from incrementing the version twice and keeps foreign targets
indistinguishable from missing ones. After an ambiguous response, read the
authorized state before retrying. Never substitute the newest version into
an old command automatically. A database error returns an internal failure.

Changing realm state leaves individual user and client flags intact.
Reactivation can make previously active records eligible again. Before any
production integration, revoke sessions when disabling a realm and bind grants
to the realm version so reactivation cannot revive old credentials. Review
RLS, role grants and administrative audit requirements separately.

## Verification

Follow the [disposable database setup](realm-persistence.md) and run
`cargo test --locked -p iam-core postgres::tests::realm_lifecycle -- --ignored --exact`
with `AUTHIKA_TEST_DATABASE_URL` set. The test uses two independent pools and
checks the creation round trip, concurrent duplicate inserts, competing
disables and reactivations, active lookup before and after each transition,
cross-realm rejection, rollback, stale and repeated requests, overflow in
both states and a closed pool.

## Versioned settings (#67)

The [settings model](../crates/iam-core/src/realm/settings.rs) holds an
independent policy revision for each realm. Provision it once at revision
zero. Read the revision and values together. An authorized administrator
submits all three values with the revision they read. Accept password minima
under PasswordPolicy and idle and absolute limits under SessionPolicy.
Both durations must also be exact whole seconds representable as positive
signed 32-bit integers. This storage bound is a proposal pending review.

A successful replacement increments the signed 64-bit revision once, even
for unchanged values. A stale revision requires a fresh read and a new
decision. Deny foreign and disabled contexts before disclosing a conflict.
Validation errors and exhaustion leave the old policy intact. On exhaustion
stop writes and arrange a reviewed migration. Never reset a live revision.
The model carries no secrets and errors contain no submitted values.

Run `cargo test --locked -p iam-core realm::settings` for invalid limits,
scope and lifecycle denials, counter exhaustion and two simultaneous
editors racing on revision zero. Exactly one editor may commit.

This domain model requires a single authoritative instance under exclusive
access. A trusted service must authorize the operation and resolve the
current realm state under the same lock as the update. A UUID alone grants
no access. PostgreSQL transactions, audit events, session invalidation and
administrative endpoints remain blocked on persistence and authorization
review. No active authentication policy changes in this patch.
