# Realm isolation in the PostgreSQL adapter

The trusted service supplies an independently authorized realm ID and the
resolved target realm to `RealmScope::for_route`. Reject mismatches before
querying. Never construct both arguments from a route or a request body.
The service still has to verify the principal and operation permission.
Creating a realm is a separate platform operation.

## Resource checks

| Resource | Required evidence | Failure behavior |
| --- | --- | --- |
| Realm | Matching authorized ID and route, exact slug for lookup | Foreign records remain invisible |
| User | Realm-bound user reference for creation, lookup, disablement and retention checks | Reject a foreign reference even when its UUID exists locally |
| Directory | Realm and canonical prefix pinned to the cursor | Reject foreign or changed cursors |
| Client | Realm-bound public registration and exact redirect | Reject foreign clients before querying |
| Session | Realm, session ID, realm-bound subject and client | Validate all fields on issuance, read, refresh and revocation |

These are internal API changes. Replace raw user IDs with `RealmUser`
from the authorized directory and use `PublicClient::parse` with the
registration's own realm. Preserve the target's original realm even
when identifiers are identical in two realms. Do not silently relabel
a record with the caller's realm.

The session repository uses the existing PostgreSQL session constraints
and transition function. Its synthetic lifetime is five minutes idle
and one hour absolute. Issuance locks active parent rows. Refresh uses
the expected version. The database stores internal identifiers only.
Disabling a realm hides sessions while disabled. Reactivation can restore
unexpired sessions unless separately revoked. A session version alone
is never a bearer credential.

## Shared verification limits

For disposable databases only, the [attempt table](../examples/authentication/attempts.sql)
is provisioned after the three migrations. An operator allocates one row
per realm, public client and trusted source. The direct peer address must
match an allowlisted address. Each worker uses the same opaque source ID.
No login name, IP address, account identifier or credential enters that
table. Do not use forwarded headers, source ports or caller-assigned IDs.
A shared proxy requires a separately reviewed ingress design.

Call `verify_limited` after the ordinary request limiter. The adapter
reserves one of eight slots for 60 seconds before invoking a verifier.
Failure, interruption and verifier outage retain the reservation. Success
removes only its own reservation. A database outage, disabled parent,
clock regression or unavailable budget rejects admission. Check the
current user and client again when issuing a session. A shared source
can exhaust its own budget and fixed windows permit boundary bursts.
The issuer's [local budgets](m1-limits.md) remain independent.

## Evidence and limits

The realm persistence workflow runs `mismatched_identity_matrix` and
`cross_node_failures` against disposable PostgreSQL. The matrix intentionally
duplicates user, client, callback and session identifiers across realms.
It exercises foreign reads and writes in both directions, mixed references,
concurrent refresh and revocation, disablement and a closed pool. The
budget test checks two workers, outage, rollover and isolation. The
existing lifecycle and search tests cover stale versions, conflicting
writes, invalid identifiers and pagination.

These tests cover repository boundaries. They do not establish live
authentication, distributed deployment readiness or row-level security.
Human review is required before integrating a production authorization
source or installing the optional budget schema.

## Confidential client credentials

The [optional client tables](../examples/authentication/client-secrets.sql)
support the synthetic confidential-client adapter. An authorized operator
creates a registration with an active manager in the same realm. Never
infer a manager from an unverified identifier. Keep the manager's
authentication and permission checks outside the adapter.

A rotation generates 32 random bytes, writes only the digest and returns
the original value once after commit. Compare both live digests using
the same RustCrypto implementation as the in-memory credential store.
Overlap is an integer number of seconds between zero and 300 and requires
an existing credential. Revoke clears both slots. Each change requires the
expected revision. On a lost response, reconcile the revision and rotate
again through an authorized recovery procedure. Never recover the secret
from logs.

The same statement inserts a restricted audit row containing only realm,
client, actor, revision, operation and time. The fixture blocks changes
and deletion of audit rows. Database owners can alter triggers, so this
does not protect against privileged database operators. Use separate
runtime and migration roles, independent audit custody, reviewed grants
and retention controls before deployment.

The `rotation_and_audit` PostgreSQL test covers actor denial, foreign
registrations with identical IDs, overlapping credentials, concurrent
rotation, reconnect, failed audit insertion, revocation and disabled
managers. No live client registration or automatic migration is enabled.
