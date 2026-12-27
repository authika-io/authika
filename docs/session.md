# Session expiration policy (#88)

The in-memory domain model accepts a trusted realm UUID and two positive
durations with idle time at most the absolute lifetime. The synthetic OIDC
example already uses ten minutes idle and thirty minutes absolute. Its
independent pruning and refresh logic stays unchanged pending security review.
The domain tests use the same durations.

At sign-in, load the realm policy from trusted configuration and call
`SessionPolicy::start` with a server monotonic clock sample. Reject errors.
Keep a single `SessionLifetime` in the session record. For each request:

1. Resolve the session within its realm, authenticate the caller and check
   current realm, client, user, authorization and revocation state.
2. While holding the record lock, sample `Instant::now()`. Call `check`
   for passive requests. Call `record_activity` only for approved successful
   activity, such as a validated refresh, as part of the same atomic update.
   Failed requests and background polling must never extend the idle window.
3. Deny access on any error. Both limits are exclusive. A foreign realm
   cannot advance the clock or change the deadline. Equal clock readings
   are allowed. A backward reading within the owning realm or reaching
   either limit permanently invalidates that lifetime.

The model accepts no credentials, token values or user identifiers.
Errors are opaque. Do not log request data. UUID equality alone cannot
authenticate the caller. A stricter policy change requires invalidating
affected sessions because the policy is pinned at sign-in.

Run `cargo test --locked -p iam-core session::tests` for invalid configuration,
idle and absolute boundaries, clock regression, isolation and concurrent
expiry. Clock samples are deterministic offsets without sleeps.

## Deployment limits

An `Instant` is local to the process and may exclude system suspend time.
Discard session state on restart or clock uncertainty. Multi-replica storage
needs a shared time authority and transactional checks of all deadlines,
activity and revocation state. Independent human review of authorization,
clock behavior and runtime integration is required before deployment.

## Revocation within one process (#89)

For revocable sessions, call `SessionPolicy::start_scoped` once at sign-in
with a fresh non-nil session UUID. Retain one authoritative `ScopedSession`
per realm and session ID pair. Share that record across workers, for example
through an `Arc`. Never reconstruct a missing record from a request or reuse
an identifier. An authenticated, authorized caller must supply the trusted
realm and session ID for every operation.

- `check` reads status without extending the idle window.
- `record_refresh` records activity for a validated refresh. It only updates
  the lifetime. The caller must validate credentials and authorize the action.
- `revoke` ends the lifetime permanently. Repeating it on that record succeeds
  even after expiration. Foreign scopes and unavailable records fail closed
  with the same opaque error. Do not treat an interrupted update as success.

The record lock orders refresh activity and revocation. A refresh that
runs first can update activity, then revocation ends the session. A later
refresh fails. Every worker must check the same record before allowing access.
An earlier successful check cannot authorize future requests. A poisoned
record must remain unavailable until trusted recovery or fresh sign-in.

Run `cargo test --locked -p iam-core session::tests` for repeated revocation,
cross-realm and wrong-session attempts, worker propagation, concurrent
refresh and interrupted updates. These tests use synthetic IDs and no tokens.
They cover one shared record only. Production token issuance, rotation,
persistent revocation and propagation across replicas require an atomic
storage boundary and human security review before integration.

## PostgreSQL session storage (#87)

Migration 0003 binds each session to a user and public client through
realm-scoped foreign keys. Only trusted storage code may create a row.
Authorize the actor and check all three lifecycle states under lock before
insertion. Use a fresh internal UUID, the same database timestamp for issue
and initial activity, and validated idle and absolute limits. Keep bearer
tokens and credentials out of these rows and logs.

Read `active_sessions` with the full verified realm, session, user and client
binding. A read does not extend activity. For refresh, call `change_session`
with that binding, the expected version and false. Only a true result
followed by a successful commit permits activity. Perform token rotation
inside the same transaction. Revocation uses true and ignores the version
so that a racing refresh cannot defeat it. Repeating revocation succeeds
without changing the version. Treat missing rows, false, transaction errors
and uncertain commits as denied. Recheck state before retrying.

Run `bash tests/postgres/upgrade.sh` for fresh and upgraded schemas, binding
checks and competing database connections. This schema assumes a trusted
database clock and restricted callers. It cannot provide authorization on
its own. No runtime grants, token issuance or HTTP handlers are enabled.
Review retention and revocation when disabling accounts or restoring backups
before connecting the storage layer to authentication.

## Contention and recovery drill (#108)

The session race in `bash tests/postgres/upgrade.sh` uses separate PostgreSQL
connections. A writer stages a revocation and signals after taking the lock.
A reader must still see the committed session. A competing refresh must hit
the lock timeout. The test rolls back the first writer and requires the
original version to remain usable. Two refreshes then compete for that
version, a stale retry fails, and revocation wins the final race. All rows
are synthetic. This drill exercises a single PostgreSQL primary.

## Shared session gate (#245)

`postgres::session_gate::SessionGate` is the one check for all replicas. It
reads PostgreSQL on every call and keeps no local copy, so a revocation that
has committed applies to the next request on any node. The database clock
decides expiry, so node clocks do not matter.

- `Denied` means the primary answered and the session is not valid.
- `Unavailable` means no timely answer, or an answer from a standby. Refuse
  the request. A revocation with this result may or may not have happened, so
  repeat it. Repeating is safe.

Every call has one deadline of at most two seconds that covers waiting for a
connection. A connection that goes silent is discarded instead of returned to
the pool. The caller still authenticates the token and the actor.
Migration 0004 makes refresh and bulk revocation take locks in the same order.
Before it, the two could deadlock and PostgreSQL would cancel one of them.
