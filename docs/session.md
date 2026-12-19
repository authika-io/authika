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
