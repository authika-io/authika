# Authentication transition model (#110)

[Flow](../crates/iam-core/src/flow.rs) is an isolated, single-process model
for [versioned authentication](authentication-sdk-contracts.md). It has no
route, provider integration, credential storage, session grant or token issuer.

## Policy lifecycle (#111)

Create one authoritative catalog per realm and client. Only the configured
publisher may draft, publish or retire plans. Resolve that principal from
freshly authorized server context on each write. Treat all identifiers as
internal and keep drafts and bindings out of logs.

1. Call `Catalog::draft` when editing begins. Retain the draft on the server
   throughout editing. It captures the current catalog identity and revision.
2. Call `publish` with that original draft. Validation and the revision check
   precede replacement. Invalid updates leave the active plan and revision
   intact. Two drafts based on the same revision cannot both succeed.
3. Call `Catalog::start` with the verified interaction binding and deadline.
   The flow retains an immutable reference to the current plan. A later
   publication affects only new interactions. Keep the interaction ID unique.
4. Call `retire` with the expected active version. This advances the revision,
   invalidates pending drafts and blocks new starts until publication.
   An emergency shutdown also requires explicit cancellation of active flows.

Versions are positive and can have gaps after retirement. Pinned plans live
until the last referencing flow is dropped. Restart loses the catalog,
history and active interactions. Persist an atomic revision check and audit
trail before using multiple processes. The concurrency test serializes two
writers against the same in-memory catalog.

## Server responsibilities

1. Resolve an active realm, client and interaction from trusted state. Pin a
   published, positive policy version and a monotonic deadline. Publish up to
   64 rules. Conditional flags are fixed by the server at publication. Every executable path
   must include password, broker or passkey authentication.
2. Keep the sole flow instance on the server. Read its current ticket and
   select the matching trusted authenticator. The browser cannot supply a
   step, outcome, condition or assurance level. Keep the proof challenge,
   subject, session generation and operation binding in the trusted adapter.
3. Apply the authenticator outcome with the original binding and ticket.
   Consume the returned transition exactly once. Never issue credentials
   by polling a completed state.

| Input | Effect |
|---|---|
| Success | Advance to the next required group or complete the last one. |
| Challenge | Stay on this step with a fresh ticket and the original deadline. |
| Attempted | Try the next approved alternative only before a challenge. Fail when no alternative remains. |
| Failure | Terminate without fallback. |
| Cancel | Terminate immediately with a matching current ticket. |
| Deadline reached | Expire the interaction on the next authorized operation. |
| Wrong binding, wrong step, stale ticket or terminal interaction | Reject mutation with one generic error. |

The ticket is a transition identifier. It cannot replace a WebAuthn challenge,
proof of identity or authorization. Its debug output omits the nonce. The model
accepts no credentials or user-provided strings. The caller must enforce abuse
limits, current account status and minimum assurance, including equivalence
of methods in each alternative group.

## Verification and release limits

Run `cargo test --locked -p iam-core flow::tests`. The two-thread test uses
one mutex-protected instance. For multiple replicas, persist the version,
binding, deadline and current transition atomically and require exactly one
successful compare-and-swap before committing any side effect. A monotonic
process deadline cannot be serialized for restart. Obtain human approval of
identity persistence, authorization, protocol and credential decisions before
runtime integration.
