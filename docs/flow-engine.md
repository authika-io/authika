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
   The flow retains its own resolved groups and version. A later
   publication affects only new interactions. Keep the interaction ID unique.
4. Call `retire` with the expected active version. This advances the revision,
   invalidates pending drafts and blocks new starts until publication.
   An emergency shutdown also requires explicit cancellation of active flows.

Versions are positive and can have gaps after retirement. Resolved groups live
until their flow is dropped. Restart loses the catalog,
history and active interactions. Persist an atomic revision check and audit
trail before using multiple processes. The concurrency test serializes two
writers against the same in-memory catalog.

## Conditional steps (#112)

Use `Catalog::start_with_signals` for plans containing conditions. Plain
`start` rejects these plans. Supply both new-device and elevated-risk
flags from a trusted source bound to this realm, client and interaction.
Deny the start if either signal is unavailable or stale. Never default an
unknown signal to false. The model checks the binding but cannot establish
the authenticity, freshness or accuracy of the flags.

Replace the pre-alpha `applies` boolean with `when`, a list of 1–16
predicate nodes. The last node supplies the result. For example,
`[NewDevice, ElevatedRisk, Or(0, 1)]` adds the step if either flag is true.
Only `And` and `Or` may reference other nodes. Each operand must index
an earlier node, ruling out cycles and forward jumps. Publication validates
even unused nodes. Evaluation uses a fixed array without recursion.

A condition can add only its own step. Keep mandatory factors in separate
`Required` rules. Conditional methods never satisfy the publication check
for an unconditional primary method. The model cannot infer an external
MFA mandate or prevent an authorized publisher from removing a rule.
Recheck assurance policy before granting a session. Changing signals during
a flow requires cancellation and a fresh interaction.

The flow tests cover malformed graphs, missing or foreign signals and all
four signal combinations on concurrent interactions with required password
and MFA. Human security review is required before connecting a provider.

## Server responsibilities

1. Resolve an active realm, client and interaction from trusted state. Pin a
   published, positive policy version and a monotonic deadline. Publish up to
   64 rules. Conditions resolve once at start. Every executable path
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

## Realm authentication configuration (#113)

Provision one server-owned `flow::authentication::RealmAuthentication` per
realm. Resolve the administrator, active realm, approved provider records and
catalogs from trusted state. Never accept those records or identity assertions
from an HTTP client. Use a single lock or transaction for these reads and
publication. A failed read must deny access.

Call `publish` with expected revision zero initially and the returned revision
on each replacement. Submit the full list of client catalogs and their exact
active versions. A missing client loses access on replacement. Foreign,
duplicated, retired or stale entries cannot replace a working configuration.
Updating a catalog blocks new starts for that client until reapproval, even
if another catalog has the same numeric version.

- `Minimum::Primary` requires unconditional password, broker or passkey
  authentication. An alternative group must guarantee a primary on every path.
- `Minimum::MultiFactor` also requires a later unconditional MFA step.
  Conditional factors and fallbacks cannot meet the floor. The trusted adapter
  must still establish factor independence and verify proofs.
- Allow at most 64 distinct active provider IDs from this realm. Any broker
  rule requires a nonempty allowlist, including optional and fallback rules.
  At start, supply one current provider for all resolved broker steps, or none
  if no broker step resolved. Recheck `Flow::provider` against the binding and
  current provider status before using that adapter.

Start configured flows through `RealmAuthentication::start` exclusively.
The raw catalog methods test individual plans without realm checks. Already
started flows retain their resolved steps and provider. Cancel them explicitly
on emergency changes. No persistence or runtime route is enabled. Require
human security review of identity, authorization, protocols and credentials
before connecting this model to an issuer.

Run `cargo test --locked -p iam-core --lib flow::` for policy validation,
scope denial, opaque errors, stale versions and competing updates.

## Client overrides (#114)

After publishing a catalog that already meets the desired assurance level,
the realm administrator can use `set_override` with the exact current revision.
A stricter minimum makes mandatory MFA after primary authentication a condition
of future publications. A conditional factor cannot satisfy this requirement.
An override cannot relax the realm floor. To remove an overridden client,
explicitly reset its override to inheritance before omitting its catalog.
Every edit advances the shared revision. A stale writer must reload and retry.

Only the standard and compact built-in layout choices are accepted. Consumers
must render the same required steps for either choice. The model accepts no
custom scripts, destinations or templates. Authentication and presentation
must use the same verified catalog and realm snapshot. Runtime UI integration,
administrator authorization and durable updates require human review.
Run `cargo test --locked -p iam-core flow::authentication` for policy changes,
scope rejection, concurrent edits and attempted downgrades.

## Effective configuration (#115)

Call `RealmAuthentication::effective` with the trusted active realm state
and pinned catalog. An absent override inherits the realm minimum and the
standard layout. A valid override selects its own layout and may strengthen
the minimum. The resolved minimum is a floor. Every mandatory step in the
catalog still runs. Presentation and flow startup use this same resolver.

Compare complete snapshots inside the server. Realm edits advance the realm
revision. Catalog publication changes the flow version and requires a new
realm pin. A recreated realm configuration or catalog has a distinct identity
even if counters repeat. A stale pin, retirement or disabled realm blocks
resolution. Hold the same read lock through resolution and start, or resolve
again and reject a changed snapshot. Do not accept client-supplied snapshots.
Run `cargo test --locked -p iam-core flow::authentication` for concurrent
reads, stale writes, inheritance and retirement. Durable revisions and
multi-replica publication require a separate storage review.
