# Platform RFCs for review (#9)

These proposals cover the [extension specification](../specs/06-platform-extensions.md).
Each can be reviewed and declined independently. Start a dependent integration
only when the listed interface and its isolation checks are available.

## Dependency order

| Start when | RFC | First deliverable | Outside this change |
|---|---|---|---|
| M0 liveness route and an approved HTTPS origin exist | D · Monitoring | Independent probe and public component state | Authenticated probes and customer-supplied targets |
| M1 supplies verified realm context and scoped permissions | A · Organizations | Invite, accept and revoke membership keyed by realm, organization and user | Nested organizations and realm role grants |
| M1 supplies a transactional outbox with stable event IDs | C · Analytics | Daily counters by realm and event type in separate storage | Audit retention and user-level tracking |
| A and M2 hosted login can resolve the organization | B · Branding | Versioned palette and logo references with domain verification | User HTML, scripts and issuer changes |
| M1 code flow and M2 hosted authentication pass callback tests | E · Mobile | Swift and Kotlin adapters with system browsers, verified links and platform vaults | Embedded browsers and password collection |
| M2 defines event types and [ADR 0004](adr/0004-keys-and-extensions.md) has been reviewed | F · WASM | One signed event transform with a per-module capability list | Policy overrides and ambient host access |
| A and M1 support scoped approvals, key rotation and revocation | G · Agent identities | Short-lived workload tokens bound to one audience and recorded delegator | Delegation chains and autonomous permission expansion |

D can use a synthetic HTTPS origin while the [local server](../apps/server/src/main.rs)
serves HTTP. A and C can proceed in parallel. G does not require F. Keep the
[local OIDC example](oidc-demo.md) isolated from mobile and workload credentials.

## Acceptance scenarios

Use synthetic realms east and west, each with a team named blue. Reuse local
object IDs across realms. Reviewers should check both the response and stored
effects after each denied operation.

| RFC | Positive case | Failure or rollback case |
|---|---|---|
| A | An east administrator invites a user to blue. Acceptance creates one membership. | Replay acceptance after revocation. No membership returns. The east administrator cannot enumerate west or assign realm roles. |
| B | Verify domain control, publish a theme and revert to its previous version without changing the issuer. | Reject executable SVG, an unverified domain or another tenant's logo. The last valid theme stays active. |
| C | Deliver the same event twice in east and once in west. Each counter increases once. | Reject payloads with account identifiers or free text. Expire input after the proposed 30 days and reject events older than the deduplication window. Audit records remain intact. |
| D | Three consecutive failures mark the component down. The next valid response restores it. | Simulate DNS failure and redirects to private networks. Reject unapproved destinations before connecting. Publish only component status, with no internal address or response body. |
| E | Complete one S256 exchange and clear local credentials on logout on each platform. | Deliver the same callback concurrently. At most one exchange succeeds. A substituted link or issuer creates no session. |
| F | An approved module transforms one bounded event of the declared version. | Reject a modified module, cross-realm handle or malformed result. Terminate an infinite loop within its budget and discard partial output. |
| G | Issue a credential whose expiry cannot exceed the approval deadline. Audit the delegator, subject, action and realm. | Revoke approval during a session. Deny further access, a different audience and any request to expand scope. |

Before implementation, privacy reviewers must choose retention and replay
windows for C. Mobile maintainers must name supported OS versions for E.
Platform reviewers must set memory, fuel and timeout limits for F. Security
reviewers must choose workload attestation and revocation checks for G.

## RFC A domain exercise

The [organization model](../crates/iam-core/src/organization.rs) uses one
administrator per organization and a single in-memory record per invited user.
Index organizations by the full realm and organization key. Provisioning must
already be authorized. Resolve each actor from an authenticated session and
check realm and account status before calling the model. Invitation IDs require
the intended recipient and expire against a process-local monotonic clock.
Revocation removes either pending or active membership. Membership grants no
realm roles. Restart discards all state.

Run `cargo test --locked -p iam-core organization::tests` to exercise replay
and actor isolation. A [PostgreSQL adapter](m4-organizations.md) adds durable
invitations, membership and organization roles. Before exposing this through an API, review authorization,
persistent uniqueness and atomic transitions across replicas.

## RFC C counter exercise

The [analytics projection](../crates/iam-core/src/analytics.rs) keeps today
and the preceding 29 UTC days. Each realm accepts up to 4,096 unique events
per day. On capacity failure, alert the operator and leave the delivery
unacknowledged. Replays of accepted events still succeed without incrementing
the count. Use a trusted clock and schedule daily expiry even for idle realms.

The caller must supply a verified realm and immutable outbox event IDs,
reject unexpected fields before projection and exclude all subject data.
The model stores only anonymous event IDs and kinds by day, plus totals.
Restart loses the projection. Rebuild from retained events before serving
queries. No audit records are modified. Review privacy, limits, authorization
and persistence before integration.

Run `cargo test --locked -p iam-core analytics::tests` for replay, isolation,
clock regression, expiry and capacity cases.

## RFC F and G exercises

The [plugin runtime](plugin-runtime.md) covers F with a sandbox, resource
budgets and a publisher registry. The [agent guide](agent-identities.md)
covers G and MCP tool authorization. Neither is linked into the server.
