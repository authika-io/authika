# Extended platform RFC (proposed)

Refs #9. No runtime changes. Dependencies are ordered to preserve tenant isolation.

| Capability | Prerequisite | Acceptance criterion |
|---|---|---|
| Organizations | Realm identity and scoped roles | Membership cannot cross realm boundaries |
| White-label | Published client configuration | Branding cannot override security controls |
| Analytics | Versioned audit events and retention policy | Aggregations are realm-scoped and omit credentials |
| Monitoring | Health and readiness contracts | Public status reveals no internal topology |
| Mobile SDK | Reviewed OIDC flow and redirect policy | System browser, PKCE, callback replay rejection |
| WASM extensions | Reviewed plugin trust boundary | No implicit filesystem, network or secret access; bounded execution |
| Agent identity | Scoped service identity and delegation | Short-lived audience-bound credentials; explicit revocation |
| GitOps | Versioned configuration and audit trail | Dry run, optimistic concurrency and rollback without secrets |

## Operational model
Separate liveness from dependency readiness. Cache published configuration using realm ID,
client ID and immutable version; invalidate after committed publication. Never use a
stale cache to permit a disabled realm or revoked credential. Define freshness and
failure behavior before introducing a distributed cache.

Audit events contain event ID, realm, actor type and identifier, target, action,
outcome, UTC timestamp, correlation ID and schema version. Minimize IP and device
metadata with configurable retention and access controls. Never log passwords,
tokens, authorization codes or raw secrets. Audit administration and export
are separately authorized. Transactional outbox is the proposed durable boundary.

## Review and sequencing
M1 persistence and authorization precede organization or agent runtime features.
M2 authentication contracts precede native SDK implementation. Threat-model
extensions and delegation before choosing libraries or exposing APIs.
Acceptance requires cross-tenant negatives, redaction tests, retry and outage
tests and documented recovery. This RFC is not evidence that these tests ran.
