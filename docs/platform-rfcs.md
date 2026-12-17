# Platform RFCs for review (#9)

Each row proposes a separate deliverable. The prerequisites determine build
order. M1 must first supply trusted tenant context, authorization and sessions.
M2 supplies hosted authentication and provider contracts.

| RFC | Requires | First interface and limits | Rejection or failure test |
|---|---|---|---|
| A • Organizations | M1 | Membership keyed by realm, organization and user. Scoped administrators invite and revoke. No nested groups. | An admin of A cannot list B or grant realm roles. |
| B • Branding | A, M2 | Publish versioned palette and logo references. Verify domain control before activation. Keep issuer fixed. No scripts or raw HTML. | Reject executable SVG, unverified host and issuer change. |
| C • Analytics | M1 outbox | Consume event ID, realm, type and day into deduplicated daily counters. Expire input after 30 days. Keep audit storage separate. | Replayed events count once. Reject identifiers and free text. |
| D • Monitoring | M0 health endpoint | External runner polls approved HTTPS origins and publishes coarse status after three failures. No credentials. | Simulate DNS outage and block redirects to internal networks. |
| E • Mobile | M2, M1 PKCE | Swift and Kotlin adapters launch system browser, claim verified callback links and store tokens in platform vaults. | Reject callback substitution and concurrent replay. |
| F • WASM | M2, ADR 0004 | Run one signed, versioned event transform with explicitly granted host calls. No policy overrides. | Trap an infinite loop and reject cross-tenant handles. |
| G • Agent identities | A, M1 key rotation | Issue audience-bound short-lived workload credentials after approval of scope and expiry. Record delegator and action. | Reject revoked grant, wrong audience and escalation through delegation. |

D can start independently. A and C follow M1. B, E and F wait for M2.
G requires no plugin runtime. Keep agent execution and plugin hosting separate.
Open decisions include retention jurisdiction, mobile platform minimums,
sandbox budgets and workload attestation. Require threat review per interface.
