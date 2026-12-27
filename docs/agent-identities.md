# Agent identities and MCP authorization (#270–#276)

The [agents module](../crates/iam-core/src/agents.rs) models non-human
principals in memory. It has no endpoint, storage adapter or token signer.
Trusted application code resolves actors, supplies Unix time in seconds and
serializes writes. Every denied operation returns one uninformative error.

## Principals

Provision one directory per realm. A machine has an exact permission scope,
an expiry of at most 90 days and a state. Machines and people are different
types, so an agent cannot hold a human duty or approve a request.

| Change | Effect |
|---|---|
| Renew | Moves the expiry of a live principal. An expired one never returns. |
| Restrict | Narrows the scope. Widening needs a new registration. |
| Suspend, resume | Ends existing credentials, grants and approvals. Resuming does not revive them. |
| Revoke | Terminal. The identifier is never reused. |

An agent is a machine bound to one owner and one purpose label. Resolution
requires the exact owner, purpose and realm, and asks whether the owner's
account is active. The owner can stop their own agent without the manager.
A resolved identity is valid only for the second in which it was resolved.
Resolve it again for each operation.

## Scopes and credentials

A permission names one audience, one action and one resource. There are no
wildcards and no implied permissions. A grant lasts at most one hour and can
only be narrowed. Requests beyond the agent's scope fail instead of being
clipped.

Credentials are 256 random bits, stored as SHA-256 digests by the same code
as [confidential client secrets](client-secrets.md). They live at most one
hour. Rotation allows one predecessor for up to five minutes, never past its
own expiry. For a compromise the operator or owner revokes both slots. This
needs no clock, revision or directory, and a rotation prepared earlier
becomes stale.

New authority requires audit acceptance first. Suspension and revocation take
effect even if the audit sink refuses the event. Treat the returned error as
"stopped but unrecorded", raise an alert and record it by other means.

## Delegation and approval

A person delegates part of their current authority to an agent. The scope
must fit both the person and the agent. Agents cannot delegate, so there are
no chains. Each protected operation then needs a proposal that binds the
agent, delegator, permission, SHA-256 digest of the exact arguments, policy
revision and a deadline of at most 15 minutes.

Show the reviewer the original arguments, not the digest. Neither the
delegator nor the agent's owner can approve. This is stricter than asking the
delegator to confirm, and the project should confirm that choice before
adoption. Execution rechecks every fact and consumes the approval once.
Withdrawal, renewal of the delegation, policy drift, reduced authority or a
suspended agent cancels it.

## Activity records

Records go to the [shared audit journal](m2-audit-events.md) with its
retention and search. They contain identifiers for the agent, the accountable
person and the permission, plus a phase and outcome. The accountable person is
the delegator, or the owner without a delegation. Arguments, results, purpose
labels and tokens are excluded.

A decision is recorded before a tool runs, and its execution afterwards. A
decision without an execution record means that the effect is unknown.
Investigate it before retrying. Attempts without a verified agent, and calls
to unknown tools, have no attributable permission and are not in the journal.
Count them in operational metrics.

## MCP

Reviewed against the [2026-07-28 authorization specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)
for HTTP transports. The model makes resource-server decisions only.

| Requirement | Behavior |
|---|---|
| Audience validation | The token's only audience must equal the canonical server URI, byte for byte. |
| Issuer | The issuer must equal this realm's configured issuer. |
| Protected resource metadata | The document lists the resource, issuer and scopes. |
| Missing or invalid token | 401 with a metadata link and scopes. |
| Insufficient scope | 403 with the scope for that tool. |
| Scope hierarchy | None is defined. Each tool has its own scope. |
| Token passthrough | Tools receive arguments, never the token or its claims. |

A call needs the advertised scope and a matching live grant. Scope text alone
never adds authority. Unknown tools look the same as tools outside the
agent's registration. A tool marked for approval also needs an unused approval
for the same arguments. Listing tools does not authorize a call. An
unavailable directory or audit sink returns 503.

## Before runtime use

Run `cargo test --locked -p iam-core --lib agents::` for synthetic scope,
expiry, replay, outage, substitution and concurrency cases. The tests do not
exercise a transport, a real token or more than one process.

Require human security review of authentication, authorization and the
four-eyes rule. Runtime use also needs transactional storage, revocation
across replicas, workload attestation, token signature verification with
algorithm pinning, an HTTP adapter and an MCP client conformance test.
