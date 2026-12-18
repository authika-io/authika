# Threat model and review plan (#3)

Draft for human review. Scope includes the [server](../../apps/server/src/main.rs),
[realm adapter](../../crates/iam-core/src/postgres.rs) and [OIDC example](../../apps/server/examples/oidc.rs).
These have separate entry points. A successful health probe says nothing about database access or authentication.

## Current data paths

```text
Health caller ── GET /health/live ──> server ──> static response
Internal caller ── slug or UUID ──> realm adapter ── VerifyFull TLS ──> PostgreSQL
Local client ── state, nonce, S256 challenge ──> synthetic issuer
             <── code and state ─────────────── realm-local memory
             ── code and verifier ────────────> session store and ephemeral signer
             <── ID, access and refresh tokens
```

The example accepts a fictional identity without proof. Assume any local
process can request one. Keep real credentials, production keys and identity
records outside this exercise. Treat route parameters, client metadata, callback
values and provider responses as untrusted. A slug selects a candidate realm.
Only a verified principal with permission for that realm may access its records.

## Before handling real identities

The evidence column identifies code or tests available for inspection. Each
last-column scenario still needs evidence at the intended deployment boundary.

| Decision and owner | Existing evidence and limit | Required negative test and outcome |
|---|---|---|
| [0001](../adr/0001-modular-monolith.md) · Application | The HTTP server serves health only. The repository delegates authorization to its caller. | An unauthenticated request or an organization admin attempts realm creation. Deny before any write, even if the request supplies a valid realm ID. |
| [0002](../adr/0002-tenancy-storage.md) · Storage | [Schema tests](../../tests/postgres/realm_schema.sql) check realm constraints. Filtering active slugs does not establish access to child rows. | Reuse a pooled connection after a rollback. A second tenant cannot read the first tenant's rows or insert references into them. Run the [repository matrix](../realm-repository-contract.md) and reject mismatched TLS hostnames. |
| [0003](../adr/0003-protocol-security.md) · Identity | [Client exercise](../../tests/oidc.py) checks wrong issuer, key, audience, redirect, verifier and realm. Concurrent code exchange uses one issuer process. | Race exchanges across two replicas. Exactly one code exchange succeeds. Reusing an old refresh token invalidates its family on both replicas. A storage outage produces no usable token. |
| [0004](../adr/0004-keys-and-extensions.md) · Security | The example signs with a per-realm key in memory. Restart discards keys and sessions. | Give two issuers the same key ID. Reject a signature from the other issuer. Revoke a key while the signer is offline and verify stale caches cannot authorize it. |
| Hosted login · Identity | [Flow fixtures](../../tests/flows.py) exercise policy decisions with synthetic inputs. | Rate-limit repeated failures without revealing account existence. Reject stale or substituted MFA assertions and require fresh proof for recovery. Review password hashing and admin MFA separately. |
| Logging · Operations | The example sends bearer credentials and authorization codes across the HTTP boundary. | Use synthetic markers in headers, callback queries and provider failures. Search proxy logs, traces and audit exports for the markers. Allow none. |

## Before enabling each integration

| Risk and owner | Required evidence |
|---|---|
| Migration takeover · Identity | Extend the [mapping fixtures](../../tests/migration.py) with a legacy issuer exercise. Reject an unverified subject with a matching email. Rollback must preserve later user changes. |
| Plugin compromise · Platform | Verify [host limits](../platform-rfcs.md) on malformed output, resource exhaustion and cross-realm calls. No dependent login succeeds or writes partial state. |
| Supply chain compromise · Release | Verify signatures, provenance and SBOM against the [reviewed build](../release-signing.md). Reject a substituted digest. |
| Data loss · Operations | The [restore drill](../../tests/postgres/recovery.sh) checks synthetic rows. Exercise encrypted backups, key recovery and session invalidation separately. |

Record the candidate commit, reviewer, result and residual risk in the
[release review](release-review.md). Report sensitive findings through the
[private channel](../../SECURITY.md). This document records no approval or audit.
