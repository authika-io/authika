# Threat model and review plan (#3)

Draft for human review. Database and health coverage assume [identity persistence](https://github.com/authika-io/authika/pull/309) and [server probes](https://github.com/authika-io/authika/pull/311) are present. Scope includes the [server](../../apps/server/src/main.rs),
[realm adapter](../../crates/iam-core/src/postgres.rs) and [OIDC example](../../apps/server/examples/oidc.rs).
These have separate entry points. Liveness and startup report process health. Readiness checks PostgreSQL only when configured. None establishes identity or confirms schema compatibility.

## Current data paths

```text
Health caller ── GET /health/live or /health/startup ──> static response
Health caller ── GET /health/ready ──> optional VerifyFull PostgreSQL pool
HTTP request ──> correlation middleware ──> request ID, method and status on stderr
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

## Repeatable checks for #57

The following checks exercise local controls. Record actual outcomes against
the candidate commit. The tests do not imply independent review.

| Boundary | Test and expected rejection |
|---|---|
| HTTP to diagnostics | Run `cargo test --locked -p authika-server`. Duplicate or malformed request IDs are replaced. The log allowlist excludes request paths, arbitrary header values and bodies. A valid caller-supplied UUID can still be reused, so never treat it as a principal or proof of uniqueness. |
| Server to database | Run `cargo test --locked -p iam-core readiness`. An invalid URL fails configuration. A stalled handshake fails readiness within the test deadline. The server test keeps liveness and startup available while readiness returns 503. |
| Caller to tenant storage | Apply migrations 0001 and 0002 in order on a disposable loopback database. Set `AUTHIKA_TEST_DATABASE_URL` and run `cargo test --locked -p iam-core postgres::tests -- --ignored`. Two independent pools race inserts and versioned disables. A mismatched scope yields no read or mutation. Run `tests/postgres/identities.sql` from [the identity change](https://github.com/authika-io/authika/pull/309) to check reused local identifiers, foreign client references and disabled rows. |
| Operator to synthetic issuer | Run `cargo test --locked --example oidc`. A console command for the wrong realm fails. Reactivation cannot revive a pending code or old session. The optional console trusts standard input. Restrict its use to an isolated local terminal. |
| Client to issuer | Follow the [demo instructions](../oidc-demo.md). The Python client attempts a code replay after refresh. The successor bearer and refresh token must both fail. A concurrent exchange must return exactly one success. |

The storage caller must derive the realm from verified permissions. The scope
constructor checks the UUID, while the caller proves authorization. A positive
registration lookup is a snapshot. A concurrent disable can invalidate it
before a later grant. Require a transaction or equivalent version check at
issuance and refresh, with revocation propagated to every verifier.

## Before handling real identities

The evidence column identifies code or tests available for inspection. Each
last-column scenario still needs evidence at the intended deployment boundary.

| Decision and owner | Existing evidence and limit | Required negative test and outcome |
|---|---|---|
| [0001](../adr/0001-modular-monolith.md) · Application | The HTTP server serves health and, when configured, sign-in. It has no admin API. The repository delegates authorization to its caller. | An unauthenticated request or an organization admin attempts realm creation. Deny before any write, even if the request supplies a valid realm ID. |
| [0002](../adr/0002-tenancy-storage.md) · Storage | [Schema tests](../../tests/postgres/realm_schema.sql) check realm constraints. Filtering active slugs does not establish access to child rows. | Reuse a pooled connection after a rollback. A second tenant cannot read the first tenant's rows or insert references into them. Reject mismatched TLS hostnames and untrusted roots on the deployed connection path. |
| [0003](../adr/0003-protocol-security.md) · Identity | [Client exercise](../../tests/oidc.py) checks wrong issuer, key, audience, redirect, verifier and realm. Concurrent code exchange uses one issuer process. | Race exchanges across two replicas. Exactly one code exchange succeeds. Reusing an old refresh token invalidates its family on both replicas. A storage outage produces no usable token. |
| [0004](../adr/0004-keys-and-extensions.md) · Security | The example signs with a per-realm key in memory. Restart discards keys and sessions. | Give two issuers the same key ID. Reject a signature from the other issuer. Revoke a key while the signer is offline and verify stale caches cannot authorize it. |
| Hosted login · Identity | The [sign-in test](../../tests/sign_in.py) checks forged forms, uniform failures and attempt limits on the real server. It has no second factor or recovery. [Flow fixtures](../../tests/flows.py) exercise policy decisions with synthetic inputs. | Rate-limit repeated failures without revealing account existence. Reject stale or substituted MFA assertions and require fresh proof for recovery. Review password hashing and admin MFA separately. |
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
