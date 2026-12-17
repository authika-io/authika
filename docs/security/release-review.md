# Stable release decision record (#10)

**Blocked.** No independent assessment, conformance report or production
recovery evidence is attached. Copy this record for each immutable candidate.
Record the commit, image digest, SBOM digest, toolchain, environment, test date,
owner, reviewer and restricted evidence location for each row.

| Gate | Owner and procedure | Evidence required to pass |
|---|---|---|
| Independent assessment | External IAM team reviews realm and pool isolation, admin access, recovery, PKCE, refresh races, key rotation, migration linking, extensions and supply chain. Provide source, diagrams and isolated synthetic tenants. | Signed scope, assessed commit, coverage gaps, confidential report and independent retest. |
| OIDC | Protocol lead runs the OpenID Foundation conformance suite for supported OP profiles against a dedicated HTTPS deployment. Include discovery, code, S256, signing, issuer confusion, consent and errors. | Suite version, plan, redacted results, explanations for exclusions and zero mandatory failures. |
| Recovery | Operations restores encrypted backups and transaction logs into an isolated cluster. Recover keys through approved custody, fence the prior writer and invalidate sessions newer than the recovery point. | Recorded recovery point and elapsed time within preapproved objectives, integrity comparison, disabled-user checks and rollback rehearsal. |
| Upgrade | Storage lead applies the candidate to a sanitized prior-version snapshot, simulates interruption and restores or rolls forward. | Schema checks, tenant counts, replay safety, compatibility window and tested fallback. |
| Artifacts | Release lead follows [signing plan](../release-signing.md) and validates both native architectures from a clean environment. | Matching rebuilds, scans, signed digests, provenance and documented verification. |

Run `bash tests/postgres/recovery.sh` with Docker for a disposable schema drill.
The pinned PostgreSQL 17 container has no external network or host database.
Capture the image digest, commit and complete run output. Require both outcomes.

1. A backup missing its final 32 bytes still has a readable catalog. Restoring
   it in one transaction must fail at end of file, leave no realm table in the
   target and preserve both source rows. An unrelated error fails the drill.
2. Retry the intact backup in the same target. Compare IDs, slugs, active and
   disabled states and versions with the original snapshot. Rerun constraint
   checks, then verify both databases still match the snapshot.

Elapsed seconds cover the successful retry and verification only. The drill
uses two databases in one cluster. Production recovery objectives, encryption,
point-in-time recovery and regional failover need separate evidence.

## Remediation and approval

Keep vulnerability details private. Track finding ID, severity, affected builds,
owner, fix commit, regression test, retest result and reviewer. Treat critical,
high, isolation, credential exposure and authentication bypass findings as
release blockers. Missing evidence also blocks approval. Require independent
retest of fixes and written disposition of remaining risks. Reopen affected
gates when code or configuration changes. Security and release owners must
sign the final record before any stable announcement.
