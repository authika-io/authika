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
   it in one transaction must fail at end of file, leave the target public schema
   free of relations and preserve all source rows and the active identity view. An unrelated error fails the drill.
2. Retry the intact backup in the same target. Compare realms, users, public clients,
   exact redirect URIs and the active identity view against the snapshot.
   The two realms share synthetic user and client identifiers. Only Alice
   in the active realm may appear with the active web client and its exact
   callback. The disabled realm, user and client must remain excluded.
   Rerun realm constraint checks and compare both databases again.

Elapsed seconds cover the successful retry and verification only. The drill
uses two databases in one cluster. Separate [backup drills](../backup.md) cover
encryption and point-in-time recovery with synthetic rows. Production recovery
objectives and regional failover still need evidence.

## Credential storage review (#10, #77)

**Pending human security review before live use.** The synthetic
[registration and recovery tests](../accounts.md) provide implementation
evidence only. Review Argon2id profiles, verifier history retention and
redaction, worker limits, database privileges, backups and the race between
reset and sign-in. Record the reviewed commit, reviewer, findings and
retest evidence before connecting a live credential writer. Closing the
demo milestone does not authorize that connection.

## Remediation and approval

Keep vulnerability details private. Track finding ID, severity, affected builds,
owner, fix commit, regression test, retest result and reviewer. Treat critical,
high, isolation, credential exposure and authentication bypass findings as
release blockers. Missing evidence also blocks approval. Require independent
retest of fixes and written disposition of remaining risks. Reopen affected
gates when code or configuration changes. Security and release owners must
sign the final record before any stable announcement.

## Offline completeness check

Keep the JSON record outside the public checkout. Obtain candidate identifiers
from the reviewed build independently of the record. Use a full lowercase
40-character commit ID and two lowercase `sha256:` digests with 64 hex digits.

```sh
python3 tools/release/check.py "$PRIVATE_RECORD" \
    --commit "$COMMIT" --image "$IMAGE_DIGEST" --sbom "$SBOM_DIGEST"
python3 tests/release.py
```

The [synthetic test fixture](../../tests/release.py) illustrates the JSON shape.
The root fields are `remediation_record` (restricted findings register reference),
`open_blockers` (array of unresolved IDs, empty to pass) and `gates` (object).
The gate keys are `ci`, `assessment`, `oidc`, `recovery`, `upgrade` and `artifacts`.
Each gate repeats `commit`, `image` and `sbom` and records `owner`, a distinct
`reviewer`, `environment`, `toolchain`, `date` (YYYY-MM-DD), `result` (must be
`pass`) and `evidence`. OIDC also requires integer `mandatory_failures` of zero.
The [checker’s GATES table](../../tools/release/check.py) lists the exact
evidence keys for each gate. Each value should identify an access-controlled
document or section. Never include a credential, signed URL or finding detail.

Missing, duplicate or extra fields, mismatched candidates and declared blockers
produce a nonzero exit. Exit zero means the record passed structural checks only.
The checker cannot verify references, identity, independence, signatures or
undisclosed blockers. Review the underlying reports and findings register
before signing. Never use this exit code to authorize a deployment.


## Candidate CI evidence (#306, #307)

The CI gate requires the nine main push workflows listed in
[CI](../../tools/release/check.py). Use each workflow filename without
`.yml` as its key in both `evidence` and `runs`. Store the restricted run
report in evidence. For each run, record the positive integer GitHub run
`id`, exact candidate `head_sha` and `conclusion` of `success`. Use a
distinct run per workflow. Older five-gate records fail closed. Collect
missing evidence again and have reviewers check the revised record.

The reviewer must open each run in the Authika repository, verify the
workflow path, branch, candidate, latest attempt and job results, inspect
skipped jobs and confirm required checks were enabled. Separately inspect
applicable PR benchmarks and platform rehearsals. A failed or pending
check blocks release. After a fix, repeat verification on the new commit.
The offline tool cannot authenticate GitHub records or human signoffs.
Keep independent audit, installation, interoperability and regression
reports with their respective gates. No synthetic fixture qualifies.
