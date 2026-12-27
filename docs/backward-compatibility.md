# Backward compatibility (#302)

Approved by the project owner, GitHub `walidjlidi`, on 2026-12-27. Authika is pre-alpha. The current health
API and synthetic issuer are development fixtures. No production upgrade
path or mixed-version cluster is certified.

## Stable contract

Starting with 1.0, identify stable interfaces and supported source versions
in the release notes. Within one supported major line, a client or operator
using a documented stable contract must be able to upgrade to the next
supported release without changing the following behavior.

| Surface | Required behavior for minor and patch upgrades |
| --- | --- |
| API | Preserve accepted inputs, status and error codes, authorization, tenant scope and existing field meanings. Add optional fields only where clients tolerate them and disclosure is authorized. |
| Configuration | Preserve names, accepted values, precedence, defaults and secret handling. New settings must have safe defaults. Continue rejecting invalid or ambiguous inputs at startup without printing values. |
| Tokens | Preserve issuer, audience, claim types, scope and expiration semantics. Maintain verification keys through the maximum remaining valid lifetime plus supported clock skew. Preserve revocation, replay protection and tenant boundaries across restarts. Never accept a revoked, compromised or expired credential for compatibility. |
| Persisted data | Keep applied migrations immutable. Expand the schema first, backfill with tenant scope and verify constraints and counts. Keep previous readers and writers working throughout the documented rollback window. Preserve disabled state, revocations and retention holds. |

For a breaking change, use the [API deprecation process](api-deprecation.md)
including the replacement, dated notices, minimum 180-day migration period
and major boundary. Apply the same window to stable setting and token
changes and destructive schema contraction. Require a verified migration
and recovery path before removal. A security incident follows the
[incident procedure](security/incident-response.md). Block unsafe upgrades
or rollbacks even if a notice period has elapsed.

## Repeatable checks

- Run `cargo test --locked -p authika-server` for current configuration,
  invalid values, redaction and health responses during database failure.
- Run `bash tests/postgres/upgrade.sh` with Docker for the synthetic
  0001 to 0002 migration, failed DDL, retry, checksum and rollback checks.
- Follow the [SDK integration setup](sdk-integration.md) through building
  the issuer. On isolated loopback with port 8081 free, run the exercise
  below. Pass trusted executable paths for the previous and candidate
  demo binaries to rehearse a change. CI passes the current binary twice
  to test cold restart behavior independently of earlier builds.

```sh
issuer=target/debug/examples/oidc
python -B tests/issuer_transition.py "$issuer" "$issuer"
```

The in-memory demo intentionally loses all grants on shutdown. The test
starts the previous build, the candidate and then the previous build again.
Both realms must reject stale authorization codes, access and refresh
tokens, allow fresh sign-in and reject foreign access. This exercises forced
reauthentication only. A persistent stable issuer needs separate evidence
that valid sessions survive and revoked credentials stay invalid.

## Release blockers

For each supported version pair, record build digests, configuration
fixtures, old-client results, token continuity and denial cases, migration
integrity, backup restore results and independent approvals in the
[release review](security/release-review.md). Use synthetic data. Exclude
tokens, credentials, tenant identifiers and personal information from logs.
Missing evidence, unsafe defaults, disclosure or isolation failures block
release. Stop writes on a failed migration, retain the last safe state and
use a compatible binary only after validating the schema and revocation
state. Otherwise rehearse a forward repair or restore in isolation and
reconcile intervening writes and denials before reopening traffic.

Stable version inventory, real version-pair rehearsals, persistent token
continuity and human security and migration reviews remain outstanding.
