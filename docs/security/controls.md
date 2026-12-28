# Security control matrix

This table maps security requirements to tests for issues #3, #284, #285,
#286, #287 and #294. It covers the synthetic issuer, the in-memory domain
models and the PostgreSQL adapter. The [sign-in service](../sign-in-service.md) is off by default.

**Tested** means a named test runs in CI and covers the row for this code.
**Partial** and **open** rows block a production release. None of these
statuses is an independent audit. See the [release record](release-review.md).

Run `python3 -B tools/release/controls.py` to confirm that every cited test
still exists and that CI runs it. Run `python3 -B tests/controls.py` to check
the tool. Update a row in the same change that alters its test.

## OAuth and OpenID Connect

Requirements follow [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html),
the OAuth 2.0 security best current practice. Protocol gaps are listed in the
[conformance pre-check](../oidc-conformance.md).

| ID | Requirement | Evidence | Status | Remaining work |
|---|---|---|---|---|
| OAUTH-01 | Compare redirect URIs exactly and never redirect an unregistered target | `tests/oidc.py::test_flow`, `tests/oidc_profile.py::redirect-exact` | tested | None |
| OAUTH-02 | Require S256 and reject plain or missing PKCE | `tests/oidc.py::test_flow` | tested | None |
| OAUTH-03 | Refuse implicit, hybrid and password grants | `tests/oidc_abuse.py::downgrade` | tested | None |
| OAUTH-04 | Make codes single use and revoke the grant on replay | `tests/oidc.py::test_flow`, `crates/iam-core/src/postgres/grants.rs::concurrent_exchange` | tested | None |
| OAUTH-05 | Rotate refresh tokens and revoke the family on reuse | `tests/oidc.py::test_flow` | partial | Atomic rotation in PostgreSQL across replicas |
| OAUTH-06 | Accept access tokens only in the Authorization header | `tests/oidc_abuse.py::downgrade` | tested | None |
| OAUTH-07 | Return the issuer in the callback to prevent mix-up | `tests/oidc_discovery.py::exercise` | tested | None |
| OAUTH-08 | Bind tokens to the sender with DPoP or mutual TLS | | open | Decide whether the first stable release needs sender-constrained tokens |
| OAUTH-09 | Protect hosted login against framing and cross-site requests | | open | No browser login page exists to test |

## Tenant isolation

| ID | Requirement | Evidence | Status | Remaining work |
|---|---|---|---|---|
| TENANT-01 | Reject foreign users, clients and sessions in storage | `crates/iam-core/src/postgres/consistency.rs::mismatched_identity_matrix` | tested | None |
| TENANT-02 | Bind search cursors to one realm | `crates/iam-core/src/postgres/users.rs::scoped_user_search` | tested | None |
| TENANT-03 | Scope cache entries and invalidation | `crates/iam-core/src/cache.rs::bounded_and_scoped`, `crates/iam-core/src/cache/invalidation.rs::lost_or_racing_event_cannot_authorize_stale_data` | tested | None |
| TENANT-04 | Scope audit search and refuse foreign administrators | `crates/iam-core/src/audit_events.rs::permissions_and_cross_realm_admin_data` | tested | None |
| TENANT-05 | Reject tokens, codes and introspection from another realm | `tests/oidc_abuse.py::enumeration`, `tests/oidc_services.py::exercise` | tested | None |
| TENANT-06 | Scope the administration API | `apps/server/examples/admin/tests.rs::tenant_and_permission_matrix` | tested | None |
| TENANT-07 | Scope exports, erasure and holds | `crates/iam-core/src/postgres/privacy.rs::export_is_scoped_and_complete` | tested | None |
| TENANT-08 | Restrict the database role used at runtime | `tests/deployment.sh::app-role.sql` | partial | Decide on row-level security as a second barrier |
| TENANT-09 | Independent verification of every boundary | | open | An external reviewer must repeat these checks |

## Authentication abuse

| ID | Requirement | Evidence | Status | Remaining work |
|---|---|---|---|---|
| ABUSE-01 | Answer unknown, foreign and spent identifiers alike | `tests/oidc_abuse.py::enumeration` | partial | Compare response times on the real login path |
| ABUSE-02 | Bound failed token requests per client and realm | `tests/oidc_abuse.py::stuffing`, `crates/iam-core/src/rate_limit/failures.rs::scope_capacity_and_missing_risk_fail_before_verification` | tested | None |
| ABUSE-03 | Share failure budgets across replicas | `crates/iam-core/src/postgres/attempts.rs::cross_node_failures` | tested | None |
| ABUSE-04 | Run abuse checks before password hashing | `crates/iam-core/src/accounts.rs::policy_and_abuse_checks_precede_hashing` | tested | None |
| ABUSE-05 | Contain floods to one realm | `tests/oidc_abuse.py::pending_codes`, `tests/oidc_abuse.py::stuffing` | tested | None |
| ABUSE-06 | Reject oversized bodies and survive stalled clients | `tests/oidc_abuse.py::resources`, `apps/server/src/listener.rs::slow_and_silent_clients_are_disconnected` | partial | Add a body read deadline with the first server route that accepts a body |
| ABUSE-07 | Reject replayed MFA, recovery and step-up proofs | `crates/iam-core/src/mfa_recovery.rs::simultaneous_redemption_has_one_winner`, `crates/iam-core/src/step_up.rs::exact_binding_freshness_and_single_use`, `crates/iam-core/tests/authenticators/passkey.rs::signed_assertion_has_one_winner` | tested | None |

## Cryptography and keys

See the [cryptography inventory](cryptography.md) for algorithms and findings.

| ID | Requirement | Evidence | Status | Remaining work |
|---|---|---|---|---|
| KEYS-01 | Reject unsigned, HMAC-confused and altered ID tokens | `tests/oidc_abuse.py::forgery` | tested | None |
| KEYS-02 | Overlap keys for the full token lifetime on rotation | `apps/server/examples/oidc/signing.rs::overlap_cannot_be_shortened_by_repeat_rotation` | tested | None |
| KEYS-03 | Keep the current key when rotation is interrupted | `apps/server/examples/oidc/signing.rs::interrupted_rotation_keeps_the_current_key` | tested | None |
| KEYS-04 | Stop issuance when the signer is lost and never publish private values | `apps/server/examples/oidc/signing.rs::lost_signer_stops_issuance_without_exposing_private_members` | tested | None |
| KEYS-05 | Keep a revoked key out of service through a failed replacement | `apps/server/examples/oidc/signing.rs::revocation_survives_a_failed_replacement`, `tests/oidc_signing.py::run` | tested | None |
| KEYS-06 | Deny a revoked key at verifiers with stale caches | | open | Needs a revocation channel and a separate verifier process |
| KEYS-07 | Hold production keys in a managed signer | | open | Select a signer, then repeat the rotation tests against it |
| KEYS-08 | Salt passwords randomly and upgrade old hashes after verification | `crates/iam-core/src/password_policy/credential.rs::random_salts_and_verified_upgrade_only` | tested | None |
| KEYS-09 | Encrypt and authenticate backups with separated keys | `tests/postgres/backup.sh::tampered`, `tests/postgres/backup.sh::other` | tested | None |
