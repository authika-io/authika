# Foundations and release evidence status

Checked on 2026-12-27. This page plans and tracks 28 issues. "Built" means code
or documentation exists with a repeatable check. It never means approved. The
[release record](security/release-review.md) stays blocked.

## Foundations

| Issue | Built | Needed before closing |
|---|---|---|
| #2 CI and supply chain | [Policy check](security/supply-chain.md), both architectures, audits, signing plan | A selected signing tool and maintainer approval of the plan |
| #3 ADRs and threat model | [Threat model](security/threat-model.md) and a checked [control matrix](security/controls.md) | Human review of the ADRs and the matrix |
| #50 Dependency updates | Weekly proposals for five ecosystems, locked commands enforced by a test | Required reviews and checks on main |
| #56 Decision records | ADRs 0001 to 0004 | Named reviewer, date and decision for each |
| #60 Governance | [Roles and decision process](../GOVERNANCE.md) | Named maintainers and a tested contact channel |
| #61 Documentation site | Versioned build, version list, link tests and CI artifact | A hosting destination and approval to publish |
| #64 Release automation | [Draft workflow](release-signing.md) with an approval gate and bundle checks | A protected `release` environment and one trial run from main |

## Security evidence

| Issue | Built | Needed before closing |
|---|---|---|
| #283 OIDC conformance | [Pre-check](oidc-conformance.md) with 12 passes and 7 published gaps | An HTTPS issuer, closed gaps and a run of the official suite |
| #284 OAuth review | Mapping to RFC 9700 with downgrade, replay and redirect tests | Decisions on two open controls and an independent review |
| #285 Cryptography review | [Inventory and five findings](security/cryptography.md) | A qualified reviewer and a managed signer |
| #286 Tenant isolation audit | Eight mapped boundaries with negative tests | Verification by someone independent |
| #287 Authentication abuse | Enumeration, forgery, flooding and stalled client tests | Timing comparison and deadlines on the real login path |
| #288 Dependency audit | Provenance, license and build checks with recorded exceptions | An owner and expiry for each exception |
| #294 Key recovery | Lost, revoked and interrupted key tests | Merge review |
| #298 Incident response | [Procedure and tabletop](security/incident-response.md) | Named responders and an observed exercise |
| #299 Disclosure | [Policy](security/disclosure.md), private reporting enabled | A test report from outside and confirmed response targets |

## Recovery and data

| Issue | Built | Needed before closing |
|---|---|---|
| #289 Backups | [Encrypted tool](backup.md), schedule, retention and restore drill | Merge review |
| #290 Point-in-time recovery | Drill to a timestamp with measured loss and time | Merge review |
| #291 Disaster recovery | [Runbook](security/recovery.md) with fencing and failback drill | Named roles, approved objectives and a witnessed run |
| #295 Data management | [Inventory and controls](privacy.md) | Legal review |
| #296 Export and deletion | Scoped export, delayed erasure and repeat after restore | Coverage of the demo account tables and a reviewed migration |
| #297 Retention | Expiry, holds, two-person release and safe retries | A runtime scheduler and a reviewed migration |

## Operations and policies

| Issue | Built | Needed before closing |
|---|---|---|
| #300 Deployment guide | [Guide](production.md) and disposable TLS deployment | Merge review |
| #301 Upgrade and rollback | [Migration drill](migrations.md), restart test and failback | A rehearsal between two released versions |
| #302 Compatibility policy | [Proposed policy](backward-compatibility.md) and restart test | Maintainer approval |
| #303 API deprecation | [Proposed policy](api-deprecation.md) and schedule check | Maintainer approval |
| #304 Support policy | [Proposed policy](support-policy.md) and table check | Maintainer approval of the periods |
| #305 Sizing | [Measured baselines](sizing.md) with commands | Merge review |
