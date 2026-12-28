# Foundations and release evidence status

Checked on 2026-12-27, with the M0 rows updated on 2026-12-28. This page tracks the open M0 issues and the evidence issues
of M6. #289, #290, #294, #300 and #305 closed that day. "Built" means code
or documentation exists with a repeatable check. It never means approved. The
[release record](security/release-review.md) stays blocked.

## Foundations

This table covers the M0 issues open on 2026-12-27.

| Issue | Built | Needed before closing |
|---|---|---|
| #2 CI and supply chain | [Policy check](security/supply-chain.md), both architectures, audits, [signing plan](release-signing.md) with a proposed tool | Merge review |
| #3 ADRs and threat model | ADRs accepted on 2026-12-27, [threat model](security/threat-model.md) and a checked [negative-test matrix](security/controls.md) | None, closed on 2026-12-27 |
| #4 Community launch | [Roadmap](../ROADMAP.md), [onboarding](../CONTRIBUTING.md), discussions and private reporting enabled | #60 and a contact test with a person who is not a maintainer |
| #5 Funding | [Eligibility, costs, budget and drafts](../FUNDING.md) with checked links, no applications | None, closed on 2026-12-27 |
| #50 Dependency updates | Weekly proposals for five ecosystems, reviewed by the owner, and locked commands enforced by a test. [Main stays unprotected before version 1](security/supply-chain.md) by owner decision. | None, closed on 2026-12-27 |
| #56 Decision records | ADRs 0001 to 0004, each with reviewer, date and decision | None, closed on 2026-12-27 |
| #60 Governance | [Named owner, limits, decision process and conduct contact](../GOVERNANCE.md) | A test of the contact channels |
| #61 Documentation site | Versioned build, link tests and a [manual publishing workflow](site.md). [Published from main](https://github.com/authika-io/authika/actions/runs/52172772682). | None, closed on 2026-12-27 |
| #62 Name and logo | [Research, open risks and owner decision](brand-review.md) to keep the name until legal advice | None, closed on 2026-12-27 |
| #63 Funding comparison | [Eight programs compared](../FUNDING.md) on 2026-12-27 | None, closed on 2026-12-27 |
| #64 Release automation | [Draft workflow](release-signing.md) with an approval gate and bundle checks. The [trial run](https://github.com/authika-io/authika/actions/runs/52192756823) waited for the owner and created a draft. | Merge review |

## Security evidence

| Issue | Built | Needed before closing |
|---|---|---|
| #283 OIDC conformance | [Pre-check](oidc-conformance.md) of the example with 8 gaps, which the [sign-in service](sign-in-service.md) closes | A public HTTPS issuer and a run of the official suite |
| #284 OAuth review | Mapping to RFC 9700 with downgrade, replay and redirect tests | Decisions on two open controls and an independent review |
| #285 Cryptography review | [Inventory and five findings](security/cryptography.md) | A qualified reviewer and a managed signer |
| #286 Tenant isolation audit | Eight mapped boundaries with negative tests | Verification by someone independent |
| #287 Authentication abuse | Enumeration, timing, forgery, flooding and stalled client tests, including the [sign-in service](sign-in-service.md), with header and body deadlines | Independent review |
| #288 Dependency audit | Provenance, license and build checks. The project owner holds all [exceptions](security/supply-chain.md) until 2027-06-30. | None, closed on 2026-12-27 |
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
| #296 Export and deletion | Scoped export, credential redaction and erasure including demo accounts after restore | Human review of [migration 0005](../migrations/0005_privacy.sql) and privacy review |
| #297 Retention | Expiry, holds, two-person release, safe retries and a [scheduled command](privacy.md) with its own database role and optional timers | Human review of migration 0005 |

## Operations and policies

| Issue | Built | Needed before closing |
|---|---|---|
| #300 Deployment guide | [Guide](production.md) and disposable TLS deployment | Merge review |
| #301 Upgrade and rollback | [Migration drill](migrations.md), restart test and failback | A rehearsal between two released versions |
| #302 Compatibility policy | [Approved policy](backward-compatibility.md) and restart test | Merge review |
| #303 API deprecation | [Approved policy](api-deprecation.md) and schedule check | Merge review |
| #304 Support policy | [Approved policy](support-policy.md) without long-term lines and table check | Merge review |
| #305 Sizing | [Measured baselines](sizing.md) with commands | Merge review |
