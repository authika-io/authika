# Foundation evidence for maintainer review

Checked 2026-12-18. Hosted results below apply to [main at 7081869](https://github.com/authika-io/authika/commit/708186921c8f94a424786dc376a166c219b78787)
unless a different revision is given. Links to the working tree describe the
current proposals. Recheck affected jobs on each candidate before closing issues.

## Build and verification

| Issue | What was verified | Limits and repeat checks |
|---|---|---|
| #38 | [Workspace](../Cargo.toml) built locally with `cargo build --locked --offline --workspace` using cached dependencies. [iam-core](../crates/iam-core/src/lib.rs) owns domain types and the repository adapter. [authika-server](../apps/server/src/main.rs) owns process startup, routing and HTTP. | See [ADR 0001](adr/0001-modular-monolith.md) for separation criteria. The local build used a populated cache. |
| #40 | [Stack CI](https://github.com/authika-io/authika/actions/runs/50252358366) passed on both runners. The rendered [Compose configuration](../compose.yaml) had exactly four published ports, each on 127.0.0.1. | Follow the [stack procedure](development.md#verify-all-three-services). The [probe](../tests/smoke.py) checks HTTP, SMTP and SQL without sending mail. |
| #45 | [PR run on 28b9a44](https://github.com/authika-io/authika/actions/runs/50252200675) passed formatting, locked Clippy and locked workspace tests on both runners. | [CI](../.github/workflows/ci.yml) checks formatting separately from dependency resolution. Required merge checks are a separate repository setting. |
| #46 | [Native matrix](https://github.com/authika-io/authika/actions/runs/50252358366) built and smoke-tested the development stack on ubuntu-latest and ubuntu-24.04-arm. | Repeat on AMD64 and ARM64 when changing images, compiler or dependencies. |
| #47 | [Rebuild run](https://github.com/authika-io/authika/actions/runs/50252358442) passed both comparisons of two uncached builds per architecture. | [Workflow](../.github/workflows/reproducibility.yml) compares binaries within one runner. Independent hosts and full image equality remain unverified. |
| #48 | [RustSec run](https://github.com/authika-io/authika/actions/runs/50252358459) passed the committed lockfile scan and the intentionally vulnerable fixture check. | [Audit workflow](../.github/workflows/audit.yml) requires the expected advisory ID. Review nonblocking warnings separately and rerun as advisories change. |
| #50 | [Dependabot](../.github/dependabot.yml) schedules weekly Cargo, Actions and Docker checks. [PR #12](https://github.com/authika-io/authika/pull/12) demonstrates PR generation. | Main reported `protected: false` at inspection. Confirm review requirements and required locked checks with an owner. A successful CI run alone cannot enforce them. |
| #65 | [Repository CI](https://github.com/authika-io/authika/actions/runs/50252358606) passed the disposable PostgreSQL lifecycle step. [Realm tests](../crates/iam-core/src/postgres.rs) cover conflicting slug creation, scoped reads, cross-realm denial, stale and competing disables, rollback, active lookup and closed pool errors. | Repeat the explicit ignored test per [repository guide](realm-persistence.md). Review whether missing, stale and foreign IDs should share the same empty outcome. Trusted scope construction requires caller authorization. |

## Human review and community

| Issue | Available evidence | Outstanding work |
|---|---|---|
| #56 | Proposed [storage and tenancy](adr/0002-tenancy-storage.md), [protocol](adr/0003-protocol-security.md) and [key lifecycle](adr/0004-keys-and-extensions.md) decisions. | Record independent reviewer, decision, date and objections before marking accepted. |
| #58 | [Onboarding](../CONTRIBUTING.md) covers prerequisites and PR expectations. [Doctor tests](../tests/doctor.py) passed locally and in stack CI, including missing tools and occupied ports. | Repeat the [native setup](development.md) on a fresh contributor machine. Hosted checkout and cached local tests cannot confirm every OS. |
| #59 | Parsed [chooser](../.github/ISSUE_TEMPLATE/config.yml), [bug](../.github/ISSUE_TEMPLATE/bug.md) and [feature](../.github/ISSUE_TEMPLATE/feature.md) metadata locally. Checked the private reporting link in both forms and the [PR template](../.github/pull_request_template.md). | After merge, preview the chooser and PR form. Confirm signed-out users reach sign-in. |
| #60 | [Governance](../GOVERNANCE.md) proposes roles and decision paths. GitHub API confirmed the linked discussion categories and enabled private reporting. | Confirm adoption, moderator assignment, non-member replies and confidential delivery. A dedicated conduct contact is pending. |
| #63 | [Funding matrix](../FUNDING.md) includes program sources, indicative budget, restrictions and draft outreach. | Applicant eligibility, rates and credit terms require owner confirmation. No applications submitted. Observe NLnet authorship restrictions. |
