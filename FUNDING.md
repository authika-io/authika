# Funding and sustainability
No funding is confirmed. Initial targets: EUR 100/month infrastructure, EUR 25,000 development grant proposal, EUR 50,000 indicative security budget subject to quotes. Publish aggregate income and expenses once funding starts. Sponsors do not receive access to user data or control over security decisions. Funding links will be activated only after enrollment and eligibility checks. No payment account is configured yet.

## Eligibility screening

Program pages were checked on 2026-12-27. No application or payment link is active.
Recheck terms before applying and keep tax, bank and identity records private.

| Route | Offer | Eligibility and next check |
|---|---|---|
| [GitHub Sponsors](https://docs.github.com/en/sponsors/receiving-sponsorships-through-github-sponsors/setting-up-github-sponsors-for-your-organization) | Donations | **Possible.** Needs legal operations in a [supported region](https://docs.github.com/en/sponsors/getting-started-with-github-sponsors/about-github-sponsors), a bank account or fiscal host, and 2FA. |
| [Open Source Collective](https://docs.oscollective.org/interested-in-joining-osc/acceptance-criteria) | Fiscal host, no company needed | **Likely.** The project has an approved license, an organization account and written governance. A maintainer must apply. Two administrators are preferred. Admission is discretionary. |
| [NLnet Restack](https://nlnet.nl/restack/) and [CodeSupply](https://nlnet.nl/codesupply/) | €5,000 to €50,000 | **Hold.** Next deadline 2027-01-03 at 12:00 CET. The authorship rules below conflict with this codebase. The earlier Commons Fund closed on 2026-06-01. |
| [Alpha-Omega](https://alpha-omega.dev/grants/how-to-apply/) | Security grants, amount not published | **Possible, weak.** Open source license required. Next window is January 2027. Selection favors clear security impact, which an unused project cannot show. |
| [Sovereign Tech Fund](https://sovereign.tech/programs/fund) | More than €50,000 | **Not eligible today.** Prototypes and recently launched projects are excluded. |
| [Scaleway Founders](https://www.scaleway.com/en/startup-program/founders-program/) | €1,000 in credits for 12 months | **Needs a company** under five years old with fewer than 50 employees that is new to Scaleway. |
| [OVHcloud Startup Program](https://startup.ovhcloud.com/en/) | €10,000 in credits for 12 months at the Start level | **Unclear.** Aimed at startups and scaleups. The page gives no detailed criteria, so ask before budgeting. |
| [Vultr Startup Program](https://discover.vultr.com/startup-program/) | Up to $100,000 in credits | **Not eligible.** Requires recent Series A to E funding. |

### Costs and verification

- [GitHub Sponsors](https://docs.github.com/en/sponsors/getting-started-with-github-sponsors/about-github-sponsors) charges nothing on personal sponsorships and up to 6% on organization sponsorships.
- [Open Source Collective](https://docs.oscollective.org/welcome-and-introduction-to-osc/fees.md) charges 10% of incoming external funds plus processor fees, with no setup or recurring fee. To cover €100 in monthly bills, budget at least €111.12 in direct contributions before processing or currency conversion.
- Scaleway credits leave at least €200 of the €1,200 annual ceiling uncovered at full spend. Count only credits actually applied to invoices.

For a repeatable check, open each linked provider page, confirm the official domain after redirects and compare the current terms to this table. Treat an ineligible applicant, missing owner authorization or an inaccessible offer as zero committed funding. Run `python3 -B tests/launch.py` to check that links stay on official domains and that no payment link is active.

### Recommended order

1. Apply to Open Source Collective. It needs no company and can receive GitHub Sponsors payouts.
2. Enable GitHub Sponsors through that host.
3. Consider cloud credits once a company exists.
4. Decide on NLnet only after reading its authorship rules.

### NLnet authorship restrictions

[NLnet policy v2.0](https://nlnet.nl/foundation/policies/generativeAI/2.0/)
forbids generative AI in proposal preparation and evaluation responses, including
ideation and translation, except for disclosed accessibility use. Do not reuse
this AI-assisted document for an NLnet application. Disclose substantial existing
AI-generated code. Commits in this repository record AI co-authors. Funded deliverables must be human-authored, including code,
design and documentation. Disclosed read-only AI review is permitted.
Maintainers must assess whether they can meet those terms before pursuing a call.

### Illustrative community budget

Monthly ceiling of €100 covers €55 compute, €25 database and backup, €10
monitoring and €10 bandwidth. A €25,000 proposal allocates €8,000 to realm
isolation, €10,000 to protocol integration and €7,000 to interoperability tests
and documentation. At an illustrative €100/hour this takes 250 hours, about
34 engineering weeks at 7.5 hours/week. Seek separate quotes for €40,000 of
independent assessment and €10,000 of retesting. Avoid overlapping claims.

### Draft inquiry for grant programs that permit AI-assisted outreach

Would the current call support a Rust IAM implementation under Apache-2.0?
We propose three publicly reviewable milestones with tenant isolation tests,
a PKCE demo and a reproducible interoperability suite. Our proposed budget
is €25,000. Please confirm applicant and milestone requirements.

### Draft hosting inquiry

Could you provide up to €100 monthly in capped credits for twelve months
for Authika's synthetic test workloads? We can publish aggregate usage and
acknowledge support. Please confirm regions, expiry and overage protection.
