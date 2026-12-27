# Governance during incubation

This proposal retains founder-led maintenance. The core is Apache-2.0.
Keep any future commercial offerings separate. Sponsors have no special
decision or access rights. We plan no artificial user limits or mandatory telemetry.

## Current roles

As of 2026-12-27 [walidjlidi](https://github.com/walidjlidi) is the only owner and
maintainer. That person decides, moderates, receives private reports and
approves every release. No one else holds a role.

This has limits that readers should know.

- Nobody inside the project can review the owner's own changes independently.
  Security-sensitive work was merged on 2026-12-27 without the independent review
  that the rules below require. That review is still owed. Production use and a
  stable release stay blocked until an outside reviewer signs off.
- A complaint about the owner has no impartial recipient here. Use
  [GitHub's abuse report](https://docs.github.com/en/communities/maintaining-your-safety-on-github/reporting-abuse-or-spam) instead.
- Appeals wait until a second owner exists.

Review this section when a second maintainer joins.

## Who can change main and release

The project owner decided this on 2026-12-27.

- **Before version 1:** changes may be merged or pushed directly to main. GitHub
  enforces no pull request, check or approval. A failing check does not stop a
  merge, so look at the results on main afterwards.
- **From the first release of version 1:** only maintainers may merge to main and
  create releases. Apply the [prepared rules](docs/security/supply-chain.md) first.

## Roles and decisions

- Contributors agree on scope in an issue and submit evidence using the
  [contribution guide](CONTRIBUTING.md). Anyone can propose a change.
- Maintainers triage issues, pair first-time authors with reviewers and record
  decisions in the issue or PR. Return incomplete reports for a synthetic
  reproduction. Explain declined requests and how to request reconsideration.
- For major architecture or governance changes, invite public discussion in
  [Ideas](https://github.com/authika-io/authika/discussions/categories/ideas).
  Summarize alternatives, unresolved objections and the decision in the PR.
  Record architectural decisions in [ADRs](docs/adr). If consensus fails,
  the founder or an unconflicted delegated owner records a reasoned decision.
- Security-sensitive changes require independent human review before merge.
  Authors cannot approve their own changes. If no qualified reviewer is
  available, defer the merge. A governance decision cannot waive this gate.
- Organization owners grant the minimum repository permissions after reviewing
  sustained contributions and review history. Document role changes, revoke
  access on departure and reassign pending reports before handover.
- Moderators apply the [code of conduct](CODE_OF_CONDUCT.md). Conflicted
  participants recuse themselves. Refer appeals privately to another owner.
  Report misconduct to the address under Contact and verification.

## Contact and verification

| Purpose | Channel |
|---|---|
| Setup support | [Q&A](https://github.com/authika-io/authika/discussions/categories/q-a) |
| Introductions and contributor coordination | [General](https://github.com/authika-io/authika/discussions/categories/general) |
| Reproducible public bugs and scoped requests | [Issues](https://github.com/authika-io/authika/issues/new/choose) |
| Misconduct, privately | walid.jlidi89@gmail.com, read by the project owner |
| Vulnerabilities | [Private reporting](https://github.com/authika-io/authika/security/advisories/new) under [SECURITY.md](SECURITY.md) |

On 2026-12-18, GitHub's API listed the three linked discussion categories and
confirmed private reporting was enabled. A signed-out report request redirects
to sign-in. These checks do not establish delivery or response times. The owner
approved publishing the misconduct address on 2026-12-27. If private
reporting fails, withhold details and ask an owner to restore the channel.

After changing templates, preview both issue types and a draft PR, verify
the private link while signed out, then complete the
[coordinated contact checks](CONTRIBUTING.md#launch-checklist-for-maintainers).
Record outcomes without private content. Before promoting the name or icon,
complete the [brand review](docs/brand-review.md).
