# Governance during incubation

This proposal retains founder-led maintenance. The core is Apache-2.0.
Keep any future commercial offerings separate. Sponsors have no special
decision or access rights. We plan no artificial user limits or mandatory telemetry.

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
  A dedicated misconduct reporting address remains pending.

## Contact and verification

| Purpose | Channel |
|---|---|
| Setup support | [Q&A](https://github.com/authika-io/authika/discussions/categories/q-a) |
| Introductions and contributor coordination | [General](https://github.com/authika-io/authika/discussions/categories/general) |
| Reproducible public bugs and scoped requests | [Issues](https://github.com/authika-io/authika/issues/new/choose) |
| Vulnerabilities | [Private reporting](https://github.com/authika-io/authika/security/advisories/new) under [SECURITY.md](SECURITY.md) |

On 2026-12-18, GitHub's API listed the three linked discussion categories and
confirmed private reporting was enabled. A signed-out report request redirects
to sign-in. These checks do not establish delivery or response times. If private
reporting fails, withhold details and ask an owner to restore the channel.

After changing templates, preview both issue types and a draft PR, verify
the private link while signed out, then complete the
[coordinated contact checks](CONTRIBUTING.md#launch-checklist-for-maintainers).
Record outcomes without private content. Before promoting the name or icon,
complete the [brand review](docs/brand-review.md).
