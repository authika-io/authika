# Vulnerability disclosure (#299)

Report suspected vulnerabilities through
[GitHub private reporting](https://github.com/authika-io/authika/security/advisories/new).
Sign in first. Never use a public issue, discussion or pull request. Include the
version, impact and a small synthetic example. Leave out real tokens and
personal data.

## What happens next

These are proposed targets, not guarantees. Maintainers must confirm staffing
before publishing them as commitments.

| Step | Target | Owner |
|---|---|---|
| Acknowledge the report privately | 3 working days | Receiving maintainer |
| Give a first assessment and severity | 10 working days | Security lead |
| Send progress updates | Every 14 days | Security lead |
| Release a fix and advisory | 90 days, sooner if attacked | Release owner |

1. The receiving maintainer opens a private case under the
   [incident procedure](incident-response.md) and assigns an unconflicted owner.
2. The owner reproduces the problem in isolation and checks every supported
   version and SDK. A report that needs no fix gets a reason.
3. The fix is prepared in the private advisory fork with a regression test.
   Public branches, build logs and commit messages must not reveal it early.
4. The owner agrees on a publication date with the reporter. Request a CVE
   through GitHub when users need to act.
5. Release the fix, then publish the advisory with affected versions, impact,
   mitigation, upgrade steps and credit if the reporter wants it.

Shorten the schedule when the problem is public or under attack. If the reporter
and maintainers disagree on a date, an unconflicted owner decides and records
why. Tell affected dependencies or downstream projects privately and share only
what they need. Problems in a dependency go to its own private channel first.

## Safe research

Test only systems and data you own. The local examples need no permission. Do
not access other people's data, degrade a service or use social engineering.
Maintainers intend no complaint against good-faith research within these rules.
Legal review of this statement is pending.

## If the channel fails

Say only that private reporting is unavailable, without details, in
[General discussions](https://github.com/authika-io/authika/discussions/categories/general).
An owner restores the channel and replies there. No email contact exists yet.

## Channel checks

On 2026-12-26 GitHub's API reported that private reporting is enabled for this
repository. This does not prove that anyone is notified or replies. Complete the
[launch checklist](../../CONTRIBUTING.md#launch-checklist-for-maintainers) with a
harmless report from a person who is not a maintainer. Repeat it every six months.
Record only the date and outcome.
