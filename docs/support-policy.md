# Release support policy (#304)

Approved by the project owner, GitHub `walidjlidi`, on 2026-12-27. No
version is supported today. Everything
before 1.0.0 is pre-alpha and receives no backported fixes.

## Commitments from 1.0.0

| Line | Support period | Receives |
|---|---|---|
| Every major version | At least 12 months from its X.0.0 release | Security and critical data-loss fixes. Other fixes at the maintainers' discretion. |

- Only the newest minor release of a supported line gets patches. Moving to it
  must follow [backward compatibility](backward-compatibility.md).
- There are no long-term lines. The owner declined them for now, because one
  maintainer cannot promise 36 months of fixes. Offering one needs a new decision
  before its X.0.0 release.
- Announce the end date at least 180 days before it. The date itself is still
  covered. An end date may move later but never earlier.
- The migration window in [API deprecation](api-deprecation.md) applies as well.
- A line whose dependencies or toolchain can no longer be patched needs a dated
  exception from the security and release owners, with a safe upgrade path.

Count full calendar years, including intervening leap days. Coverage
includes the day before the first anniversary. For a February 29
start, use March 1 as the anniversary in a non-leap year. The checker
reports major-line coverage only. Consult release notes to identify the
latest eligible minor version before scheduling a patch.

## Security patches

1. Handle the report under the [disclosure policy](security/disclosure.md).
2. Fix the main branch and every supported line that is affected. State which
   lines are not affected.
3. Test the upgrade from the previous patch and the tenant isolation suite on
   each line. Never include unrelated changes.
4. Release all lines together where possible, then publish the advisory.

After the end date there are no fixes, even for critical findings. Published
artifacts and notices stay available.

## Support table

The machine-readable [table](support-lines.json) is empty because no line exists.
Each entry has `line`, `released`, `lts`, `announced` and `end_of_support`.
Keep `lts` false. The checker still knows the 36-month rule for a later decision.

```sh
python3 tools/release/support.py docs/support-lines.json 1.0.0 2027-01-01
python3 -B tests/support.py
```

Exit 0 means supported, 1 means unsupported and 2 means invalid input. The tool
rejects the whole table if any line breaks the periods above.

## Changing this policy

These periods commit maintainers to work after each release. Before the first
stable release, confirm that enough people are available. A shorter period or a
long-term line needs a recorded decision by the project owner.
