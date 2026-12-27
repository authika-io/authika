# Supply-chain policy (#2, #50, #288)

```sh
python3 -B tools/supply_chain.py policy
cargo fetch --locked && cargo build --locked --release -p authika-server
python3 -B tools/provenance.py > provenance.json
python3 -B tools/sbom.py target/release/authika-server > server.cdx.json
python3 -B tools/supply_chain.py licenses provenance.json server.cdx.json
python3 -B tests/supply_chain.py
```

## Build rules

The policy check rejects a change that breaks one of these rules.

- Actions use a full commit ID. Images use a digest.
- Cargo commands that resolve dependencies use the committed lockfile.
- Workflows get read-only access by default. A job may write only in a workflow
  that is started by hand and only through a named environment.
- No workflow runs untrusted pull request code with privileges, keeps checkout
  credentials or inserts event text into a shell script.
- Dependabot checks Cargo, Actions, Docker, Compose and Python pins weekly.

The parser covers the YAML style used here, not all of YAML. Reviewers must
still read workflow changes.

## Update pull requests

Dependabot only proposes changes. A reviewer reads the release notes, checks the
lockfile difference and waits for all checks. Never approve an update because the
version number looks small. The project owner
reviews and merges them.

## Rules for main and releases

The project owner decided on 2026-12-27 that main stays unprotected before
version 1. CI still runs the locked commands on every pull request and on main,
but GitHub does not require them to pass. `tools/supply_chain.py policy` rejects
unlocked commands.

From version 1 only maintainers may change main and create release tags. An owner
imports both files under Settings, Rules, Rulesets, New ruleset, Import a ruleset.

- [main-from-v1.json](../../.github/rulesets/main-from-v1.json) blocks everyone
  else from changing, force-pushing or deleting main.
- [releases-from-v1.json](../../.github/rulesets/releases-from-v1.json) does the
  same for tags that start with `v`.

The Maintain and Admin roles are exempt from both. The files enforce nothing until
imported, and the import is untested. Decide before version 1 whether checks must
also pass for maintainers.

## Local audit on 2026-12-27

Commit `4bbae7c`, Linux x86-64 debug build. RustSec revision `3efcfee55`
reported zero vulnerabilities and one unmaintained warning. Regenerate
the inventory and audit for the actual signed release candidate.

| Check | Result |
|---|---|
| Locked packages with matching registry checksum | 429 of 429 |
| Packages under an approved license | 423 |
| Packages under MPL-2.0, used by WebAuthn tests and not shipped | 6 |
| Runtime packages in the server inventory | 168, license check passed |

The [advisory scan](dependency-audit.md) and image scan run in CI. A declared
source commit does not prove that the published package matches it.

## Exceptions

| Package | Reason | Owner and expiry |
|---|---|---|
| chrono 0.4.46 through oxide-auth 0.6.1 | [RUSTSEC-2026-0543](https://rustsec.org/advisories/RUSTSEC-2026-0543.html), unmaintained. Demo only, not in the server. | Needs a named owner and date |
| webauthn-rs family and crypto-glue, MPL-2.0 | Tests only. Shipping them needs a license decision. | Needs a named owner before runtime use |

Add an exception only with an owner, reason, compensating control and expiry.
Approved license names are listed in [the tool](../../tools/supply_chain.py).
Maintainers should confirm that list, with legal advice where needed.


## Private exception decisions

Use fresh reports from the same trusted checkout. Include a separate row
for each package, version and reason. At this revision there are six
`license` rows for MPL dependencies, one `RUSTSEC-2026-0543` row for chrono
and four `metadata` rows. The latter cover omitted repository names for
cranelift-assembler-x64, cranelift-assembler-x64-meta and
wasmtime-internal-core, plus the missing upstream commit for embedded-io.
The pinned checksums in [provenance](../../tools/provenance.py) still apply.

Keep a private JSON array of records with string fields `package`,
`version`, `reason`, `owner`, `reviewer`, `control`, `remediation` and
`expires`. Use a separate reviewer and record the first day the decision
is invalid in UTC as YYYY-MM-DD. No owners or approvals have been assigned.

```sh
cargo audit --json > audit.json
python3 -B -m tools.release.exceptions provenance.json server.cdx.json audit.json "$PRIVATE_DECISIONS"
```

Record the verified decisions and review evidence under
`artifacts.evidence.dependency_decisions` in the [release record](release-review.md).
The offline check rejects missing, stale, duplicate or expired decisions,
filtered scans, declared vulnerabilities and prohibited licenses. It cannot
establish who signed the evidence, whether the database was current or
whether a report was fabricated. Verify the source, signatures and scope of
each input independently. Re-run after dependency changes and before release.
