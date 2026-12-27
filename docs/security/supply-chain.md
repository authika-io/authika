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
version number looks small. The project owner chose
these rules for main on 2026-12-27.

- Changes need a pull request. No second approval is required while there is
  one maintainer.
- The 13 checks that run on every pull request must pass, for administrators too.
- Force pushes and deletion are blocked.

To apply them, open the repository settings, then Rules, Rulesets, New ruleset
and Import a ruleset, and choose [main.json](../../.github/rulesets/main.json).
The file alone enforces nothing. `python3 -B tests/launch.py` fails when the
required checks differ from the workflows. Import the file again after changes.

## Audit on 2026-12-26

| Check | Result |
|---|---|
| Locked packages with matching registry checksum and declared source commit | 360 of 360 |
| Packages under an approved license | 354 |
| Packages under MPL-2.0, used by WebAuthn tests and not shipped | 6 |
| Runtime packages in the server inventory | 143, all approved |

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
