# Contributing

Welcome! Authika is pre-alpha and not intended for production use.

## Getting started

Start with an issue and agree on scope before substantial changes. Fork the repository and create a focused branch. Read [architecture](docs/architecture.md), [roadmap](ROADMAP.md) and [agent instructions](AGENTS.md).

Follow the [local development guide](docs/development.md) to install prerequisites.
Before starting services, run `python3 tools/doctor.py` from the repository root
with Python 3.11 or newer. It checks the Rust pin, Cargo, rustfmt, Clippy,
Docker CLI and Compose wait support. It briefly binds each default loopback
port without listening or starting services. An existing stack will occupy
those ports. A nonzero exit lists setup problems.

The check does not contact the Docker daemon or verify image downloads.
Run the [stack smoke test](docs/development.md#verify-all-three-services)
after startup to verify the running services. Run `python3 -B tests/doctor.py`
to exercise the check itself without requiring Docker or Rust.

## Link issues to a pull request

For a PR targeting the default branch (`main`), replace each `#NUMBER`
placeholder in the PR description. Write one `Closes #NUMBER` line per
issue whose acceptance criteria are verified. GitHub closes those issues
when the PR merges. Use `Refs #NUMBER` for incomplete work, dependencies
and parent epics. Remove unused placeholders. Branch names and PR comments
do not configure automatic closure.

Include validation evidence for each completed issue. Before merging a
batch, check the Development links for unintended closures and verify that
the base is `main`. Check the final issue states after merge.

## Before opening a pull request

Run the following from the repository root:

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

Include the linked issue, acceptance criteria, actual validation results, any checks not run, and known risks. Add relevant tests and documentation. Keep changes focused and request human review for authentication, authorization, migrations and cryptographic changes. Do not bypass failing checks.

AI-assisted contributions must meet identical review standards; contributors own their submissions. Never submit secrets, employer code or real identity data. Contributions are under Apache-2.0; only submit material you have rights to contribute.

See [SECURITY.md](SECURITY.md) for private vulnerability reporting; do not disclose vulnerabilities in public issues.

## First contribution

Ask setup questions in [Q&A](https://github.com/authika-io/authika/discussions/categories/q-a)
or propose a feature in [Ideas](https://github.com/authika-io/authika/discussions/categories/ideas).
For a suspected vulnerability, [submit a private report](https://github.com/authika-io/authika/security/advisories/new)
while signed in. Omit credentials and personal information.

Choose [an open issue](https://github.com/authika-io/authika/issues) and comment
with a small acceptance case you can reproduce. For example, add a synthetic
migration collision fixture or exercise the quick start on ARM64. Include your
OS, toolchain and redacted results. A maintainer should confirm scope and pair
a first-time author with a reviewer. See the [public roadmap](ROADMAP.md).
Keep security concerns out of public threads.

## Launch checklist for maintainers

- Record dated name and trademark searches in intended markets, brand asset
  provenance and written employer/IP clearances privately. Escalate conflicts
  to counsel before promoting the name.
- Coordinate a harmless test with a non-maintainer. Verify that a security
  maintainer receives the private report, a reply reaches the reporter and
  the test stays private. Record only the date and outcome in [#4](https://github.com/authika-io/authika/issues/4).
- Assign moderators, then verify that a non-member can post and receive a
  reply in [General](https://github.com/authika-io/authika/discussions/categories/general).
  Post the invitation there and link the public thread from #4. Track first
  contributions separately from expressions of interest.

> Help test Authika's first development build. We need Rust reviewers, ARM64
> testers and people familiar with Keycloak exports. Pick a roadmap issue,
> share one synthetic test case and tell us where the setup guide was unclear.
