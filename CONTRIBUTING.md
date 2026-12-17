# Contributing

Welcome! Authika is pre-alpha and not intended for production use.

## Getting started

Start with an issue and agree on scope before substantial changes. Fork the repository and create a focused branch. Read [architecture](docs/architecture.md), [roadmap](ROADMAP.md) and [agent instructions](AGENTS.md).

Follow the [local development guide](docs/development.md) to install prerequisites and run the health-only server.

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

Ask setup questions and share proposals in [GitHub Discussions](https://github.com/authika-io/authika/discussions).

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
- Use a separate
  non-maintainer account for a harmless test report and confirm private receipt
  and reply before promising response times.
- Assign Discussion moderators and verify a non-member can post and
  receive a reply. Then publish this invitation in Introductions.

> Help test Authika's first development build. We need Rust reviewers, ARM64
> testers and people familiar with Keycloak exports. Pick a roadmap issue,
> share one synthetic test case and tell us where the setup guide was unclear.
