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
