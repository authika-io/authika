# Authika

<img src="assets/brand/icon.svg" width="80" alt="Authika shield" />
**Identity built on trust.**

Authika is an early-stage, community-driven Rust-native identity and access management project, licensed under Apache-2.0. It is not yet a production IAM server.

## Vision
Simple self-hosting, open standards, extensible authentication, transparent Keycloak migration, first-class web/mobile SDKs, B2B organizations, white-labeling, analytics and agent identity.

## Project dashboard
| Workstream | Status |
|---|---|
| Community foundation | In progress |
| Rust engineering foundation | Bootstrap merged; hardening pending |
| OIDC and identity core | Realm domain and synthetic OIDC demo available |
| Independent security review | Not started |
| Sponsorship and grants | Not secured |

See [roadmap](ROADMAP.md), [architecture](docs/architecture.md), [contributing](CONTRIBUTING.md), [security](SECURITY.md), [governance](GOVERNANCE.md) and [funding](FUNDING.md). Track work in GitHub Issues. No installation or performance claims are made yet.

Try the [Keycloak dry run and rollback rehearsal](docs/migration-compatibility.md) with synthetic data.

## Developer quick start
From the repository root, start the server with Rust via rustup
and a C toolchain. Docker and a database are optional for this path.

```sh
cargo run --locked -p authika-server
```

In another terminal, run `curl --fail http://127.0.0.1:8080/health/live`.
Expect `ok`. Stop the server with Ctrl+C. See the [development guide](docs/development.md)
for offline builds and the Docker Compose stack with PostgreSQL and Mailpit.

The server can also [sign in stored accounts](docs/sign-in-service.md) and
[email them](docs/email-delivery.md) and [move them from Keycloak](docs/first-login.md).
All of this is off by default and not ready for real identities.

For a separate local protocol exercise, see the [synthetic OIDC demo](docs/oidc-demo.md).

For M2, try the [offline provider callbacks](docs/m2-oidc-broker.md),
[first broker login](docs/m2-broker.md) and [signed audit webhooks](docs/m2-webhooks.md).
These exercises use synthetic identities and in-process delivery.

For M4, see [audit controls](docs/m4-audit.md), [security analytics](docs/m4-analytics.md)
and [configuration, CLI and status pages](docs/m4-operations.md).

## Standalone SDKs

Choose the repository for your application. Each SDK includes its own setup instructions.

| Runtime | Repository |
| --- | --- |
| Browser | [authika-js](https://github.com/authika-io/authika-js) |
| Node.js | [authika-node](https://github.com/authika-io/authika-node) |
| Python | [authika-python](https://github.com/authika-io/authika-python) |
| Go | [authika-go](https://github.com/authika-io/authika-go) |
| PHP | [authika-php](https://github.com/authika-io/authika-php) |
| Java | [authika-java](https://github.com/authika-io/authika-java) |
| Rust | [authika-rust](https://github.com/authika-io/authika-rust) |

See the [integration instructions](docs/sdk-integration.md) to test them against the synthetic issuer and the real sign-in service.
