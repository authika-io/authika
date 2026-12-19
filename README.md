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

## Developer quick start
From the repository root, start the health-only server with Rust via rustup
and a C toolchain. Docker and a database are optional for this path.

```sh
cargo run --locked -p authika-server
```

In another terminal, run `curl --fail http://127.0.0.1:8080/health/live`.
Expect `ok`. Stop the server with Ctrl+C. See the [development guide](docs/development.md)
for offline builds and the Docker Compose stack with PostgreSQL and Mailpit.

For a separate local protocol exercise, see the [synthetic OIDC demo](docs/oidc-demo.md).
