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
| OIDC and identity core | Realm domain merged; OIDC planned |
| Independent security review | Not started |
| Sponsorship and grants | Not secured |

See [roadmap](ROADMAP.md), [architecture](docs/architecture.md), [contributing](CONTRIBUTING.md), [security](SECURITY.md), [governance](GOVERNANCE.md) and [funding](FUNDING.md). Track work in GitHub Issues. No installation or performance claims are made yet.

## Developer quick start
With Rust stable and Docker installed, run `docker compose up --build` and check `curl --fail http://127.0.0.1:8080/health/live`. This is a health-only development server, not an IAM deployment. See [development guide](docs/development.md).

For a separate local protocol exercise, see the [synthetic OIDC demo](docs/oidc-demo.md).
