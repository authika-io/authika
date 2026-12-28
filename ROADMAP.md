# Roadmap
All milestones are proposed, not delivery commitments. "Implemented" means tested
with synthetic data. The server exposes only the [sign-in service](docs/sign-in-service.md), off by default. Security and tests start at M0.

| Milestone | Scope | Status |
|---|---|---|
| M0 | Workspace, ADRs, CI, Docker, contribution tooling | In progress |
| M1 | Realm isolation, users, clients, roles, OIDC code + PKCE, sessions | Synthetic demo implemented |
| M2 | MFA, passkeys, step-up, email/SMS, admin UI, web SDKs | In progress |
| M3 | Keycloak compatibility, dry-run import, JIT migration | Models and synthetic imports implemented |
| M4 | Organizations, white-label, analytics, monitoring, native SDKs | Models implemented, native SDKs planned |
| M5 | WASM extensions, MCP, agent identity, GitOps, federation | Models and examples implemented |
| M6 | Independent audit, conformance, HA/DR, stable release | Drills implemented, audits planned |

First demo: create realm/client/user, sign in from Vue or React, validate API access, refresh and logout. No production use until release gates pass.

See [platform RFCs and dependency order](docs/platform-rfcs.md).

## M1 demo acceptance

The [loopback issuer](docs/oidc-demo.md) serves two synthetic realms. The
[client integration suite](tests/sdk_live.py) exercises discovery, public
clients, S256 code exchange, token validation with standalone SDKs, refresh
rotation and logout. It checks that each realm rejects the other's access
and refresh tokens and that logged-out tokens stop working.

The [account exercise](docs/accounts.md) checks registration, activation,
credential upgrades and recovery against disposable PostgreSQL. It runs
separately from the in-memory issuer. The server does not expose
these demo paths. [Human security review](docs/security/release-review.md)
remains a prerequisite for live use.
