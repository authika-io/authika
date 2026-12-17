# Roadmap
All milestones are proposed, not delivery commitments. Security and tests start at M0.

| Milestone | Scope | Status |
|---|---|---|
| M0 | Workspace, ADRs, CI, Docker, contribution tooling | In progress |
| M1 | Realm isolation, users, clients, roles, OIDC code + PKCE, sessions | Planned |
| M2 | MFA, passkeys, step-up, email/SMS, admin UI, web SDKs | Planned |
| M3 | Keycloak compatibility, dry-run import, JIT migration | Planned |
| M4 | Organizations, white-label, analytics, monitoring, native SDKs | Planned |
| M5 | WASM extensions, MCP, agent identity, GitOps, federation | Planned |
| M6 | Independent audit, conformance, HA/DR, stable release | Planned |

First demo: create realm/client/user, sign in from Vue or React, validate API access, refresh and logout. No production use until release gates pass.

See [platform RFCs and dependency order](docs/platform-rfcs.md).
