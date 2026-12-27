# ADR 0001 — Modular monolith (accepted)
Choose a single Rust deployable with domain modules and explicit ports. Alternative: independently deployed services, offering independent scaling but adding network failure, distributed transactions and operational burden. Start with iam-core and server; split crates only when ownership or dependency boundaries justify it. HTTP and SQL adapters depend inward on domain contracts. A separate monitoring runner is an exception because it must survive IAM outages. Revisit with measured load or isolation requirements.

## Review record

| Date | Reviewer | Decision | Reviewed text |
|---|---|---|---|
| 2026-12-27 | Project owner, GitHub `walidjlidi` | Accepted, no objections recorded | Commit [ce0ea14](https://github.com/authika-io/authika/commit/ce0ea14) |

This is a maintainer decision, not an independent security review. Changing it
needs a new review entry or a superseding record.
