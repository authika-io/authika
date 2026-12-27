# ADR 0002 — Realm isolation and storage (accepted)
Realm is the tenant boundary. Organization membership is scoped to a realm. PostgreSQL is the production source of truth; evaluate SQLite only for local development, never as the sole integration test backend. Every repository operation takes a trusted realm context; composite foreign keys and uniqueness constraints include realm_id. Consider PostgreSQL RLS as defense in depth after connection-pool and migration tests. Alternative database-per-realm increases isolation but adds provisioning and migration costs; revisit for enterprise needs. Cross-realm access must fail closed, including background jobs and cache keys.

## Review record

| Date | Reviewer | Decision | Reviewed text |
|---|---|---|---|
| 2026-12-27 | Project owner, GitHub `walidjlidi` | Accepted, no objections recorded | Commit [ce0ea14](https://github.com/authika-io/authika/commit/ce0ea14) |

This is a maintainer decision, not an independent security review. Changing it
needs a new review entry or a superseding record.
