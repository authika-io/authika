# Keycloak migration compatibility — proposed contract

Read-only discovery and dry run precede any writes. No real identity data in fixtures. M1 persistence and security review are prerequisites for implementation.

| Source | Target | Dry-run behavior |
|---|---|---|
| Realm | Realm | Map source ID to target UUID; reject ambiguous names |
| User | Realm user | Preserve source reference; flag duplicate normalized identifiers |
| Client | Realm client | Validate redirect URIs and client type; never export secrets in reports |
| Realm/client role | Scoped role | Preserve scope; reject unresolved references |
| Group | Proposed group mapping | Report unsupported nesting until reviewed |
| Credentials, sessions, keys | Not automatically imported | Explicit unsupported status; no silent conversion |
| Broker and custom flow | Review required | Report unsupported configuration; never weaken authentication |

## Synthetic acceptance fixtures
| Fixture | Expected result |
|---|---|
| Two realms each with user alice | Separate target mappings; no cross-realm references |
| Duplicate identifier within one realm | Conflict; no writes |
| Client with unresolved role | Blocking diagnostic |
| Unsupported credential type | Explicit unsupported diagnostic, no password data |
| Same export twice | Identical mapping plan given identical target snapshot |
| Target changes after dry run | Stale plan rejected |
| Interrupted apply | Resume only from recorded committed checkpoints |

## Reconciliation and rollback
Record source fingerprint, target snapshot version, mapping decisions, counts and redacted diagnostics. Dry run must perform zero target writes. Apply requires explicit approval of the plan digest and revalidation of target state. Reconcile by realm and object type; report missing, extra and conflicting records. Rollback may remove only objects created by the migration and must refuse deletion when subsequent changes or references make it unsafe. Never overwrite existing credentials or keys. JIT migration requires a separate threat model and review.
