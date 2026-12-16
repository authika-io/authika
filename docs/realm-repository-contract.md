# Realm repository contract — implementation design for #6

Approved direction: PostgreSQL, SQLx and UUID. This document proposes the remaining adapter contract; it does not authorize public endpoints.

## Operations
- Create: platform-authorized application service supplies a non-nil UUID and validated slug. INSERT returns the persisted record. Map the named slug uniqueness violation to Conflict; other database failures remain internal.
- Resolve active: canonical slug lookup with state = 'active'; absence and disabled state both deny authentication.
- Read: use realm ID from verified authorization context, never an arbitrary request parameter alone.
- Disable: UPDATE realms SET state = 'disabled', version = version + 1 WHERE id = $1 AND version = $2 AND state = 'active' AND version < 9223372036854775807 RETURNING id, slug, state, version. No matching row means no mutation; do not disclose another tenant's existence.
- No delete or rename operation in this batch.

Use parameterized SQL, explicit error mapping, bounded connection pool and acquisition timeout. Keep SQLx types out of the domain. UUID generation uses an approved library; no custom random generator. Authorization context must be constructed by a trusted application boundary, not by deserializing a request.

## Integration test matrix
1. Create and read round trip.
2. Concurrent inserts with identical slug: exactly one success.
3. Two concurrent disables with the same version: exactly one mutation.
4. Disabled realm cannot resolve as active.
5. Realm A context cannot read or disable realm B.
6. Transaction rollback preserves previous state.
7. Database unavailable returns internal failure, never successful authorization.
8. Version overflow does not mutate the record.

Use isolated disposable PostgreSQL databases, independent connections for concurrency and deterministic synchronization rather than sleeps. RLS and database role grants require separate review. No authentication or token issuance until lifecycle consistency and authorization are reviewed.
