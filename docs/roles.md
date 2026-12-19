# Realm and client roles (#85)

A role has a realm UUID, a scope (realm or one client UUID) and a role UUID.
Use the full key on every operation. Realm roles have no automatic effect on
client roles. Matching IDs in two clients or two realms convey no shared access.

Only trusted provisioning code may call `Role::provision`. Resolve the manager
from current authorization for this exact key. Neither organization administration
nor membership in a role gives permission to manage it. The fixed manager cannot
self-assign. Never source the manager, acting user or expected resource key
from an unverified request. Before each call verify current authorization, realm
and user status, and client ownership and status in the same realm. Deny access
if any check is unavailable. Use `contains` only inside a trusted policy check.

`set_membership` returns whether the grant or removal changed state. For a
duplicate operation it returns false. Invalid scope, malformed identifiers and
unauthorized changes all yield `Denied` without identifying the failing principal.
Record security decisions in a protected audit sink before exposing this externally.

Run `cargo test --locked -p iam-core roles::tests` for cross-scope isolation,
malformed identifiers, escalation, revocation and concurrent duplicate grants.
Concurrency tests serialize operations on a single in-memory role. Restart
discards assignments. Durable storage requires unique scoped keys, transactional
checks of current authority and revocation, and isolation tests across replicas.
This model has no HTTP endpoint, token projection or persistence. Require human
authorization review and applicable ADR approval before runtime integration.
