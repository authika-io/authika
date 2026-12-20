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

## Groups and inherited roles (#86)

Provision a single `roles::groups::Directory` for one realm and one manager
using existing `Role` instances. Every role must already belong to that manager.
The directory takes ownership of those roles and preserves direct assignments.
Require current authority over all supplied roles and all groups before each
mutation. Adding a parent can grant any role held by its ancestors. Never
split a directory across independent managers or let users join it themselves.

1. Create groups with nonzero realm-scoped IDs. Unknown groups fail closed.
2. Use `set_member` to add active users and `set_role` for registered role keys.
3. Link a child to a parent with `set_parent`. Self-links and cycles fail
   before mutation. The child inherits grants from every reachable parent.
4. Evaluate effective assignments through `Directory::contains`. Removing a
   membership, parent or grant affects the next evaluation. Other paths and
   direct assignments remain valid. Manage direct assignments with `set_direct`.

The model limits a directory to 256 groups and visits each ancestor at most
once. Serialize validation and updates under one exclusive lock. Deny access
on lock failure. No durable storage or cross-process synchronization exists.
Role management, subject status, audit, membership quotas and revocation
across replicas need independent review before runtime integration.

Run `cargo test --locked -p iam-core --lib roles::` for synthetic checks of
isolation, duplicate grants, competing parent links, indirect cycles, denied
self-assignment, redacted errors and revocation across multiple paths.
