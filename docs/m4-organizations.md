# Organizations, invitations and organization roles

This adapter covers #206, #207, #208 and #209. Apply the
[optional tables](../examples/organizations/organizations.sql) after migration
0003 in a disposable PostgreSQL database. No migration installs them and no
HTTP endpoint exposes them. The in-memory [organization model](platform-rfcs.md)
remains available for exercises without a database.

## Ownership and authority

An organization belongs to one realm. Its ID and slug are unique inside that
realm, and another realm can reuse both. Every call takes a verified
`RealmScope`, an `OrganizationKey` with its own realm and a realm-bound actor.
The adapter rejects a mismatch before querying. Composite foreign keys reject
it again in the database.

`create_organization` and `set_organization_state` require platform or realm
permission, checked by the caller. The named administrator manages members and
roles of that organization only. They cannot invite themselves, remove
themselves or assign roles to themselves. Disabling the organization, realm or
account hides memberships and roles immediately. Reactivation restores them.

## Invitations and membership

`invite_member` returns 32 random bytes once and stores only their digest.
Deliver them privately to the named recipient. The lifetime is a whole number
of seconds up to seven days, measured by the database clock. The recipient
must sign in separately. The material alone never identifies them.

- A live invitation or an existing membership yields `Conflict`.
- Acceptance consumes the invitation and creates the membership in one
  transaction. A wrong recipient, organization, realm or proof leaves the
  invitation pending.
- Cancellation, removal and expiry make earlier material unusable. An expired
  invitation can be replaced.

## Roles

Define a role inside one organization, then grant it to a current member.
`holds_organization_role` answers for that exact organization. Never reuse
the answer for a realm role, a client role or another organization, even when
the role IDs match. Removing a member deletes their grants. Joining again does
not restore them.

## Consistency and events

Each mutation locks the organization row, checks current authority and writes
one event with the next version. If the event cannot be stored, the change
rolls back. Events contain realm, organization, actor, target, role, operation
and time. They never contain invitation material. A trigger blocks changes to
events, although a database owner can remove it. Lifecycle changes require the
expected version and must be recorded by the calling service.

Treat `Internal` as an uncertain result. Read the current state before a retry.

## Verification

With the three migrations applied to a disposable database on 127.0.0.1 and
`AUTHIKA_TEST_DATABASE_URL` set, run:

```sh
cargo test --locked -p iam-core --lib postgres::organizations -- --ignored
```

The tests use two connections and two realms with identical user IDs. They
cover competing provisioning, invitation, acceptance, cancellation, removal
and role grants, foreign references, disabled accounts, a failed event write
and a closed pool. The realm persistence workflow runs the same tests.

Human review of authorization, retention, database grants and row-level
security is required before runtime use.
