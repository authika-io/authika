# SCIM user provisioning (#221)

[`Service`](../crates/iam-core/src/federation/scim.rs) models the user
operations of [RFC 7644](https://www.rfc-editor.org/rfc/rfc7644) for one
connection in one realm. There is no HTTP route or JSON parser yet. The
transport must bound the body, decode it, flatten nested attributes to the
paths below and map each `Error` to the status in its comment.

## Trust boundary

The connected system controls only the users it created. It cannot see, link
to or change other accounts in the realm, and it cannot set passwords, roles,
groups or factors. An email from SCIM is not a verified contact. The
`Directory` must reject a login that belongs to another local account.

The realm manager issues random 32-byte credentials that are either read-only
or read-write. They last at most 90 days. Two may be live at once to allow
rotation, and revocation is immediate. Only digests are kept. A wrong realm,
connection, token or expiry gives the same `Unauthorized` result.

## Supported schema

| SCIM path | Rules |
| --- | --- |
| `userName` | Required, printable ASCII, unique without regard to case |
| `externalId` | Optional, unique within the connection, case-sensitive |
| `displayName` | Optional, at most 128 bytes |
| `emails.value` or `emails[type eq "work"].value` | Optional, one address |
| `active` | JSON boolean, true when omitted on creation |

`id`, `meta` and `schemas` are ignored in a resource and cannot be patched.
Any other attribute, including `password`, fails instead of being dropped.
The string `"False"` is not a boolean and fails, which some clients need to be
configured for.

* **Filters** support `eq`, `co`, `sw` and `pr`, joined by up to three `and`
  operators. `id` and `active` support only `eq`. Other operators, `or`, `not`
  and grouping return `InvalidFilter`.
* **Lists** return at most 100 users per page in a stable order.
* **Patch** applies up to 16 operations in order, or none of them. A version
  from `If-Match` detects concurrent edits. Without one the last write wins.
* **Replace** clears omitted optional values but keeps `active` unchanged, so
  it cannot reopen an account by accident.
* **Delete** closes the account for good. A new user with the same login gets
  a new ID, if the directory releases the login at all.

Deactivation and deletion set `end_sessions`. The directory must revoke the
sessions in the same transaction. If it is unavailable, nothing changes and
the client can retry.

Run `cargo test --locked -p iam-core --lib federation::scim`. The tests cover
mapping, malformed input, duplicates, patch conflicts, filters, paging,
credential scope and expiry, connection and realm isolation, outage with retry
and competing writes. Groups, bulk operations, discovery endpoints, sorting and
provider interoperability are not implemented. Human review of the mapping,
durable storage, audit and rate limits are required before runtime use.
