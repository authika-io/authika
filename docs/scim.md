# SCIM user provisioning (#221)

[`Service`](../crates/iam-core/src/federation/scim.rs) models the user
operations of [RFC 7644](https://www.rfc-editor.org/rfc/rfc7644) for one
connection in one realm. The [loopback example](../apps/server/examples/scim.rs)
adds the HTTP and JSON layer for two synthetic realms. The health server does
not expose SCIM, and all state is lost on restart.

## Try it

The example needs Unix. It refuses to start if the credential file exists.

```sh
directory=$(mktemp -d)
cargo run --locked -p authika-server --example scim -- "$directory/credentials"
```

In another terminal with the same `directory` value, each line of the file
holds a label, base URL and bearer token.

```sh
read -r _ base token < "$directory/credentials"
curl --fail-with-body "$base/Users" \
  -H "Authorization: Bearer $token" -H 'Content-Type: application/scim+json' \
  -d '{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"alice"}'
curl --fail-with-body "$base/Users" -H "Authorization: Bearer $token"
```

Stop the server with Ctrl+C, then delete the directory.

## HTTP behavior

| Route below the base URL | Methods |
| --- | --- |
| `/Users` | `GET`, `POST` |
| `/Users/{id}` | `GET`, `PUT`, `PATCH`, `DELETE` |
| `/ServiceProviderConfig` | `GET` |

The credential is checked before the body is read, and again when the change
is applied. Bodies are limited to 64 KiB and must be JSON. Duplicate member
names are refused, including names that differ only in case. Error responses
hold a status and a `scimType`, never request data. `Location` uses a fixed
origin instead of the `Host` header.

Responses carry a weak `ETag`. `If-Match` accepts one tag or `*`, and any other
value returns 412. The list parameters are `filter`, `startIndex` and `count`.
Others, such as `attributes` and `sortBy`, return 400 instead of being ignored.
`emails` accepts an array with at most one work address. Filters can contain
personal data, so keep query strings out of access logs.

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

Run `cargo test --locked -p iam-core --lib federation::scim` for the model and
`cargo test --locked -p authika-server --example scim` for HTTP and JSON. The
tests cover mapping, malformed input, duplicates, patch conflicts, filters,
paging, credential scope and expiry, connection and realm isolation, redaction,
outage with retry and competing requests.

Groups, bulk operations, sorting, attribute selection, `/Me`, `/.search`,
`/Schemas` and `/ResourceTypes` are not implemented. No real provider has been
tested. Clients that send `name` or enterprise attributes must have those
mappings removed. Human review of the mapping, durable storage, audit, TLS and
rate limits are required before runtime use.
