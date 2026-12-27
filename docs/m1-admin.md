# Local administration exercise

This standalone Unix example manages fictional records in memory. It has no connection to the health server, OIDC issuer, sessions, or PostgreSQL. All records disappear at exit. Use a trusted machine and synthetic data only. Do not proxy the loopback port.

## Start the example

Create a private temporary directory outside the checkout and supply a new file path.

```sh
directory=$(mktemp -d)
cargo run --locked --example admin -- "$directory/credentials"
```

Open [the local form](http://127.0.0.1:8082/) in a private browser window. Read a complete line from the new mode 0600 file using a trusted local editor. Paste that line into the demo credential field for each operation. Avoid shell history, screenshots, and browser password storage. Clear the clipboard, close the private session and remove the file after the exercise.

* The platform operator manages all records, including realm lifecycle.
* East and west administrators read their own realm and manage only its user and client records.
* The east viewer can read that realm's records.

Try reading realm `east` using ID `east`. Create a user with ID `alice` and label `demo`. Copy the returned version for an update. Reusing the old version fails. Repeat the read as the west administrator to check the permission error.

## API contract

POST form-encoded fields to `/api` for JSON or `/` for HTML. No cookies or persisted browser credentials are required.

| Field | Allowed values |
| --- | --- |
| credential | Complete per-run line from the private file |
| realm | Canonical realm slug |
| kind | realm, user, client |
| id | Slug matching the realm for realm operations, otherwise a realm-local resource ID. Omit for list |
| operation | read, list, create, update, disable, enable, delete |
| label | Canonical slug for create and update |
| version | Latest returned UUID for update, disable, enable and delete |
| cursor | Optional for list. Return IDs after this slug |
| limit | Optional for list. 1 to 100, 50 by default |

Read and mutation responses contain label, enabled flag and version. Deletion returns JSON null. Listing users or clients returns `items` in ID order and a `next` cursor, null on the last page. Realm records cannot be listed. The [SDK contract](sdk-contract.md) covers the versioned specification. Invalid input returns 400, incorrect credentials 401, denied access 403, missing entries 404, stale or conflicting writes 409 and unavailable storage 503. Remove child records before disabling and deleting a realm. Deleted IDs remain reserved within their scope. The 1,024-entry cap includes tombstones.

## Verification and limits

Run `cargo test --locked --example admin`. The router tests cover permission boundaries across all three record types and six actions, malformed forms, conflicting writes, lifecycle, credential redaction and accessible form feedback. Review keyboard navigation and screen reader behavior manually.

This exercise covers the synthetic management surface of #69, #71, #105 and #106. It contributes to #68 and #107 only for the records it owns. Production deployment requires reviewed identity persistence, authorization, audit, credential distribution, session invalidation and recovery. Request human security review before connecting to any live service.
