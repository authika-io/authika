# Approve, apply and roll back an import (#195, #196 and #202)

This exercise writes synthetic accounts and public clients to a disposable
PostgreSQL database. It uses fixture tables from
`examples/migration/jobs.sql`, which are not part of the numbered schema
migrations. Never install them in a database you want to keep. Roles, groups,
attributes and identity providers have no database tables yet, so they remain
in the [offline rehearsal](migration-engine.md).

## Try the review page

You need a disposable PostgreSQL 17 database that accepts TLS connections with
a certificate valid for its host name. Apply migrations 0001 to 0003, then the fixture.

```sh
psql "$AUTHIKA_DEMO_DATABASE_URL" -X -v ON_ERROR_STOP=1 -f examples/migration/jobs.sql
directory=$(mktemp -d)
cargo run --locked -p authika-server --example migration -- "$directory/credentials"
```

Add `?sslrootcert=/path/to/ca.crt` to the URL for a private certificate
authority. Open [the local page](http://127.0.0.1:8083/) in a private browser
window. The new file holds one credential line for each of four people in the
east and west realms. Every start creates two new realms. Do not proxy the port.

1. As `east-proposer`, propose the document below with your own new account UUID.
2. As `east-reviewer`, view the job. Check every row and copy the plan ID.
3. Approve with that plan ID, then apply it as `east-operator`.
4. Roll it back as `east-operator`, and read the history as `east-auditor`.

```json
{"version":1,"issuer":"https://legacy.example.test","entries":[
  {"kind":"user","source":"u1","target":"7f3b0c52-6c1e-4d7a-9b1f-2f6f0a4f7e11","value":"aster"},
  {"kind":"client","source":"c1","target":"portal","value":"https://app.example.test/return"}
]}
```

POST the same form fields to `/api` for JSON. Errors are 400 `invalid`, 401
`unauthorized`, 403 `denied`, 409 `stale`, `conflict`, `changed` or
`referenced`, and 503 `unavailable`.

## What each step guarantees

| Step | Duty | Refused when |
| --- | --- | --- |
| Propose | propose | The document is invalid or the job ID holds another plan |
| Approve | review | The reviewer proposed it, a row conflicts, or the realm changed |
| Apply | operate | It is not approved, the reviewer lost the duty, or the realm changed |
| Roll back | operate | It is not applied, or an imported record was changed or used |

- Each person holds one duty per realm. Duties are checked again inside every
  transaction. A disabled person or realm is refused.
- The plan ID covers the realm, job, source, every row and the state of the
  realm. Any new or changed account or client in that realm makes the plan
  stale. Freeze realm writes between proposal and apply.
- Apply and rollback affect all rows or none. Repeating a request that already
  succeeded changes nothing. After `unavailable`, repeat the same request.
- Imported accounts and clients are created disabled. Activation is separate.
- To skip a conflicting row, propose again without it. Nothing is ever linked
  to an existing account by login.

## Rollback

Apply records its PostgreSQL transaction ID. Each created row carries that ID
until someone writes to it. Rollback deletes only rows that still carry it, so
even an edit that restores the old value blocks removal. Foreign keys block
removal of a record that a session, callback or other table refers to. One
blocked row blocks the whole rollback.

A database restored from a dump has new transaction IDs, so rollback refuses
there. IDs also wrap after about four billion transactions. Replace this
receipt with a reviewed revision column before considering long-lived use.

## Audit trail

Success events commit together with the change they describe. If the event
cannot be stored, the change does not happen. Refusals are recorded in a second
transaction, and a caller sees `unavailable` if that fails.

Events hold time, job, actor, action, outcome and counts. They hold no source
ID, login, callback or plan ID. A caller from another realm is recorded without
an actor. The table rejects updates, deletes and truncation. Its owner can
still remove that protection. Successful plan views are not recorded.

## Verification and limits

CI runs the commands in `.github/workflows/realm-persistence.yml` against
PostgreSQL 17. `tests/postgres/migration-admin.sh` enables TLS on that
disposable server and runs the page tests.

Before real use, require human review of authorization and migration handling,
a numbered schema migration, individual sign-in for operators, retention rules
and limits on repeated refused requests.
