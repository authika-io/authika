# Personal data export, erasure and retention (#295, #296, #297)

**Legal review is pending. This page makes no claim of GDPR compliance.** It
describes controls that a data controller can configure and test. The code
works against a [disposable schema](../examples/privacy/retention.sql) and has
no public API. Promote that schema through a reviewed migration before use.

## Data inventory

| Data | Purpose | Who can read it | Retention |
|---|---|---|---|
| `users` login, ID and state | Identify an account within one realm | Directory and privacy operators of that realm | Until erasure completes |
| `auth_sessions` times and client | Keep and revoke sign-ins | Session service, privacy operators | Expiry plus the realm's `session_days` |
| `privacy_erasures` | Track a request and its deadline | Privacy operators | Removed with the account |
| `privacy_holds` user and operator IDs | Show who stopped or resumed deletion | Holds operators | Kept. Set a period in legal review |
| `privacy_tombstones` user ID and time | Prevent an erased account from returning | Privacy operators | Kept. Set a period in legal review |
| [Audit events](m2-audit-events.md) | Investigate access and administration | Audit searchers of that realm | 1 to 90 days in the in-memory model |
| [Profile attributes](user-attributes.md) and [devices](m2-devices.md) | Account display and sign-in risk | Subject and realm manager | In memory only |
| [Backups](backup.md) | Disaster recovery | Recovery operators with the offline key | Backup retention period |

Request logs contain no login, address or token. See [diagnostics](configuration.md).

## Operator duties

The calling service authenticates the operator and verifies the duty and realm
on every call. The repository then rejects a foreign realm or wrong duty.

- **Requests** operators set the policy, export data and request erasure.
- **Scheduler** operators run batches under an existing policy. They cannot change it.
- **Holds** operators place and release holds. The person who placed a hold
  cannot release it.

## Export

`export_user` returns one JSON document from a single snapshot. It contains the
whole account row, all sessions and any pending erasure. It leaves out holds,
because disclosure can harm an investigation. Tell the requester if policy
allows. Verify the subject's identity before delivery and never log the document.

## Erasure

1. Disable the account. This revokes its sessions.
2. Call `request_erasure`. The deadline is the realm's grace period of 1 to 30
   days. A repeated request keeps the first deadline.
3. The scheduler deletes sessions, the request and the account in one
   transaction and leaves a tombstone. The same user ID cannot be created again.

An active hold blocks both the scheduler and a manual repeat. The login name
becomes free for a new account with another ID.

**Exceptions.** Backups keep erased data until they expire. Tombstones and hold
records keep the opaque user ID. Copy the list from `erased_users` to storage
outside the database backups. After a restore, call `reapply_erasure` for each
ID before serving traffic.

## Retention runs

The synthetic repository provides `run_retention` for one authorized realm.
The embedding service supplies a trusted assignment lookup that returns
the current operator or `None` if revoked or unavailable. Never derive this
assignment from a request. Each batch checks the scheduler duty and realm.
The lower-level transaction is private. A missing policy or unknown table
stops the worker before deletion. A batch handles 1 to 1000 accounts per
step. Overlapping workers skip locked accounts.

The worker starts immediately. Choose a normal delay between one minute
and one day after a batch, allowing for runtime and backlog when setting
operational deadlines. A full batch schedules another pass after one second.
An internal database error retries after one, two and four seconds. The
worker checks authorization again each time, then returns an error after
the fourth failure. Investigate before restarting. Sending the stop signal
or dropping the sender lets the current transaction finish. A restart
rechecks holds and deadlines from the database. Never log subject details.
Run it with a separate database role that may delete rows. The normal
[application role](../deploy/postgres/app-role.sql) cannot.

## Unknown tables

Export and deletion stop with `UnknownData` if any other table references users
or sessions. When you add such a table, extend the export, the erasure, the
known list in [the module](../crates/iam-core/src/postgres/privacy.rs) and the
inventory above. The demo account tables are not covered yet, so these
functions refuse to run in a database that contains them. Tables without a
foreign key are invisible to this check and need review by hand.

## Verification

Run `bash tests/postgres/privacy.sh` with Docker and Rust. Two realms share the
same identifiers. The tests cover foreign and unassigned operators, export
content, deadlines, holds, self-release, competing schedulers, rollback after a
failed run, reuse of an erased ID and repeated erasure.

## Remaining work

Legal review, lawful basis and retention periods, reviewed schema migration,
service wiring, monitoring and an authorized endpoint, durable audit of privacy operations, client metadata and the demo
account tables remain open.
