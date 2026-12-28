# Personal data export, erasure and retention (#295, #296, #297)

**Legal review is pending. This page makes no claim of GDPR compliance.** It
describes controls that a data controller can configure and test. The code
works against migrations [0005](../migrations/0005_privacy.sql) and
[0006](../migrations/0006_sign_in.sql) and has no public API. Both migrations still
need a human review before they hold real identities.

## Data inventory

| Data | Purpose | Who can read it | Retention |
|---|---|---|---|
| `users` login, ID and state | Identify an account within one realm | Directory and privacy operators of that realm | Until erasure completes |
| `demo_accounts` destination, verification, revision and proof issue time | Manage account verification and recovery | Account service and scoped privacy operators | Until account erasure |
| `demo_accounts` password history and proof digest | Verify credentials and recovery attempts | Account service for verification | Replaced or cleared by the account service, removed on erasure |
| `auth_sessions` times and client | Keep and revoke sign-ins | Session service, privacy operators | Expiry plus the realm's `session_days` |
| `user_passwords` verifiers and change time | Check [sign-in](sign-in-service.md) passwords | Sign-in service, privacy operators without the verifiers | Until account erasure |
| `browser_sessions` times | Keep and revoke signed-in browsers | Sign-in service, privacy operators | Expiry plus `session_days`, once no client session refers to it |
| `session_grants` and `refresh_tokens` callback, scope and token digests | Bind tokens to one client session | Sign-in service, privacy operators without digests and nonce | Removed with the session |
| `user_contacts` address and language | Send [notices and reset links](email-delivery.md) | Sign-in service, email worker, privacy operators, the mail provider when a message is sent | Until account erasure |
| `email_messages` template, state, times and proof digest | Send each message once and check reset links | Sign-in service, email worker, privacy operators without the digest | Expiry plus `session_days` |
| `legacy_links` old issuer, subject and proof digest | Recognize an account that [moved here](first-login.md) | Sign-in service, privacy operators without the digest | Until account erasure |
| `privacy_erasures` | Track a request and its deadline | Privacy operators | Removed with the account |
| `privacy_schedulers` operator IDs | Name who runs scheduled deletion in a realm | Privacy operators | Until revoked |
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
user identity, all sessions and any pending erasure. The additive `profile`
field is null when no [demo account](../examples/authentication/accounts.sql)
exists. Otherwise it includes the destination ID, verification state, revision,
password length requirement and proof issue time. Explicit fields exclude
password hashes, token digests, nonces and proof digests. The `password`,
`browsers` and `grants` fields describe sign-in state. `contact` and `messages`
hold the email address and what was sent. `source` is the link to an old system. The registration setting is realm policy.
Review each schema change before adding new fields. The export omits holds,
because disclosure can harm an investigation. Tell the requester if policy
allows. Verify the subject's identity before delivery and never log the document.

## Erasure

1. Disable the account. This revokes its sessions.
2. Call `request_erasure`. The deadline is the realm's grace period of 1 to 30
   days. A repeated request keeps the first deadline.
3. The scheduler deletes the demo profile including its credentials, sessions,
   the email address and messages,
   the request and the account in one
   transaction and leaves a tombstone. The same user ID cannot be created again.

An active hold blocks both the scheduler and a manual repeat. The login name
becomes free for a new account with another ID.

**Exceptions.** Backups keep erased data until they expire. Tombstones and hold
records keep the opaque user ID. Copy the list from `erased_users` to storage
outside the database backups. After a restore, call `reapply_erasure` for each
ID before serving traffic.

## Scheduled retention

`authika-server retention` handles every assigned realm once and exits. Start it
from an external timer. The listening server never deletes data. Two timers are
provided and both stay off until you enable them: the
[Helm chart](kubernetes.md#scheduled-retention) and a
[systemd timer](../deploy/retention/authika-retention.timer) for other hosts.
Each runs hourly.

1. A requests operator sets the policy with `set_retention` and names a machine
   identity with `assign_scheduler`. Nobody can assign themselves. Calling it
   with `None` revokes the assignment, also for a run that is in progress.
2. The migration owner creates a separate login with
   [retention-role.sql](../deploy/postgres/retention-role.sql). The
   [application role](../deploy/postgres/app-role.sql) cannot run retention.
3. Set `AUTHIKA_DATABASE_URL` to that login and start the command.

It prints one JSON line with the number of realms, removed sessions and removed
accounts, plus the IDs of failed realms. It exits with an error if any realm
failed, and still handles the others. A realm without a policy fails and
nothing in it is removed. An internal error retries after one, two and four
seconds. Overlapping runs are safe. Alert on an error and on a missing run.

## Embedded worker

As an alternative the repository provides `run_retention` for one authorized realm.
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
Run it with the retention role described above.

## Unknown tables

Export and deletion stop with `UnknownData` if any other table references users,
sessions, erasure requests or demo accounts. When you add such a table, extend the export, the erasure, the
known list in [the module](../crates/iam-core/src/postgres/privacy.rs) and the
inventory above. Tables without a
foreign key are invisible to this check and need review by hand.

## Verification

Run `bash tests/postgres/privacy.sh` with Docker and Rust. The suite runs
both before and after installing the demo accounts fixture. Two realms share the
same identifiers. The tests cover foreign and unassigned operators, export
content, deadlines, holds, self-release, competing schedulers, rollback after a
failed run, reuse of an erased ID, repeated erasure and scheduler assignments.
The [deployment drill](production.md) runs the command from the server image
with both database roles.

## Remaining work

Legal review, lawful basis and retention periods, human review of migration 0005,
alerts on failed and missing runs, an authorized endpoint, durable audit of privacy operations and client metadata remain open.
