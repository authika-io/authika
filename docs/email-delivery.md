# Email to account holders

The server can email people about new sign-ins and changed passwords, and let
them reset a forgotten password. It is off in every realm until an operator
names a sender. **No provider was tested with a live account, and the code has
had no independent security review.**

## Turn it on

You need a working [sign-in service](sign-in-service.md) with all
[migrations](migrations.md).

1. As the migration owner, create a login for the worker and run
   `psql -v email=authika_email -f deploy/postgres/email-role.sql`. The worker
   can read addresses and record results. It cannot read passwords or sessions.
2. Write the mail account to a JSON file that only the worker can read.

   ```json
   {"provider": "postmark", "key": "..."}
   ```

3. Name the sender of the realm and the address of each account. Use an
   address that your provider allows you to send from.

   ```sh
   authika-server provision sender demo no-reply@example.com "Example"
   authika-server provision address demo alice alice@example.com en
   ```

   Languages are `en` and `fr`. Confirm first that the address belongs to the
   account holder. **Whoever reads that mailbox can take over the account.**

4. Start the worker next to the server. An example
   [systemd unit](../deploy/email/authika-email.service) is provided.

   ```sh
   AUTHIKA_DATABASE_URL=... AUTHIKA_PUBLIC_URL=https://id.example.com \
   AUTHIKA_EMAIL_FILE=/run/secrets/email.json authika-server email
   ```

`authika-server provision sender demo off` stops email for a realm. Waiting
messages are cancelled and open links stop working.

## Settings

| Variable | Value |
|---|---|
| `AUTHIKA_EMAIL_FILE` | Absolute path of the JSON file, at most 64 KiB |
| `AUTHIKA_PUBLIC_URL` | The same origin as the server. Reset links start with it |
| `AUTHIKA_DATABASE_URL` | Login of the worker, not of the server |

The file is read once at start. A missing, misspelled or extra field stops the
worker with an error that names no value. Restart it after a change.

| `provider` | Other fields |
|---|---|
| `smtp` | `host`, `port`, `security`: `starttls`, `tls` or `local`, optional `username` with `password` |
| `brevo`, `postmark`, `resend`, `mailersend`, `mailchimp`, `mailtrap`, `sendpulse`, `plunk`, `elastic-email`, `elastic-email-v4` | `key` |
| `sendgrid` | `key`, `region`: `global` or `eu` |
| `sparkpost` | `key`, `region`: `us` or `eu` |
| `mailgun` | `key`, `region`: `us`, `eu` or `au`, `domain` |
| `mailjet` | `key`, `secret` |
| `smtp2go` | `key`, `region`: `global`, `us`, `eu`, `eu2` or `au` |
| `zeptomail` | `key`, `region`: `us`, `eu`, `au`, `in`, `ca`, `jp`, `ae`, `sg`, `uk` or `sa` |
| `ses` | `region`, `access_key`, `secret_key`, optional `session_token` |
| `scaleway` | `key`, `project` |
| `azure` | `resource`, `key` |
| `oracle` | `region`, `compartment`, `tenancy`, `user`, `fingerprint`, `key_file` |
| `socketlabs` | `server` as a number, `key`, `host`: `classic` or `cx` |

All providers accept `ca_file`, the path of a PEM file with the certificate
authorities to trust. Without it the system store counts. The container image
has no store, so `ca_file` is needed there. `SSL_CERT_FILE` replaces the
system store. If it names a private database authority, set `ca_file` too.
`local` sends without encryption to `localhost` only and refuses a password.
See the [provider notes](m2-email-providers.md) for limits.

## Password reset

1. The sign-in page links to `/forgot`, which asks for the username.
2. The server gives every username the same answer and the same database write.
   Only an active account with a password and an address gets a message.
3. The worker creates 32 random bytes when it sends, stores their digest and
   puts the secret in the link. The link is never stored.
4. The link opens a form and works for 30 minutes. Opening it changes nothing,
   because mail scanners open links too.
5. A new password uses up the link and sends a notice. It ends every other
   link, waiting request and session.

A username gets three messages per hour. An attacker can use them up, but the
account holder then has those links. Usernames share budgets as described for
[password guessing](sign-in-service.md#password-guessing). A new address or a
disabled account ends all links.

## Notices

- **New sign-in:** sent when a browser signs in without a cookie from an
  earlier session of the same account. Browsers drop this cookie when they
  close, so a known device can cause a notice too. It names the hour in UTC, but
  no address, place or browser.
- **Password changed:** sent after a reset and after an operator's change.

## Delivery

The event and its message are stored in one transaction. Four senders per
worker take messages in order, and several workers can run. A message is
marked `unknown` before the provider is contacted.

| State | Meaning |
|---|---|
| `queued` | Waiting, or certainly not sent and tried again after 30 seconds, then 2 minutes |
| `accepted` | The provider took it. This does not prove delivery |
| `refused` | The provider, sender or recipient was rejected |
| `exhausted` | Three attempts failed |
| `expired` | A reset waited 15 minutes or a notice one day |
| `cancelled` | The address or password changed, the account was disabled or email was turned off |
| `unknown` | The result was lost, by a timeout or a crash. It is never sent again |

The worker prints one JSON line per attempt with opaque IDs, template and
result. Alert on `refused`, `exhausted`, `unknown` and on old `queued` rows.
On SIGTERM it finishes open attempts, so allow 30 seconds before a hard kill.

**After restoring a backup**, run this before you start the worker. Otherwise
it can repeat messages that were sent after the backup.

```sql
UPDATE email_messages SET state = 'cancelled' WHERE state = 'queued';
```

## Known limits

- Some providers rewrite links to count clicks and then see the reset secret.
  Requests turn this off for SendGrid, Mailgun, Postmark, Mailjet, SparkPost,
  ZeptoMail, Mailchimp and Elastic Email v5. **For every other provider turn click
  tracking off in the account.** Any provider can read the messages it carries.
- An operator confirms addresses. People cannot change their own address, and
  the old address is not told about a change.
- Bounces and complaints are not processed.
- The worker is not part of the Helm chart yet.
- Pages are in English only.

## Verification

`python3 -B tests/email_delivery.py` runs the server, the worker with its own
database role, TLS PostgreSQL and a local TLS mail server. It covers a reset
from start to finish, uniform answers and their timing, retry, a lost
connection, a killed worker, realm separation, roles and private logs.
`cargo test --locked -p iam-core --lib postgres::email:: -- --ignored` runs the
storage tests on a disposable database, as described for
[sign-in](sign-in-service.md#verification).
