# Move accounts from Keycloak at their first sign-in (#197, #198)

**This needs a dedicated security review before real use.** People type the
password of the old system into Authika, and Authika sends it there. The
maintainer chose this over a redirect to the old system. It is off by default.

The first time someone signs in, the [sign-in service](sign-in-service.md)
checks their password with the old Keycloak realm. If it is correct, Authika
creates the account, stores a new password hash and signs the person in. After
that, the old system is never asked about this person again.

## Set up

1. In the old realm, create a confidential client only for this purpose. Turn
   on *Direct access grants* and turn off every other flow. Give it no roles.
   Its tokens need the default `profile` scope for `preferred_username`.
2. Apply [migration 0009](migrations.md) and rerun `deploy/postgres/app-role.sql`.
3. Write a JSON file that only the server can read, with one entry per realm:

   ```json
   {
     "east": {
       "issuer": "https://old.example.com/realms/main",
       "client": "authika-move",
       "client_secret": "...",
       "ca_file": "/etc/authika/old-ca.pem"
     }
   }
   ```

   `issuer` must be the exact issuer in the old realm's tokens. `ca_file` is
   optional and replaces the certificate authorities of the system.
4. Set `AUTHIKA_LEGACY_FILE` to its absolute path and restart the server.
5. Turn it on for the realm, with the same issuer and client:

   ```sh
   authika-server provision source east https://old.example.com/realms/main authika-move
   ```

`authika-server provision source east off` stops it at once on every server.
Accounts that already moved keep working. When the move is over, also remove
the file and delete the client in the old realm.

## What happens at sign-in

| Situation | Result |
|---|---|
| The account has a password here | Only that password counts. The old system is not asked |
| The login name exists here without a link to the old system | Refused. An existing account is never taken over by its name |
| Correct old password that meets the rules here | Account created, person signed in |
| Correct old password that is too weak here | Account created without a password. The person chooses a new one within 30 minutes, or signs in again to get another chance |
| Wrong password, or an account that Keycloak refuses | The same answer as any wrong password |
| The old system is slow, down or answers strangely | "Unavailable" after at most four seconds. Nothing is created |
| The account is disabled here | Refused |

The permanent subject of the old system identifies the person, so parallel
first sign-ins create one account. The new account has a new subject.
Applications that stored the old one need a
[mapping](migration-compatibility.md).

## Protection

- Each attempt uses the [budget of its login name](sign-in-service.md) first. Once
  that is spent, nothing is sent to the old system. Its own lockout still
  applies, because it sees the address of Authika for everyone.
- One process sends at most 600 checks a minute and 16 at a time.
- The password travels in one POST body over verified TLS to the configured
  host. Redirects are refused and nothing is retried.
- Issuer, client, expiry, subject and login name of the answer must match. Its
  signature is not checked. The answer comes directly from the token endpoint
  over verified TLS, which OpenID Connect Core 3.1.3.7 permits instead.
- Authika closes the session that the check opened in the old system. It does
  not keep the tokens. If closing fails, the session ends by its own timeout.
- Logs contain no login name, password, subject or token.

## Known limits

- **Second factors can be lost.** Keycloak's default direct grant flow asks for
  a one-time code only where it is configured, and does not ask for a passkey.
  Authika has no second factor yet. Do not move accounts that need one.
- An attacker can learn from the response time or an outage whether a name has
  moved already.
- Someone who was erased here can return while their old account exists. Delete
  the old account first.
- Only names that Authika accepts can move: lowercase letters, digits, `.`,
  `_` and `-`, up to 63 characters. Email addresses as login names cannot.
- Email addresses, roles and groups do not move. Add addresses with
  `provision address`.
- Tested with a small stand-in, not yet with a real Keycloak server.

## Verification

`python3 -B tests/first_login.py` runs the server and PostgreSQL with verified
TLS and a stand-in for Keycloak. It covers both outcomes, wrong answers,
outages, the switch and the budget. The `postgres::first_login::` tests cover
parallel sign-ins and changes during a check. They need a disposable database
as in `.github/workflows/platform.yml`.

An earlier [exercise on demo accounts](migration-first-login.md) remains as a reference.
