# Email one-time codes and passwordless sign-in

The synthetic challenge in `iam_core::email_challenge` supports two
separate purposes. A passwordless proof can establish possession of
a verified mailbox for the selected client. An email OTP answers a
specific email challenge in an already selected flow. Neither proof
establishes phishing resistance or independent multi-factor assurance.

## Transaction lifecycle

1. Authorize the client and method, apply abuse controls and assign a
   fresh server-side interaction. Bind it to the initiating browser.
   Call `begin` before looking up the user. Store exactly one instance
   per interaction, including requests for unknown users.
2. Return an identical acknowledgement before any directory or delivery
   work. Resolve the verified address and active user asynchronously.
   Call `dispatch` with that binding, or `None` if ineligible or unknown.
   Never use a destination from the requester. An uncertain or failed
   enqueue makes the code unusable. A repeated dispatch cannot resend.
3. Recheck realm, client, user, policy, browser binding and address on
   redemption. Supply the trusted transaction and current account binding.
   The address and lifecycle revisions must match. Consume redemption
   together with the flow transition under a single writer. A wrong code,
   missing account, invalid length or changed binding gets the same generic
   denial. Never expose the cause or remaining attempt count.

The code uses the existing 32-byte random challenge and digest verifier
from account activation. A private delivery adapter would encode it for
copy and paste. The demo has no short numeric mode. A code is valid for
less than five minutes and at most three matching-transaction attempts.
A successful attempt consumes the challenge. Starting another transaction
requires fresh admission and invalidating the old interaction.

The code is held privately in memory until dispatch. Never include it in
a URL, public response, logs or ordinary notification template. The
[notification worker](m2-notifications.md) only renders informational
alerts. Secure proof delivery requires separate review.

## Verification and release limits

Run `cargo test --locked -p iam-core --lib email_challenge::`. Synthetic
tests cover both purposes, simultaneous redemption, tenant and client
isolation, account changes, expiry, attempt exhaustion and queue failure.
They do not measure timing in a live HTTP handler. Before integration,
review enumeration and flooding defenses, account lookup, transaction
storage, deadlines, atomic redemption and secure mail delivery. No SMTP,
public endpoint or production login is enabled by this module.
