# SMTP and email provider adapters (#137, #138, #160–#179)

The modules under `iam_core::notifications` connect the
[delivery contract](m2-notifications.md) to SMTP and 20 hosted mail APIs.
The server does not use them yet. A deployment still needs a durable outbox
worker and an address directory. No adapter was tested with a live account.

## Build an adapter

1. Create a `Route` with the realm, its approved sender and a `Directory`.
   The directory turns a destination reference into a verified address of
   that realm. A missing address stops delivery. An outage allows a retry.
2. Load each credential into a `Secret`. It has no readable debug output.
3. Create `Smtp`, or an `Adapter` with one service and the `Https` transport.
4. Give the result to one long-lived `Mailbox` for the same realm.

```rust
let route = Route::new(realm, sender, directory)?;
let service = Postmark { token: Secret::new(&token)? };
let adapter = Adapter::new(route, service, Https::new(Trust::system()?));
let mailbox = Mailbox::new(realm, "Example", Duration::from_secs(10), adapter)?;
```

An adapter refuses a notice from another realm before any network access.
Hosts are fixed in the source. Regions, domains and resource names are
validated, so configuration cannot send a credential to another host.
Requests never follow redirects or use a proxy. Certificate and host name
checks cannot be disabled. The scratch runtime image has no trust store.
There, supply the authorities with `Trust::only`.

## Outcomes and duplicates

| Observation | Outcome |
| --- | --- |
| Documented success with a valid body | Accepted |
| Connection or TLS setup failed, throttled with 429 | Transient, at most three attempts |
| Invalid request, credential, sender or recipient, redirect | Permanent |
| Timeout after writing, 408, 409, 5xx, malformed success | Unknown, never resent |

A late result is always unknown, even if the connection never opened.
Accepted means that the provider took the message. It does not prove
delivery to the mailbox. Bounce and complaint webhooks are not implemented.

Each notice has one stable reference, a digest of the realm and intent IDs.
The provider learns neither ID. The matrix shows where the reference is sent.
**Key** means that the provider documents duplicate suppression for it.
**Label** only helps a person find the message. `lookup` always
returns unknown because no provider documents an immediate, complete query
that can prove non-delivery. An operator must resolve an unknown notice.
The outcome does not carry `Retry-After`, so the worker must choose a delay.

## Provider compatibility matrix

The official documentation was checked on 26 December 2026. "Not stated"
means that the pages reviewed gave no figure. Account limits can be lower.

| Provider | Credential | Regions | Reference | Documented limit | Source |
| --- | --- | --- | --- | --- | --- |
| Brevo | `api-key` header | One host | Key, 30 minutes | 1,000 requests/s | [API](https://developers.brevo.com/reference/send-transac-email), [limits](https://developers.brevo.com/docs/api-limits), [key](https://developers.brevo.com/docs/heterogenous-versions-batch-emails) |
| SendGrid | Bearer | Global, EU | Label | 429, not stated for sending | [API](https://www.twilio.com/docs/sendgrid/api-reference/mail-send/mail-send) |
| Amazon SES v2 | AWS Signature 4 | Commercial regions | Label | 429, per account | [API](https://docs.aws.amazon.com/ses/latest/APIReference-V2/API_SendEmail.html), [hosts](https://docs.aws.amazon.com/general/latest/gr/ses.html) |
| Mailgun | Basic | US, EU, AU | Label | 80,000 calls/10 s, 420 or 429 | [API](https://documentation.mailgun.com/docs/mailgun/api-reference/send/mailgun/messages), [limits](https://documentation.mailgun.com/docs/mailgun/api-reference/api-overview) |
| Postmark | Server token header | One host | Label | 429, not stated | [API](https://postmarkapp.com/developer/api/email-api), [errors](https://postmarkapp.com/developer/api/overview) |
| Resend | Bearer | One host | Key, 24 hours | 429, rate and quota | [Errors](https://resend.com/docs/api-reference/errors), [key](https://resend.com/docs/dashboard/emails/idempotency-keys) |
| Mailjet v3.1 | Basic | One host | Label | 429, not published | [API](https://dev.mailjet.com/docs/email-api/send-api-v31/send-basic-email), [limits](https://dev.mailjet.com/docs/api-reference/email-api/email-api-overview/rate-limits) |
| SparkPost | Raw key header | US, EU | Key | 420 for account limits | [API](https://developers.sparkpost.com/api/transmissions/), [hosts](https://developers.sparkpost.com/api/) |
| MailerSend | Bearer | One host | None | 120 requests/minute | [API](https://developers.mailersend.com/api/v1/email), [limits](https://developers.mailersend.com/general) |
| Elastic Email v4 | Key header | One host | Key | None for v4 | [API](https://docs.elasticemail.com/docs/api-reference/v4/emails/send-transactional-email), [errors](https://docs.elasticemail.com/docs/api-reference/v4/errors) |
| SMTP2GO | Key header | Global, US, EU, EEA, AU | None | 429, per key | [API](https://developers.smtp2go.com/docs/send-an-email), [hosts](https://developers.smtp2go.com/reference/general-api-resources) |
| ZeptoMail (Zoho CPaaS) | `Zoho-enczapikey` | 10 data centers | Label | Daily, not stated | [API](https://www.zoho.com/cpaas/help/api/email-sending.html), [hosts](https://zoho.com/zeptomail/help/api/multiple-data-centers.html) |
| Mailchimp Transactional | Key in body | One host | Label | Hourly quota queues mail | [API](https://mailchimp.com/developer/transactional/api/messages/send), [metadata](https://mailchimp.com/developer/transactional/docs/tags-metadata) |
| Scaleway | `X-Auth-Token` | fr-par only | Label | 10,000 emails/month by default | [API](https://www.scaleway.com/en/docs/transactional-email/api-cli/send-emails-with-api/), [limits](https://www.scaleway.com/en/docs/transactional-email/reference-content/tem-capabilities-and-limits/) |
| Azure Communication Services | HMAC-SHA256 | Resource host | Label | 429, per minute and hour | [API](https://learn.microsoft.com/en-us/rest/api/communication/email/email/send?view=rest-communication-email-2025-09-01), [signing](https://learn.microsoft.com/en-us/azure/communication-services/tutorials/hmac-header-tutorial) |
| Oracle Cloud | RSA-SHA256 signature | Commercial regions | Label | 10 to 18,000 emails/minute by tier | [Fields](https://docs.oracle.com/en-us/iaas/tools/go/latest/emaildataplane/index.html), [signing](https://docs.oracle.com/en-us/iaas/Content/API/Concepts/signingrequests.htm), [limits](https://docs.oracle.com/en-us/iaas/Content/Email/Concepts/overview.htm) |
| Mailtrap | Bearer | One host | Label | 150 requests/10 s | [API](https://docs.mailtrap.io/api-docs/email-sending/transactional/send-transactional-email), [limits](https://docs.mailtrap.io/developers/rate-limits) |
| SendPulse | Bearer, static key | One host | None | 1,000 requests/minute on Free | [API](https://sendpulse.com/integrations/api/smtp), [keys and limits](https://sendpulse.com/integrations/api) |
| SocketLabs | Bearer or key in body | Two hosts | Label | Not stated | [Guide](https://help.socketlabs.com/docs/email/v2/injection-api) |
| Plunk | Bearer, secret key | One host | Key, 24 hours | 429, per project | [API](https://docs.useplunk.com/api-reference/public-api/sendEmail), [key](https://docs.useplunk.com/guides/idempotency) |

## Provider limitations

- **Azure and Mailchimp Transactional:** acceptance starts background work.
  A later failure is not observed. Azure does not document what happens
  when an `Operation-Id` is reused, so it does not count as a key.
- **Elastic Email:** its documentation calls v4 the previous version. The
  v5 host was not verified, so this adapter uses the documented v4 endpoint.
- **Mailchimp Transactional:** the reviewed pages do not define the error
  body for status 500. Such errors are unknown, including any that are final.
- **Oracle Cloud:** the endpoint and path come from Oracle's Python SDK
  2.195.1. The guides reviewed do not print them.
- **SocketLabs:** the older API reference could not be retrieved. Result
  codes and the choice of key placement come from the vendor's Python client
  1.4.4. Choose `Classic` or `Cx` to match the account.
- **SendPulse:** the OAuth client credentials flow is not implemented.
- **Amazon SES, Oracle:** government, China and sovereign regions are not
  supported. A temporary AWS credential is not refreshed.
- **Tracking:** disable open and click tracking in each provider account.

## SMTP

Use `StartTls` for the submission port or `Implicit` for TLS from the first
byte. A server that does not offer STARTTLS is a permanent failure. The
client never continues without encryption, and rejects plaintext received
before the handshake. It supports AUTH PLAIN and LOGIN after TLS only.
`LoopbackPlaintext` always connects to 127.0.0.1 and refuses credentials.

A 4xx reply is transient and any other unexpected reply is permanent. A
connection lost before the message body is transient. After the body, only
a valid reply decides the result. SMTP cannot suppress duplicates. The
stable reference is only visible in `Message-ID`. Addresses are ASCII only.

## Verification

- `cargo test --locked -p iam-core --lib notifications::` runs the shared
  suite for all providers without network access. It covers the exact request,
  success, rejection, throttling, timeout, outage, malformed results,
  duplicates, concurrency, realm isolation and credential placement.
- `bash tests/mailpit.sh` runs the TLS clients against four disposable
  Mailpit servers with certificates created for the run. It covers trusted,
  untrusted and mismatched certificates, correct, wrong and missing
  credentials, and the delivered messages. It needs Docker, or a local
  binary named by `MAILPIT_BIN`.

The AWS signature is compared with values from the vendor's client library.
The Azure signature is compared with an independent calculation. The Oracle
signing text follows Oracle's published example.

## Review before use

- **Cryptography:** `rustls` with `ring` was already used by the database
  client and is now a direct dependency. Upstream deprecates this backend
  because it lacks post-quantum key exchange. A move to AWS-LC affects the
  static container build and the database client too.
- **Request signing:** review the three signature schemes and key storage.
  `Secret` prevents accidental output, but does not erase memory.
- **DNS:** the system resolver cannot be cancelled. A stalled lookup keeps
  one thread until the resolver gives up. Bound the number of workers.
- **Egress:** restrict outgoing connections to the configured provider.
