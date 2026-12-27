# OAuth token exchange (#224)

[`Exchanger`](../crates/iam-core/src/grants/exchange.rs) holds the exchange
policy of one realm for [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693). It
has no HTTP endpoint and signs no tokens. A trusted verifier must first check
the signature, issuer, type and lifetime of each access token and authenticate
the confidential client. ID tokens and refresh tokens are not acceptable input.

## Policy

Every exchange is denied unless a rule matches the exact client, source
audience and target audience. The realm manager sets rules with an expected
revision, and a removal applies to the next exchange.

* **Audience.** The request must name one target. The subject token must be
  addressed to the rule's source, which prevents a client from exchanging a
  token that it picked up elsewhere.
* **Scope.** The request must name its scopes. Each one must be held by the
  subject token and allowed by the rule. Nothing is granted by default and
  nothing is silently removed.
* **Delegation.** The client must present its own actor token. The result
  lists the client first, followed by earlier actors. Four actors are allowed
  and none may appear twice.
* **Impersonation.** This needs a rule of its own. It is denied when the
  subject token already lists an actor, because the result would hide that
  delegation. It is also denied when an actor token is present.
* **Lifetime.** The result expires with the earliest input and lasts at most
  five minutes. Issue no refresh token.

The `Authority` must confirm that both tokens are live and that the account,
client and target are active. An outage denies the exchange. The audit sink
must accept the event before the result is released. Denials all look the same.
Alert on denials separately, without logging tokens.

A subject token may be exchanged more than once until it expires or is revoked.
Revoking it does not recall tokens that were already issued from it, so keep
the short lifetime.

Run `cargo test --locked -p iam-core --lib grants::exchange`. The tests cover
both modes, 22 altered requests, chain limits, revoked inputs, outage, audit
refusal, manager isolation and competing policy changes. Human security review,
durable policy storage, the token verifier, issuance and transactional audit
are required before runtime use.
