# Hosted login and integration checks

The synthetic page renderer displays the current step of a server-owned
interaction. Resolve the client name, locale and provider label from an
authorized client catalog. Use the same published realm policy for
`Login::begin`, `render` and `apply`. A disabled realm, retired catalog,
changed policy or foreign interaction must stop the flow. A verified
adapter supplies the outcome. Never map a browser field to success.

The page accepts bounded text labels and supports English and French.
Unsupported well-formed locales fall back to English. The provider appears
only during its assigned step. The current requirement for MFA remains
visible even with compact presentation. No script, external assets,
form action, token or account identifier is emitted. This renderer is a
preview of the prompts. It has no password collection or live login route.

## Testing

Run these commands from the server repository with the locked Rust
toolchain and Python 3.

```sh
cargo test --locked -p iam-core --test hosted_login --test authenticators
cargo test --locked -p iam-core --lib -- flow:: broker:: devices:: mfa_recovery:: email_challenge:: step_up:: audit_events:: notifications::
python3 -B tests/flows.py
```

The synthetic authentication integration workflow runs these checks
alongside the [OIDC demo](oidc-demo.md) and clients pinned by
`tests/sdk.lock`. It exercises callback validation, lifecycle, replay,
key changes and credential isolation on both loopback issuers. Leave
port 8081 free. No external login, production credentials or real mail
is involved. The fixtures model adapter decisions independently. They do
not establish end-to-end conformance with a live identity provider.
