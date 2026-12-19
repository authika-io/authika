# Synthetic authentication integration (#159)

Run from the repository root on an isolated Linux x86-64 host with Python
3.12, Node.js 22 or 24, OpenSSL, the repository Rust toolchain and port
8081 free. The wheel hashes target this CI platform. They pin the demo's
existing PyJWT verifier and cryptography dependencies.

```sh
python3.12 -m venv /tmp/authika-sdk
. /tmp/authika-sdk/bin/activate
python -m pip install --only-binary=:all: --require-hashes -r tests/sdk-requirements.txt
cargo build --locked --example oidc
python -B tests/sdk_live.py
```

The runner starts and stops its own loopback issuer. It runs the protocol
suite and browser callbacks, then exercises each installed backend SDK in
both realms. Each backend receives a fresh authorization code exchange
via stdin. No refresh token is forwarded. Failed child processes fail the
suite without copying their diagnostics into the log. Logout must invalidate
UserInfo immediately. Keep synthetic credentials out of artifacts.

The workflow runs flow unit tests separately. Browser and protocol checks
cover state, replay, rotation, foreign tokens and logout. Backend unit tests
cover wrong audiences and transport failures when those clients are present.
The suite does not establish MFA or federation assurance, bind published
flow versions to a running issuer, or test real browser storage. These
remain open pending implementation and security review.
