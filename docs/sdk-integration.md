# Synthetic authentication integration (#159)

Run from the repository root on an isolated Linux x86-64 host with Python
3.12, Node.js 22 or 24, Git, Go 1.24+, JDK 17+, Maven, PHP 8.2+ with
OpenSSL, Composer 2, the repository Rust toolchain and port
8081 free. The wheel hashes target this CI platform. They pin the demo's
existing PyJWT verifier and cryptography dependencies.

```sh
python3.12 -m venv /tmp/authika-sdk
. /tmp/authika-sdk/bin/activate
python -m pip install --only-binary=:all: --require-hashes -r tests/sdk-requirements.txt
cargo build --locked --example oidc
clients=$(mktemp -d)
bash tests/build-sdks.sh "$clients"
python -B tests/sdk_live.py "$clients"
```

The build downloads and runs code from the six login client commits in `tests/sdk.lock`.
Review changes to these pins before running the build. If Maven uses a custom
local repository, set `MAVEN_REPO_LOCAL` to its path for the Java runner.

The runner starts and stops its own loopback issuer. It runs the protocol
suite and browser callbacks, then exercises all five backend SDKs in
both realms. Each backend receives a fresh authorization code exchange
via stdin. No refresh token is forwarded. Failed child processes fail the
suite without copying their diagnostics into the log. Logout must invalidate
UserInfo immediately. Keep synthetic credentials out of artifacts.

The workflow runs flow unit tests separately. Browser and protocol checks
cover state, replay, rotation, foreign tokens and logout. Backend unit tests
cover wrong audiences and transport failures.
The suite does not establish MFA or federation assurance, bind published
flow versions to a running issuer, or test real browser storage. These
remain open pending implementation and security review.

## Token rotation and interoperability (#109)

For each backend the runner checks discovery against the expected loopback
URLs before exchanging a PKCE code. East and west run concurrently. Separate
grants exercise initial access and rotated access so no SDK callback needs
to accept a reused nonce. The runner keeps the original ID token because
the demo refresh response omits it. Each SDK checks identity against UserInfo.
The runner also checks foreign-realm denial, invalidated access, and rejected
refresh after logout. The revocation suite exercises duplicate requests.

Only the harness handles refresh credentials. These checks cover SDK consumption
of rotated access tokens. They do not certify SDK-managed refresh or compliance
with an external provider.

See the [SDK contract](sdk-contract.md) for key rollover, admin clients and
their live checks.

## Maven Central throttling

The Java verifier retries an explicit Maven Central artifact transfer
HTTP 429 after 30 seconds and again after 90 seconds. A third failure
stops the suite. Other failures stop immediately. This only retries the
local Java build with the same pinned checkout. It never replays requests
to the issuer. Run `bash tests/java-retry.sh` for offline success, recovery,
exhaustion and unrelated failure scenarios.
