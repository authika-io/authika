# API specifications and SDK contract (#156, #157, #158)

Refs #7. This covers the synthetic loopback services only. No API here is
stable, and human security review is required before extending it.

## Specifications

`api/oidc-demo` and `api/admin-demo` hold one OpenAPI 3.1 file per version.
`api/versions.json` records the SHA-256 of each. A published file never
changes. To change an API:

1. Copy the latest file to the next version and edit `info.version`.
2. Record its digest in `api/versions.json`.
3. Run `python3 tools/api/contract.py generate` and copy the files below
   `api/generated` into the SDK repositories.
4. Run the checks below. Follow the [deprecation policy](api-deprecation.md)
   for anything stable.

`python3 tools/api/contract.py check` compares consecutive versions. An
incompatible change needs a new major version, or a new minor version before
1.0.0. Requests may only accept more and responses may only promise more:

| Reported as breaking | Allowed |
| --- | --- |
| Removed path, method, field, status or operation | New path, optional field or status |
| New required input, narrower range or fewer values | Wider range or more accepted values |
| Response field no longer guaranteed, or new values in it | New response field |
| Changed server, authentication, error meaning or retry safety | Changed description |

Unknown schema keywords fail the check instead of passing unnoticed. The
check cannot see behavior that a specification does not describe.

Generation needs only Python's standard library and gives the same bytes each
time. It covers the shared constants of the admin clients: endpoint, formats,
page limit, retryable operations and error codes. The clients themselves are
written by hand and reviewed in their repositories.

## Signing keys

Every backend SDK applies the same rules to a realm's `/keys`:

- Accept one or two public RSA keys for RS256 with distinct key IDs, because
  a [rotation](oidc-demo.md) publishes both for 180 seconds. Reject the whole
  set if any member is unexpected.
- Keep keys for 60 seconds. Start lookups at most every five seconds, also for
  unknown key IDs, and share one lookup between concurrent callers.
- Keep unexpired keys during an outage. Replace them after any answer, so an
  empty or malformed set fails closed.
- Check issuer, sole audience, nonce, subject, issue time and a lifetime of
  at most 120 seconds. Never select an issuer or key source from a token.

An emergency revocation can take up to 60 seconds to reach a verifier that
sees no unknown key. Restart verifiers when that is too long.

## Admin clients

- One client holds one realm and one realm credential. It refuses credentials
  of other realms and of the platform operator before sending anything. The
  server still authorizes each request.
- `list` returns users or clients in ID order. Pass `next` as `cursor` until
  it is null. Clients reject pages that do not advance.
- Try reads and listings at most three times, only after `unavailable`. Send
  writes once, because a lost response leaves the outcome unknown.
- Report a stable error code without the request, response or credential.

## Checks

The offline checks need Python 3.12. The live checks start their own servers
on ports 8081 and 8082 and need the verifier from
[the integration guide](sdk-integration.md).

```sh
python3 tests/api_contract.py
cargo build --locked --example oidc --example admin
python -B tests/admin_api.py
```

`tests/sdk_contract_live.py DIRECTORY` runs local SDK checkouts against a
rotating issuer and the administration example, and compares their generated
files. `tests/build-sdks.sh` prepares them. The SDK workflow runs this check
against the commits in `tests/sdk.lock`. The Rust pin is for the
[plugin SDK compatibility test](plugin-runtime.md). The Rust backend client
runs its own repository tests outside this six-client integration suite.
