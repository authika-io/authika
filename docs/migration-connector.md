# Read users over HTTP from a synthetic source (#181 and #199)

`tools/migration/connector.py` supplies the HTTP transport for the
[discovery contract](migration-discovery.md). It sends GET requests only and
returns accounts in memory. It has been tested against a loopback server that
imitates the Keycloak list and count responses. **It has never been run against
a real Keycloak server.** The issuer names stay fixed to `.example.test`, so a
real source cannot be configured until someone reviews and widens that scope.

Run `python3 -B tests/migration_connector.py` with Python 3.11 or later.

## Use from a trusted caller

```python
grant = Grant(scope, PERMISSION[scope.source], expires_at)
endpoint = Endpoint(scope.issuer, "http://127.0.0.1:8090")
accounts = collect(scope, endpoint, Credential(grant, token))
```

- Give the token read access to users only: `view-users` on the one Keycloak
  realm, or `users:read` on the legacy service. The connector never requests,
  refreshes, prints or stores a token.
- Use the issuer's own HTTPS origin with the lowercase scheme `https://`, or plain HTTP to a literal
  `127.0.0.1` port. Certificates are verified. Proxy settings in the
  environment are ignored and redirects are refused.
- Each GET checks its grant before connecting and again before sending the
  bearer credential. A grant that expires while reading the count cannot
  authorize the first page. Counts outside 1–10,000 stop before the list GET.
- Each request has a deadline of at most 30 seconds and a 1 MiB response
  limit. A slow OS resolver can delay returning control to the caller.
  A connection completed after the deadline never receives the credential.

## Consistency

Offset pages are not a snapshot. The connector reads everything twice and
returns accounts only when both passes match. For Keycloak, the realm and
snapshot number come from the operator. Keycloak does not confirm them.
The legacy service must state its version, issuer, realm and snapshot on every page.

## Refusals

A `Refused` error carries one fixed reason and discards every page. Nothing is
retried automatically.

| Reason | Meaning | Next step |
| --- | --- | --- |
| denied | The grant expired or has another scope, or the source answered 403 | Obtain a correctly scoped grant |
| expired | The source answered 401 | Obtain a new token |
| throttled | The source answered 429 | Wait. `retry_after` holds at most 3,600 seconds when the source gave a number |
| unavailable | Connection failure, timeout, cut-off reply or 5xx | Restore the source and restart |
| malformed | Redirect, unexpected status or body, duplicate, disabled or unsupported account | Inspect the source |
| unstable | The two passes differ | Freeze writes and restart |

## Mapping contract

`CONTRACTS` lists each supported source and version. An unknown version is
refused before any request. The legacy request sends
`Accept: application/json;version=1` and the reply must repeat version 1.

Keycloak profile fields such as email and creation time are dropped unread.
Any other extra field blocks the batch, including credentials, federation
links and second factors. A brief Keycloak listing may omit a second factor,
so a successful read never shows that an account has none.
