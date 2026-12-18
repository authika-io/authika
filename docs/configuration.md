# Server configuration

The server reads environment variables once at startup, before opening its listener.
An unset value takes its default. Empty, malformed or non-Unicode values stop
startup. Diagnostics identify the setting without printing rejected input.

| Setting | Default | Accepted values |
|---|---|---|
| `AUTHIKA_BIND` | `127.0.0.1:8080` | Numeric IPv4 or bracketed IPv6 address and port 1–65535, for example `[::1]:8080`. |
| `AUTHIKA_DATABASE_URL` | Unset | `postgres://` or `postgresql://` with host, optional nonzero port and a single database name, for example `postgresql://localhost:5432/authika`. |

The database URL may include credentials. Keep it out of command history,
logs and source control. The only supported query is `sslmode=verify-full`.
Fragments, literal whitespace and socket paths are unsupported. Validation
checks URL structure only. It does not resolve hosts, authenticate, verify
TLS connectivity or apply migrations. The health endpoint needs no database.
Keep the loopback default unless you intend to expose the listener.

## Verification

Run `cargo test --locked -p authika-server config::tests` to check fallback,
invalid values, IPv6 and redaction. To test startup rejection in a POSIX shell,
run `AUTHIKA_BIND=invalid cargo run --locked -p authika-server`. Expect a
nonzero exit naming `AUTHIKA_BIND` before the listener starts.

## Health and diagnostics

Liveness at `/health/live` and startup at `/health/startup` return 200 once
startup validation and binding succeed. Readiness at `/health/ready` returns
200 in standalone mode. With a configured database, it requires a verified
TLS connection or an idle connection ping within two seconds. A failed
connection returns 503. It does not check the schema or run migrations.

Unknown routes, unsupported methods and failed readiness return JSON with a
single `error` field and a stable code. Responses carry `x-request-id`.
The server accepts a single canonical lowercase UUIDv4 or generates one.
Request logs contain only event, method, status and request ID. Never supply
sensitive data in an ID. The synthetic OIDC example runs separately.
