# Server configuration

The server reads environment variables once at startup, before opening its listener.
An unset value takes its default. Empty, malformed or non-Unicode values stop
startup. Diagnostics identify the setting without printing rejected input.

| Setting | Default | Accepted values |
|---|---|---|
| `AUTHIKA_BIND` | `127.0.0.1:8080` | Numeric IPv4 or bracketed IPv6 address and port 1–65535, for example `[::1]:8080`. |
| `AUTHIKA_DATABASE_URL` | Unset | `postgres://` or `postgresql://` with host, optional nonzero port and a single database name, for example `postgresql://localhost:5432/authika`. |
| `AUTHIKA_DRAIN_SECONDS` | `5` | Whole seconds from 0 through 60. |
| `AUTHIKA_EMAIL_FILE` | Unset | Mail account of the [email worker](email-delivery.md). The server ignores it. |
| `AUTHIKA_LEGACY_FILE` | Unset | Old Keycloak realms whose [accounts move here](first-login.md) at their first sign-in. |
| `AUTHIKA_MAX_IN_FLIGHT` | `256` | Requests served at once, from 1 through 4096. |
| `AUTHIKA_METRICS_BIND` | Unset | Loopback address, see [metrics](prometheus.md). |
| `AUTHIKA_OTLP_ENDPOINT` | Unset | Loopback address, see [tracing](tracing.md). |
| `AUTHIKA_PUBLIC_URL` | Unset | Origin of the [sign-in service](sign-in-service.md): `https://` and a host name, or `http://127.0.0.1:PORT` on one machine. |
| `AUTHIKA_SIGNING_KEYS` | Unset | Absolute path of the directory with one key directory per realm. |
| `AUTHIKA_TRACE_RATIO` | `0.01` | Share of new traces to sample, from 0 through 1. |

The database URL may include credentials. Keep it out of command history,
logs and source control. The only supported query is `sslmode=verify-full`.
Fragments, literal whitespace and socket paths are unsupported. Validation
checks URL structure only. It does not resolve hosts, authenticate, verify
TLS connectivity or apply migrations. The health endpoint needs no database.
Keep the loopback default unless you intend to expose the listener.

Set `AUTHIKA_PUBLIC_URL` and `AUTHIKA_SIGNING_KEYS` together, with a database
URL. Without them the server exposes only its health endpoints.

The server accepts three arguments instead of starting the listener.
`retention` runs [scheduled retention](privacy.md) once. `provision` creates
[realms, applications and accounts](sign-in-service.md). `email` runs the
[email worker](email-delivery.md).

## Verification

Run `cargo test --locked -p authika-server config::tests` to check fallback,
invalid values, IPv6 and redaction. To test startup rejection in a POSIX shell,
run `AUTHIKA_BIND=invalid cargo run --locked -p authika-server`. Expect a
nonzero exit naming `AUTHIKA_BIND` before the listener starts.

## Health and diagnostics

Liveness at `/health/live` and startup at `/health/startup` return 200 once
startup validation and binding succeed. Readiness at `/health/ready` returns
200 in standalone mode. With a configured database, it requires a verified
TLS connection to a writable primary within two seconds. A failed
connection or a read-only standby returns 503, because a standby cannot
revoke sessions. It does not check the schema or run migrations.

Unknown routes, unsupported methods and failed readiness return JSON with a
single `error` field and a stable code. Responses carry `x-request-id`.
The server accepts a single canonical lowercase UUIDv4 or generates one.
Request logs contain only event, method, status and request ID. Never supply
sensitive data in an ID. The synthetic OIDC example runs separately.

## Slow and idle clients

The server closes a connection when complete request headers do not arrive
within 30 seconds. Sending them slowly does not extend this deadline. It also
applies to idle connections between requests, so keep the idle timeout of a
proxy in front of the server below 30 seconds. A slow response is unaffected.
The [sign-in service](sign-in-service.md) requires a complete request body
within 5 seconds. The metrics listener and the examples have no header deadline. Run
`cargo test --locked -p authika-server listener::tests` to check this behavior.

## Shutdown and overload

On SIGTERM the server fails readiness, keeps serving for
`AUTHIKA_DRAIN_SECONDS` while load balancers notice, then closes its listener
and gives open requests ten more seconds. SIGINT or a second signal skips the
delay. Give the process at least the drain delay plus 15 seconds before a
hard kill.

Beyond `AUTHIKA_MAX_IN_FLIGHT` the server answers 503 with `Retry-After: 1`
at once instead of queueing. Liveness is exempt, so an overloaded process is
not restarted. Run `python3 -B tests/server_live.py Process` after
`cargo build --locked -p authika-server` to check signals on the real process.
