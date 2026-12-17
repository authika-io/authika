# Local development
Install stable Rust, Docker Compose and optionally just. Run cargo run --locked -p authika-server, then curl --fail http://127.0.0.1:8080/health/live (expected: ok). Run cargo fmt --all -- --check, cargo clippy --locked --workspace --all-targets -- -D warnings and cargo test --locked --workspace. Alternatively docker compose up --build. PostgreSQL and Mailpit are local fixtures only; the server does not yet use them. Mailpit UI is on localhost:8025. Stop with docker compose down. Never use development credentials outside local development.

Before merge: keep Cargo.lock committed and update it deliberately; pin toolchain and container digests, verify both architectures and CI. No production deployment is supported.

## Verify all three services

Use Docker Compose v2 with wait support, Python 3 and the repository's pinned
Rust toolchain. Leave loopback ports 8080, 5432, 8025 and 1025 free. Run
`just stack-smoke` or these commands from the repository root.

```sh
docker compose up --build --wait --wait-timeout 120
python3 tests/smoke.py
docker compose down
```

The check requires the exact health response, a ready Mailpit HTTP endpoint,
a successful SMTP NOOP and a PostgreSQL query inside the database container.
It sends no mail. The database volume survives shutdown. For the native
server path, start only postgres and mailpit with Compose, run the server
in a separate terminal and use the same Python check.
