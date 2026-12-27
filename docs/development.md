# Local development

Run commands from the repository root. The default server exposes
`/health/live`, `/health/startup` and `/health/ready`. It does not need PostgreSQL, Mailpit or real credentials.

## Native server

Install rustup, a system linker, a C compiler and curl. Rustup reads the
version and components in [rust-toolchain.toml](../rust-toolchain.toml).
Allow network access on the first run to install the pinned toolchain and
download the locked dependencies.

```sh
cargo build --locked -p authika-server
cargo run --locked -p authika-server
```

In another terminal check for `ok` with
`curl --fail http://127.0.0.1:8080/health/live`. Stop with Ctrl+C before
starting the full Compose stack. With [just](https://just.systems/) installed,
`just dev` and `just smoke` run the server and probe respectively.

## Working offline

Complete the locked build above on the same host while online. Keep the
toolchain and Cargo cache. Then use `cargo run --frozen -p authika-server`
or `just dev-offline`. Frozen mode blocks Cargo network access and lockfile
changes. If a crate is missing, repeat the locked build online. The native
server build does not populate all test dependencies or Docker images.

## Contributor checks

Install CMake for the demo's AWS-LC dependency. Run `just check` or:

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

Before merge: keep Cargo.lock committed and update it deliberately; pin toolchain and container digests, verify both architectures and CI. No production deployment is supported.

## Verify all three services

Use Docker Compose v2 with wait support and Python 3. Docker builds the
server with the pinned Rust compiler inside the container. Leave loopback ports 8080, 5432, 8025 and 1025 free. Run
`just stack-smoke` or these commands from the repository root.

```sh
docker compose up --build --wait --wait-timeout 120
python3 tests/smoke.py
docker compose down
```

The check requires the exact health response, a ready Mailpit HTTP endpoint,
a successful SMTP NOOP and a PostgreSQL query inside the database container.
It sends no mail. Open Mailpit at http://127.0.0.1:8025. The database
volume survives shutdown. Compose runs PostgreSQL 19 in a new volume and leaves
an older `postgres-data` volume untouched, so export any local data you need
from it. Database tests and deployments still use PostgreSQL 17. Keep fixture
credentials local. If you ran
`just stack-smoke`, stop the stack with `just down`. For the native
server path, start only postgres and mailpit with Compose, run the server
in a separate terminal and use the same Python check.
