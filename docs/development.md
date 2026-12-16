# Local development
Install stable Rust, Docker Compose and optionally just. Run cargo run --locked -p authika-server, then curl --fail http://127.0.0.1:8080/health/live (expected: ok). Run cargo fmt --all -- --check, cargo clippy --locked --workspace --all-targets -- -D warnings and cargo test --locked --workspace. Alternatively docker compose up --build. PostgreSQL and Mailpit are local fixtures only; the server does not yet use them. Mailpit UI is on localhost:8025. Stop with docker compose down. Never use development credentials outside local development.

Before merge: keep Cargo.lock committed and update it deliberately; pin toolchain and container digests, verify both architectures and CI. No production deployment is supported.
