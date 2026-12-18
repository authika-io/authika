default:
    @just --list

dev:
    cargo run --locked -p authika-server

dev-offline:
    cargo run --frozen -p authika-server

services:
    docker compose up --wait --wait-timeout 120 postgres mailpit

check:
    cargo fmt --all -- --check
    cargo clippy --locked --workspace --all-targets -- -D warnings
    cargo test --locked --workspace

smoke:
    curl --fail http://127.0.0.1:8080/health/live

down:
    docker compose down

stack-smoke:
    docker compose up --build --wait --wait-timeout 120
    python3 tests/smoke.py
