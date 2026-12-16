default:
    @just --list

dev:
    cargo run -p authika-server

services:
    docker compose up -d postgres mailpit

check:
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo test --workspace

smoke:
    curl --fail http://127.0.0.1:8080/health/live

down:
    docker compose down
