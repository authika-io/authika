# Realm persistence dependency validation (#6)

Status: proposed validation plan, 2026-12-17. PostgreSQL, SQLx and UUID identifiers are approved directions; this document does not approve an adapter or introduce dependencies.

## Candidate selection

SQLx 0.9.1 (upstream release 2026-11-17): https://docs.rs/crate/sqlx/0.9.1/source/Cargo.toml.orig . Disable defaults; evaluate postgres, runtime-tokio, uuid and tls-rustls-ring-native-roots. The TLS choice is provisional and requires review. Evaluate migrate only if needed. UUID version must be selected against the resolved SQLx graph and verified upstream; SQLx declares a compatible UUID 1.x dependency starting at 1.12.1.

## Required evidence before implementation merge

- Record exact registry versions, upstream release tags and registry checksums; compare downloaded package hashes against the registry index. Record any mismatch and stop.
- Resolve and commit Cargo.lock using the pinned toolchain. Inspect `cargo tree -e features` and `cargo tree -d`; confirm unwanted database drivers are not enabled. Inspect lockfile-only dependencies separately from enabled features.
- Run `cargo fmt --all -- --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings`, `cargo test --locked --workspace` and the pinned RustSec audit against the committed lockfile. Record actual outputs and both architecture CI results.
- Require certificate and hostname verification for non-local database connections; test rejection of untrusted certificates and incorrect hostnames. No production connection fallback to plaintext. Do not log database credentials.
- Require human review of migration and realm authorization boundaries; execute the eight scenarios in PR #24 against disposable PostgreSQL instances. No authentication or public endpoints in this batch.

## Evidence status

Published SQLx feature manifest inspected. Registry checksums, resolved graph, builds, TLS tests and integration tests not yet verified. No dependency or runtime changes in this document.
