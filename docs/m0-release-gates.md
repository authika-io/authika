# M0 exit checklist
- [x] Initial workspace and bootstrap CI merged (PR #11; PR CI succeeded).
- [x] Verify main CI and native AMD64/ARM64 container smoke tests at the baseline below.
- [x] Commit Cargo.lock and enforce --locked in CI and Docker.
- [x] Pin Rust toolchain and container digests; add advisory scan.
- [ ] Demonstrate byte-for-byte reproducibility on repeated clean builds of the same architecture.
- [ ] Review ADRs and threat model with maintainers.
- [ ] Verify private vulnerability reporting and branch rules.
- [ ] Document reproducible local bootstrap and reviewed release signing plan.

## Evidence baseline — 2026-12-17

Main commit `1d4c816488e639d098bc285530c3dac7116407e1`:
- [Rust bootstrap CI](https://github.com/authika-io/authika/actions/runs/50020242727): both ubuntu-latest and ubuntu-24.04-arm jobs succeeded, including formatting, locked clippy, locked tests, Docker build and container smoke test.
- [RustSec audit](https://github.com/authika-io/authika/actions/runs/50046733534): success.
- [PostgreSQL schema CI](https://github.com/authika-io/authika/actions/runs/50020242938): success; not evidence of a Rust persistence adapter.

These are historical results for the stated commit, not a guarantee for future commits. A pinned build and successful smoke test do not establish binary reproducibility. Lockfile generation provenance, synthetic audit failure tests and signing evidence still require verification.

M0 is not a production release. No identity data or public authentication endpoints until reviewed M1 contracts.
