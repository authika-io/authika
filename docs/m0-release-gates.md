# M0 exit checklist
- [x] Initial workspace and bootstrap CI merged (PR #11; PR CI succeeded).
- [x] Verify main CI and native AMD64/ARM64 container smoke tests at the baseline below.
- [x] Commit Cargo.lock and enforce --locked in CI and Docker.
- [x] Pin Rust toolchain and container digests; add advisory scan.
- [x] Demonstrate byte-for-byte reproducibility on repeated clean builds of the same architecture. See the [run on main at e8f32c2](https://github.com/authika-io/authika/actions/runs/52093977419).
- [x] Review ADRs with the project owner, accepted on 2026-12-27.
- [ ] Obtain independent review of the threat model.
- [x] Enable private vulnerability reporting. GitHub's API confirmed it on 2026-12-27. Delivery to a person is untested.
- [x] Decide the rules for main. The owner keeps it unprotected before version 1. See [the decision](../GOVERNANCE.md).
- [x] Document [local setup](development.md) with an automated prerequisite check.
- [ ] Review the [release signing plan](release-signing.md). It proposes GitHub artifact attestations.

## Evidence baseline — 2026-12-17

Main commit `1d4c816488e639d098bc285530c3dac7116407e1`:
- [Rust bootstrap CI](https://github.com/authika-io/authika/actions/runs/50020242727): both ubuntu-latest and ubuntu-24.04-arm jobs succeeded, including formatting, locked clippy, locked tests, Docker build and container smoke test.
- [RustSec audit](https://github.com/authika-io/authika/actions/runs/50046733534): success.
- [PostgreSQL schema CI](https://github.com/authika-io/authika/actions/runs/50020242938): success; not evidence of a Rust persistence adapter.

These are historical results for the stated commit, not a guarantee for future commits. A pinned build and successful smoke test do not establish binary reproducibility. Lockfile generation provenance, synthetic audit failure tests and signing evidence still require verification.

M0 is not a production release. No identity data or public authentication endpoints until reviewed M1 contracts.
