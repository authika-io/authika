# M0 exit checklist
- [x] Initial workspace and bootstrap CI merged (PR #11; PR CI succeeded).
- [ ] Verify current main CI and native AMD64/ARM64 container smoke tests.
- [ ] Generate Cargo.lock using Cargo, commit it, enforce --locked in CI and Docker.
- [ ] Pin supported Rust toolchain and container digests; add advisory scan.
- [ ] Review ADRs and threat model with maintainers.
- [ ] Verify private vulnerability reporting and branch rules.
- [ ] Document reproducible local bootstrap.
M0 is not a production release. No identity data or public authentication endpoints until reviewed M1 contracts.
