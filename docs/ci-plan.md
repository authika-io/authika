# CI plan
Required checks: formatting, clippy, tests, dependency advisories, secret scanning and AMD64/ARM64 builds. Read-only permissions, no secrets on fork PRs, pinned action SHAs, committed Cargo.lock and --locked builds. Signed images and SBOM on reviewed releases. Initial workflow is a bootstrap check only; hardening remains pending.
