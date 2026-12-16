# Dependency audit gate — proposal for issue #2

Use RustSec cargo-audit against the committed Cargo.lock. Before enabling the workflow, approve an exact cargo-audit release and verify its upstream source and compatibility with the pinned compiler. Install with `cargo install cargo-audit --version <approved-version> --locked`; run `cargo audit --file Cargo.lock`. Do not use a floating installer or execute untrusted PR scripts with write credentials.

Run on pull requests, pushes to main and a daily schedule so newly published advisories are detected even without code changes. Use read-only repository permissions, no secrets and no pull_request_target execution of PR code. A failed advisory database fetch must fail the audit, not report a clean result. Record scanner version and database revision where available. Review warnings about unmaintained or unsound crates separately from vulnerability findings.

## Acceptance
- Clean lockfile scan succeeds on a supported runner.
- A synthetic vulnerable lockfile fixture fails the gate without changing the application lockfile.
- Scanner or advisory database failure is visible and fails closed.
- No automatic exceptions; any exception requires an advisory ID, owner, rationale, compensating controls and expiry reviewed by a maintainer.
- Branch protection requires the audit check once validated.

This proposal does not install a scanner or claim a clean dependency audit. The scanner version and CI integration require approval.
