# Dependency audit gate — issue #2

The [audit workflow](../../.github/workflows/audit.yml) installs cargo-audit 0.22.2 using the pinned toolchain outside the checkout. Run `cargo audit --file Cargo.lock` with that version for a local comparison. Check the exit status and the advisory ID of the negative fixture to distinguish detection from a scanner failure.

Run on pull requests, pushes to main and a daily schedule so newly published advisories are detected even without code changes. Use read-only repository permissions, no secrets and no pull_request_target execution of PR code. A failed advisory database fetch must fail the audit, not report a clean result. Record scanner version and database revision where available. Review warnings about unmaintained or unsound crates separately from vulnerability findings.

## Acceptance
- Clean lockfile scan succeeds on a supported runner.
- A synthetic vulnerable lockfile fixture fails the gate without changing the application lockfile.
- Scanner or advisory database failure is visible and fails closed.
- No automatic exceptions; any exception requires an advisory ID, owner, rationale, compensating controls and expiry reviewed by a maintainer.
- Branch protection requires the audit check once validated.

The demo uses oxide-auth 0.6.1, which brings in chrono 0.4.46.
Review [RUSTSEC-2026-0543](https://rustsec.org/advisories/RUSTSEC-2026-0543)
before promoting this example. Check `cargo tree --locked -i chrono` to
verify the dependency path. No advisory is suppressed.
