# Test suites and coverage (#54)

Run from the repository root with the pinned Rust toolchain. Use synthetic
fixtures and isolated services. Keep production credentials and data out of
all tests.

| Suite | Command | Scope |
|---|---|---|
| Rust domain | `cargo test --locked -p iam-core` | Domain invariants, isolation and expiry |
| HTTP | `cargo test --locked -p authika-server --bin authika-server` | In-process routes, errors and request handling |
| Example | `cargo test --locked -p authika-server --example oidc` | Local protocol state and deadlines |
| Contracts | `python3 tests/flows.py` and `python3 tests/migration.py` | Synthetic transaction and migration decisions |
| Interoperability | [OIDC client exercise](oidc-demo.md) | Independent client and live loopback example |
| Plugins | `cargo test --locked -p plugin-contract -p plugin-host` | Wire contract, sandbox budgets, signatures and revocation |
| Mail transport | `bash tests/mailpit.sh` | Disposable Mailpit servers, TLS, authentication and failures |
| PostgreSQL | `bash tests/postgres/recovery.sh` | Disposable Docker restore and schema constraints |

Keep the ordinary workspace tests, formatting and strict Clippy checks in
[the contribution guide](../CONTRIBUTING.md). Coverage is supplemental.

## Reproduce the Rust report

Install the matching compiler component with
`rustup component add llvm-tools-preview` from the checkout. Use Bash, Python
3.9+ and the normal build prerequisites. Run `bash tools/coverage.sh`.
The script runs the locked workspace tests for all targets on the host
architecture. It isolates the instrumented build and collects raw profiles
in a new directory per run. It fails on missing tools, failed tests, absent
test binaries or an empty LCOV source list.

The final line names the report directory under `target/coverage`. Review
`summary.txt` for line, region and function totals. Compare reports only
for equivalent compiler, target, features and test selection. This report
excludes doctests and separate Python, Docker and live HTTP exercises.
Coverage cannot prove isolation, conformance or release readiness.

For a reviewed build, publish the summary and compiler version alongside
the commit and CI run ID. Review paths for private details before sharing
LCOV or text reports. Keep raw profiles, binaries and Cargo messages local.
