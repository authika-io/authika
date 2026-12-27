# Dependency provenance verification (#49)

Use Python 3.11 or later, the installed pinned Rust toolchain, and a trusted
Cargo sparse registry cache prepared for every target in the lockfile. Run
from the repository root in an isolated checkout. The verifier performs no
fetches, executes no dependency build scripts and adds no dependencies.

```sh
python3 tests/provenance.py
python3 tools/provenance.py > provenance.json
```

Only archive the JSON when the command exits successfully. Retain it with
the reviewed commit, toolchain version, Cargo.lock and CI run ID. Review
license expressions and compare repository commits to published upstream
releases before approving new dependencies. A registry release URL identifies
the package version. An upstream commit identifies the publisher's declared
source revision. Neither proves a signed release tag or reproducible source.

The default mode requires every non-workspace package in Cargo.lock to be
present in `cargo metadata --locked --offline --format-version 1`. Each
archive's SHA-256 must equal both the reviewed lockfile checksum and the
local crates.io sparse index entry. The checker reads the compressed archive
without unpacking it, compares its manifest to the extracted manifest and
Cargo metadata, and records the declared license, repository, versioned
release URL and Git commit in the archive's .cargo_vcs_info.json.
The report includes the SHA-256 of Cargo.lock. Missing archives, unsupported
sources, changed metadata, missing evidence or incompatible cache formats
block the report. Investigate failures before refreshing a trusted cache.
Do not regenerate the lockfile to resolve a mismatch.

Four crates that Wasmtime adds to the lockfile have incomplete publisher
metadata. Three omit the repository, which the `wasmtime` crate declares for
the same commit. `embedded-io` 0.4.0 has no commit reference. It is locked
through an optional feature and `cargo tree --locked --target all -i embedded-io@0.4.0`
shows that nothing compiles it. The checker holds one reviewed record per crate, pinned to the
version and archive checksum. The report marks each with `reviewed_exception`
and leaves an unknown commit null. Any other incomplete crate still blocks
the report. Review the records again on each Wasmtime update.

For local diagnosis with only the Linux dependency set cached, use

```sh
python3 tools/provenance.py --target x86_64-unknown-linux-gnu > linux-provenance.json
```

This filters Cargo metadata to one platform. The report names the target and
lists every excluded name and version. Require a null target and an empty
exclusion list for full evidence. Scoped output cannot satisfy the release
gate. These checks complement the existing advisory scan, feature review,
CI builds, artifact signing and independent review.
