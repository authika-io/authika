# Server dependency inventory (#52)

Generate a CycloneDX 1.5 JSON document for each native release binary. Use
Python 3.9 or newer and the repository's pinned Rust toolchain. Run in the
same clean checkout as the locked default-feature build. For an image build,
extract the executable from the final image and set `binary` to that file.

```sh
set -eu
cargo build --locked --release -p authika-server
binary=target/release/authika-server
python3 tools/sbom.py "$binary" > authika.cdx.json
python3 tools/sbom.py "$binary" --verify authika.cdx.json
sha256sum "$binary" authika.cdx.json
python3 tests/sbom.py
```

The default target comes from `rustc --print host-tuple`. For cross builds
supply the build's exact `--target` triple on both invocations. Retain the
document, digests, commit, image digest and target together under the
[release signing plan](../release-signing.md). The root component contains
the executable SHA-256, target and Cargo.lock SHA-256. Verification regenerates
the entire document and compares bytes. A different binary, dependency graph,
lockfile or even reformatting the JSON causes verification to fail.

Cargo metadata supplies identities and normal dependency edges. Cargo tree
restricts those edges to the server's target and default feature selection,
excluding development, build-only and procedural macro dependencies. Tests
exercise graph closure, omitted demo dependencies and altered inputs.

This inventory covers resolved Rust runtime dependencies. It cannot prove
which code survived linking, identify system libraries or image packages,
or establish which checkout produced the supplied binary. Verify build
provenance and signatures separately. The command does not sign or publish.
