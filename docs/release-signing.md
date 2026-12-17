# Release signing and verification plan (proposal)

Authika remains pre-alpha. This plan does not authorize publishing.

## Build and evidence
- Build from a reviewed immutable commit and protected release tag; record toolchain, lockfile, base image digests and CI run IDs.
- Require successful native AMD64 and ARM64 tests, RustSec audit including negative fixture, and repeated binary comparison.
- Produce per-architecture binary SHA-256, OCI manifest digest and dependency inventory. Binary equality does not imply image equality.

## Signing proposal
Evaluate Sigstore keyless signing and GitHub artifact attestations before selecting tools. Pin tool versions and verify provenance before adoption. Use a separate reviewed release workflow with narrowly scoped identity permissions, protected environment approval and no credentials in PR jobs. Sign immutable digests, not mutable tags. Bind provenance to repository, workflow identity and source commit.

## Consumer verification
Publish exact verification commands only after tool selection and execution against disposable artifacts. Require expected issuer, repository/workflow identity, artifact digest and provenance subject. Reject missing signatures, incorrect identities, altered bytes and mismatched source commits. Never fall back to unsigned artifacts.

## Acceptance and incident response
Test valid signature, modified artifact, wrong identity, missing attestation and unavailable verification service. Record results for both architectures. On compromise suspend publication, identify affected digests, notify users, revoke applicable credentials and rebuild from reviewed source. Do not silently replace released artifacts.

Human approval required for signing identity, permissions, tool versions, publication and incident procedure. No production release until all roadmap security gates pass.
