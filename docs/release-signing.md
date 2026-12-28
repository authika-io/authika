# Release signing and verification plan (proposal)

Authika remains pre-alpha. This plan does not authorize publishing.

## Build and evidence
- Build from a reviewed immutable commit and protected release tag; record toolchain, lockfile, base image digests and CI run IDs.
- Require successful native AMD64 and ARM64 tests, RustSec audit including negative fixture, and repeated binary comparison.
- Produce per-architecture binary SHA-256, OCI manifest digest and dependency inventory. Binary equality does not imply image equality.

## Signing proposal

| Option | Assessment on 2026-12-27 |
|---|---|
| [GitHub artifact attestations](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations), proposed | Free for public repositories. No long-lived key. Binds the artifact digest to the repository, workflow and commit. Consumers check with `gh attestation verify FILE -R authika-io/authika`. |
| Sigstore cosign used directly | Same trust model with one more tool to pin and update. Consider it if releases move off GitHub. |
| Offline RSA key, as in the exercise below | Independent of GitHub, but someone must guard, rotate and revoke the key. |

Adopting attestations adds `id-token: write` and `attestations: write` to the
protected release job only. Signing records are meant to be permanent, so the
first signed file must be one that maintainers accept as public.

Pin tool versions and verify provenance before adoption. Use a separate reviewed release workflow with narrowly scoped identity permissions, protected environment approval and no credentials in PR jobs. Sign immutable digests, not mutable tags. Bind provenance to repository, workflow identity and source commit.

## Consumer verification
Publish exact verification commands only after tool selection and execution against disposable artifacts. Require expected issuer, repository/workflow identity, artifact digest and provenance subject. Reject missing signatures, incorrect identities, altered bytes and mismatched source commits. Never fall back to unsigned artifacts.

## Acceptance and incident response
Test valid signature, modified artifact, wrong identity, missing attestation and unavailable verification service. Record results for both architectures. On compromise suspend publication, identify affected digests, notify users, revoke applicable credentials and rebuild from reviewed source. Do not silently replace released artifacts.

Human approval required for signing identity, permissions, tool versions, publication and incident procedure. No production release until all roadmap security gates pass.

## Draft release workflow (#64)

[The workflow](../.github/workflows/release.yml) prepares an unsigned draft. It
cannot publish. A maintainer must review and publish the draft by hand.

1. Protect the `release` environment with the project owner as required reviewer.
   The owner approves every release. Leave "Prevent self-review" off while there
   is one maintainer, or the owner cannot approve a run they started. The
   workflow stops if no reviewer is configured.
2. Start the reproducibility workflow by hand on main and note its run ID.
3. Start the release workflow on main with the workspace version and that ID.
4. The first job requires the newest run of every main workflow at this commit
   to have passed. It then collects both architectures, checks commit, checksums,
   binary type, inventory, lockfile and licenses, and builds one bundle.
5. After approval, the second job verifies the bundle again and creates a draft
   prerelease. It refuses a version that already has a tag or release.

Run `python3 -B tests/bundle.py` for missing, failed, stale and foreign runs,
altered or swapped binaries, partial evidence and a changed bundle.

### Trial run on 2026-12-28

The [trial](https://github.com/authika-io/authika/actions/runs/52192756823) ran on main at
`d65e5d7a53f627cdb2ed74a911ef50b314430efd` with version 0.1.0 and
[this build](https://github.com/authika-io/authika/actions/runs/52190812757).

- Every required workflow had passed at that commit.
- The second job waited until the owner, the only required reviewer, approved it.
- The result was an unpublished draft prerelease with seven files and no tag.
- The files were then downloaded from the draft, and `tools/release/bundle.py
  verify` passed for both architectures.

The files are unsigned and the draft is not a release. The workflow refuses a
version that already has a draft, so delete this one before using 0.1.0 again.
The refusal paths were tested with fixtures, not with live failing runs.

## Offline detached signature exercise (#53)

The local check requires Bash and OpenSSL 3. Its trust root is a separately
authenticated RSA public key fingerprint. Use SHA-256 over DER-encoded
SubjectPublicKeyInfo, written as 64 lowercase hexadecimal digits. A fingerprint
downloaded beside an artifact cannot establish trust. Confirm the authorized
signer's fingerprint through an independent, authenticated channel and check
the key's purpose, validity and revocation status before use. Reject unavailable
or stale trust information. No Authika release key has been designated.

Run `bash tests/signatures.sh` to generate two temporary RSA key pairs, sign
a synthetic file and test verification. The exercise removes its keys on exit.
For a separate disposable fixture, use the following command with a trusted
pin supplied independently of the files.

```sh
bash tools/verify-artifact.sh fixture.bin fixture.sig signer.pem "$TRUSTED_SPKI_SHA256"
```

The signature must be raw RSA-PSS over the exact artifact bytes using SHA-256,
MGF1-SHA-256 and a 32-byte salt. The verifier parses the PEM public key, checks
the pin and uses the same canonical key bytes for verification. A nonzero exit
requires rejection. Keep the verified bytes immutable through consumption.

Success establishes only that the pinned key signed those bytes. It does not
verify key custody, expiry, revocation, source commit, workload identity or
provenance. This offline exercise cannot replace Sigstore identity checks,
GitHub attestations, independent review or the stable release gates.
