# CI plan
Required checks: formatting, clippy, tests, dependency advisories, secret scanning and AMD64/ARM64 builds. Read-only permissions, no secrets on fork PRs, pinned action SHAs, committed Cargo.lock and --locked builds. Signed images and SBOM on reviewed releases. Both native runners exercise the committed dependency graph and smoke-test the container. Review RustSec and reproducibility jobs separately. Secret scanning and release attestations require separate verification.

## Candidate verification

On each architecture, the reproducibility workflow compares two uncached builds.
For #47, open the run summary and check the commit and the SHA-256 values
for `first` and `second` within each of X64 and ARM64. Both pairs must pass
the byte comparison. The architectures can produce different binaries.
The two builds share a runner, so this check establishes same-host repeatability
only. A mismatch blocks the job. Keep both hashes and investigate the inputs
before rerunning the same revision.

The workflow then generates a CycloneDX inventory for one server and checks
the other against it. Matching binaries alone cannot clear the scan gate.
Trivy scans the exact first runtime image with its pinned base, via a read-only
archive. High and critical findings, including unpatched findings, fail the job.
The runtime currently uses a packaged Linux base. Missing OS inventory,
scanner errors and advisory database errors also block the job. The summary
counts affected package and advisory pairs, including occurrences of the same
advisory in several packages. Use the fixed-version count to plan base updates.
The summary shows up to 100 package rows. Unavailable fields may be absent
or outside the safe display format. Verify details in the artifact before
choosing a fix. Run `python3 tests/scan_summary.py` for synthetic checks.
Inspect the seven-day JSON artifact and job log together. Review a proposed exception privately with
security maintainers, recording the image digest, advisory, mitigation, owner
and expiry. No exception is enabled or automatically accepted.

A manual run on main can archive unsigned candidates with their source commit,
binary digest, image config ID and SBOM. The config ID does not identify a
published registry manifest. Check both jobs and the other gates against that
commit. The workflow has no publishing or signing credentials. Release requires
the separate [review record](security/release-review.md) and protected approval
described in the [signing plan](release-signing.md). Never deploy a CI artifact
directly or trust checksums downloaded from the same unverified source.

## Minimal runtime inventory (#51)

The packaging stage extracts the native loader, glibc, math and GCC runtime
libraries from the pinned Bookworm image. Only these files, OS identifiers,
package records, license notices, a numeric account and the server enter the
final scratch stage. It contains no package manager or shell. Use HTTP probes
and container logs for diagnosis. The current server needs no outbound HTTPS
trust store. Review TLS roots and any new dynamic dependencies before adding
outbound services. A new architecture requires an explicit loader path.

The scanner requests the complete package list. The summary requires versioned
records for base-files, libc6, libgcc-s1 and gcc-12-base. Retain the source
package records even when only some files are shipped. Never remove an
inventory entry to suppress a finding. Review package ownership and license
obligations when changing the allowlist. Run both native Compose smoke tests
and inspect both Trivy reports before accepting the change. If a probe fails,
revert the packaging and inventory changes together and keep releases blocked
until both architectures pass the security gate.
