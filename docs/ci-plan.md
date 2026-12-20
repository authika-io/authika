# CI plan
Required checks: formatting, clippy, tests, dependency advisories, secret scanning and AMD64/ARM64 builds. Read-only permissions, no secrets on fork PRs, pinned action SHAs, committed Cargo.lock and --locked builds. Signed images and SBOM on reviewed releases. Both native runners exercise the committed dependency graph and smoke-test the container. Review RustSec and reproducibility jobs separately. Secret scanning and release attestations require separate verification.

## Candidate verification

On each architecture, the reproducibility workflow compares two uncached builds.
It generates a CycloneDX inventory for one server and checks the other against it.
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
