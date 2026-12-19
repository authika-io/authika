# Agent instructions
Read README, ROADMAP, SECURITY and docs/architecture.md before changes. Work on one approved issue per branch. Document assumptions, acceptance criteria, tests and risks. Preserve tenant boundaries and protocol invariants. No secrets, production data, custom crypto, unapproved dependencies or silent security bypasses. Prefer small reviewed PRs; never claim tests ran unless executed. Run formatting, lint, unit/integration and relevant negative tests once tooling exists. Ask for human review of authentication, authorization, migrations and cryptographic changes. Do not publish releases or enable production deployments autonomously.

## SDK ownership

Develop each SDK in a standalone repository. Use authika-js for the browser
and TypeScript client, authika-node for Node.js and authika-python for Python.
Give future framework and language clients their own repositories. Keep
server contracts, synthetic issuer fixtures and cross-client conformance
tests here. Do not add new SDK implementations or package releases here.

Existing sdk/ directories are transitional snapshots. Keep the current
test coverage until CI can check out reviewed, pinned SDK revisions.
Verify both realms and update consumer links before removing a snapshot.
