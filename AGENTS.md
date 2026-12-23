# Agent instructions
Read README, ROADMAP, SECURITY and docs/architecture.md before changes. Work on one approved issue per branch. Document assumptions, acceptance criteria, tests and risks. Preserve tenant boundaries and protocol invariants. No secrets, production data, custom crypto, unapproved dependencies or silent security bypasses. Prefer small reviewed PRs; never claim tests ran unless executed. Run formatting, lint, unit/integration and relevant negative tests once tooling exists. Ask for human review of authentication, authorization, migrations and cryptographic changes. Do not publish releases or enable production deployments autonomously.

## SDK ownership

Develop each SDK in a standalone repository. Use authika-js for the browser
and TypeScript client, authika-node for Node.js and authika-python for Python.
Give future framework and language clients their own repositories. Keep
server contracts, synthetic issuer fixtures and cross-client conformance
tests here. Do not add new SDK implementations or package releases here.

Review SDK changes before updating full commit IDs in tests/sdk.lock.
Verify both realms and keep consumer links current when changing pins.

## Pull request issue states

In the PR body, use a separate `Closes #NUMBER` line for each issue whose
acceptance criteria are verified. Use `Refs #NUMBER` for partial work and
epics that remain open. Check the closing list before merging to main and
verify the linked issue states afterwards. Never infer completion from a
branch name.
