# Agent execution plan
The orchestrator assigns one issue and one branch/worktree per agent. Independent tasks may run concurrently; shared manifests and migrations have a single owner. No autonomous merge or production deployment. Agents report commit, tests actually executed, blockers and next action.
| Lane | Task | Dependency |
|---|---|---|
| DevOps | Lockfile, pinned toolchain/images, native AMD64/ARM64 CI, audit | #2 |
| Architecture | Review ADRs, domain contracts and threat model | #3 |
| Community | Contributor onboarding, private reporting, governance | #4 |
| Funding | Eligibility and outreach drafts | #5 |
| Backend | Realm IDs, scoped repositories, PostgreSQL migrations | Reviewed #3 |
| QA | Cross-realm and concurrency negative tests | Backend contracts |
| Security | Independent review of auth and storage changes | Each relevant PR |
After M0 gates pass, split #6 into realm storage, users/clients, authorization and protocol vertical slices. No token issuance before reviewed protocol design. GitHub Codex review is supplemental, not an independent audit.
