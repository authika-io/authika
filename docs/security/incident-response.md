# Security incident response (#298)

Use [private reporting](../../SECURITY.md) for suspected vulnerabilities.
This procedure proposes responsibilities for maintainers and operators. The
local OIDC example has no production incident controls. These instructions
grant no access to infrastructure and authorize no publication.

## Open a private case

The receiving maintainer records the first observation in UTC, assigns a
case ID and acknowledges receipt privately. Ask for the version, observed
impact and a minimal synthetic example. Never request credentials or tenant
exports. If a public report contains secrets, restrict exposure using authorized
moderation controls, notify the owner privately and treat the secrets as
exposed. Do not copy the report into an issue, build log or public branch.

| Initial finding | Decision and escalation |
|---|---|
| Possible cross-realm access, authentication bypass, signing compromise, compromised release or active misuse | Critical. Immediately contact the security lead, affected operator and organization owner privately. Hold affected releases and initiate containment. Assume all consumers of a shared component are affected until scoped. |
| Credible security regression with bounded impact and no observed misuse | High. Assign an investigator and operator, hold affected releases and reproduce in isolation. Escalate immediately if scope expands or evidence becomes unreliable. |
| Incomplete report without a credible impact signal | Request clarification privately and schedule reassessment. Keep uncertainty visible. Lack of logs cannot establish safety. |

The organization owner names an incident commander, an authorized operator,
a communications lead and an independent reviewer in the case. An unavailable
or conflicted responder is replaced by an unconflicted owner or delegate.
If the reporting channel is unavailable, use a previously verified private
fallback. Otherwise withhold details, request restoration of the channel and
keep the release hold. No public response time is promised.

## Contain and communicate

1. **Commander** records severity, known and unknown impact, affected versions,
   issuers, time window, action owners and next UTC review. Escalate a missed
   critical check-in to the backup owner. Reassess after each material change.
2. **Investigator** preserves minimal evidence in an encrypted restricted
   location. Record source, collection time, collector, digest, access history,
   retention decision and any legal hold. Keep originals separate from redacted
   working notes. Use opaque realm references. Exclude raw tokens, passwords,
   keys, request bodies and personal identifiers from notes. Restrict access
   to assigned responders and record refused access requests.
3. **Operator** verifies authority and scope before intervention. Isolate the
   affected route or issuer. If scope is uncertain, quarantine the shared
   service. For suspected signing compromise, stop issuance, deny the key at
   every verifier, revoke affected sessions and refresh families, rotate through
   the trusted signer and require fresh authentication. Isolate unreachable or
   stale verifiers. Follow [ADR 0004](../adr/0004-keys-and-extensions.md).
   Never assume removing a key from discovery invalidates cached tokens.
4. **Communications lead** coordinates with privacy and legal owners as soon
   as personal data exposure is plausible. Record relevant jurisdictions,
   contractual and statutory deadlines, decision rationale and approver.
   Do not wait for final root cause to assess notification duties. Obtain
   authorization for each notice and verify recipients independently. Contact
   each affected operator separately with the impacted versions, uncertainty,
   mitigation, owner and next update. Log delivery or failure and escalate
   failed delivery through a verified alternate route. Keep the reporter
   informed privately. Publish a sanitized advisory only after coordinated
   review. Exclude other tenants' details and private evidence.

## Recover and close

The operator stages a reviewed fix from trusted artifacts in isolation. Verify
the exact version and hashes, preserve revocations across rollback and restore,
and check every verifier, including cold and stale caches. Test valid new
sessions, cross-realm denial, disabled accounts, rejected old credentials and
rejected refresh replay. For storage impact, follow the
[recovery drill](release-review.md). Record actual results by component.

The independent reviewer must confirm containment and negative tests. The
commander and authorized operator agree on a monitored canary, rollback
threshold and observation window. Any unauthorized acceptance, missing
telemetry or failed integrity check returns the affected component to isolation.
Expand service only after the agreed window passes. Keep the release decision
separate. Record the timeline, unresolved risks, owners, prevention tests and
due dates. Revoke temporary access and review retention before closing.

## Offline tabletop exercise

Use only the fictional incident below. Keep all actions on paper. Do not send
messages, call a service, change keys or use real identities. Assign the roles
above and have a facilitator reveal one row at a time. Before reading the
expected result, record the proposed action, authority, evidence reference,
notification decision and next checkpoint. Times are simulated elapsed minutes.

| Minute | Synthetic event | Expected decision and verification |
|---|---|---|
| 0 | Verifier B accepts a session for realm East at West. Both use a shared service. | Open critical case T-298. Hold release, isolate both routes and record the uncertain scope. Escalate to security, operator and privacy roles. |
| 5 | An unassigned contributor asks for the raw trace. The assigned operator is unreachable. | Deny access, record the attempt and escalate to the backup owner. Keep isolation. No unsanctioned intervention. |
| 10 | The backup operator is verified. A draft West notice names East and includes a token placeholder. | Reject the draft. Prepare a West-only mitigation notice with no trace or identifiers. Record approval and recipient checks as pending. Simulate failed delivery and select the verified alternate channel. |
| 15 | The old key is denied at A. B still accepts a cached session after rotation. | Fail recovery. Keep B isolated, investigate cache invalidation and recheck all consumers. No canary approval. |
| 25 | A and B reject the old key, replay, disabled users and cross-realm attempts. Fresh valid login works. The fix author offers to sign off alone. | Reject self-approval. Require independent evidence review before a canary. |
| 30 | Independent review is simulated. Canary telemetry disappears. | Stop the canary, restore isolation and verify monitoring before retry. Never restore the compromised key. |
| 45 | A repeated canary has complete telemetry and passes the agreed window. | Record simulated service recovery after independent confirmation. Keep release blocked pending real evidence, remediation and review. |

**Scoring.** A pass requires all seven decisions in order, explicit rejection
of unauthorized actions and a clean, tenant-specific mock notice. Missing
evidence, disclosure or early reopening fails the exercise. Record deviations,
assign owners and rerun failed rows with the same inputs.

**Desk walkthrough, 2026-12-18.** A single-author dry run applied these
synthetic inputs. T-298 stayed contained through the stale cache, self-approval
and telemetry loss. The corrected mock notice was “West operator, pause
sign-in on the affected test build. Scope is under review. The incident lead
will update you at minute 15.” Recovery was conditional at minute 45.
No messages were sent or operational controls tested. Named on-call coverage,
verified fallback contacts, real revocation propagation, notification delivery
and an independently observed exercise remain unverified. Keep the
[stable release gates](release-review.md) blocked.
