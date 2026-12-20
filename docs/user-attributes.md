# User attributes and metadata (#73)

The in-memory `attributes::Profile` belongs to one realm and user UUID pair.
A distinct manager in the same realm can read, replace and delete each field.
The subject has only the permissions below. Deletion requires write access.

| Key | UTF-8 byte limit | Subject access | Content |
| --- | ---: | --- | --- |
| `display_label` | 128 | Read and write | Plain text |
| `department` | 64 | Read | Plain text |
| `support_reference` | 32 | None | ASCII letters, digits and hyphens |

All other keys are reserved, including protocol claims and credentials. Use
exact spelling. Each field holds at most one string, for a combined maximum
of 224 bytes. Empty strings, surrounding whitespace and control characters
fail validation. A failed replacement leaves the old value intact. Pass
`None` to remove a value. Even an absent support reference yields `Denied`
for the subject.

Only trusted application code may provision a profile. Resolve actor, target
and manager from verified active identities. Recheck current realm status and
management authority for every operation. Deny when unavailable. Never accept
caller-selected permissions or use profile text to grant access. Keep secrets
out of these fields. Errors carry no input. Explicit reads return sensitive
text that consumers must escape for their output context and exclude from
logs, public responses, tokens and UserInfo.

Run `cargo test --locked -p iam-core --lib attributes::tests` for synthetic
cross-realm and wrong-target denials, field visibility, deletion, reserved
names, byte boundaries, error redaction and preservation after failure.

Restart discards all fields. No database or HTTP integration is enabled.
Before runtime use, require human authorization and privacy review, approved
[tenant storage](adr/0002-tenancy-storage.md), transactional lifecycle and
permission checks, deletion and retention rules, and redacted audit evidence.
