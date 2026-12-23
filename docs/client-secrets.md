# Confidential client credential rotation (#83)

This isolated model accepts only a trusted confidential registration. The
existing public client table and HTTP service cannot issue secrets. Before each
operation the caller must authorize the actor, confirm client and realm state,
and supply the exact realm and client UUIDs. Never accept these assertions from
a request. Never recreate the record on a storage failure.

Issue with zero overlap at revision zero. Deliver the 32 random bytes once via
a protected channel. The record retains SHA-256 digests of OS-generated
256-bit secrets only. Use Argon2id for human passwords. Verification uses
constant-time equality for equal-length digests. Never log the issued bytes,
verifiers, or audit identifiers. The model does not guarantee memory erasure.

Each authorized change compares the expected revision and submits a scoped
audit event before publication. Audit refusal leaves the active credential
unchanged. Rotation permits at most one predecessor and at most five minutes
of overlap on a monotonic clock. The deadline is exclusive. A new rotation
drops any older predecessor immediately. RevokeAll clears both slots. Treat
failed revocation as an incident and disable the client through trusted
controls until revocation succeeds.

Run `cargo test --locked -p iam-core --lib client_secrets::` with synthetic
inputs. The single-writer model requires review of overlap policy, secure
delivery, actor authorization and transactional storage of revision, digest
and audit event before activation. In-process audit acceptance cannot guarantee
crash-safe persistence. No externally issued tokens are invalidated here.
