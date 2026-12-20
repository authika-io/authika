# Realm password selection (#78)

The domain check applies to enrollment, self-service changes, recovery, and
administrator resets. It has no flow-specific exemptions. It applies when
selecting a new password. Applying a new minimum at sign-in could lock out
existing accounts.

## Rules under review

- Require 15 to 256 Unicode scalar values by default. A realm may raise the
  minimum up to 256. The upper bound limits screening work. Reject oversized
  input without truncation. Preserve whitespace and count Unicode scalars
  rather than UTF-8 bytes.
- The server may supply an equal or stricter minimum for a verified client.
  Reject weaker and out-of-range values even when the candidate would pass.
  The credential belongs to the realm across all clients.
- Check every eligible candidate against a trusted local blocklist. Reject
  blocked values and fail closed during screening outages. Never send the
  password to an external service or log it. The screening callback must
  neither retain nor disclose the borrowed input.

## Integration requirements

Authorize the actor, operation, and target account first. Resolve the active
realm and published settings from trusted storage. An absent client minimum
means inheritance only after a successful lookup. Reject unknown clients,
missing policy, stale settings, and lookup failures. Never take policy,
realm state, or screening results from a request.

Construct `PasswordPolicy::new` with the policy owner's UUID and minimum.
Call `check_change` with the target account's realm UUID, its current state,
the resolved override, candidate and local screening function. A successful
check only permits the next validation step. Apply history and approved
hashing rules to the same input. Recheck account eligibility and policy
version atomically at commit and restart validation after concurrent changes.
Expose generic failures to callers.

## Verification and limits

Run `cargo test --locked -p iam-core password_policy::tests`. Synthetic tests
cover length boundaries, cross-realm and disabled realms, competing client
minima, screening failures and redacted errors.

Runtime credential writers, authorization, a
reviewed Unicode normalization strategy, a maintained blocklist and secure
storage are pending. Require human security review and integration tests
covering every writer and concurrent policy changes before runtime use.

## Shared credential across clients (#117)

Resolve every client applicable to the account in a single trusted snapshot,
including clients with explicit inheritance. Call `for_account` on the realm
policy, then call `check_change` on the result with no further override.
Apply this same rule during recovery and administration. The initiating
client cannot select a weaker floor. A successful empty lookup inherits
the realm minimum. An unavailable lookup, foreign realm, duplicate client
or invalid minimum blocks the change.

Persist one realm credential with the validated policy revision. A newly
assigned stricter client must require a verified change before granting
access if compliance is unknown. Never infer password length from a hash.
Recheck assignments and revisions before commit. No client-specific
password copies or candidate length metadata are needed. This model relies
on the caller to provide the complete assignment set and enforce revisions.
Run the password policy tests above for ordering, concurrency and failures.

## History on replacement and recovery (#79)

Use the same account history for authorized changes, resets and recovery.
The proposed bound is one current credential and one to twelve prior entries.
Load the complete ordered window from trusted storage. Never substitute a
shorter window after a lookup failure. References are opaque UUIDs, never
passwords or hashes. Keep them out of responses, telemetry and diagnostics.

After authorization and policy checks, stage the exact candidate privately.
For each reference the trusted verifier must validate ownership of both
handles and compare the candidate using the stored credential's approved
verification algorithm. Comparing hashes or UUIDs alone cannot detect
reuse. A match or unavailable verifier rejects the entire transition.
Discard rejected candidates. On success atomically commit the same staged
credential, window and revision. Recheck authorization and account state
at commit. Reload and revalidate on a revision conflict.

Run `cargo test --locked -p iam-core password_policy::history` for synthetic
comparisons, unavailable verification, scope denial and competing updates.

## In-memory password verification (#77)

The optional Credential adapter uses RustCrypto Argon2id v19. Each new
verifier uses a fresh 16-byte OS salt, a 32-byte digest, one lane, 32 MiB
and three passes. The only other accepted profile uses 19 MiB and two
passes. A successful match upgrades that profile without advancing the
password history. These costs are proposed for review and benchmarking.

Only an authorized caller may supply account identity, active realm state,
screening results and recovery approval. Changes check the current and
retained verifiers. Budget for one new hash plus a verification per entry
on a bounded blocking worker with rate limiting. Keep passwords and PHC
strings out of logs, errors and telemetry.

Run `cargo test --locked -p iam-core password_policy::credential` for
synthetic verification, salt uniqueness, upgrade, redaction, scope and
history checks. No login handler or durable store uses this adapter.
Human security review of costs, persistence, authorization and concurrent
writers is required before runtime use.
