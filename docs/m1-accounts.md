# Account changes in the synthetic directory

Use this alongside [registration and reset](accounts.md) and the
[password rules](password-policy.md). The single-writer directory
serves one realm. Its session references are internal. The caller must
verify the session, its lifetime and its intended use before passing
the reference to the directory. All self-service mutations check
admission, account binding, session revision and current password.

## Changes and recovery

Resolve the effective password policy across all assigned clients in
trusted code before enrollment, change or recovery. A credential remembers
the highest minimum under which a password was successfully written.
The demo rejects a lower minimum even if the candidate is long enough.
A deliberate downward policy migration needs a separate reviewed path.

Password changes and recovery both compare the proposed value with the
current password and up to three prior values. A successful write replaces
the revision and cancels outstanding reset proofs. A valid reset proof
is single-use even if the replacement fails screening or history checks.
Check every session revision on every use.

A delivery address change advances its revision, invalidates the old
session and pending recovery proof, and requires a new activation.
Committing the trusted address, updated binding and private delivery
work together remains the responsibility of a future storage adapter.
Failure to deliver the challenge can strand a pending account.

## Retention and access

Both disablement and deletion requests end all access in this directory.
They drop the credential, activation and recovery state. They reserve the
login and scoped account ID, record the reason, and count toward capacity.
Replays fail without changing the reservation. There is no physical
purge or reactivation in this example. See the [database retention
hold](user-search.md) for the corresponding persistence constraints.

Run `cargo test --locked -p iam-core --lib accounts::` and
`cargo test --locked -p iam-core --lib password_policy::`. These tests use
synthetic inputs. They cover foreign realms, retries, stale sessions,
address replacement, policy downgrade, password reuse across flows,
pending resets and held logins. Review authentication, retention and
audit with maintainers before runtime integration. The in-memory directory
does not revoke tokens issued by a different store.
