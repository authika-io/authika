# Policy, delegation, privileged access and impersonation

These process-local models cover #210, #211, #214, #215, #216 and #240. The
calling service authenticates people, resolves current roles and account
status, and owns the clock. Restart discards all state. No endpoint uses them.

## Resource policy

`authorization::Policy` holds the rules of one realm. A rule allows or denies
one action on one kind of resource for a user or a role. It can name a single
resource or cover all resources of that kind in its boundary. The boundary is
the realm itself, one organization or one client.

| Situation | Result |
| --- | --- |
| No matching rule | Denied |
| An allowance and a denial both match | Denied, regardless of order or specificity |
| Realm allowance, organization or client resource | Denied. Allowances apply to their exact boundary |
| Realm denial, organization or client resource | Denied. Realm denials cover every boundary |
| Organization role in a rule for another boundary | The publication is rejected |
| Resource or person from another realm | Denied |

`publish` replaces all rules or none and requires the current revision. Rule
IDs in a `Decision` help administrators explain a result. Return only a plain
denial to the caller.

## Delegated administration

A person can delegate one action on one named resource for up to 30 days, and
only if the policy allows them that action. Permission management and
impersonation cannot be delegated, and a delegate cannot pass authority on.
Every use evaluates the delegator again. Losing a role, a rule or an active
account ends the delegation. An explicit denial of the delegate also wins.
The delegator or the realm manager can revoke it.

## Privileged and temporary access

Privileged access has two steps. An approver grants one action on one resource
for a window of up to eight hours. The grant conveys nothing by itself. Inside
the window, the subject completes a fresh multi-factor [step-up](mfa-recovery.md)
that is bound to this grant, client and session. That elevates only this
session, for at most 15 minutes and never beyond the window.

The start of a window is inclusive and the end is exclusive. An earlier clock
sample is refused, so an expired window cannot reopen. A changed session
revision ends the elevation. Check the policy for an explicit denial as well,
because a privileged grant does not consult it.

## Impersonation

Impersonation requires an allowance for the dedicated `Impersonate` action on
the target, multi-factor evidence less than five minutes old, a fixed reason
and a case ID. It lasts up to 15 minutes and is tied to the actor's session.
The result is a correlation ID and never a credential.

The target must be an active, unprivileged account in the same realm. The
service must resolve `Target::privileged` from all direct and inherited
rights. Each use checks the actor's permission and the target's status again.
The actor can only read, create or update what the subject could. Credentials,
sessions, roles, permission grants and deletion stay out of reach. One session
can hold one impersonation, and it cannot be nested.

## Audit behavior

Grants, activations, impersonations and each use are refused when the audit
sink does not accept the event. Revoking a grant and ending an impersonation
always take effect. A `Denied` result can then mean that the event is missing,
so alert on it. Delegation returns an `Attribution` with both people. Record
it with the operation. Events contain identifiers and fixed values only, with
no session ID, challenge, factor or free text.

## Verification

```sh
cargo test --locked -p iam-core --lib -- authorization:: delegation:: privileged:: impersonation::
cargo test --locked -p iam-core --test enterprise_security
```

The second command is the acceptance suite for #240. It combines approval,
organization membership, delegation, elevation and impersonation across two
realms with identical IDs, and checks events for session material. Durable
storage, consistent snapshots across replicas and human authorization review
are required before runtime use.
