# Two-person role changes (#212 and #213)

A ControlledRole owns one empty role in one realm and optional client scope.
Provision it only after checking role ownership and the manager's authority.
Keep exactly one instance per protected role. Disable alternate direct,
group-based and inherited paths to the same privilege before adoption.

The manager can assign up to 256 people to propose or review changes.
A person cannot hold both duties on this role. Changing duties requires
explicit removal and a fresh assignment. The manager cannot grant either
duty to themselves. Duty changes use an expected revision and invalidate
outstanding reviews. Scope IDs and actor IDs must come from trusted services.

One pending proposal binds requester, realm, client scope, role, target,
grant or removal, and the current policy revision. A replacement gets a new
ID. Neither actor may act on themselves. The manager cannot be the target.
Display the exact change to a separately authenticated reviewer. The final
callback must check active realm, client, accounts, both actors' authority,
target eligibility and a never-reused policy revision in one consistent
snapshot. Return Denied on outage or uncertainty. Failed checks leave
membership unchanged. Success changes membership and consumes the proposal
under the same exclusive borrow. No reusable authorization is returned.

Run `cargo test --locked -p iam-core --lib approvals::` for synthetic
substitution, self-approval, policy drift, outage, replay, duty removal,
cross-realm denial and competing writes. Keep proposals out of logs.
The model is process-local and has no administration endpoint. Require
human security review, transactional storage, independent authentication,
effective entitlement checks and protected audit records before runtime use.
