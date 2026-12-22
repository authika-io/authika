# Keycloak realm allocation (#183)

Run `python3 -B tests/migration_realms.py` from the repository root.
The synthetic SOURCE and TARGET fixtures show the two version 1 objects
for `python3 -B -m tools.migration.realms east source.json target.json`.

A trusted operator supplies the authorized slug, matching snapshot,
source reference, preallocated nonzero UUID and complete target inventory.
The command checks consistency only. A matching name never authorizes
overwriting an existing realm. Duplicate names and UUIDs block the plan.

The planner preserves disabled state, checks the idle and absolute session
lifetimes in seconds, and takes the password minimum from the target.
It accepts only the projected fields in the fixture. Unsupported policies
must be reviewed separately. The CLI outputs a count and review status.
Keep the in-memory allocation private. No tenant is created or activated.
Before apply, authenticate the operator, recheck the inventory and obtain
migration and policy approval.
