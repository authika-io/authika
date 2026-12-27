# Multi-region review (#251)

Recommendation: give every realm one home region. Its PostgreSQL primary, a
synchronous standby in another zone, and all replicas that serve it live
there. Other regions hold at most an asynchronous copy for disaster recovery.
Do not run one realm active in two regions.

## Options compared

| Option | Residency | Latency | Consistency | When a region fails |
|---|---|---|---|---|
| Home region per realm | Data stays in one region | Distant users wait one round trip per request | Same as one region | Its realms stop until the region returns or a copy is promoted |
| One primary, replicas in every region | All data leaves its region | Each database round trip crosses regions | Correct, but slow | All realms depend on one region |
| Local reads from standbys | Copies in every region | Fast | A revoked session can stay usable during lag, so rejected | Same as above |
| Several writable primaries | Copies in every region | Fast | Conflicting revocations need resolution, so rejected | Best, if conflicts were safe |

## Residency

Users, sessions and audit records belong to one realm, so placing the realm
places its data. Backups, disaster recovery copies, logs and traces must follow
the same rule. Logs and traces carry no user data, but they still show activity. A copy in another region needs the realm owner's agreement. Moving a
realm is an export and import with a planned stop. No tool for it exists yet.

## Latency

With a synthetic round trip of 40 ms between replica and database, a session
check had a median of 83 ms. It takes two round trips. The replica therefore
has to be near its primary. Users far away pay one round trip to the home
region instead, plus connection setup at the edge.

A standby in another region can confirm commits synchronously. That removes
data loss but adds the round trip to each refresh and revocation, and a cut
link then stops writes. Keep the synchronous standby in the same region.

## Regional failure

The asynchronous copy can miss the last changes. After promotion, recent
revocations may be gone and revoked sessions may work again. Before serving
traffic from a promoted copy, revoke all sessions of its realms, so users sign
in again. Fence the old region first, because two primaries for a realm break
isolation from stale state.

Expect a person to make this decision. Agree on an acceptable loss with realm
owners. The [failover rehearsal](high-availability.md) shows zero loss only
for the synchronous standby.

## Verification

`python3 -B tests/rehearsal.py Regions` runs a delayed database link and a
stale standby. It checks that a replica pointed at the standby refuses a
session that the primary has revoked, although the standby still lists it.

## Release blockers

- There is no router from realm to home region, no residency setting and no
  tool to move a realm.
- Nothing revokes all sessions of a promoted region in one step. Use
  `revoke_user` per user, or revoke with reviewed SQL before opening traffic.
- No rehearsal used real regions, providers or links.
- Residency obligations need legal review for each deployment.
