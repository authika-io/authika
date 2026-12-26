use super::{
    activity::{self, Phase},
    authorization::{Action, Grant, Permission, Request, Scope, MAX_GRANT},
    credentials::{self, Credentials, Rotation},
    delegation::{Desk, Operation, Snapshot, MAX_PROPOSAL},
    identity::{Agent, Claim, Enrollment, Purpose, Registry},
    machine::{Administration, Change, Directory, Machine, Update, MAX_LIFETIME},
    mcp::{Call, Refusal, Server, Tool, VerifiedToken},
    Denied,
};
use crate::{
    audit_events::{Class, Delivery, Details, EventV1, Filter, Journal, Outcome},
    organization::RealmUser,
};
use std::{sync::Mutex, thread};
use uuid::Uuid;

const NOW: u64 = 1_000_000;
const EAST: Uuid = Uuid::from_u128(1);
const WEST: Uuid = Uuid::from_u128(2);
const AUDIENCE: Uuid = Uuid::from_u128(20);
const fn person(id: u128) -> RealmUser {
    RealmUser {
        realm: EAST,
        user: Uuid::from_u128(id),
    }
}
const MANAGER: RealmUser = person(3);
const OWNER: RealmUser = person(4);
const DELEGATOR: RealmUser = person(5);
const REVIEWER: RealmUser = person(6);
const AGENT: Uuid = Uuid::from_u128(10);
const READ: Permission = Permission {
    audience: AUDIENCE,
    action: Action::Read,
    resource: Uuid::from_u128(30),
};
const WRITE: Permission = Permission {
    action: Action::Write,
    ..READ
};

fn scope(permissions: &[Permission]) -> Scope {
    Scope::new(EAST, permissions).unwrap()
}
fn admin(expected_revision: u64) -> Administration {
    Administration {
        actor: MANAGER,
        expected_revision,
    }
}
fn claim(id: Uuid, purpose: &str) -> Claim {
    Claim {
        agent: Machine { realm: EAST, id },
        owner: OWNER,
        purpose: Purpose::parse(purpose).unwrap(),
    }
}
fn enrollment(id: Uuid, purpose: &str) -> Enrollment {
    Enrollment {
        id,
        owner: OWNER,
        purpose: Purpose::parse(purpose).unwrap(),
        scope: scope(&[READ, WRITE]),
        expires: NOW + 10_000,
    }
}
fn registry() -> Registry {
    let mut r = Registry::new(MANAGER, NOW).unwrap();
    r.enroll(admin(0), NOW, enrollment(AGENT, "triage"), |_| Ok(()))
        .unwrap();
    r
}
fn resolve(r: &mut Registry, now: u64) -> Result<Agent, Denied> {
    r.resolve(&claim(AGENT, "triage"), now, |_| Ok(()))
}
fn request(permission: Permission) -> Request {
    Request {
        realm: EAST,
        permission,
    }
}

// #270 machine identities

#[test]
fn machine_lifecycle_expiry_and_revocation() {
    let mut d = Directory::new(MANAGER, NOW).unwrap();
    let mut events = Vec::new();
    let mut audit = |e| {
        events.push(e);
        Ok(())
    };
    let m = d
        .register(admin(0), NOW, AGENT, scope(&[READ]), NOW + 10, &mut audit)
        .unwrap();
    let first = d.resolve(m, NOW).unwrap();
    assert!(first.scope().includes(READ) && !first.scope().includes(WRITE));
    d.change(admin(1), NOW, AGENT, Update::Suspend, &mut audit)
        .unwrap();
    assert!(d.resolve(m, NOW).is_err());
    d.change(admin(2), NOW, AGENT, Update::Resume, &mut audit)
        .unwrap();
    assert!(d.resolve(m, NOW).unwrap().generation() > first.generation());
    d.change(
        admin(3),
        NOW,
        AGENT,
        Update::Renew { expires: NOW + 20 },
        &mut audit,
    )
    .unwrap();
    d.resolve(m, NOW + 19).unwrap();
    // The deadline is exclusive and an expired principal can never return.
    assert!(d.resolve(m, NOW + 20).is_err());
    assert!(d
        .change(
            admin(4),
            NOW + 20,
            AGENT,
            Update::Renew { expires: NOW + 99 },
            |_| unreachable!()
        )
        .is_err());
    // Clock regression cannot revive it.
    assert!(d.resolve(m, NOW).is_err());
    d.change(admin(4), NOW + 20, AGENT, Update::Revoke, &mut audit)
        .unwrap();
    for update in [
        Update::Resume,
        Update::Suspend,
        Update::Revoke,
        Update::Restrict(scope(&[READ])),
    ] {
        assert!(d
            .change(admin(5), NOW + 20, AGENT, update, |_| unreachable!())
            .is_err());
    }
    // Tombstones prevent identifier reuse.
    assert!(d
        .register(
            admin(5),
            NOW + 20,
            AGENT,
            scope(&[READ]),
            NOW + 30,
            |_| unreachable!()
        )
        .is_err());
    assert!(
        events.iter().map(|e| e.change).collect::<Vec<_>>()
            == [
                Change::Register,
                Change::Suspend,
                Change::Resume,
                Change::Renew,
                Change::Revoke
            ]
    );
    assert!(events
        .iter()
        .enumerate()
        .all(|(i, e)| e.revision == i as u64 + 1
            && e.actor == MANAGER
            && e.machine
                == Machine {
                    realm: EAST,
                    id: AGENT
                }));
}

#[test]
fn machine_registration_rejects_foreign_invalid_and_stale_input() {
    let mut d = Directory::new(MANAGER, NOW).unwrap();
    let foreign = Scope::new(WEST, &[READ]).unwrap();
    let ok = scope(&[READ]);
    for (a, id, s, expires) in [
        (
            Administration {
                actor: OWNER,
                ..admin(0)
            },
            AGENT,
            &ok,
            NOW + 1,
        ),
        (
            Administration {
                actor: RealmUser {
                    realm: WEST,
                    ..MANAGER
                },
                ..admin(0)
            },
            AGENT,
            &ok,
            NOW + 1,
        ),
        (admin(1), AGENT, &ok, NOW + 1),
        (admin(0), Uuid::nil(), &ok, NOW + 1),
        (admin(0), MANAGER.user, &ok, NOW + 1),
        (admin(0), AGENT, &foreign, NOW + 1),
        (admin(0), AGENT, &ok, NOW),
        (admin(0), AGENT, &ok, NOW + MAX_LIFETIME + 1),
        (admin(0), AGENT, &ok, u64::MAX),
    ] {
        assert!(d
            .register(a, NOW, id, s.clone(), expires, |_| unreachable!())
            .is_err());
    }
    assert_eq!(d.revision(), 0);
    let m = d
        .register(admin(0), NOW, AGENT, ok.clone(), NOW + 9, |_| Ok(()))
        .unwrap();
    assert!(d.resolve(Machine { realm: WEST, ..m }, NOW).is_err());
    // Restriction may only narrow.
    assert!(d
        .change(
            admin(1),
            NOW,
            AGENT,
            Update::Restrict(scope(&[READ, WRITE])),
            |_| unreachable!()
        )
        .is_err());
    for bad in [
        vec![],
        vec![READ, READ],
        vec![Permission {
            audience: Uuid::nil(),
            ..READ
        }],
        vec![Permission {
            resource: Uuid::nil(),
            ..READ
        }],
        (1..=65)
            .map(|n| Permission {
                resource: Uuid::from_u128(n),
                ..READ
            })
            .collect(),
    ] {
        assert!(Scope::new(EAST, &bad).is_err());
    }
}

#[test]
fn audit_outage_blocks_grants_but_never_revocation() {
    let mut d = Directory::new(MANAGER, NOW).unwrap();
    let ok = scope(&[READ]);
    assert!(d
        .register(admin(0), NOW, AGENT, ok.clone(), NOW + 9, |_| Err(Denied))
        .is_err());
    assert_eq!(d.revision(), 0);
    let m = d
        .register(admin(0), NOW, AGENT, ok, NOW + 9, |_| Ok(()))
        .unwrap();
    // The caller still sees an error and must raise an alert.
    assert!(d
        .change(admin(1), NOW, AGENT, Update::Revoke, |_| Err(Denied))
        .is_err());
    assert!(d.resolve(m, NOW).is_err());
    assert_eq!(d.revision(), 2);
}

#[test]
fn competing_registrations_publish_once() {
    let d = Mutex::new(Directory::new(MANAGER, NOW).unwrap());
    let register = |id| {
        d.lock()
            .unwrap()
            .register(admin(0), NOW, id, scope(&[READ]), NOW + 9, |_| Ok(()))
            .is_ok()
    };
    thread::scope(|s| {
        let a = s.spawn(|| register(AGENT));
        let b = s.spawn(|| register(Uuid::from_u128(11)));
        assert_ne!(a.join().unwrap(), b.join().unwrap());
    });
}

// #271 agent identities

#[test]
fn agents_bind_owner_purpose_and_realm() {
    let mut r = registry();
    let other = Uuid::from_u128(11);
    r.enroll(admin(1), NOW, enrollment(other, "summaries"), |_| Ok(()))
        .unwrap();
    let agent = resolve(&mut r, NOW).unwrap();
    assert!(agent.owner() == OWNER && agent.purpose().as_str() == "triage");
    let good = claim(AGENT, "triage");
    for bad in [
        claim(AGENT, "summaries"),
        claim(other, "triage"),
        Claim {
            owner: DELEGATOR,
            ..good.clone()
        },
        Claim {
            owner: RealmUser {
                realm: WEST,
                ..OWNER
            },
            ..good.clone()
        },
        Claim {
            agent: Machine {
                realm: WEST,
                id: AGENT,
            },
            ..good.clone()
        },
    ] {
        assert!(r.resolve(&bad, NOW, |_| Ok(())).is_err());
    }
    // A disabled owner, or an unavailable directory, disables the agent.
    assert!(r.resolve(&good, NOW, |_| Err(Denied)).is_err());
    r.resolve(&good, NOW, |owner| {
        (owner == OWNER).then_some(()).ok_or(Denied)
    })
    .unwrap();
    for purpose in ["", "Triage", "a b", "<script>"] {
        assert!(Purpose::parse(purpose).is_err());
    }
    for bad in [
        Enrollment {
            owner: RealmUser {
                realm: WEST,
                ..OWNER
            },
            ..enrollment(Uuid::from_u128(12), "x")
        },
        enrollment(OWNER.user, "x"),
        enrollment(AGENT, "x"),
    ] {
        assert!(r.enroll(admin(2), NOW, bad, |_| unreachable!()).is_err());
    }
}

#[test]
fn owner_can_disable_only_their_agent() {
    let mut r = registry();
    let other = Uuid::from_u128(11);
    r.enroll(admin(1), NOW, enrollment(other, "summaries"), |_| Ok(()))
        .unwrap();
    for actor in [
        DELEGATOR,
        RealmUser {
            realm: WEST,
            ..OWNER
        },
    ] {
        assert!(r.disable(actor, AGENT, |_| unreachable!()).is_err());
    }
    r.disable(OWNER, AGENT, |e| {
        assert!(e.actor == OWNER && e.change == Change::Revoke);
        Ok(())
    })
    .unwrap();
    assert!(resolve(&mut r, NOW).is_err());
    r.resolve(&claim(other, "summaries"), NOW, |_| Ok(()))
        .unwrap();
}

// #272 scoped authorization

#[test]
fn grants_enforce_audience_action_resource_and_expiry() {
    let mut r = registry();
    let agent = resolve(&mut r, NOW).unwrap();
    let grant = Grant::issue(&agent, scope(&[READ]), NOW, 60).unwrap();
    assert_eq!(grant.authorize(Some(&agent), NOW, request(READ)), Ok(()));
    let foreign = Uuid::from_u128(99);
    for bad in [
        request(WRITE),
        request(Permission {
            audience: foreign,
            ..READ
        }),
        request(Permission {
            resource: foreign,
            ..READ
        }),
        request(Permission {
            action: Action::Delete,
            ..READ
        }),
        Request {
            realm: WEST,
            ..request(READ)
        },
    ] {
        assert_eq!(grant.authorize(Some(&agent), NOW, bad), Err(Denied));
    }
    assert_eq!(grant.authorize(None, NOW, request(READ)), Err(Denied));
    // A snapshot resolved earlier is stale, even inside the grant window.
    assert_eq!(
        grant.authorize(Some(&agent), NOW + 1, request(READ)),
        Err(Denied)
    );
    let later = resolve(&mut r, NOW + 59).unwrap();
    assert_eq!(
        grant.authorize(Some(&later), NOW + 59, request(READ)),
        Ok(())
    );
    let end = resolve(&mut r, NOW + 60).unwrap();
    assert_eq!(
        grant.authorize(Some(&end), NOW + 60, request(READ)),
        Err(Denied)
    );
}

#[test]
fn grants_reject_escalation_and_other_agents() {
    let mut r = registry();
    let other = Uuid::from_u128(11);
    r.enroll(
        admin(1),
        NOW,
        Enrollment {
            scope: scope(&[READ]),
            ..enrollment(other, "summaries")
        },
        |_| Ok(()),
    )
    .unwrap();
    let agent = resolve(&mut r, NOW).unwrap();
    let limited = r
        .resolve(&claim(other, "summaries"), NOW, |_| Ok(()))
        .unwrap();
    assert!(Grant::issue(&limited, scope(&[READ, WRITE]), NOW, 60).is_err());
    assert!(Grant::issue(&limited, Scope::new(WEST, &[READ]).unwrap(), NOW, 60).is_err());
    for lifetime in [0, MAX_GRANT + 1, u64::MAX] {
        assert!(Grant::issue(&agent, scope(&[READ]), NOW, lifetime).is_err());
    }
    assert!(Grant::issue(&agent, scope(&[READ]), NOW + 1, 60).is_err());
    let grant = Grant::issue(&agent, scope(&[READ, WRITE]), NOW, 60).unwrap();
    assert_eq!(
        grant.authorize(Some(&limited), NOW, request(READ)),
        Err(Denied)
    );
    let narrow = grant.narrow(scope(&[READ])).unwrap();
    assert_eq!(
        narrow.authorize(Some(&agent), NOW, request(WRITE)),
        Err(Denied)
    );
    assert!(narrow.narrow(scope(&[READ, WRITE])).is_err());
    // Restricting the agent ends grants minted under the wider scope.
    r.change(
        admin(2),
        NOW,
        AGENT,
        Update::Restrict(scope(&[READ])),
        |_| Ok(()),
    )
    .unwrap();
    let restricted = resolve(&mut r, NOW).unwrap();
    for permission in [READ, WRITE] {
        assert_eq!(
            grant.authorize(Some(&restricted), NOW, request(permission)),
            Err(Denied)
        );
    }
}

#[test]
fn no_authorization_after_concurrent_disable() {
    let r = Mutex::new(registry());
    let agent = resolve(&mut r.lock().unwrap(), NOW).unwrap();
    let grant = Grant::issue(&agent, scope(&[READ]), NOW, 60).unwrap();
    thread::scope(|s| {
        let disable = s.spawn(|| r.lock().unwrap().disable(OWNER, AGENT, |_| Ok(())));
        for _ in 0..4 {
            s.spawn(|| {
                let mut r = r.lock().unwrap();
                let current = resolve(&mut r, NOW).ok();
                assert_eq!(
                    grant
                        .authorize(current.as_ref(), NOW, request(READ))
                        .is_ok(),
                    current.is_some()
                );
            });
        }
        disable.join().unwrap().unwrap();
    });
    let current = resolve(&mut r.lock().unwrap(), NOW).ok();
    assert!(current.is_none());
    assert_eq!(
        grant.authorize(current.as_ref(), NOW, request(READ)),
        Err(Denied)
    );
}

// #273 credential rotation

fn rotation(expected_revision: u64, overlap: u64) -> Rotation {
    Rotation {
        actor: MANAGER,
        expected_revision,
        lifetime: 600,
        overlap,
    }
}

#[test]
fn credential_overlap_expiry_and_recovery() {
    let mut r = registry();
    let agent = resolve(&mut r, NOW).unwrap();
    let mut c = Credentials::new(MANAGER, &agent, NOW).unwrap();
    let first = c
        .rotate(rotation(0, 0), Some(&agent), NOW, |_| Ok(()))
        .unwrap()
        .into_bytes();
    let next = c
        .rotate(rotation(1, 300), Some(&agent), NOW, |_| Ok(()))
        .unwrap()
        .into_bytes();
    let at = resolve(&mut r, NOW + 299).unwrap();
    for bytes in [&first, &next] {
        c.verify(Some(&at), NOW + 299, bytes).unwrap();
    }
    let at = resolve(&mut r, NOW + 300).unwrap();
    assert_eq!(c.verify(Some(&at), NOW + 300, &first), Err(Denied));
    c.verify(Some(&at), NOW + 300, &next).unwrap();
    // Overlap never extends a predecessor beyond its own expiry.
    let at = resolve(&mut r, NOW + 500).unwrap();
    let third = c
        .rotate(rotation(2, 300), Some(&at), NOW + 500, |_| Ok(()))
        .unwrap()
        .into_bytes();
    let at = resolve(&mut r, NOW + 600).unwrap();
    assert_eq!(c.verify(Some(&at), NOW + 600, &next), Err(Denied));
    c.verify(Some(&at), NOW + 600, &third).unwrap();
    // A directory outage denies and a later lookup recovers.
    assert_eq!(c.verify(None, NOW + 601, &third), Err(Denied));
    let at = resolve(&mut r, NOW + 601).unwrap();
    c.verify(Some(&at), NOW + 601, &third).unwrap();
    let at = resolve(&mut r, NOW + 1100).unwrap();
    assert_eq!(c.verify(Some(&at), NOW + 1100, &third), Err(Denied));
    c.rotate(rotation(3, 0), Some(&at), NOW + 1100, |_| Ok(()))
        .unwrap();
}

#[test]
fn compromise_revokes_every_slot_even_without_audit() {
    let mut r = registry();
    let agent = resolve(&mut r, NOW).unwrap();
    let mut c = Credentials::new(MANAGER, &agent, NOW).unwrap();
    let first = c
        .rotate(rotation(0, 0), Some(&agent), NOW, |_| Ok(()))
        .unwrap()
        .into_bytes();
    let next = c
        .rotate(rotation(1, 300), Some(&agent), NOW, |_| Ok(()))
        .unwrap()
        .into_bytes();
    for actor in [
        DELEGATOR,
        RealmUser {
            realm: WEST,
            ..OWNER
        },
    ] {
        assert!(c.revoke(actor, |_| unreachable!()).is_err());
    }
    c.verify(Some(&agent), NOW, &first).unwrap();
    assert_eq!(c.revoke(OWNER, |_| Err(Denied)), Err(Denied));
    for bytes in [&first, &next] {
        assert_eq!(c.verify(Some(&agent), NOW, bytes), Err(Denied));
    }
    // A rotation prepared before the incident is stale.
    assert!(c
        .rotate(rotation(2, 0), Some(&agent), NOW, |_| unreachable!())
        .is_err());
    let fresh = c
        .rotate(rotation(3, 0), Some(&agent), NOW, |e| {
            assert!(e.change == credentials::Change::Rotate && e.revision == 4);
            Ok(())
        })
        .unwrap()
        .into_bytes();
    c.verify(Some(&agent), NOW, &fresh).unwrap();
}

#[test]
fn credentials_reject_invalid_rotation_and_lifecycle_changes() {
    let mut r = registry();
    let agent = resolve(&mut r, NOW).unwrap();
    let mut c = Credentials::new(MANAGER, &agent, NOW).unwrap();
    let base = rotation(0, 0);
    for bad in [
        Rotation {
            actor: OWNER,
            ..base
        },
        Rotation {
            lifetime: 0,
            ..base
        },
        Rotation {
            lifetime: credentials::MAX_LIFETIME + 1,
            ..base
        },
        Rotation { overlap: 1, ..base },
        Rotation {
            overlap: credentials::MAX_OVERLAP + 1,
            ..base
        },
    ] {
        assert!(c
            .rotate(bad, Some(&agent), NOW, |_| unreachable!())
            .is_err());
    }
    assert!(c.rotate(base, None, NOW, |_| unreachable!()).is_err());
    assert!(c.rotate(base, Some(&agent), NOW, |_| Err(Denied)).is_err());
    let bytes = c
        .rotate(base, Some(&agent), NOW, |_| Ok(()))
        .unwrap()
        .into_bytes();
    for wrong in [b"private".as_slice(), &[0; 32]] {
        assert_eq!(
            format!("{:?}", c.verify(Some(&agent), NOW, wrong)),
            "Err(Denied)"
        );
    }
    // Suspending and resuming the agent does not revive old credentials.
    r.change(admin(1), NOW, AGENT, Update::Suspend, |_| Ok(()))
        .unwrap();
    r.change(admin(2), NOW, AGENT, Update::Resume, |_| Ok(()))
        .unwrap();
    let resumed = resolve(&mut r, NOW).unwrap();
    assert_eq!(c.verify(Some(&resumed), NOW, &bytes), Err(Denied));
    // A credential may not outlive its agent.
    let late = resolve(&mut r, NOW + 9_900).unwrap();
    assert!(c
        .rotate(rotation(1, 0), Some(&late), NOW + 9_900, |_| unreachable!())
        .is_err());
}

#[test]
fn competing_rotations_issue_once() {
    let mut r = registry();
    let agent = resolve(&mut r, NOW).unwrap();
    let c = Mutex::new(Credentials::new(MANAGER, &agent, NOW).unwrap());
    let rotate = || {
        c.lock()
            .unwrap()
            .rotate(rotation(0, 0), Some(&agent), NOW, |_| Ok(()))
            .is_ok()
    };
    thread::scope(|s| {
        let a = s.spawn(rotate);
        let b = s.spawn(rotate);
        assert_ne!(a.join().unwrap(), b.join().unwrap());
    });
}

// #274 delegation and approval

fn operation(agent: &Agent) -> Operation {
    Operation {
        agent: agent.machine(),
        delegator: DELEGATOR,
        permission: WRITE,
        parameters: Operation::digest(b"synthetic arguments"),
        policy_revision: 7,
    }
}
fn snapshot<'a>(agent: &'a Agent, authority: &'a Scope) -> Option<Snapshot<'a>> {
    Some(Snapshot {
        agent,
        delegator: DELEGATOR,
        authority,
        policy_revision: 7,
    })
}
fn desk(agent: &Agent, authority: &Scope) -> Desk {
    let mut desk = Desk::new(EAST, NOW).unwrap();
    desk.delegate(NOW, snapshot(agent, authority), scope(&[WRITE]), NOW + 500)
        .unwrap();
    desk
}

#[test]
fn approval_binds_one_exact_operation_once() {
    let mut r = registry();
    let agent = resolve(&mut r, NOW).unwrap();
    let authority = scope(&[READ, WRITE]);
    let current = || snapshot(&agent, &authority);
    let mut d = desk(&agent, &authority);
    let op = operation(&agent);
    let p = d.propose(NOW, current(), op, 60).unwrap();
    assert!(d.execute(NOW, current(), p).is_err());
    for reviewer in [
        DELEGATOR,
        OWNER,
        RealmUser {
            realm: WEST,
            ..REVIEWER
        },
        RealmUser {
            user: Uuid::nil(),
            ..REVIEWER
        },
        RealmUser {
            user: AGENT,
            ..REVIEWER
        },
    ] {
        assert!(d.approve(reviewer, NOW, p, |_, _| unreachable!()).is_err());
    }
    for changed in [
        Operation {
            parameters: Operation::digest(b"substituted"),
            ..op
        },
        Operation {
            permission: READ,
            ..op
        },
        Operation {
            policy_revision: 8,
            ..op
        },
    ] {
        let mut altered = p;
        altered.operation = changed;
        assert!(d
            .approve(REVIEWER, NOW, altered, |_, _| unreachable!())
            .is_err());
    }
    // Reviewer lookup outage or drift leaves the proposal unapproved.
    assert!(d.approve(REVIEWER, NOW, p, |_, _| Err(Denied)).is_err());
    assert!(d.approve(REVIEWER, NOW, p, |_, _| Ok(8)).is_err());
    d.approve(REVIEWER, NOW, p, |_, _| Ok(7)).unwrap();
    assert!(d.approve(REVIEWER, NOW, p, |_, _| unreachable!()).is_err());
    // An outage does not spend the approval.
    assert!(d.execute(NOW, None, p).is_err());
    let authorized = d.execute(NOW, current(), p).unwrap();
    assert!(authorized.operation() == op && authorized.reviewer() == REVIEWER);
    assert!(d.execute(NOW, current(), p).is_err());
}

#[test]
fn stale_or_withdrawn_delegation_denies_execution() {
    let mut r = registry();
    let agent = resolve(&mut r, NOW).unwrap();
    let authority = scope(&[READ, WRITE]);
    let approved = |d: &mut Desk| {
        let p = d
            .propose(NOW, snapshot(&agent, &authority), operation(&agent), 60)
            .unwrap();
        d.approve(REVIEWER, NOW, p, |_, _| Ok(7)).unwrap();
        p
    };
    // Expiry is exclusive.
    let mut d = desk(&agent, &authority);
    let p = approved(&mut d);
    let late = resolve(&mut r, NOW + 60).unwrap();
    assert!(d.execute(NOW + 60, snapshot(&late, &authority), p).is_err());
    // The delegator lost the authority they delegated.
    let mut d = desk(&agent, &authority);
    let p = approved(&mut d);
    let reduced = scope(&[READ]);
    assert!(d.execute(NOW, snapshot(&agent, &reduced), p).is_err());
    let drift = Snapshot {
        policy_revision: 8,
        ..snapshot(&agent, &authority).unwrap()
    };
    assert!(d.execute(NOW, Some(drift), p).is_err());
    d.withdraw(DELEGATOR, agent.machine()).unwrap();
    assert!(d.execute(NOW, snapshot(&agent, &authority), p).is_err());
    assert!(d.withdraw(DELEGATOR, agent.machine()).is_err());
    // Renewing a delegation cancels approvals given under the old one.
    let mut d = desk(&agent, &authority);
    let p = approved(&mut d);
    d.delegate(
        NOW,
        snapshot(&agent, &authority),
        scope(&[WRITE]),
        NOW + 500,
    )
    .unwrap();
    assert!(d.execute(NOW, snapshot(&agent, &authority), p).is_err());
    // Suspension bumps the generation, so resumption cannot revive it.
    let mut d = desk(&agent, &authority);
    let p = approved(&mut d);
    let mut resumed = registry();
    resumed
        .change(admin(1), NOW, AGENT, Update::Suspend, |_| Ok(()))
        .unwrap();
    resumed
        .change(admin(2), NOW, AGENT, Update::Resume, |_| Ok(()))
        .unwrap();
    let resumed = resolve(&mut resumed, NOW).unwrap();
    assert!(d.execute(NOW, snapshot(&resumed, &authority), p).is_err());
}

#[test]
fn delegation_cannot_exceed_either_party() {
    let mut r = registry();
    let agent = resolve(&mut r, NOW).unwrap();
    let mut d = Desk::new(EAST, NOW).unwrap();
    let narrow = scope(&[READ]);
    let wide = scope(&[
        READ,
        WRITE,
        Permission {
            action: Action::Delete,
            ..READ
        },
    ]);
    assert!(d
        .delegate(NOW, snapshot(&agent, &narrow), scope(&[WRITE]), NOW + 9)
        .is_err());
    assert!(d
        .delegate(NOW, snapshot(&agent, &wide), wide.clone(), NOW + 9)
        .is_err());
    assert!(d
        .delegate(NOW, snapshot(&agent, &wide), scope(&[WRITE]), NOW + 10_001)
        .is_err());
    assert!(d.delegate(NOW, None, scope(&[WRITE]), NOW + 9).is_err());
    let mut west = Desk::new(WEST, NOW).unwrap();
    assert!(west
        .delegate(NOW, snapshot(&agent, &wide), scope(&[WRITE]), NOW + 9)
        .is_err());
    d.delegate(NOW, snapshot(&agent, &wide), scope(&[WRITE]), NOW + 99)
        .unwrap();
    let op = operation(&agent);
    for bad in [
        Operation {
            permission: READ,
            ..op
        },
        Operation {
            delegator: OWNER,
            ..op
        },
        Operation {
            policy_revision: 6,
            ..op
        },
        Operation {
            agent: Machine {
                realm: EAST,
                id: Uuid::from_u128(11),
            },
            ..op
        },
    ] {
        assert!(d.propose(NOW, snapshot(&agent, &wide), bad, 60).is_err());
    }
    for lifetime in [0, 100, MAX_PROPOSAL + 1] {
        assert!(d
            .propose(NOW, snapshot(&agent, &wide), op, lifetime)
            .is_err());
    }
}

#[test]
fn concurrent_execution_has_one_winner() {
    let mut r = registry();
    let agent = resolve(&mut r, NOW).unwrap();
    let authority = scope(&[WRITE]);
    let mut d = desk(&agent, &authority);
    let p = d
        .propose(NOW, snapshot(&agent, &authority), operation(&agent), 60)
        .unwrap();
    d.approve(REVIEWER, NOW, p, |_, _| Ok(7)).unwrap();
    let d = Mutex::new(d);
    let execute = || {
        d.lock()
            .unwrap()
            .execute(NOW, snapshot(&agent, &authority), p)
            .is_ok()
    };
    thread::scope(|s| {
        let a = s.spawn(execute);
        let b = s.spawn(execute);
        assert_ne!(a.join().unwrap(), b.join().unwrap());
    });
}

// #275 activity auditing

const WRITER: RealmUser = person(40);
const READER: RealmUser = person(41);
fn journal() -> Journal {
    Journal::new(WRITER, READER, 30).unwrap()
}

#[test]
fn activity_attributes_agent_and_delegator_without_content() {
    let mut r = registry();
    let agent = resolve(&mut r, NOW).unwrap();
    let mut j = journal();
    let event = activity::event(
        NOW,
        &agent,
        DELEGATOR,
        WRITE,
        Phase::Executed,
        Outcome::Failure,
    )
    .unwrap();
    // Agent activity never feeds the anonymous analytics counters.
    assert!(event.projection().is_none());
    assert_eq!(
        j.record(Some(WRITER), NOW, event, |_| false),
        Err(crate::audit_events::Error::Unavailable)
    );
    assert_eq!(
        j.record(Some(WRITER), NOW, event, |_| true),
        Ok(Delivery::Recorded)
    );
    assert_eq!(
        j.record(Some(WRITER), NOW, event, |_| true),
        Ok(Delivery::Duplicate)
    );
    let mut find = |filter| {
        j.search(Some(READER), NOW, filter, 10, None)
            .unwrap()
            .events
            .len()
    };
    for actor in [AGENT, DELEGATOR.user] {
        assert_eq!(
            find(Filter {
                class: Some(Class::Agent),
                actor: Some(actor),
                target: Some(WRITE.resource),
                outcome: Some(Outcome::Failure),
                ..Filter::default()
            }),
            1
        );
    }
    assert_eq!(
        find(Filter {
            actor: Some(OWNER.user),
            ..Filter::default()
        }),
        0
    );
    assert_eq!(
        find(Filter {
            class: Some(Class::Administration),
            ..Filter::default()
        }),
        0
    );
    let Details::Agent(recorded) = event.details else {
        panic!()
    };
    assert!(recorded.agent == agent.machine() && recorded.delegator == DELEGATOR);
    // Attribution cannot cross realms or collapse agent into delegator.
    for delegator in [
        RealmUser {
            realm: WEST,
            ..DELEGATOR
        },
        RealmUser {
            user: AGENT,
            ..DELEGATOR
        },
    ] {
        assert!(activity::event(
            NOW,
            &agent,
            delegator,
            WRITE,
            Phase::Decided,
            Outcome::Success
        )
        .is_err());
    }
    let mut forged = recorded;
    forged.agent.realm = WEST;
    assert!(j
        .record(
            Some(WRITER),
            NOW,
            EventV1 {
                id: Uuid::new_v4(),
                details: Details::Agent(forged),
                ..event
            },
            |_| unreachable!()
        )
        .is_err());
}

// #276 MCP

const RESOURCE: &str = "https://mcp.example.test/tools";
const ISSUER: &str = "https://id.example.test/realms/east";

fn server() -> Server {
    Server::new(
        EAST,
        ISSUER,
        RESOURCE,
        AUDIENCE,
        vec![
            Tool {
                name: "notes.read".into(),
                scope: "notes:read".into(),
                permission: READ,
                approval: false,
            },
            Tool {
                name: "notes.write".into(),
                scope: "notes:write".into(),
                permission: WRITE,
                approval: true,
            },
        ],
    )
    .unwrap()
}
fn token(agent: &Agent) -> VerifiedToken {
    VerifiedToken {
        issuer: ISSUER.into(),
        audience: vec![RESOURCE.into()],
        scopes: vec!["notes:read".into(), "notes:write".into()],
        grant: Grant::issue(agent, scope(&[READ, WRITE]), NOW, 60).unwrap(),
    }
}
fn call<'a>(token: &'a VerifiedToken, agent: &'a Agent, tool: &'a str) -> Call<'a> {
    Call {
        token: Some(token),
        agent: Some(agent),
        tool,
        arguments: b"synthetic arguments",
        approved: None,
    }
}

#[test]
fn mcp_rejects_foreign_audience_issuer_and_expired_tokens() {
    let mut r = registry();
    let agent = resolve(&mut r, NOW).unwrap();
    let server = server();
    let good = token(&agent);
    let result = server.call(
        NOW,
        call(&good, &agent, "notes.read"),
        |_| Ok(()),
        |_, args| Ok(args.len()),
    );
    assert_eq!(result, Ok(19));
    let mut bad = Vec::new();
    for audience in [
        vec![],
        vec!["https://other.example.test".to_owned()],
        vec![format!("{RESOURCE}/")],
        vec!["https://mcp.example.test".to_owned()],
        vec![RESOURCE.to_owned(), "https://other.example.test".to_owned()],
    ] {
        bad.push(VerifiedToken {
            audience,
            ..token(&agent)
        });
    }
    bad.push(VerifiedToken {
        issuer: "https://id.example.test/realms/west".into(),
        ..token(&agent)
    });
    for t in &bad {
        let refusal = server
            .call(
                NOW,
                call(t, &agent, "notes.read"),
                |_| unreachable!(),
                |_, _| -> Result<(), Denied> { unreachable!() },
            )
            .unwrap_err();
        assert_eq!(refusal.status(), 401);
        assert!(server.list(NOW, Some(t), Some(&agent)).is_err());
    }
    let late = resolve(&mut r, NOW + 60).unwrap();
    assert_eq!(
        server
            .list(NOW + 60, Some(&good), Some(&late))
            .err()
            .unwrap()
            .status(),
        401
    );
    let missing = server.list(NOW, None, Some(&agent)).err().unwrap();
    assert_eq!(missing, Refusal::Unauthenticated(
        "Bearer resource_metadata=\"https://mcp.example.test/.well-known/oauth-protected-resource/tools\", scope=\"notes:read notes:write\"".into()
    ));
    // Directory outage is not an invalid token.
    assert_eq!(
        server.list(NOW, Some(&good), None).err().unwrap(),
        Refusal::Unavailable
    );
}

#[test]
fn mcp_denies_unauthorized_tools_and_records_the_decision() {
    let mut r = registry();
    let agent = resolve(&mut r, NOW).unwrap();
    let server = server();
    let mut events = Vec::new();
    let mut deny = |t: &VerifiedToken, tool: &str| {
        server
            .call(
                NOW,
                call(t, &agent, tool),
                |e| {
                    events.push(e);
                    Ok(())
                },
                |_, _| -> Result<(), Denied> { unreachable!() },
            )
            .unwrap_err()
    };
    let reader = VerifiedToken {
        scopes: vec!["notes:read".into()],
        ..token(&agent)
    };
    let refusal = deny(&reader, "notes.write");
    assert_eq!(refusal.status(), 403);
    assert_eq!(refusal, Refusal::InsufficientScope(
        "Bearer error=\"insufficient_scope\", scope=\"notes:write\", resource_metadata=\"https://mcp.example.test/.well-known/oauth-protected-resource/tools\"".into()
    ));
    // Scope text alone never widens the underlying grant.
    let inflated = VerifiedToken {
        grant: Grant::issue(&agent, scope(&[READ]), NOW, 60).unwrap(),
        ..token(&agent)
    };
    assert_eq!(deny(&inflated, "notes.write"), refusal);
    assert_eq!(deny(&token(&agent), "notes.delete"), Refusal::Forbidden);
    // Approval is mandatory for the protected tool.
    assert_eq!(deny(&token(&agent), "notes.write"), Refusal::Forbidden);
    assert_eq!(events.len(), 3);
    assert!(events.iter().all(|e| e.outcome == Outcome::Failure
        && matches!(e.details, Details::Agent(a) if a.phase == Phase::Decided
            && a.delegator == OWNER
            && a.permission == WRITE)));
    let visible: Vec<_> = server
        .list(NOW, Some(&reader), Some(&agent))
        .unwrap()
        .iter()
        .map(|t| t.name.as_str())
        .collect();
    assert_eq!(visible, ["notes.read"]);
}

#[test]
fn mcp_unregistered_permission_looks_like_an_unknown_tool() {
    let mut r = Registry::new(MANAGER, NOW).unwrap();
    r.enroll(
        admin(0),
        NOW,
        Enrollment {
            scope: scope(&[READ]),
            ..enrollment(AGENT, "triage")
        },
        |_| Ok(()),
    )
    .unwrap();
    let agent = resolve(&mut r, NOW).unwrap();
    let t = VerifiedToken {
        issuer: ISSUER.into(),
        audience: vec![RESOURCE.into()],
        scopes: vec!["notes:read".into()],
        grant: Grant::issue(&agent, scope(&[READ]), NOW, 60).unwrap(),
    };
    for tool in ["notes.write", "missing"] {
        assert_eq!(
            server().call(
                NOW,
                call(&t, &agent, tool),
                |_| Ok(()),
                |_, _| -> Result<(), Denied> { unreachable!() },
            ),
            Err(Refusal::Forbidden)
        );
    }
}

#[test]
fn mcp_approved_call_binds_arguments_and_audits_both_phases() {
    let mut r = registry();
    let agent = resolve(&mut r, NOW).unwrap();
    let authority = scope(&[WRITE]);
    let server = server();
    let t = token(&agent);
    let mut d = desk(&agent, &authority);
    let mut approve = || {
        let p = d
            .propose(NOW, snapshot(&agent, &authority), operation(&agent), 60)
            .unwrap();
        d.approve(REVIEWER, NOW, p, |_, _| Ok(7)).unwrap();
        d.execute(NOW, snapshot(&agent, &authority), p).unwrap()
    };
    let swapped = Call {
        arguments: b"different",
        approved: Some(approve()),
        ..call(&t, &agent, "notes.write")
    };
    let wrong_tool = Call {
        approved: Some(approve()),
        ..call(&t, &agent, "notes.read")
    };
    for bad in [swapped, wrong_tool] {
        assert_eq!(
            server.call(
                NOW,
                bad,
                |_| Ok(()),
                |_, _| -> Result<(), Denied> { unreachable!() }
            ),
            Err(Refusal::Forbidden)
        );
    }
    // No tool effect without an accepted decision record.
    let unaudited = Call {
        approved: Some(approve()),
        ..call(&t, &agent, "notes.write")
    };
    assert_eq!(
        server.call(
            NOW,
            unaudited,
            |_| Err(Denied),
            |_, _| -> Result<(), Denied> { unreachable!() }
        ),
        Err(Refusal::Unavailable)
    );
    let mut j = journal();
    let mut attempt = |result: Result<u8, Denied>| {
        let approved = Call {
            approved: Some(approve()),
            ..call(&t, &agent, "notes.write")
        };
        server.call(
            NOW,
            approved,
            |e| {
                j.record(Some(WRITER), NOW, e, |_| true)
                    .map(|_| ())
                    .map_err(|_| Denied)
            },
            |_, _| result,
        )
    };
    assert_eq!(attempt(Ok(5)), Ok(5));
    assert_eq!(attempt(Err(Denied)), Err(Refusal::ToolFailed));
    let page = j
        .search(Some(READER), NOW, Filter::default(), 10, None)
        .unwrap();
    let seen: Vec<_> = page
        .events
        .iter()
        .map(|e| match e.details {
            Details::Agent(a) => {
                assert!(a.delegator == DELEGATOR && a.agent.id == AGENT);
                (a.phase, e.outcome)
            }
            _ => panic!(),
        })
        .collect();
    assert!(
        seen == [
            (Phase::Decided, Outcome::Success),
            (Phase::Executed, Outcome::Success),
            (Phase::Decided, Outcome::Success),
            (Phase::Executed, Outcome::Failure),
        ]
    );
}

#[test]
fn mcp_metadata_and_configuration() {
    assert_eq!(
        server().metadata(),
        "{\"resource\":\"https://mcp.example.test/tools\",\
         \"authorization_servers\":[\"https://id.example.test/realms/east\"],\
         \"scopes_supported\":[\"notes:read\",\"notes:write\"],\
         \"bearer_methods_supported\":[\"header\"]}"
    );
    let tool = |name: &str, scope: &str, permission| Tool {
        name: name.into(),
        scope: scope.into(),
        permission,
        approval: false,
    };
    let build = |realm, issuer: &str, resource: &str, tools| {
        Server::new(realm, issuer, resource, AUDIENCE, tools).is_ok()
    };
    for resource in [
        "",
        "mcp.example.test",
        "http://mcp.example.test",
        "https://",
        "https://MCP.example.test",
        "https://mcp.example.test/",
        "https://mcp.example.test/a/",
        "https://mcp.example.test/a//b",
        "https://mcp.example.test/../a",
        "https://mcp.example.test#x",
        "https://mcp.example.test?x=1",
        "https://user@mcp.example.test",
        "https://mcp.example.test/\"x",
        "https://mcp.example.test:0",
        "https://mcp.example.test:99999",
    ] {
        assert!(
            !build(EAST, ISSUER, resource, vec![tool("a", "a", READ)]),
            "{resource}"
        );
    }
    for resource in [
        "https://mcp.example.test",
        "https://mcp.example.test:8443/a",
    ] {
        assert!(build(EAST, ISSUER, resource, vec![tool("a", "a", READ)]));
    }
    let foreign = Permission {
        audience: Uuid::from_u128(77),
        ..READ
    };
    for tools in [
        vec![],
        vec![tool("a", "a", foreign)],
        vec![tool("a b", "a", READ)],
        vec![tool("a", "a\"", READ)],
        vec![tool("a", "offline_access", READ)],
        vec![tool("a", "a", READ), tool("a", "b", WRITE)],
        vec![tool("a", "a", READ), tool("b", "a", WRITE)],
    ] {
        assert!(!build(EAST, ISSUER, RESOURCE, tools));
    }
    assert!(!build(
        Uuid::nil(),
        ISSUER,
        RESOURCE,
        vec![tool("a", "a", READ)]
    ));
}

#[test]
fn concurrent_mcp_calls_stop_after_revocation() {
    let r = Mutex::new(registry());
    let agent = resolve(&mut r.lock().unwrap(), NOW).unwrap();
    let server = server();
    let t = token(&agent);
    let attempt = || {
        let current = resolve(&mut r.lock().unwrap(), NOW).ok();
        server
            .call(
                NOW,
                Call {
                    agent: current.as_ref(),
                    ..call(&t, &agent, "notes.read")
                },
                |_| Ok(()),
                |_, _| Ok(()),
            )
            .is_ok()
    };
    thread::scope(|s| {
        let calls: Vec<_> = (0..4).map(|_| s.spawn(attempt)).collect();
        assert!(calls.into_iter().all(|c| c.join().unwrap()));
    });
    r.lock().unwrap().disable(OWNER, AGENT, |_| Ok(())).unwrap();
    assert!(!attempt());
}
