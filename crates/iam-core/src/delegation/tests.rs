use super::*;
use crate::authorization::{Boundary, Effect, Kind, Rule, Subject};
use std::{sync::Mutex, thread};

const fn id(value: u128) -> Uuid {
    Uuid::from_u128(value)
}
const REALM: Uuid = id(1);
const fn user(value: u128) -> RealmUser {
    RealmUser {
        realm: REALM,
        user: id(value),
    }
}
const MANAGER: RealmUser = user(2);
const LEAD: RealmUser = user(3);
const HELPER: RealmUser = user(4);
const BLUE: Boundary = Boundary::Organization(id(10));
const MEMBER: Resource = Resource {
    realm: REALM,
    boundary: BLUE,
    kind: Kind::User,
    id: id(30),
};
const UPDATE: Permission = Permission {
    action: Action::Update,
    boundary: BLUE,
    kind: Kind::User,
    target: Some(MEMBER.id),
};
const HOUR: Duration = Duration::from_secs(3600);

fn allow(number: u128, subject: RealmUser, permission: Permission) -> Rule {
    Rule {
        id: id(number),
        effect: Effect::Allow,
        subject: Subject::User(subject.user),
        permission,
    }
}
fn policy(rules: Vec<Rule>) -> Policy {
    let mut policy = Policy::new(REALM).unwrap();
    policy.publish(0, rules).unwrap();
    policy
}
fn lead() -> Principal<'static> {
    Principal {
        user: LEAD,
        roles: &[],
    }
}
fn helper() -> Principal<'static> {
    Principal {
        user: HELPER,
        roles: &[],
    }
}
fn wide() -> Policy {
    policy(vec![allow(
        1,
        LEAD,
        Permission {
            target: None,
            ..UPDATE
        },
    )])
}
fn no_roles(_: RealmUser) -> Result<Vec<HeldRole>, Denied> {
    Ok(vec![])
}

#[test]
fn a_delegate_receives_only_the_named_action_and_resource() {
    let (policy, now) = (wide(), Instant::now());
    let mut d = Delegations::new(MANAGER).unwrap();
    let grant = d
        .delegate(&policy, lead(), HELPER, UPDATE, HOUR, now)
        .unwrap();
    assert_eq!(
        d.authorize(&policy, helper(), Action::Update, MEMBER, now, no_roles),
        Ok(Attribution {
            delegation: grant,
            delegator: LEAD,
            delegate: HELPER
        })
    );
    for (action, resource) in [
        (Action::Read, MEMBER),
        (
            Action::Update,
            Resource {
                id: id(31),
                ..MEMBER
            },
        ),
        (
            Action::Update,
            Resource {
                boundary: Boundary::Realm,
                ..MEMBER
            },
        ),
        (
            Action::Update,
            Resource {
                realm: id(9),
                ..MEMBER
            },
        ),
    ] {
        assert_eq!(
            d.authorize(&policy, helper(), action, resource, now, no_roles),
            Err(Denied)
        );
    }
}

#[test]
fn authority_the_delegator_lacks_cannot_be_delegated() {
    let (policy, now) = (wide(), Instant::now());
    let mut d = Delegations::new(MANAGER).unwrap();
    for permission in [
        Permission {
            action: Action::Delete,
            ..UPDATE
        },
        Permission {
            boundary: Boundary::Realm,
            ..UPDATE
        },
        // Open-ended targets are never delegated, even when the lead has them.
        Permission {
            target: None,
            ..UPDATE
        },
    ] {
        assert_eq!(
            d.delegate(&policy, lead(), HELPER, permission, HOUR, now),
            Err(Denied)
        );
    }
    for target in [
        LEAD,
        RealmUser {
            realm: id(9),
            ..HELPER
        },
        user(0),
    ] {
        assert_eq!(
            d.delegate(&policy, lead(), target, UPDATE, HOUR, now),
            Err(Denied)
        );
    }
    for lifetime in [Duration::ZERO, MAX_LIFETIME + Duration::from_nanos(1)] {
        assert_eq!(
            d.delegate(&policy, lead(), HELPER, UPDATE, lifetime, now),
            Err(Denied)
        );
    }
}

#[test]
fn permission_management_and_received_authority_are_not_delegable() {
    let now = Instant::now();
    for action in [Action::Grant, Action::Impersonate] {
        let permission = Permission { action, ..UPDATE };
        let policy = policy(vec![allow(1, LEAD, permission)]);
        let mut d = Delegations::new(MANAGER).unwrap();
        assert_eq!(
            d.delegate(&policy, lead(), HELPER, permission, HOUR, now),
            Err(Denied)
        );
    }
    let policy = wide();
    let mut d = Delegations::new(MANAGER).unwrap();
    d.delegate(&policy, lead(), HELPER, UPDATE, HOUR, now)
        .unwrap();
    assert_eq!(
        d.delegate(&policy, helper(), user(5), UPDATE, HOUR, now),
        Err(Denied)
    );
}

#[test]
fn delegated_authority_ends_with_the_delegators_own() {
    let now = Instant::now();
    let mut policy = wide();
    let mut d = Delegations::new(MANAGER).unwrap();
    d.delegate(&policy, lead(), HELPER, UPDATE, HOUR, now)
        .unwrap();
    // An unavailable role lookup fails closed.
    assert_eq!(
        d.authorize(&policy, helper(), Action::Update, MEMBER, now, |_| Err(
            Denied
        )),
        Err(Denied)
    );
    policy.publish(1, vec![]).unwrap();
    assert_eq!(
        d.authorize(&policy, helper(), Action::Update, MEMBER, now, no_roles),
        Err(Denied)
    );
}

#[test]
fn an_explicit_denial_of_the_delegate_wins() {
    let now = Instant::now();
    let mut policy = wide();
    let mut d = Delegations::new(MANAGER).unwrap();
    d.delegate(&policy, lead(), HELPER, UPDATE, HOUR, now)
        .unwrap();
    let rules = vec![
        allow(1, LEAD, UPDATE),
        Rule {
            effect: Effect::Deny,
            ..allow(2, HELPER, UPDATE)
        },
    ];
    policy.publish(1, rules).unwrap();
    assert_eq!(
        d.authorize(&policy, helper(), Action::Update, MEMBER, now, no_roles),
        Err(Denied)
    );
}

#[test]
fn expiry_and_revocation_are_final() {
    let (policy, now) = (wide(), Instant::now());
    let mut d = Delegations::new(MANAGER).unwrap();
    let grant = d
        .delegate(&policy, lead(), HELPER, UPDATE, HOUR, now)
        .unwrap();
    let check = |d: &Delegations, at| {
        d.authorize(&policy, helper(), Action::Update, MEMBER, at, no_roles)
            .is_ok()
    };
    assert!(check(&d, now + HOUR - Duration::from_nanos(1)));
    assert!(!check(&d, now + HOUR));
    assert!(!check(&d, now - Duration::from_nanos(1)));
    for actor in [
        HELPER,
        user(5),
        RealmUser {
            realm: id(9),
            ..LEAD
        },
    ] {
        assert_eq!(d.revoke(actor, grant), Err(Denied));
    }
    assert!(check(&d, now));
    let shared = Mutex::new(d);
    thread::scope(|s| {
        let one = s.spawn(|| shared.lock().unwrap().revoke(LEAD, grant));
        let two = s.spawn(|| shared.lock().unwrap().revoke(MANAGER, grant));
        assert_ne!(one.join().unwrap().is_ok(), two.join().unwrap().is_ok());
    });
    assert!(!check(&shared.lock().unwrap(), now));
}
