use super::*;
use std::{sync::Mutex, thread};

const fn id(value: u128) -> Uuid {
    Uuid::from_u128(value)
}
const REALM: Uuid = id(1);
const ALICE: RealmUser = RealmUser {
    realm: REALM,
    user: id(2),
};
const BLUE: Boundary = Boundary::Organization(id(10));
const RED: Boundary = Boundary::Organization(id(11));
const SUPPORT: HeldRole = HeldRole {
    boundary: BLUE,
    role: id(20),
};
const DOCUMENT: Resource = Resource {
    realm: REALM,
    boundary: BLUE,
    kind: Kind::User,
    id: id(30),
};

fn rule(number: u128, effect: Effect, subject: Subject, permission: Permission) -> Rule {
    Rule {
        id: id(number),
        effect,
        subject,
        permission,
    }
}
fn read(boundary: Boundary, target: Option<Uuid>) -> Permission {
    Permission {
        action: Action::Read,
        boundary,
        kind: Kind::User,
        target,
    }
}
fn published(rules: Vec<Rule>) -> Policy {
    let mut policy = Policy::new(REALM).unwrap();
    policy.publish(0, rules).unwrap();
    policy
}
const USER: Subject = Subject::User(ALICE.user);

#[test]
fn an_empty_policy_denies_by_default() {
    let policy = Policy::new(REALM).unwrap();
    let alice = Principal {
        user: ALICE,
        roles: &[SUPPORT],
    };
    assert_eq!(
        policy.evaluate(alice, Action::Read, DOCUMENT),
        Decision::NotGranted
    );
    assert!(Policy::new(Uuid::nil()).is_err());
}

#[test]
fn only_the_exact_action_kind_and_resource_are_allowed() {
    let policy = published(vec![rule(
        1,
        Effect::Allow,
        USER,
        read(BLUE, Some(DOCUMENT.id)),
    )]);
    let alice = Principal {
        user: ALICE,
        roles: &[],
    };
    assert_eq!(
        policy.evaluate(alice, Action::Read, DOCUMENT),
        Decision::Allowed(id(1))
    );
    for (action, resource) in [
        (Action::Update, DOCUMENT),
        (
            Action::Read,
            Resource {
                id: id(31),
                ..DOCUMENT
            },
        ),
        (
            Action::Read,
            Resource {
                kind: Kind::Client,
                ..DOCUMENT
            },
        ),
        (
            Action::Read,
            Resource {
                boundary: RED,
                ..DOCUMENT
            },
        ),
        (
            Action::Read,
            Resource {
                boundary: Boundary::Realm,
                ..DOCUMENT
            },
        ),
    ] {
        assert_eq!(
            policy.evaluate(alice, action, resource),
            Decision::NotGranted
        );
    }
}

#[test]
fn deny_wins_regardless_of_order_or_specificity() {
    let allow = rule(1, Effect::Allow, USER, read(BLUE, Some(DOCUMENT.id)));
    let broad = rule(2, Effect::Deny, Subject::Role(SUPPORT), read(BLUE, None));
    let alice = Principal {
        user: ALICE,
        roles: &[SUPPORT],
    };
    for rules in [vec![allow, broad], vec![broad, allow]] {
        assert_eq!(
            published(rules).evaluate(alice, Action::Read, DOCUMENT),
            Decision::Forbidden(id(2))
        );
    }
    // Losing the role removes only the denial attached to it.
    let without = Principal {
        user: ALICE,
        roles: &[],
    };
    assert_eq!(
        published(vec![allow, broad]).evaluate(without, Action::Read, DOCUMENT),
        Decision::Allowed(id(1))
    );
}

#[test]
fn realm_allow_stays_in_the_realm_boundary_but_realm_deny_reaches_every_scope() {
    let alice = Principal {
        user: ALICE,
        roles: &[],
    };
    let wide = published(vec![rule(
        1,
        Effect::Allow,
        USER,
        read(Boundary::Realm, None),
    )]);
    assert_eq!(
        wide.evaluate(alice, Action::Read, DOCUMENT),
        Decision::NotGranted
    );
    let conflicting = published(vec![
        rule(1, Effect::Allow, USER, read(BLUE, None)),
        rule(2, Effect::Deny, USER, read(Boundary::Realm, None)),
    ]);
    assert_eq!(
        conflicting.evaluate(alice, Action::Read, DOCUMENT),
        Decision::Forbidden(id(2))
    );
    // A denial in one organization has no effect in another.
    let red = published(vec![
        rule(1, Effect::Allow, USER, read(BLUE, None)),
        rule(2, Effect::Deny, USER, read(RED, None)),
    ]);
    assert_eq!(
        red.evaluate(alice, Action::Read, DOCUMENT),
        Decision::Allowed(id(1))
    );
}

#[test]
fn matching_identifiers_in_another_realm_grant_nothing() {
    let policy = published(vec![rule(1, Effect::Allow, USER, read(BLUE, None))]);
    let foreign = Principal {
        user: RealmUser {
            realm: id(9),
            ..ALICE
        },
        roles: &[],
    };
    assert_eq!(
        policy.evaluate(foreign, Action::Read, DOCUMENT),
        Decision::NotGranted
    );
    let alice = Principal {
        user: ALICE,
        roles: &[],
    };
    let elsewhere = Resource {
        realm: id(9),
        ..DOCUMENT
    };
    assert_eq!(
        policy.evaluate(alice, Action::Read, elsewhere),
        Decision::NotGranted
    );
}

#[test]
fn organization_roles_cannot_be_given_authority_outside_their_organization() {
    let mut policy = Policy::new(REALM).unwrap();
    for boundary in [RED, Boundary::Realm, Boundary::Client(id(12))] {
        let escaped = rule(
            1,
            Effect::Allow,
            Subject::Role(SUPPORT),
            read(boundary, None),
        );
        assert_eq!(policy.publish(0, vec![escaped]), Err(Denied));
    }
    // The same role ID held in another organization does not match.
    policy
        .publish(
            0,
            vec![rule(
                1,
                Effect::Allow,
                Subject::Role(SUPPORT),
                read(BLUE, None),
            )],
        )
        .unwrap();
    let elsewhere = [HeldRole {
        boundary: RED,
        ..SUPPORT
    }];
    let alice = Principal {
        user: ALICE,
        roles: &elsewhere,
    };
    assert_eq!(
        policy.evaluate(alice, Action::Read, DOCUMENT),
        Decision::NotGranted
    );
}

#[test]
fn invalid_publication_keeps_the_previous_policy() {
    let valid = rule(1, Effect::Allow, USER, read(BLUE, None));
    let mut policy = published(vec![valid]);
    let nil = Uuid::nil();
    for rules in [
        vec![valid, valid],
        vec![Rule { id: nil, ..valid }],
        vec![Rule {
            subject: Subject::User(nil),
            ..valid
        }],
        vec![Rule {
            permission: read(Boundary::Organization(nil), None),
            ..valid
        }],
        vec![Rule {
            permission: read(BLUE, Some(nil)),
            ..valid
        }],
        (1..=1025).map(|n| Rule { id: id(n), ..valid }).collect(),
    ] {
        assert_eq!(policy.publish(1, rules), Err(Denied));
    }
    assert_eq!(policy.publish(0, vec![]), Err(Denied));
    assert_eq!(policy.revision(), 1);
    let alice = Principal {
        user: ALICE,
        roles: &[],
    };
    assert_eq!(
        policy.evaluate(alice, Action::Read, DOCUMENT),
        Decision::Allowed(id(1))
    );
    assert_eq!(format!("{Denied:?}"), "Denied");
}

#[test]
fn concurrent_publications_have_one_winner() {
    let shared = Mutex::new(Policy::new(REALM).unwrap());
    thread::scope(|s| {
        let publish = || shared.lock().unwrap().publish(0, vec![]);
        let one = s.spawn(publish);
        let two = s.spawn(publish);
        assert_ne!(one.join().unwrap().is_ok(), two.join().unwrap().is_ok());
    });
    assert_eq!(shared.lock().unwrap().revision(), 1);
}
