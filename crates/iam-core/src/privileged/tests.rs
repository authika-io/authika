use super::*;
use crate::{
    authorization::{Boundary, Kind},
    password_policy::history::Account,
    realm::RealmState,
};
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
const APPROVER: RealmUser = user(2);
const OPERATOR: RealmUser = user(3);
const CLIENT: Uuid = id(40);
const ACCOUNT: Resource = Resource {
    realm: REALM,
    boundary: Boundary::Realm,
    kind: Kind::User,
    id: id(30),
};
const DISABLE: Permission = Permission {
    action: Action::Disable,
    boundary: Boundary::Realm,
    kind: Kind::User,
    target: Some(ACCOUNT.id),
};
const HOUR: Duration = Duration::from_secs(3600);
const TICK: Duration = Duration::from_nanos(1);

fn session(at: Instant) -> Session {
    Session {
        account: Account {
            realm: REALM,
            user: OPERATOR.user,
        },
        realm_state: RealmState::Active,
        id: id(50),
        revision: 0,
        reauthenticated: Some(at),
        proven_factor: Some(id(51)),
    }
}
fn accept(_: &Event) -> bool {
    true
}
fn window(now: Instant) -> Window {
    Window {
        starts: now,
        ends: now + HOUR,
    }
}
/// A granted privilege with a pending step-up challenge.
fn requested(now: Instant) -> (Privileges, Uuid, Uuid) {
    let mut p = Privileges::new(APPROVER, now).unwrap();
    let grant = p
        .grant(APPROVER, OPERATOR, DISABLE, window(now), now, accept)
        .unwrap();
    let challenge = p.request(session(now), CLIENT, grant, now).unwrap();
    (p, grant, challenge)
}
fn active(now: Instant) -> (Privileges, Uuid) {
    let (mut p, grant, challenge) = requested(now);
    p.activate(session(now), CLIENT, grant, challenge, now, accept)
        .unwrap();
    (p, grant)
}
fn allowed(p: &mut Privileges, s: Session, at: Instant) -> bool {
    p.authorize(s, Action::Disable, ACCOUNT, at, accept).is_ok()
}

#[test]
fn a_grant_conveys_nothing_until_step_up_completes() {
    let now = Instant::now();
    let (mut p, grant, challenge) = requested(now);
    assert!(!allowed(&mut p, session(now), now));
    let weak = Session {
        proven_factor: None,
        ..session(now)
    };
    let stale = Session {
        reauthenticated: Some(now - TICK),
        ..session(now)
    };
    let other = Session {
        id: id(52),
        ..session(now)
    };
    for proof in [weak, stale, other] {
        assert_eq!(
            p.activate(proof, CLIENT, grant, challenge, now, accept),
            Err(Denied)
        );
    }
    assert_eq!(
        p.activate(session(now), id(41), grant, challenge, now, accept),
        Err(Denied)
    );
    p.activate(session(now), CLIENT, grant, challenge, now, accept)
        .unwrap();
    assert!(allowed(&mut p, session(now), now));
    // The challenge is spent.
    assert_eq!(
        p.activate(session(now), CLIENT, grant, challenge, now, accept),
        Err(Denied)
    );
}

#[test]
fn elevation_is_limited_to_one_session_action_and_resource() {
    let now = Instant::now();
    let (mut p, _) = active(now);
    for s in [
        Session {
            id: id(52),
            ..session(now)
        },
        Session {
            revision: 1,
            ..session(now)
        },
        Session {
            realm_state: RealmState::Disabled,
            ..session(now)
        },
        Session {
            account: Account {
                realm: REALM,
                user: id(4),
            },
            ..session(now)
        },
        Session {
            account: Account {
                realm: id(9),
                user: OPERATOR.user,
            },
            ..session(now)
        },
    ] {
        assert!(!allowed(&mut p, s, now));
    }
    for (action, resource) in [
        (Action::Delete, ACCOUNT),
        (
            Action::Disable,
            Resource {
                id: id(31),
                ..ACCOUNT
            },
        ),
        (
            Action::Disable,
            Resource {
                boundary: Boundary::Client(id(12)),
                ..ACCOUNT
            },
        ),
    ] {
        assert_eq!(
            p.authorize(session(now), action, resource, now, accept),
            Err(Denied)
        );
    }
}

#[test]
fn only_the_approver_can_grant_a_bounded_explicit_scope() {
    let now = Instant::now();
    let mut p = Privileges::new(APPROVER, now).unwrap();
    for (actor, subject) in [
        (OPERATOR, OPERATOR),
        (APPROVER, APPROVER),
        (OPERATOR, user(4)),
        (
            APPROVER,
            RealmUser {
                realm: id(9),
                ..OPERATOR
            },
        ),
        (APPROVER, user(0)),
    ] {
        assert_eq!(
            p.grant(actor, subject, DISABLE, window(now), now, accept),
            Err(Denied)
        );
    }
    let broad = Permission {
        target: None,
        ..DISABLE
    };
    assert_eq!(
        p.grant(APPROVER, OPERATOR, broad, window(now), now, accept),
        Err(Denied)
    );
    for (starts, ends) in [
        (now, now),
        (now + HOUR, now),
        (now, now + MAX_WINDOW + TICK),
        (now + MAX_LEAD + TICK, now + MAX_LEAD + HOUR),
    ] {
        assert_eq!(
            p.grant(
                APPROVER,
                OPERATOR,
                DISABLE,
                Window { starts, ends },
                now,
                accept
            ),
            Err(Denied)
        );
    }
}

#[test]
fn access_exists_only_inside_the_half_open_window() {
    let now = Instant::now();
    let mut p = Privileges::new(APPROVER, now).unwrap();
    let starts = now + HOUR;
    let ends = starts + Duration::from_secs(60);
    let grant = p
        .grant(
            APPROVER,
            OPERATOR,
            DISABLE,
            Window { starts, ends },
            now,
            accept,
        )
        .unwrap();
    assert_eq!(
        p.request(session(now), CLIENT, grant, starts - TICK),
        Err(Denied)
    );
    let s = session(starts);
    let challenge = p.request(s, CLIENT, grant, starts).unwrap();
    p.activate(s, CLIENT, grant, challenge, starts, accept)
        .unwrap();
    assert!(allowed(&mut p, s, ends - TICK));
    assert!(!allowed(&mut p, s, ends));
    // An earlier clock sample cannot reopen the window.
    assert!(!allowed(&mut p, s, ends - TICK));
}

#[test]
fn one_activation_never_outlives_its_own_limit() {
    let now = Instant::now();
    let (mut p, grant) = active(now);
    assert!(allowed(&mut p, session(now), now + ACTIVATION - TICK));
    assert!(!allowed(&mut p, session(now), now + ACTIVATION));
    // The grant window is still open, so a fresh step-up can elevate again.
    let later = now + ACTIVATION;
    let s = session(later);
    let challenge = p.request(s, CLIENT, grant, later).unwrap();
    p.activate(s, CLIENT, grant, challenge, later, accept)
        .unwrap();
    assert!(allowed(&mut p, s, later));
}

#[test]
fn revocation_is_immediate_even_when_audit_is_down() {
    let now = Instant::now();
    let (mut p, grant) = active(now);
    assert_eq!(p.revoke(user(4), grant, now, accept), Err(Denied));
    assert!(allowed(&mut p, session(now), now));
    assert_eq!(p.revoke(APPROVER, grant, now, |_| false), Err(Denied));
    assert!(!allowed(&mut p, session(now), now));
    assert_eq!(p.request(session(now), CLIENT, grant, now), Err(Denied));
    let (mut own, grant) = active(now);
    own.revoke(OPERATOR, grant, now, accept).unwrap();
    assert!(!allowed(&mut own, session(now), now));
}

#[test]
fn every_privileged_step_is_attributed_or_refused() {
    let now = Instant::now();
    let mut seen = Vec::new();
    let mut p = Privileges::new(APPROVER, now).unwrap();
    assert_eq!(
        p.grant(APPROVER, OPERATOR, DISABLE, window(now), now, |_| false),
        Err(Denied)
    );
    let mut log = |e: &Event| {
        seen.push(*e);
        true
    };
    let grant = p
        .grant(APPROVER, OPERATOR, DISABLE, window(now), now, &mut log)
        .unwrap();
    let challenge = p.request(session(now), CLIENT, grant, now).unwrap();
    assert_eq!(
        p.activate(session(now), CLIENT, grant, challenge, now, |_| false),
        Err(Denied)
    );
    assert!(!allowed(&mut p, session(now), now));
    // The failed activation spent its proof. Start over.
    let challenge = p.request(session(now), CLIENT, grant, now).unwrap();
    p.activate(session(now), CLIENT, grant, challenge, now, &mut log)
        .unwrap();
    assert_eq!(
        p.authorize(session(now), Action::Disable, ACCOUNT, now, |_| false),
        Err(Denied)
    );
    p.authorize(session(now), Action::Disable, ACCOUNT, now, &mut log)
        .unwrap();
    p.revoke(APPROVER, grant, now, &mut log).unwrap();
    let expected = [
        (Operation::Granted, APPROVER),
        (Operation::Activated, OPERATOR),
        (Operation::Used, OPERATOR),
        (Operation::Revoked, APPROVER),
    ];
    assert_eq!(seen.len(), expected.len());
    for (event, (operation, actor)) in seen.into_iter().zip(expected) {
        assert!(
            event
                == Event {
                    grant,
                    operation,
                    actor,
                    subject: OPERATOR,
                    permission: DISABLE
                }
        );
    }
}

#[test]
fn concurrent_activation_has_one_winner() {
    let now = Instant::now();
    let (p, grant, challenge) = requested(now);
    let shared = Mutex::new(p);
    thread::scope(|s| {
        let attempt = || {
            shared
                .lock()
                .unwrap()
                .activate(session(now), CLIENT, grant, challenge, now, accept)
        };
        let one = s.spawn(attempt);
        let two = s.spawn(attempt);
        assert_ne!(one.join().unwrap().is_ok(), two.join().unwrap().is_ok());
    });
}
