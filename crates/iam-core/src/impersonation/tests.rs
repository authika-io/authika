use super::*;
use crate::{
    authorization::{Effect, Permission, Rule, Subject},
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
const AGENT: RealmUser = user(2);
const CUSTOMER: RealmUser = user(3);
const PROFILE: Resource = Resource {
    realm: REALM,
    boundary: Boundary::Realm,
    kind: Kind::User,
    id: CUSTOMER.user,
};
const LIMIT: Duration = Duration::from_secs(600);
const TICK: Duration = Duration::from_nanos(1);
const TARGET: Target = Target {
    user: CUSTOMER,
    active: true,
    privileged: false,
};
const REQUEST: Request = Request {
    target: TARGET,
    reason: Reason::SupportCase,
    case: id(60),
    lifetime: LIMIT,
};

fn permit(number: u128, subject: RealmUser, action: Action, kind: Kind) -> Rule {
    Rule {
        id: id(number),
        effect: Effect::Allow,
        subject: Subject::User(subject.user),
        permission: Permission {
            action,
            boundary: Boundary::Realm,
            kind,
            target: Some(CUSTOMER.user),
        },
    }
}
/// The customer may read and update their own profile and hold wider rights
/// that must stay out of reach.
fn policy() -> Policy {
    let mut policy = Policy::new(REALM).unwrap();
    let rules = vec![
        permit(1, AGENT, Action::Impersonate, Kind::User),
        permit(2, CUSTOMER, Action::Read, Kind::User),
        permit(3, CUSTOMER, Action::Update, Kind::Credential),
        permit(4, CUSTOMER, Action::Grant, Kind::User),
        permit(5, CUSTOMER, Action::Delete, Kind::User),
        permit(6, CUSTOMER, Action::Update, Kind::Role),
    ];
    policy.publish(0, rules).unwrap();
    policy
}
fn principal(user: RealmUser) -> Principal<'static> {
    Principal { user, roles: &[] }
}
fn session(now: Instant) -> Session {
    Session {
        account: Account {
            realm: REALM,
            user: AGENT.user,
        },
        realm_state: RealmState::Active,
        id: id(50),
        revision: 0,
        reauthenticated: Some(now),
        proven_factor: Some(id(51)),
    }
}
fn accept(_: &Event) -> bool {
    true
}
fn started(policy: &Policy, now: Instant) -> (Impersonations, Uuid) {
    let mut i = Impersonations::new(REALM).unwrap();
    let id = i
        .start(policy, principal(AGENT), session(now), REQUEST, now, accept)
        .unwrap();
    (i, id)
}
fn read(now: Instant) -> Use<'static> {
    Use {
        actor: principal(AGENT),
        session: session(now),
        target: TARGET,
        target_roles: &[],
        action: Action::Read,
        resource: PROFILE,
    }
}

#[test]
fn the_dedicated_permission_is_required() {
    let now = Instant::now();
    let mut ordinary = Policy::new(REALM).unwrap();
    ordinary
        .publish(0, vec![permit(1, AGENT, Action::Update, Kind::User)])
        .unwrap();
    let mut i = Impersonations::new(REALM).unwrap();
    assert_eq!(
        i.start(
            &ordinary,
            principal(AGENT),
            session(now),
            REQUEST,
            now,
            accept
        ),
        Err(Denied)
    );
    i.start(
        &policy(),
        principal(AGENT),
        session(now),
        REQUEST,
        now,
        accept,
    )
    .unwrap();
}

#[test]
fn protected_inactive_and_foreign_targets_are_denied() {
    let now = Instant::now();
    let mut all = Policy::new(REALM).unwrap();
    let mut any = permit(1, AGENT, Action::Impersonate, Kind::User);
    any.permission.target = None;
    all.publish(0, vec![any]).unwrap();
    let mut i = Impersonations::new(REALM).unwrap();
    for target in [
        Target {
            privileged: true,
            ..TARGET
        },
        Target {
            active: false,
            ..TARGET
        },
        Target {
            user: AGENT,
            ..TARGET
        },
        Target {
            user: RealmUser {
                realm: id(9),
                ..CUSTOMER
            },
            ..TARGET
        },
        Target {
            user: user(0),
            ..TARGET
        },
    ] {
        let request = Request { target, ..REQUEST };
        assert_eq!(
            i.start(&all, principal(AGENT), session(now), request, now, accept),
            Err(Denied)
        );
    }
}

#[test]
fn case_reference_lifetime_and_recent_mfa_are_mandatory() {
    let now = Instant::now();
    let policy = policy();
    let mut i = Impersonations::new(REALM).unwrap();
    for request in [
        Request {
            case: Uuid::nil(),
            ..REQUEST
        },
        Request {
            lifetime: Duration::ZERO,
            ..REQUEST
        },
        Request {
            lifetime: MAX_LIFETIME + TICK,
            ..REQUEST
        },
    ] {
        assert_eq!(
            i.start(
                &policy,
                principal(AGENT),
                session(now),
                request,
                now,
                accept
            ),
            Err(Denied)
        );
    }
    let later = now + RECENT;
    for s in [
        Session {
            proven_factor: None,
            ..session(later)
        },
        Session {
            reauthenticated: None,
            ..session(later)
        },
        session(now),
        session(later + TICK),
        Session {
            realm_state: RealmState::Disabled,
            ..session(later)
        },
        Session {
            account: Account {
                realm: REALM,
                user: id(4),
            },
            ..session(later)
        },
    ] {
        assert_eq!(
            i.start(&policy, principal(AGENT), s, REQUEST, later, accept),
            Err(Denied)
        );
    }
}

#[test]
fn each_use_names_both_the_actor_and_the_subject() {
    let now = Instant::now();
    let policy = policy();
    let (mut i, id) = started(&policy, now);
    let mut seen = None;
    i.authorize(&policy, id, read(now), now, |e| {
        seen = Some(*e);
        true
    })
    .unwrap();
    assert!(
        seen == Some(Event {
            impersonation: id,
            operation: Operation::Used(Action::Read, PROFILE),
            actor: AGENT,
            subject: CUSTOMER,
            reason: Reason::SupportCase,
            case: REQUEST.case
        })
    );
    assert_eq!(
        i.authorize(&policy, id, read(now), now, |_| false),
        Err(Denied)
    );
}

#[test]
fn sensitive_actions_stay_denied_even_when_the_subject_holds_them() {
    let now = Instant::now();
    let policy = policy();
    let (mut i, id) = started(&policy, now);
    for (action, kind) in [
        (Action::Update, Kind::Credential),
        (Action::Grant, Kind::User),
        (Action::Delete, Kind::User),
        (Action::Update, Kind::Role),
    ] {
        let resource = Resource { kind, ..PROFILE };
        // The subject can do this directly.
        assert!(matches!(
            policy.evaluate(principal(CUSTOMER), action, resource),
            Decision::Allowed(_)
        ));
        let attempt = Use {
            action,
            resource,
            ..read(now)
        };
        assert_eq!(i.authorize(&policy, id, attempt, now, accept), Err(Denied));
    }
    // Nothing beyond the subject's own authority is available either.
    let attempt = Use {
        action: Action::Update,
        ..read(now)
    };
    assert_eq!(i.authorize(&policy, id, attempt, now, accept), Err(Denied));
}

#[test]
fn use_ends_with_time_permission_target_or_actor_session() {
    let now = Instant::now();
    let current = policy();
    let (mut i, id) = started(&current, now);
    let base = read(now);
    for attempt in [
        Use {
            session: Session {
                id: Uuid::from_u128(52),
                ..base.session
            },
            ..base
        },
        Use {
            session: Session {
                revision: 1,
                ..base.session
            },
            ..base
        },
        Use {
            session: Session {
                realm_state: RealmState::Disabled,
                ..base.session
            },
            ..base
        },
        Use {
            target: Target {
                privileged: true,
                ..TARGET
            },
            ..base
        },
        Use {
            target: Target {
                active: false,
                ..TARGET
            },
            ..base
        },
        Use {
            target: Target {
                user: user(4),
                ..TARGET
            },
            ..base
        },
        Use {
            actor: principal(user(4)),
            ..base
        },
    ] {
        assert_eq!(i.authorize(&current, id, attempt, now, accept), Err(Denied));
    }
    let mut withdrawn = policy();
    withdrawn
        .publish(1, vec![permit(2, CUSTOMER, Action::Read, Kind::User)])
        .unwrap();
    assert_eq!(i.authorize(&withdrawn, id, base, now, accept), Err(Denied));
    assert_eq!(
        i.authorize(&current, id, base, now - TICK, accept),
        Err(Denied)
    );
    i.authorize(&current, id, base, now + LIMIT - TICK, accept)
        .unwrap();
    assert_eq!(
        i.authorize(&current, id, base, now + LIMIT, accept),
        Err(Denied)
    );
    // Expiry is final even if a later clock sample is earlier.
    assert_eq!(i.authorize(&current, id, base, now, accept), Err(Denied));
}

#[test]
fn one_impersonation_per_session_without_nesting() {
    let now = Instant::now();
    let policy = policy();
    let (mut i, first) = started(&policy, now);
    let again =
        |i: &mut Impersonations, s| i.start(&policy, principal(AGENT), s, REQUEST, now, accept);
    assert_eq!(again(&mut i, session(now)), Err(Denied));
    let nested = Session {
        id: first,
        ..session(now)
    };
    assert_eq!(again(&mut i, nested), Err(Denied));
    // Ending takes effect even if the event cannot be stored.
    assert_eq!(i.end(user(4), first, accept), Err(Denied));
    assert_eq!(i.end(AGENT, first, |_| false), Err(Denied));
    assert_eq!(
        i.authorize(&policy, first, read(now), now, accept),
        Err(Denied)
    );
    again(&mut i, session(now)).unwrap();
}

#[test]
fn unaudited_starts_fail_and_concurrent_starts_have_one_winner() {
    let now = Instant::now();
    let policy = policy();
    let shared = Mutex::new(Impersonations::new(REALM).unwrap());
    let start = |ok: bool| {
        shared.lock().unwrap().start(
            &policy,
            principal(AGENT),
            session(now),
            REQUEST,
            now,
            |_| ok,
        )
    };
    assert_eq!(start(false), Err(Denied));
    thread::scope(|s| {
        let one = s.spawn(|| start(true));
        let two = s.spawn(|| start(true));
        assert_ne!(one.join().unwrap().is_ok(), two.join().unwrap().is_ok());
    });
}
