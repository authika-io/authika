use super::*;
use std::{cell::RefCell, sync::Mutex, thread};

const REALM: Uuid = Uuid::from_u128(1);
const GATEWAY: Uuid = Uuid::from_u128(2);
const ORDERS: Uuid = Uuid::from_u128(3);
const BILLING: Uuid = Uuid::from_u128(4);
const USER: Account = Account {
    realm: REALM,
    user: Uuid::from_u128(5),
};
const MANAGER: RealmUser = RealmUser {
    realm: REALM,
    user: Uuid::from_u128(6),
};
const ROUTE: Route = Route {
    client: GATEWAY,
    source: GATEWAY,
    target: ORDERS,
};

fn scopes(value: &str) -> Scopes {
    Scopes::parse(value).unwrap()
}

fn subject(now: Instant) -> Subject {
    Subject {
        token: Uuid::from_u128(10),
        account: USER,
        audience: GATEWAY,
        scopes: scopes("orders:read orders:write profile"),
        expires: now + Duration::from_secs(120),
        actors: vec![],
    }
}

fn actor(now: Instant) -> Actor {
    Actor {
        token: Uuid::from_u128(11),
        realm: REALM,
        client: GATEWAY,
        expires: now + Duration::from_secs(120),
    }
}

fn request(now: Instant) -> Request {
    Request {
        realm: REALM,
        state: RealmState::Active,
        client: GATEWAY,
        subject: subject(now),
        actor: Some(actor(now)),
        audience: Some(ORDERS),
        scope: Some("orders:read".into()),
        now,
    }
}

struct Status {
    dead: Option<Uuid>,
    outage: bool,
}
const LIVE: Status = Status {
    dead: None,
    outage: false,
};
impl Status {
    fn check(&self, id: Uuid) -> Result<bool, Denied> {
        if self.outage {
            return Err(Denied);
        }
        Ok(self.dead != Some(id))
    }
}
impl Authority for Status {
    fn token_live(&self, realm: Uuid, token: Uuid) -> Result<bool, Denied> {
        assert!(realm == REALM);
        self.check(token)
    }
    fn account_active(&self, account: Account) -> Result<bool, Denied> {
        self.check(account.user)
    }
    fn client_active(&self, realm: Uuid, client: Uuid) -> Result<bool, Denied> {
        assert!(realm == REALM);
        self.check(client)
    }
}

fn policy(mode: Mode) -> Exchanger {
    let mut policy = Exchanger::new(MANAGER).unwrap();
    let rule = Rule {
        scopes: scopes("orders:read orders:write"),
        mode,
    };
    policy.set_rule(MANAGER, 0, ROUTE, Some(rule)).unwrap();
    policy
}

fn run(policy: &Exchanger, request: Request) -> Result<Exchanged, Denied> {
    policy.exchange(request, &LIVE, |_| Ok(()))
}

#[test]
fn delegation_records_the_actor_and_narrows_authority() {
    let now = Instant::now();
    let policy = policy(Mode::Delegation);
    let events = RefCell::new(0);
    let grant = policy
        .exchange(request(now), &LIVE, |e| {
            assert!(e.subject_token == Uuid::from_u128(10) && e.policy_revision == 1);
            *events.borrow_mut() += 1;
            Ok(())
        })
        .unwrap();
    assert_eq!(events.into_inner(), 1);
    assert!(grant.account == USER && grant.realm == REALM);
    assert!(grant.audience == ORDERS && grant.client == GATEWAY);
    assert!(grant.scopes == scopes("orders:read"));
    assert!(grant.actors == [GATEWAY]);
    assert_eq!(grant.expires, now + Duration::from_secs(120));
    assert!(!grant.id.is_nil() && grant.id != subject(now).token);
}

#[test]
fn lifetime_never_exceeds_policy_or_either_input() {
    let now = Instant::now();
    let policy = policy(Mode::Delegation);
    let hour = now + Duration::from_secs(3600);
    let near = now + Duration::from_secs(7);
    for (user, act, want) in [
        (hour, hour, now + MAX_LIFETIME),
        (near, hour, near),
        (hour, near, near),
    ] {
        let mut r = request(now);
        r.subject.expires = user;
        r.actor.as_mut().unwrap().expires = act;
        assert_eq!(run(&policy, r).unwrap().expires, want);
    }
}

#[test]
fn unauthorized_audience_scope_and_principals_are_denied() {
    let now = Instant::now();
    let policy = policy(Mode::Delegation);
    let foreign = Uuid::from_u128(99);
    let edits: [fn(&mut Request, Uuid); 22] = [
        |r, _| r.audience = None,
        |r, _| r.audience = Some(BILLING),
        |r, _| r.audience = Some(GATEWAY),
        |r, _| r.scope = None,
        |r, _| r.scope = Some("".into()),
        |r, _| r.scope = Some("orders:read  profile".into()),
        // Held by the subject, not allowed by the rule.
        |r, _| r.scope = Some("profile".into()),
        |r, _| r.scope = Some("orders:read orders:admin".into()),
        // Allowed by the rule, not held by the subject.
        |r, _| {
            r.subject.scopes = Scopes::parse("orders:read").unwrap();
            r.scope = Some("orders:write".into());
        },
        |r, id| r.client = id,
        |r, id| r.realm = id,
        |r, _| r.state = RealmState::Disabled,
        |r, id| r.subject.account.realm = id,
        |r, _| r.subject.account.user = Uuid::nil(),
        |r, id| r.subject.audience = id,
        |r, _| r.subject.token = Uuid::nil(),
        |r, _| r.subject.expires = r.now,
        |r, _| r.actor = None,
        |r, id| r.actor.as_mut().unwrap().client = id,
        |r, id| r.actor.as_mut().unwrap().realm = id,
        |r, _| r.actor.as_mut().unwrap().expires = r.now,
        |r, _| r.actor.as_mut().unwrap().token = r.subject.token,
    ];
    for (index, edit) in edits.into_iter().enumerate() {
        let mut r = request(now);
        edit(&mut r, foreign);
        let result = policy.exchange(r, &LIVE, |_| panic!("audited denial"));
        let error = result.err().unwrap_or_else(|| panic!("case {index}"));
        assert_eq!(format!("{error:?}"), "Denied");
    }
    assert!(run(&policy, request(now)).is_ok());
}

#[test]
fn impersonation_needs_its_own_rule_and_never_erases_a_delegator() {
    let now = Instant::now();
    let plain = |now| Request {
        actor: None,
        ..request(now)
    };
    let policy = policy(Mode::Impersonation);
    let grant = run(&policy, plain(now)).unwrap();
    assert!(grant.actors.is_empty());
    // An actor token must not be silently ignored.
    assert!(run(&policy, request(now)).is_err());
    let mut chained = plain(now);
    chained.subject.actors = vec![BILLING];
    assert!(run(&policy, chained).is_err());
}

#[test]
fn delegation_chain_is_ordered_bounded_and_acyclic() {
    let now = Instant::now();
    let policy = policy(Mode::Delegation);
    let with = |actors| {
        let mut r = request(now);
        r.subject.actors = actors;
        run(&policy, r)
    };
    let ids: Vec<_> = (50..50 + MAX_ACTORS as u128).map(Uuid::from_u128).collect();
    let short = ids[1..].to_vec();
    let grant = with(short.clone()).unwrap();
    assert!(grant.actors[0] == GATEWAY && grant.actors[1..] == short);
    assert!(with(ids).is_err());
    assert!(with(vec![BILLING, GATEWAY]).is_err());
}

#[test]
fn revoked_inputs_outage_and_refused_audit_issue_nothing() {
    let now = Instant::now();
    let policy = policy(Mode::Delegation);
    for dead in [10, 11, 5, 2, 3] {
        let status = Status {
            dead: Some(Uuid::from_u128(dead)),
            outage: false,
        };
        assert!(policy
            .exchange(request(now), &status, |_| panic!("audited denial"))
            .is_err());
    }
    let down = Status {
        dead: None,
        outage: true,
    };
    assert!(policy
        .exchange(request(now), &down, |_| panic!("audited denial"))
        .is_err());
    assert!(policy
        .exchange(request(now), &LIVE, |_| Err(Denied))
        .is_err());
    assert!(run(&policy, request(now)).is_ok());
}

#[test]
fn only_the_manager_changes_rules_and_removal_is_immediate() {
    let now = Instant::now();
    let mut policy = policy(Mode::Delegation);
    let outsider = RealmUser {
        realm: Uuid::from_u128(9),
        ..MANAGER
    };
    let user = RealmUser {
        user: USER.user,
        ..MANAGER
    };
    for by in [outsider, user] {
        assert!(policy.set_rule(by, 1, ROUTE, None).is_err());
    }
    assert!(policy.set_rule(MANAGER, 0, ROUTE, None).is_err());
    let nil = Route {
        target: Uuid::nil(),
        ..ROUTE
    };
    let rule = || {
        Some(Rule {
            scopes: scopes("a"),
            mode: Mode::Delegation,
        })
    };
    assert!(policy.set_rule(MANAGER, 1, nil, rule()).is_err());
    assert!(run(&policy, request(now)).is_ok());
    policy.set_rule(MANAGER, 1, ROUTE, None).unwrap();
    assert!(run(&policy, request(now)).is_err());
    assert!(policy.set_rule(MANAGER, 2, ROUTE, None).is_err());
    assert_eq!(policy.revision(), 2);
    let mut nobody = MANAGER;
    nobody.user = Uuid::nil();
    assert!(Exchanger::new(nobody).is_err());
}

#[test]
fn competing_policy_writers_have_one_winner() {
    let shared = Mutex::new(policy(Mode::Delegation));
    thread::scope(|s| {
        let revoke = || {
            shared
                .lock()
                .unwrap()
                .set_rule(MANAGER, 1, ROUTE, None)
                .is_ok()
        };
        let a = s.spawn(revoke);
        let b = s.spawn(revoke);
        assert_ne!(a.join().unwrap(), b.join().unwrap());
    });
    let now = Instant::now();
    assert!(run(&shared.lock().unwrap(), request(now)).is_err());
}
