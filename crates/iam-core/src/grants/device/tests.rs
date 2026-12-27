use super::*;
use std::{sync::Mutex, thread};
use RealmState::Active;

const REALM: Uuid = Uuid::from_u128(1);
const TV: Uuid = Uuid::from_u128(2);
const TICK: Duration = Duration::from_nanos(1);

fn client(id: Uuid) -> Client {
    Client {
        realm: REALM,
        id,
        state: Active,
        enabled: true,
        scopes: Scopes::parse("profile orders:read").unwrap(),
    }
}

fn session(id: u128) -> Session {
    Session {
        account: Account {
            realm: REALM,
            user: Uuid::from_u128(100 + id),
        },
        realm_state: Active,
        id: Uuid::from_u128(200 + id),
        revision: 1,
        reauthenticated: None,
        proven_factor: None,
    }
}

struct Status(Result<bool, Denied>);
impl Authority for Status {
    fn permits(&self, _: &Grant) -> Result<bool, Denied> {
        match self.0 {
            Ok(v) => Ok(v),
            Err(_) => Err(Denied),
        }
    }
}
const LIVE: Status = Status(Ok(true));

fn start() -> (DeviceGrants, Issued, Instant) {
    let now = Instant::now();
    let mut grants = DeviceGrants::new(REALM).unwrap();
    let issued = grants.begin(&client(TV), "profile", now).unwrap();
    (grants, issued, now)
}

fn approve(grants: &mut DeviceGrants, issued: &Issued, by: Session, now: Instant) {
    let review = grants.review(by, issued.user_code(), now).unwrap();
    assert!(review.client == TV && review.scopes == Scopes::parse("profile").unwrap());
    grants.decide(by, review.id, Choice::Approve, now).unwrap();
}

#[test]
fn approval_yields_one_bound_grant_and_replay_is_denied() {
    let (mut grants, issued, now) = start();
    let code = *issued.device_code();
    assert_eq!(
        grants.poll(&client(TV), &code, &LIVE, now).err(),
        Some(PollError::Pending)
    );
    approve(&mut grants, &issued, session(1), now);
    let grant = grants
        .poll(&client(TV), &code, &LIVE, now + INTERVAL)
        .unwrap();
    assert!(grant.account == session(1).account);
    assert!(grant.session == session(1).id && grant.session_revision == 1);
    assert!(grant.realm == REALM && grant.client == TV);
    assert!(grant.scopes == Scopes::parse("profile").unwrap());
    assert_eq!(
        grants
            .poll(&client(TV), &code, &LIVE, now + INTERVAL * 2)
            .err(),
        Some(PollError::Denied)
    );
    // The user code is spent too.
    assert!(grants
        .review(session(1), issued.user_code(), now + INTERVAL * 2)
        .is_err());
}

#[test]
fn codes_are_random_typeable_and_normalized() {
    let (mut grants, first, now) = start();
    let second = grants.begin(&client(TV), "profile", now).unwrap();
    assert!(first.device_code() != second.device_code());
    assert_ne!(first.user_code(), second.user_code());
    let shown = first.user_code();
    assert_eq!(shown.len(), 9);
    assert_eq!(shown.as_bytes()[4], b'-');
    assert!(shown
        .bytes()
        .filter(|b| *b != b'-')
        .all(|b| b"BCDFGHJKLMNPQRSTVWXZ".contains(&b)));
    let typed = shown.to_lowercase().replace('-', " ");
    assert!(grants.review(session(1), &typed, now).is_ok());
    assert_eq!(first.expires_in(), LIFETIME);
    assert_eq!(first.interval(), INTERVAL);
}

#[test]
fn early_polls_slow_down_and_raise_the_interval() {
    let (mut grants, issued, now) = start();
    let code = *issued.device_code();
    let poll = |g: &mut DeviceGrants, at| g.poll(&client(TV), &code, &LIVE, at).err();
    assert_eq!(poll(&mut grants, now), Some(PollError::Pending));
    // Approval cannot bypass the interval.
    approve(&mut grants, &issued, session(1), now);
    let early = now + INTERVAL - TICK;
    assert_eq!(poll(&mut grants, early), Some(PollError::SlowDown));
    let raised = early + INTERVAL * 2;
    assert_eq!(poll(&mut grants, raised - TICK), Some(PollError::SlowDown));
    // The second violation raised it again, counted from that attempt.
    let next = raised - TICK + INTERVAL * 3;
    assert_eq!(poll(&mut grants, next), None);
}

#[test]
fn expiry_is_exclusive_for_every_party() {
    let (mut grants, issued, now) = start();
    let code = *issued.device_code();
    let end = now + LIFETIME;
    assert!(grants.review(session(1), issued.user_code(), end).is_err());
    let review = grants
        .review(session(1), issued.user_code(), end - TICK)
        .unwrap();
    assert!(grants
        .decide(session(1), review.id, Choice::Approve, end)
        .is_err());
    assert_eq!(
        grants.poll(&client(TV), &code, &LIVE, end).err(),
        Some(PollError::Expired)
    );
    assert_eq!(
        grants.poll(&client(TV), &code, &LIVE, end).err(),
        Some(PollError::Denied)
    );
}

#[test]
fn approved_code_still_expires() {
    let (mut grants, issued, now) = start();
    approve(&mut grants, &issued, session(1), now);
    assert_eq!(
        grants
            .poll(&client(TV), issued.device_code(), &LIVE, now + LIFETIME)
            .err(),
        Some(PollError::Expired)
    );
}

#[test]
fn refusal_is_terminal() {
    let (mut grants, issued, now) = start();
    let review = grants.review(session(1), issued.user_code(), now).unwrap();
    grants
        .decide(session(1), review.id, Choice::Refuse, now)
        .unwrap();
    assert!(grants
        .decide(session(1), review.id, Choice::Approve, now)
        .is_err());
    let code = issued.device_code();
    assert_eq!(
        grants.poll(&client(TV), code, &LIVE, now).err(),
        Some(PollError::Refused)
    );
    assert_eq!(
        grants.poll(&client(TV), code, &LIVE, now + INTERVAL).err(),
        Some(PollError::Denied)
    );
}

#[test]
fn foreign_clients_and_realms_have_no_effect() {
    let (mut grants, issued, now) = start();
    let code = *issued.device_code();
    let other = client(Uuid::from_u128(3));
    let mut foreign = client(TV);
    foreign.realm = Uuid::from_u128(9);
    let mut disabled = client(TV);
    disabled.enabled = false;
    let mut closed = client(TV);
    closed.state = RealmState::Disabled;
    for bad in [&other, &foreign, &disabled, &closed] {
        assert_eq!(
            grants.poll(bad, &code, &LIVE, now).err(),
            Some(PollError::Denied)
        );
    }
    for bad in [&foreign, &disabled, &closed] {
        assert!(grants.begin(bad, "profile", now).is_err());
    }
    let mut outsider = session(1);
    outsider.account.realm = foreign.realm;
    let mut inactive = session(1);
    inactive.realm_state = RealmState::Disabled;
    for bad in [outsider, inactive] {
        assert!(grants.review(bad, issued.user_code(), now).is_err());
    }
    // None of those polls counted against the real client.
    assert_eq!(
        grants.poll(&client(TV), &code, &LIVE, now).err(),
        Some(PollError::Pending)
    );
    let mut west = DeviceGrants::new(foreign.realm).unwrap();
    assert_eq!(
        west.poll(&foreign, &code, &LIVE, now).err(),
        Some(PollError::Denied)
    );
    assert!(west.review(outsider, issued.user_code(), now).is_err());
}

#[test]
fn only_the_reviewing_session_can_decide() {
    let (mut grants, issued, now) = start();
    let review = grants.review(session(1), issued.user_code(), now).unwrap();
    assert!(grants.review(session(2), issued.user_code(), now).is_err());
    for by in [session(2), {
        let mut stale = session(1);
        stale.revision = 2;
        stale
    }] {
        assert!(grants.decide(by, review.id, Choice::Approve, now).is_err());
    }
    // Reloading the page keeps the same review.
    let again = grants.review(session(1), issued.user_code(), now).unwrap();
    assert!(again.id == review.id);
    assert!(grants
        .decide(session(1), review.id, Choice::Approve, now)
        .is_ok());
}

#[test]
fn malformed_scope_and_code_are_denied() {
    let (mut grants, issued, now) = start();
    for scope in ["", "admin", "profile admin", "profile  orders:read"] {
        assert!(grants.begin(&client(TV), scope, now).is_err());
    }
    for code in [&[][..], &[0; 32], &issued.device_code()[..31]] {
        assert_eq!(
            grants.poll(&client(TV), code, &LIVE, now).err(),
            Some(PollError::Denied)
        );
    }
    assert!(DeviceGrants::new(Uuid::nil()).is_err());
}

#[test]
fn wrong_user_codes_are_limited_per_account_and_recover() {
    let (mut grants, issued, now) = start();
    for bad in ["", "AAAA-AAAA", "BBBB-BBBB", "sensitive", "BBBB-BBBB-B"] {
        let error = grants.review(session(1), bad, now).err().unwrap();
        assert_eq!(format!("{error:?}"), "Denied");
    }
    assert!(grants.review(session(1), issued.user_code(), now).is_err());
    // A new session for the same account does not reset the budget.
    let mut fresh = session(1);
    fresh.id = Uuid::from_u128(999);
    assert!(grants.review(fresh, issued.user_code(), now).is_err());
    assert!(grants.review(session(2), issued.user_code(), now).is_ok());
    let later = now + LIFETIME;
    let next = grants.begin(&client(TV), "profile", later).unwrap();
    assert!(grants.review(session(1), next.user_code(), later).is_ok());
}

#[test]
fn outage_keeps_the_approval_but_a_revoked_account_spends_it() {
    let (mut grants, issued, now) = start();
    let code = *issued.device_code();
    approve(&mut grants, &issued, session(1), now);
    assert_eq!(
        grants
            .poll(&client(TV), &code, &Status(Err(Denied)), now)
            .err(),
        Some(PollError::Unavailable)
    );
    assert_eq!(
        grants
            .poll(&client(TV), &code, &Status(Ok(false)), now + INTERVAL)
            .err(),
        Some(PollError::Refused)
    );
    assert_eq!(
        grants
            .poll(&client(TV), &code, &LIVE, now + INTERVAL * 2)
            .err(),
        Some(PollError::Denied)
    );
    let (mut grants, issued, now) = start();
    approve(&mut grants, &issued, session(1), now);
    let code = issued.device_code();
    let _ = grants.poll(&client(TV), code, &Status(Err(Denied)), now);
    assert!(grants
        .poll(&client(TV), code, &LIVE, now + INTERVAL)
        .is_ok());
}

#[test]
fn capacity_is_bounded_per_client_and_expired_entries_are_released() {
    let (mut grants, _, now) = start();
    for _ in 1..MAX_PER_CLIENT {
        grants.begin(&client(TV), "profile", now).unwrap();
    }
    assert!(grants.begin(&client(TV), "profile", now).is_err());
    let other = client(Uuid::from_u128(3));
    assert!(grants.begin(&other, "profile", now).is_ok());
    assert!(grants.begin(&client(TV), "profile", now + LIFETIME).is_ok());
}

#[test]
fn clock_regression_is_denied() {
    let (mut grants, issued, now) = start();
    let later = now + INTERVAL;
    let code = issued.device_code();
    let _ = grants.poll(&client(TV), code, &LIVE, later);
    assert_eq!(
        grants.poll(&client(TV), code, &LIVE, now).err(),
        Some(PollError::Denied)
    );
}

#[test]
fn concurrent_polls_and_decisions_have_one_winner() {
    let (mut grants, issued, now) = start();
    let review = grants.review(session(1), issued.user_code(), now).unwrap();
    let shared = Mutex::new(grants);
    let race = |f: &(dyn Fn() -> bool + Sync)| {
        thread::scope(|s| {
            let workers: Vec<_> = (0..4).map(|_| s.spawn(f)).collect();
            let wins = workers
                .into_iter()
                .filter_map(|w| w.join().unwrap().then_some(()));
            wins.count()
        })
    };
    let decide = || {
        shared
            .lock()
            .unwrap()
            .decide(session(1), review.id, Choice::Approve, now)
            .is_ok()
    };
    assert_eq!(race(&decide), 1);
    let poll = || {
        shared
            .lock()
            .unwrap()
            .poll(&client(TV), issued.device_code(), &LIVE, now)
            .is_ok()
    };
    assert_eq!(race(&poll), 1);
}
