//! Single-writer MFA state. A trusted service supplies verified session and factor evidence.
use crate::{
    password_policy::history::{Account, Denied},
    realm::RealmState,
};
use argon2::password_hash::{
    rand_core::{OsRng, RngCore},
    Output,
};
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};
use uuid::Uuid;

const COUNT: usize = 8;
const WINDOW: Duration = Duration::from_secs(300);

/// Require a live session with a verified primary identity. No wire deserialization.
/// None from the session service (including an outage) must never be treated as evidence.
#[derive(Clone, Copy)]
pub struct Session {
    pub account: Account,
    pub realm_state: RealmState,
    pub id: Uuid,
    pub revision: u64,
    pub reauthenticated: Option<Instant>,
    /// Present only when that same reauthentication proved this enrolled factor.
    pub proven_factor: Option<Uuid>,
}

/// Deliver privately once. No Clone, Debug, Display or serialization.
pub struct Issued(Vec<String>);
impl Issued {
    pub fn into_codes(self) -> Vec<String> {
        self.0
    }
}

fn digest(code: &str) -> Result<Output, Denied> {
    if code.len() != 32
        || !code
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Denied);
    }
    Output::new(&Sha256::digest(code.as_bytes())).map_err(|_| Denied)
}

fn generate() -> Result<(Issued, Vec<Output>), Denied> {
    let mut codes = Vec::with_capacity(COUNT);
    let mut hashes = Vec::with_capacity(COUNT);
    for _ in 0..COUNT {
        let mut bytes = [0u8; 16];
        OsRng.try_fill_bytes(&mut bytes).map_err(|_| Denied)?;
        let code = format!("{:032x}", u128::from_be_bytes(bytes));
        let hash = digest(&code)?;
        if hashes.contains(&hash) {
            return Err(Denied);
        }
        codes.push(code);
        hashes.push(hash);
    }
    Ok((Issued(codes), hashes))
}

/// The policy service must authorize the actor and evaluate mandatory MFA.
/// A missing or unavailable policy must never default to allowing removal.
pub enum LastFactor {
    Required,
    MayRemove,
}

struct Pending {
    session: Uuid,
    factor: Uuid,
    expires: Instant,
}

/// One factor per account in this rehearsal. Removal requires permission from
/// the caller's MFA policy in addition to fresh proof of the current factor.
pub struct Enrollment {
    account: Account,
    revision: u64,
    observed: Instant,
    pending: Option<Pending>,
    active: Option<Uuid>,
    codes: Vec<Output>,
}

impl Enrollment {
    /// Provision once, never on a failed lookup.
    pub fn new(account: Account, now: Instant) -> Result<Self, Denied> {
        if account.realm.is_nil() || account.user.is_nil() {
            return Err(Denied);
        }
        Ok(Self {
            account,
            revision: 0,
            observed: now,
            pending: None,
            active: None,
            codes: Vec::new(),
        })
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    fn authorize(
        &mut self,
        session: Option<Session>,
        now: Instant,
        management: bool,
    ) -> Result<Session, Denied> {
        let s = session.ok_or(Denied)?;
        if s.account != self.account
            || s.id.is_nil()
            || s.realm_state != RealmState::Active
            || s.revision != self.revision
            || self.revision == u64::MAX
            || now < self.observed
        {
            return Err(Denied);
        }
        self.observed = now;
        if management {
            let at = s.reauthenticated.ok_or(Denied)?;
            if now.checked_duration_since(at).ok_or(Denied)? >= WINDOW
                || s.proven_factor != self.active
            {
                return Err(Denied);
            }
        }
        Ok(s)
    }

    /// The caller reserves a fresh factor ID. No credential becomes active here.
    pub fn begin(
        &mut self,
        session: Option<Session>,
        factor: Uuid,
        now: Instant,
    ) -> Result<(), Denied> {
        let s = self.authorize(session, now, true)?;
        if factor.is_nil()
            || self.active.is_some()
            || self.pending.as_ref().is_some_and(|p| now < p.expires)
        {
            return Err(Denied);
        }
        self.pending = Some(Pending {
            session: s.id,
            factor,
            expires: now.checked_add(WINDOW).ok_or(Denied)?,
        });
        self.revision += 1;
        Ok(())
    }

    pub fn cancel(&mut self, session: Option<Session>, now: Instant) -> Result<(), Denied> {
        let s = self.authorize(session, now, true)?;
        let pending = self.pending.as_ref().ok_or(Denied)?;
        if pending.session != s.id || now >= pending.expires {
            return Err(Denied);
        }
        self.pending = None;
        self.revision += 1;
        Ok(())
    }

    /// Invoke a trusted possession verifier only after checking the pending ceremony.
    /// The verifier must check the evidence against the supplied session, revision
    /// and exact factor. Invalid evidence and verifier outages both return Denied.
    pub fn confirm(
        &mut self,
        session: Option<Session>,
        verify: impl FnOnce(Session, Uuid) -> Result<Uuid, Denied>,
        now: Instant,
    ) -> Result<Issued, Denied> {
        let s = self.authorize(session, now, true)?;
        let pending = self.pending.as_ref().ok_or(Denied)?;
        if pending.session != s.id || now >= pending.expires {
            return Err(Denied);
        }
        if verify(s, pending.factor)? != pending.factor {
            return Err(Denied);
        }
        let (issued, hashes) = generate()?;
        self.active = Some(pending.factor);
        self.pending = None;
        self.codes = hashes;
        self.revision += 1;
        Ok(issued)
    }

    pub fn replace_codes(
        &mut self,
        session: Option<Session>,
        now: Instant,
    ) -> Result<Issued, Denied> {
        self.authorize(session, now, true)?;
        self.active.ok_or(Denied)?;
        let (issued, hashes) = generate()?;
        self.codes = hashes;
        self.revision += 1;
        Ok(issued)
    }

    /// Resolve permission for this active factor under the same exclusive access.
    pub fn remove(
        &mut self,
        session: Option<Session>,
        policy: impl FnOnce(Session, Uuid) -> Result<LastFactor, Denied>,
        now: Instant,
    ) -> Result<(), Denied> {
        let s = self.authorize(session, now, true)?;
        let factor = self.active.ok_or(Denied)?;
        if !matches!(policy(s, factor)?, LastFactor::MayRemove) {
            return Err(Denied);
        }
        self.active = None;
        self.codes.clear();
        self.revision += 1;
        Ok(())
    }

    /// One recovery step only. Never count recovery as proof of the enrolled factor.
    pub fn redeem(
        &mut self,
        session: Option<Session>,
        code: &str,
        now: Instant,
    ) -> Result<(), Denied> {
        self.authorize(session, now, false)?;
        self.active.ok_or(Denied)?;
        let candidate = digest(code)?;
        let before = self.codes.len();
        // Compare every remaining digest using Output's constant-time equality.
        self.codes.retain(|stored| stored != &candidate);
        if self.codes.len() == before {
            return Err(Denied);
        }
        self.revision += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const FACTOR: Uuid = Uuid::from_u128(4);

    fn fixture() -> (Enrollment, Session, Instant) {
        let now = Instant::now();
        let account = Account {
            realm: Uuid::from_u128(1),
            user: Uuid::from_u128(2),
        };
        let s = Session {
            account,
            realm_state: RealmState::Active,
            id: Uuid::from_u128(3),
            revision: 0,
            reauthenticated: Some(now),
            proven_factor: None,
        };
        (Enrollment::new(account, now).unwrap(), s, now)
    }

    fn possession(session: Session, factor: Uuid) -> Result<Uuid, Denied> {
        if session.id == Uuid::from_u128(3) && session.revision == 1 && factor == FACTOR {
            Ok(factor)
        } else {
            Err(Denied)
        }
    }

    fn permit(_: Session, _: Uuid) -> Result<LastFactor, Denied> {
        Ok(LastFactor::MayRemove)
    }

    fn enrolled() -> (Enrollment, Session, Instant, Vec<String>) {
        let (mut state, mut s, now) = fixture();
        state.begin(Some(s), FACTOR, now).unwrap();
        s.revision = state.revision();
        let codes = state
            .confirm(Some(s), possession, now)
            .unwrap()
            .into_codes();
        s.revision = state.revision();
        (state, s, now, codes)
    }

    #[test]
    fn enrollment_requires_recent_evidence_and_respects_cancellation() {
        let (mut state, mut s, now) = fixture();
        assert!(state.begin(None, FACTOR, now).is_err());
        assert!(state
            .begin(
                Some(Session {
                    reauthenticated: None,
                    ..s
                }),
                FACTOR,
                now
            )
            .is_err());
        assert!(state
            .begin(
                Some(Session {
                    reauthenticated: Some(now + WINDOW),
                    ..s
                }),
                FACTOR,
                now
            )
            .is_err());
        state.begin(Some(s), FACTOR, now).unwrap();
        s.revision = state.revision();
        let other = Some(Session {
            id: Uuid::from_u128(6),
            ..s
        });
        assert!(state.confirm(other, possession, now).is_err());
        assert!(state.cancel(other, now).is_err());
        assert!(state.confirm(Some(s), |_, _| Err(Denied), now).is_err());
        assert!(state
            .confirm(Some(s), |_, _| Ok(Uuid::new_v4()), now)
            .is_err());
        state.cancel(Some(s), now).unwrap();
        s.revision = state.revision();
        assert!(state.confirm(Some(s), possession, now).is_err());
        state.begin(Some(s), FACTOR, now).unwrap();
        s.revision = state.revision();
        s.reauthenticated = Some(now + WINDOW);
        assert_eq!(state.cancel(Some(s), now + WINDOW), Err(Denied));
        assert!(state
            .confirm(Some(s), |_, _| unreachable!(), now + WINDOW)
            .is_err());
        assert!(state.confirm(Some(s), possession, now).is_err());
    }

    #[test]
    fn invalid_scope_outage_and_failed_removal_preserve_codes() {
        let (mut state, mut s, now, codes) = enrolled();
        let foreign = Uuid::from_u128(8);
        for session in [
            None,
            Some(Session {
                realm_state: RealmState::Disabled,
                ..s
            }),
            Some(Session {
                account: Account {
                    realm: foreign,
                    ..s.account
                },
                ..s
            }),
            Some(Session {
                account: Account {
                    user: foreign,
                    ..s.account
                },
                ..s
            }),
        ] {
            assert_eq!(state.redeem(session, &codes[0], now), Err(Denied));
        }
        assert_eq!(
            format!("{:?}", state.redeem(Some(s), "private", now)),
            "Err(Denied)"
        );
        assert_eq!(state.remove(Some(s), permit, now), Err(Denied));
        assert!(state.replace_codes(Some(s), now).is_err());
        s.reauthenticated = None;
        assert_eq!(codes.len(), COUNT);
        for code in codes {
            assert_eq!(code.len(), 32);
            state.redeem(Some(s), &code, now).unwrap();
            s.revision = state.revision();
            assert!(state.redeem(Some(s), &code, now).is_err());
        }
    }

    #[test]
    fn replacement_and_removal_revoke_old_codes() {
        let (mut state, mut s, now, codes) = enrolled();
        s.proven_factor = Some(FACTOR);
        let fresh = state.replace_codes(Some(s), now).unwrap().into_codes();
        assert!(state.remove(Some(s), permit, now).is_err());
        s.revision = state.revision();
        assert!(state.redeem(Some(s), &codes[0], now).is_err());
        assert!(state
            .remove(
                Some(Session {
                    proven_factor: Some(Uuid::nil()),
                    ..s
                }),
                permit,
                now
            )
            .is_err());
        assert!(state.remove(Some(s), permit, now + WINDOW).is_err());
        s.reauthenticated = Some(now + WINDOW);
        state.remove(Some(s), permit, now + WINDOW).unwrap();
        s.revision = state.revision();
        assert!(state.redeem(Some(s), &fresh[0], now + WINDOW).is_err());
    }

    #[test]
    fn simultaneous_redemption_has_one_winner() {
        let (state, s, now, codes) = enrolled();
        let locked = std::sync::Mutex::new(state);
        let attempt = || {
            let mut store = locked.lock().unwrap();
            let live = Session {
                revision: store.revision(),
                ..s
            };
            store.redeem(Some(live), &codes[0], now).is_ok()
        };
        std::thread::scope(|scope| {
            let first = scope.spawn(attempt);
            let second = scope.spawn(attempt);
            assert_ne!(first.join().unwrap(), second.join().unwrap());
        });
    }

    #[test]
    fn cancellation_racing_confirmation_has_exactly_one_effect() {
        let (mut state, mut s, now) = fixture();
        state.begin(Some(s), FACTOR, now).unwrap();
        s.revision = state.revision();
        assert!(state.confirm(Some(s), |_, _| Err(Denied), now).is_err());
        assert_eq!(state.revision(), s.revision);
        let locked = std::sync::Mutex::new(state);
        let confirmed = std::thread::scope(|scope| {
            let confirm = scope.spawn(|| {
                locked
                    .lock()
                    .unwrap()
                    .confirm(Some(s), possession, now)
                    .is_ok()
            });
            let cancel = scope.spawn(|| locked.lock().unwrap().cancel(Some(s), now).is_ok());
            let won = confirm.join().unwrap();
            assert_ne!(won, cancel.join().unwrap());
            won
        });
        let mut state = locked.into_inner().unwrap();
        assert_eq!(state.revision(), s.revision + 1);
        assert!(state.pending.is_none());
        assert_eq!(state.active.is_some(), confirmed);
        assert_eq!(state.codes.len(), if confirmed { COUNT } else { 0 });
        assert!(state.confirm(Some(s), |_, _| unreachable!(), now).is_err());
        assert!(state.cancel(Some(s), now).is_err());
    }

    #[test]
    fn mandatory_factor_and_policy_outages_preserve_all_credentials() {
        let (mut state, mut s, now, codes) = enrolled();
        s.proven_factor = Some(FACTOR);
        let foreign = Session {
            account: Account {
                realm: Uuid::new_v4(),
                ..s.account
            },
            ..s
        };
        for actor in [
            None,
            Some(foreign),
            Some(Session {
                reauthenticated: None,
                ..s
            }),
        ] {
            assert_eq!(state.remove(actor, |_, _| unreachable!(), now), Err(Denied));
        }
        assert_eq!(
            state.remove(
                Some(s),
                |actor, target| {
                    assert!(actor.account == s.account);
                    assert_eq!(actor.id, s.id);
                    assert_eq!(actor.revision, s.revision);
                    assert_eq!(target, FACTOR);
                    Ok(LastFactor::Required)
                },
                now
            ),
            Err(Denied)
        );
        assert_eq!(state.remove(Some(s), |_, _| Err(Denied), now), Err(Denied));
        assert_eq!(state.revision(), s.revision);
        assert_eq!(state.active, Some(FACTOR));
        assert_eq!(state.codes.len(), COUNT);
        state.redeem(Some(s), &codes[0], now).unwrap();
    }

    #[test]
    fn removal_racing_recovery_consumes_one_revision() {
        let (state, mut s, now, codes) = enrolled();
        s.proven_factor = Some(FACTOR);
        let locked = std::sync::Mutex::new(state);
        let removed = std::thread::scope(|scope| {
            let remove = scope.spawn(|| locked.lock().unwrap().remove(Some(s), permit, now));
            let redeem = scope.spawn(|| locked.lock().unwrap().redeem(Some(s), &codes[0], now));
            let won = remove.join().unwrap().is_ok();
            assert_ne!(won, redeem.join().unwrap().is_ok());
            won
        });
        let mut state = locked.into_inner().unwrap();
        assert_eq!(state.revision(), s.revision + 1);
        assert_eq!(state.codes.len(), if removed { 0 } else { COUNT - 1 });
        s.revision = state.revision();
        assert_eq!(state.redeem(Some(s), &codes[0], now), Err(Denied));
    }
}
