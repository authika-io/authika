//! Reserve before verification so parallel failures cannot outrun the budget.
use super::{Denied, Limiter, Risk};
use crate::realm::RealmState;
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};
use uuid::Uuid;

pub enum Outcome {
    Verified,
    Invalid,
    Unavailable,
}

struct Bucket {
    opened: Instant,
    reserved: u16,
}

/// Provision exactly once per trusted client, sharing the realm limiter.
pub struct FailureGuard<'a> {
    limiter: &'a Limiter,
    client: Uuid,
    duration: Duration,
    maximum: u16,
    capacity: usize,
    sources: Mutex<HashMap<Uuid, Bucket>>,
}

impl<'a> FailureGuard<'a> {
    pub fn new(
        limiter: &'a Limiter,
        client: Uuid,
        duration: Duration,
        maximum: u16,
        capacity: usize,
    ) -> Result<Self, Denied> {
        if duration.is_zero()
            || maximum == 0
            || !(1..=10_000).contains(&capacity)
            || !limiter
                .state
                .lock()
                .map_err(|_| Denied)?
                .clients
                .contains_key(&client)
        {
            return Err(Denied);
        }
        Ok(Self {
            limiter,
            client,
            duration,
            maximum,
            capacity,
            sources: Mutex::new(HashMap::new()),
        })
    }

    fn reserve(&self, source: Uuid) -> Result<Instant, Denied> {
        let mut sources = self.sources.lock().map_err(|_| Denied)?;
        let now = Instant::now();
        if sources.len() >= self.capacity && !sources.contains_key(&source) {
            sources.retain(|_, b| now.saturating_duration_since(b.opened) < self.duration);
            if sources.len() >= self.capacity {
                return Err(Denied);
            }
        }
        let bucket = sources.entry(source).or_insert(Bucket {
            opened: now,
            reserved: 0,
        });
        if now.checked_duration_since(bucket.opened).ok_or(Denied)? >= self.duration {
            *bucket = Bucket {
                opened: now,
                reserved: 0,
            };
        }
        if bucket.reserved >= self.maximum {
            return Err(Denied);
        }
        bucket.reserved += 1;
        Ok(bucket.opened)
    }

    /// The caller resolves the source independently of any account identifier.
    /// No password, username, or account-existence signal enters the counters.
    pub fn verify(
        &self,
        realm: Uuid,
        state: RealmState,
        client: Uuid,
        source: Uuid,
        risk: Option<Risk>,
        verify: impl FnOnce() -> Outcome,
    ) -> Result<(), Denied> {
        if source.is_nil() || client != self.client {
            return Err(Denied);
        }
        self.limiter.admit(realm, state, client, risk)?;
        let opened = self.reserve(source)?;
        // Do not hold a lock across the trusted verifier. Failure, cancellation
        // or an unavailable verifier consumes the reservation until expiry.
        if !matches!(verify(), Outcome::Verified) {
            return Err(Denied);
        }
        let mut sources = self.sources.lock().map_err(|_| Denied)?;
        let bucket = sources.get_mut(&source).ok_or(Denied)?;
        if bucket.opened != opened || opened.elapsed() >= self.duration {
            return Err(Denied);
        }
        bucket.reserved -= 1;
        if bucket.reserved == 0 {
            sources.remove(&source);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rate_limit::Limits;
    use RealmState::{Active, Disabled};

    const REALM: Uuid = Uuid::from_u128(1);
    const CLIENT: Uuid = Uuid::from_u128(2);
    const A: Uuid = Uuid::from_u128(3);
    const B: Uuid = Uuid::from_u128(4);
    const WINDOW: Duration = Duration::from_secs(30);
    fn limiter() -> Limiter {
        Limiter::new(
            REALM,
            Limits {
                window: WINDOW,
                realm: 100,
                client: 80,
                elevated: 40,
            },
            &[CLIENT],
        )
        .unwrap()
    }

    #[test]
    fn success_refunds_only_itself_and_other_origins_remain_eligible() {
        let l = limiter();
        let g = FailureGuard::new(&l, CLIENT, WINDOW, 2, 8).unwrap();
        let check = |source, outcome| {
            g.verify(REALM, Active, CLIENT, source, Some(Risk::Normal), || {
                outcome
            })
        };
        assert_eq!(check(A, Outcome::Invalid), Err(Denied));
        assert_eq!(check(A, Outcome::Verified), Ok(()));
        assert_eq!(check(A, Outcome::Unavailable), Err(Denied));
        assert_eq!(check(A, Outcome::Verified), Err(Denied));
        assert_eq!(check(B, Outcome::Verified), Ok(()));
        g.sources.lock().unwrap().get_mut(&A).unwrap().opened -= WINDOW;
        assert_eq!(check(A, Outcome::Verified), Ok(()));
    }

    #[test]
    fn scope_capacity_and_missing_risk_fail_before_verification() {
        let l = limiter();
        assert!(FailureGuard::new(&l, A, WINDOW, 1, 1).is_err());
        assert!(FailureGuard::new(&l, CLIENT, Duration::ZERO, 1, 1).is_err());
        let g = FailureGuard::new(&l, CLIENT, WINDOW, 1, 1).unwrap();
        for (realm, state, client, source, risk) in [
            (B, Active, CLIENT, A, Some(Risk::Normal)),
            (REALM, Disabled, CLIENT, A, Some(Risk::Normal)),
            (REALM, Active, A, A, Some(Risk::Normal)),
            (REALM, Active, CLIENT, Uuid::nil(), Some(Risk::Normal)),
            (REALM, Active, CLIENT, A, None),
        ] {
            assert_eq!(
                g.verify(realm, state, client, source, risk, || unreachable!()),
                Err(Denied)
            );
        }
        g.reserve(A).unwrap();
        assert!(g.reserve(B).is_err());
        assert!(g.reserve(A).is_err());
        g.sources.lock().unwrap().get_mut(&A).unwrap().opened -= WINDOW;
        assert!(g.reserve(B).is_ok());
    }

    #[test]
    fn competing_requests_cannot_overspend_or_refund_another_window() {
        let l = limiter();
        let g = FailureGuard::new(&l, CLIENT, WINDOW, 1, 4).unwrap();
        let sync = std::sync::Barrier::new(2);
        let check =
            |f: fn() -> Outcome| g.verify(REALM, Active, CLIENT, A, Some(Risk::Elevated), f);
        std::thread::scope(|s| {
            let first = s.spawn(|| {
                g.verify(REALM, Active, CLIENT, A, Some(Risk::Normal), || {
                    sync.wait();
                    sync.wait();
                    Outcome::Verified
                })
            });
            sync.wait();
            assert_eq!(check(|| unreachable!()), Err(Denied));
            g.sources.lock().unwrap().get_mut(&A).unwrap().opened -= WINDOW;
            assert_eq!(check(|| Outcome::Invalid), Err(Denied));
            sync.wait();
            assert_eq!(first.join().unwrap(), Err(Denied));
            assert_eq!(check(|| unreachable!()), Err(Denied));
        });
    }
}
