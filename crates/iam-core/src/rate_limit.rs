//! Single-process admission control for a trusted realm and registered clients.
pub mod failures;
use crate::realm::RealmState;
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};
use uuid::Uuid;

#[derive(Clone, Copy)]
pub enum Risk {
    Normal,
    Elevated,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Denied;

#[derive(Clone, Copy)]
pub struct Limits {
    pub window: Duration,
    pub realm: u32,
    pub client: u32,
    pub elevated: u32,
}

#[derive(Default)]
struct Usage {
    total: u32,
    elevated: u32,
}

struct Window {
    since: Instant,
    total: u32,
    clients: HashMap<Uuid, Usage>,
}

pub struct Limiter {
    realm: Uuid,
    limits: Limits,
    state: Mutex<Window>,
}

impl Limiter {
    /// Build once from a verified registry. Unknown clients never allocate counters.
    pub fn new(realm: Uuid, limits: Limits, clients: &[Uuid]) -> Result<Self, Denied> {
        if realm.is_nil()
            || limits.window.is_zero()
            || limits.elevated == 0
            || limits.elevated > limits.client
            || limits.client > limits.realm
            || clients.is_empty()
            || clients.len() > 10000
        {
            return Err(Denied);
        }
        let mut counters = HashMap::new();
        for &client in clients {
            if client.is_nil() || counters.insert(client, Usage::default()).is_some() {
                return Err(Denied);
            }
        }
        Ok(Self {
            realm,
            limits,
            state: Mutex::new(Window {
                since: Instant::now(),
                total: 0,
                clients: counters,
            }),
        })
    }

    /// Missing trusted risk data or unavailable state fails closed.
    pub fn admit(
        &self,
        realm: Uuid,
        state: RealmState,
        client: Uuid,
        risk: Option<Risk>,
    ) -> Result<(), Denied> {
        if realm != self.realm || state.require_active().is_err() {
            return Err(Denied);
        }
        let risk = risk.ok_or(Denied)?;
        let mut window = self.state.lock().map_err(|_| Denied)?;
        window.charge(self.limits, client, risk, Instant::now())
    }
}

impl Window {
    fn charge(
        &mut self,
        limits: Limits,
        client: Uuid,
        risk: Risk,
        now: Instant,
    ) -> Result<(), Denied> {
        if !self.clients.contains_key(&client) {
            return Err(Denied);
        }
        if now.checked_duration_since(self.since).ok_or(Denied)? >= limits.window {
            self.since = now;
            self.total = 0;
            for usage in self.clients.values_mut() {
                *usage = Usage::default();
            }
        }
        let usage = self.clients.get_mut(&client).ok_or(Denied)?;
        let elevated = matches!(risk, Risk::Elevated);
        if self.total >= limits.realm
            || usage.total >= limits.client
            || (elevated && usage.elevated >= limits.elevated)
        {
            return Err(Denied);
        }
        self.total += 1;
        usage.total += 1;
        usage.elevated += u32::from(elevated);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use RealmState::{Active, Disabled};
    const R: Uuid = Uuid::from_u128(1);
    const A: Uuid = Uuid::from_u128(2);
    const B: Uuid = Uuid::from_u128(3);
    const LIMITS: Limits = Limits {
        window: Duration::from_secs(60),
        realm: 3,
        client: 2,
        elevated: 1,
    };

    #[test]
    fn rejects_bad_configuration_scope_and_missing_risk() {
        for clients in [&[][..], &[A, A], &[Uuid::nil()]] {
            assert!(Limiter::new(R, LIMITS, clients).is_err());
        }
        assert!(Limiter::new(
            R,
            Limits {
                elevated: 3,
                ..LIMITS
            },
            &[A]
        )
        .is_err());
        let limiter = Limiter::new(R, LIMITS, &[A]).unwrap();
        for (realm, state, client) in [(B, Active, A), (R, Disabled, A), (R, Active, B)] {
            assert_eq!(
                limiter.admit(realm, state, client, Some(Risk::Normal)),
                Err(Denied)
            );
        }
        assert_eq!(limiter.admit(R, Active, A, None), Err(Denied));
        assert_eq!(limiter.state.lock().unwrap().total, 0);
    }

    #[test]
    fn budgets_are_atomic_and_reset_only_at_boundary() {
        let limiter = Limiter::new(R, LIMITS, &[A, B]).unwrap();
        let mut w = limiter.state.lock().unwrap();
        let start = w.since;
        let end = start + LIMITS.window;
        assert_eq!(
            w.charge(LIMITS, A, Risk::Normal, start - Duration::from_nanos(1)),
            Err(Denied)
        );
        w.charge(LIMITS, A, Risk::Elevated, start).unwrap();
        assert_eq!(w.charge(LIMITS, A, Risk::Elevated, start), Err(Denied));
        w.charge(LIMITS, A, Risk::Normal, start).unwrap();
        assert_eq!(w.charge(LIMITS, A, Risk::Normal, start), Err(Denied));
        w.charge(LIMITS, B, Risk::Normal, start).unwrap();
        assert_eq!(
            w.charge(LIMITS, B, Risk::Normal, end - Duration::from_nanos(1)),
            Err(Denied)
        );
        w.charge(LIMITS, A, Risk::Elevated, end).unwrap();
        assert_eq!(w.total, 1);
    }

    #[test]
    fn contention_and_poison_fail_closed() {
        let l = Limiter::new(R, LIMITS, &[A, B]).unwrap();
        std::thread::scope(|s| {
            let jobs: Vec<_> = (0..16)
                .map(|i| {
                    let client = if i % 2 == 0 { A } else { B };
                    let limiter = &l;
                    s.spawn(move || limiter.admit(R, Active, client, Some(Risk::Normal)))
                })
                .collect();
            assert_eq!(
                jobs.into_iter()
                    .map(|j| j.join().unwrap())
                    .filter(Result::is_ok)
                    .count(),
                3
            );
            assert!(s
                .spawn(|| {
                    let _guard = l.state.lock().unwrap();
                    panic!("synthetic outage")
                })
                .join()
                .is_err());
        });
        assert_eq!(l.admit(R, Active, A, Some(Risk::Normal)), Err(Denied));
    }
}
