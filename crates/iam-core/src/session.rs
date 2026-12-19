//! Single-process session deadlines. The caller authenticates and authorizes
//! the request before supplying a trusted realm and sampling the clock.
use std::time::{Duration, Instant};
use uuid::Uuid;

#[derive(Debug, PartialEq, Eq)]
pub struct InvalidPolicy;

#[derive(Debug, PartialEq, Eq)]
pub struct SessionDenied;

pub struct SessionPolicy {
    realm: Uuid,
    idle: Duration,
    absolute: Duration,
}

impl SessionPolicy {
    pub fn new(realm: Uuid, idle: Duration, absolute: Duration) -> Result<Self, InvalidPolicy> {
        if realm.is_nil() || idle.is_zero() || idle > absolute {
            return Err(InvalidPolicy);
        }
        Ok(Self {
            realm,
            idle,
            absolute,
        })
    }

    /// Pin the trusted realm policy at sign-in. Reject unrepresentable deadlines.
    pub fn start(&self, now: Instant) -> Result<SessionLifetime, InvalidPolicy> {
        Ok(SessionLifetime {
            realm: self.realm,
            idle: self.idle,
            absolute_deadline: now.checked_add(self.absolute).ok_or(InvalidPolicy)?,
            last_activity: now,
            observed: Some(now),
        })
    }
}

/// Keep one authoritative instance per session. A denied clock observation
/// permanently closes the lifetime. Foreign realms cannot mutate it.
pub struct SessionLifetime {
    realm: Uuid,
    idle: Duration,
    absolute_deadline: Instant,
    last_activity: Instant,
    observed: Option<Instant>,
}

impl SessionLifetime {
    /// Status checks never count as activity. Sample time under the session lock.
    pub fn check(&mut self, realm: Uuid, now: Instant) -> Result<(), SessionDenied> {
        if realm != self.realm {
            return Err(SessionDenied);
        }
        let previous = self.observed.take().ok_or(SessionDenied)?;
        if now < previous
            || now >= self.absolute_deadline
            || now.duration_since(self.last_activity) >= self.idle
        {
            return Err(SessionDenied);
        }
        self.observed = Some(now);
        Ok(())
    }

    /// Only call for successful, authorized activity that can extend idle time.
    pub fn record_activity(&mut self, realm: Uuid, now: Instant) -> Result<(), SessionDenied> {
        self.check(realm, now)?;
        self.last_activity = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::Mutex, thread};

    const EAST: Uuid = Uuid::from_u128(1);
    const WEST: Uuid = Uuid::from_u128(2);
    const IDLE: Duration = Duration::from_secs(600);
    const LIMIT: Duration = Duration::from_secs(1800);
    const TICK: Duration = Duration::from_nanos(1);

    fn session(start: Instant) -> SessionLifetime {
        SessionPolicy::new(EAST, IDLE, LIMIT)
            .unwrap()
            .start(start)
            .unwrap()
    }

    #[test]
    fn rejects_invalid_scope_and_deadlines() {
        for (realm, idle, absolute) in [
            (Uuid::nil(), IDLE, LIMIT),
            (EAST, Duration::ZERO, LIMIT),
            (EAST, IDLE, Duration::ZERO),
            (EAST, LIMIT, IDLE),
        ] {
            assert!(SessionPolicy::new(realm, idle, absolute).is_err());
        }
        let policy = SessionPolicy::new(EAST, IDLE, Duration::MAX).unwrap();
        assert!(policy.start(Instant::now()).is_err());
    }

    #[test]
    fn checks_and_foreign_requests_do_not_extend_idle() {
        let start = Instant::now();
        let mut life = session(start);
        assert_eq!(life.check(WEST, start + LIMIT), Err(SessionDenied));
        assert_eq!(
            life.record_activity(WEST, start + IDLE - TICK),
            Err(SessionDenied)
        );
        life.check(EAST, start + IDLE - TICK).unwrap();
        assert_eq!(life.record_activity(EAST, start + IDLE), Err(SessionDenied));
        assert_eq!(life.check(EAST, start), Err(SessionDenied));
    }

    #[test]
    fn successful_activity_slides_idle_but_never_absolute() {
        let start = Instant::now();
        let mut life = session(start);
        for n in 1..=5 {
            life.record_activity(EAST, start + Duration::from_secs(300 * n))
                .unwrap();
        }
        life.record_activity(EAST, start + LIMIT - TICK).unwrap();
        assert_eq!(life.check(EAST, start + LIMIT), Err(SessionDenied));
    }

    #[test]
    fn equal_samples_are_valid_but_regression_is_terminal() {
        let start = Instant::now();
        let mut life = session(start);
        life.check(EAST, start + TICK).unwrap();
        life.check(EAST, start + TICK).unwrap();
        assert_eq!(life.record_activity(EAST, start), Err(SessionDenied));
        assert_eq!(life.check(EAST, start + TICK), Err(SessionDenied));
    }

    #[test]
    fn concurrent_activity_at_expiry_cannot_revive_session() {
        let start = Instant::now();
        let life = Mutex::new(session(start));
        thread::scope(|scope| {
            let attempt = || life.lock().unwrap().record_activity(EAST, start + IDLE);
            let first = scope.spawn(attempt);
            let second = scope.spawn(attempt);
            assert_eq!(first.join().unwrap(), Err(SessionDenied));
            assert_eq!(second.join().unwrap(), Err(SessionDenied));
        });
    }
}
