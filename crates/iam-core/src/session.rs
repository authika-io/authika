//! Single-process session deadlines. The caller authenticates and authorizes
//! the request before supplying a trusted realm and sampling the clock.
use std::sync::Mutex;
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

    /// Create once per authorized sign-in and share this record across workers.
    pub fn start_scoped(&self, session_id: Uuid) -> Result<ScopedSession, InvalidPolicy> {
        if session_id.is_nil() {
            return Err(InvalidPolicy);
        }
        Ok(ScopedSession {
            session_id,
            lifetime: Mutex::new(self.start(Instant::now())?),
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

/// One authoritative, process-local record. Resolve the ID and authorize the
/// operation before calling these methods. Never treat an ID as a credential.
pub struct ScopedSession {
    session_id: Uuid,
    lifetime: Mutex<SessionLifetime>,
}

impl ScopedSession {
    fn lock(
        &self,
        realm: Uuid,
        session_id: Uuid,
    ) -> Result<std::sync::MutexGuard<'_, SessionLifetime>, SessionDenied> {
        if self.session_id != session_id {
            return Err(SessionDenied);
        }
        let life = self.lifetime.lock().map_err(|_| SessionDenied)?;
        if realm != life.realm {
            return Err(SessionDenied);
        }
        Ok(life)
    }

    /// Passive checks see revocation immediately, including after a refresh.
    pub fn check(&self, realm: Uuid, session_id: Uuid) -> Result<(), SessionDenied> {
        let mut life = self.lock(realm, session_id)?;
        life.check(realm, Instant::now())
    }

    /// Record a validated refresh in the same critical section as the expiry
    /// check. This updates activity only and does not issue or verify tokens.
    pub fn record_refresh(&self, realm: Uuid, session_id: Uuid) -> Result<(), SessionDenied> {
        let mut life = self.lock(realm, session_id)?;
        life.record_activity(realm, Instant::now())
    }

    /// Reuse the terminal expiry state so retries cannot reopen a lifetime
    /// or reveal whether it had already ended.
    pub fn revoke(&self, realm: Uuid, session_id: Uuid) -> Result<(), SessionDenied> {
        self.lock(realm, session_id)?.observed = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::Barrier, thread};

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

    const SESSION: Uuid = Uuid::from_u128(3);
    const OTHER: Uuid = Uuid::from_u128(4);

    #[test]
    fn revocation_is_scoped_terminal_and_idempotent() {
        let policy = SessionPolicy::new(EAST, IDLE, LIMIT).unwrap();
        assert!(policy.start_scoped(Uuid::nil()).is_err());
        let target = policy.start_scoped(SESSION).unwrap();
        let other = policy.start_scoped(OTHER).unwrap();
        let west = SessionPolicy::new(WEST, IDLE, LIMIT)
            .unwrap()
            .start_scoped(SESSION)
            .unwrap();
        for (realm, id) in [
            (WEST, SESSION),
            (EAST, OTHER),
            (EAST, Uuid::nil()),
            (Uuid::nil(), SESSION),
        ] {
            assert_eq!(target.revoke(realm, id), Err(SessionDenied));
            assert_eq!(target.check(realm, id), Err(SessionDenied));
            assert_eq!(target.record_refresh(realm, id), Err(SessionDenied));
        }
        target.record_refresh(EAST, SESSION).unwrap();
        target.revoke(EAST, SESSION).unwrap();
        target.revoke(EAST, SESSION).unwrap();
        assert_eq!(target.record_refresh(EAST, SESSION), Err(SessionDenied));
        assert_eq!(target.check(EAST, SESSION), Err(SessionDenied));
        other.check(EAST, OTHER).unwrap();
        west.check(WEST, SESSION).unwrap();
    }

    #[test]
    fn racing_refresh_cannot_restore_revoked_session() {
        let record = SessionPolicy::new(EAST, IDLE, LIMIT)
            .unwrap()
            .start_scoped(SESSION)
            .unwrap();
        let start = Barrier::new(2);
        let revoked = Barrier::new(2);
        thread::scope(|scope| {
            let worker = scope.spawn(|| {
                start.wait();
                // Either operation may acquire the lock first.
                let _ = record.record_refresh(EAST, SESSION);
                revoked.wait();
                assert_eq!(record.check(EAST, SESSION), Err(SessionDenied));
                assert_eq!(record.record_refresh(EAST, SESSION), Err(SessionDenied));
            });
            start.wait();
            record.revoke(EAST, SESSION).unwrap();
            revoked.wait();
            worker.join().unwrap();
        });
    }

    #[test]
    fn unavailable_record_denies_all_operations_without_disclosing_scope() {
        let record = SessionPolicy::new(EAST, IDLE, LIMIT)
            .unwrap()
            .start_scoped(SESSION)
            .unwrap();
        thread::scope(|scope| {
            let worker = scope.spawn(|| {
                let _guard = record.lifetime.lock().unwrap();
                panic!("synthetic interrupted update");
            });
            assert!(worker.join().is_err());
        });
        assert_eq!(record.revoke(EAST, SESSION), Err(SessionDenied));
        assert_eq!(record.check(EAST, SESSION), Err(SessionDenied));
        let denial = record.record_refresh(EAST, SESSION).unwrap_err();
        assert_eq!(format!("{denial:?}"), "SessionDenied");
    }
}
