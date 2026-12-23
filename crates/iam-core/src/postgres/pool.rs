//! Per-process repository limits. A readiness probe has its own one-slot pool.
use sqlx::postgres::PgPoolOptions;
use std::time::Duration;

#[derive(Clone, Copy)]
pub struct PoolLimits {
    slots: u32,
    deadline: Duration,
}

#[derive(Debug, PartialEq, Eq)]
pub struct InvalidLimits;

impl Default for PoolLimits {
    fn default() -> Self {
        Self {
            slots: 10,
            deadline: Duration::from_secs(5),
        }
    }
}

impl PoolLimits {
    /// Operators may tighten the existing ceilings, never silently widen them.
    pub fn new(slots: u32, deadline: Duration) -> Result<Self, InvalidLimits> {
        let ceiling = Self::default();
        if slots == 0 || slots > ceiling.slots || deadline.is_zero() || deadline > ceiling.deadline
        {
            return Err(InvalidLimits);
        }
        Ok(Self { slots, deadline })
    }

    pub(super) fn options(self) -> PgPoolOptions {
        PgPoolOptions::new()
            .max_connections(self.slots)
            .acquire_timeout(self.deadline)
            .test_before_acquire(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::postgres::{RealmRepository, RealmScope, RepositoryError};
    use sqlx::postgres::{PgConnectOptions, PgSslMode};
    use uuid::Uuid;

    #[test]
    fn rejects_unbounded_settings() {
        let defaults = PoolLimits::default().options();
        assert_eq!(defaults.get_max_connections(), 10);
        assert_eq!(defaults.get_acquire_timeout(), Duration::from_secs(5));
        for (slots, ms) in [(0, 1), (11, 1), (1, 0), (1, 5001)] {
            assert!(PoolLimits::new(slots, Duration::from_millis(ms)).is_err());
        }
    }

    #[tokio::test]
    #[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
    async fn saturation_and_recovery() {
        let options: PgConnectOptions = std::env::var("AUTHIKA_TEST_DATABASE_URL")
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(options.get_host(), "127.0.0.1");
        assert!(options.get_socket().is_none());
        let pool = PoolLimits::new(1, Duration::from_millis(750))
            .unwrap()
            .options()
            .connect_with(options.ssl_mode(PgSslMode::Disable))
            .await
            .unwrap();
        let repo = RealmRepository { pool: pool.clone() };
        let scope = RealmScope::fixture(Uuid::new_v4()).unwrap();
        let user = Uuid::new_v4();
        let held = pool.acquire().await.unwrap();
        let (first, second) = tokio::join!(
            pool.acquire(),
            repo.eligible(
                scope,
                scope.subject(user),
                scope.public("test"),
                "https://example.test/"
            )
        );
        assert!(matches!(first, Err(sqlx::Error::PoolTimedOut)));
        assert_eq!(second, Err(RepositoryError::Internal));
        assert_eq!(pool.size(), 1);
        drop(held);
        assert_eq!(
            repo.eligible(
                scope,
                scope.subject(user),
                scope.public("test"),
                "https://example.test/"
            )
            .await,
            Ok(false)
        );
        pool.close().await;
        assert!(matches!(pool.acquire().await, Err(sqlx::Error::PoolClosed)));
    }
}
