//! Bounded, fail-closed session decisions for several nodes (#245).
//! PostgreSQL owns the clock, both expiry limits and revocation. A node that
//! cannot reach the writable primary in time has no opinion, so it refuses.
use super::{
    pool::bounded,
    sessions::{Change, SessionTarget},
    RealmRepository, RealmScope, RepositoryError,
};
use crate::organization::RealmUser;
use sqlx::{pool::PoolConnection, Postgres};
use std::time::Duration;

const CEILING: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The primary answered. The binding is expired, revoked, stale or foreign.
    Denied,
    /// No timely answer from a writable primary. A change may have committed,
    /// so read the session again before retrying a refresh. Never reuse an
    /// earlier success.
    Unavailable,
}

impl From<RepositoryError> for Refusal {
    fn from(error: RepositoryError) -> Self {
        match error {
            RepositoryError::Internal => Self::Unavailable,
            _ => Self::Denied,
        }
    }
}

pub struct SessionGate<'a> {
    repository: &'a RealmRepository,
    deadline: Duration,
}

impl<'a> SessionGate<'a> {
    /// The deadline covers waiting for a pool slot and the statement.
    pub fn new(repository: &'a RealmRepository, deadline: Duration) -> Option<Self> {
        (!deadline.is_zero() && deadline <= CEILING).then_some(Self {
            repository,
            deadline,
        })
    }

    async fn bounded<T>(
        &self,
        work: impl AsyncFnOnce(&mut PoolConnection<Postgres>) -> Result<T, sqlx::Error>,
    ) -> Result<T, Refusal> {
        bounded(&self.repository.pool, self.deadline, work)
            .await
            .ok_or(Refusal::Unavailable)
    }

    /// Return the current version of a live session. Call for every request.
    /// A standby may lag behind a revocation, so its answer does not count.
    pub async fn authorize(
        &self,
        scope: RealmScope,
        target: SessionTarget<'_>,
    ) -> Result<i64, Refusal> {
        let client = target.validate(scope)?;
        let (standby, version): (bool, Option<i64>) = self
            .bounded(async |connection| {
                sqlx::query_as(
                    "SELECT pg_is_in_recovery(), (SELECT version FROM active_sessions
                     WHERE realm_id=$1 AND session_id=$2 AND user_id=$3 AND client_id=$4)",
                )
                .bind(scope.0)
                .bind(target.session)
                .bind(target.subject.user)
                .bind(client)
                .fetch_one(&mut **connection)
                .await
            })
            .await?;
        if standby {
            return Err(Refusal::Unavailable);
        }
        version.ok_or(Refusal::Denied)
    }

    async fn change(
        &self,
        scope: RealmScope,
        target: SessionTarget<'_>,
        change: Change,
    ) -> Result<(), Refusal> {
        let client = target.validate(scope)?;
        let (expected, revoke) = match change {
            Change::Refresh { expected } => (expected, false),
            Change::Revoke => (0, true),
        };
        // A standby rejects the write, which surfaces as unavailable.
        let changed: bool = self
            .bounded(async |connection| {
                sqlx::query_scalar("SELECT change_session($1,$2,$3,$4,$5,$6)")
                    .bind(scope.0)
                    .bind(target.session)
                    .bind(target.subject.user)
                    .bind(client)
                    .bind(expected)
                    .bind(revoke)
                    .fetch_one(&mut **connection)
                    .await
            })
            .await?;
        changed.then_some(()).ok_or(Refusal::Denied)
    }

    /// Extend the idle window once for the version the caller observed.
    pub async fn refresh(
        &self,
        scope: RealmScope,
        target: SessionTarget<'_>,
        expected: i64,
    ) -> Result<(), Refusal> {
        self.change(scope, target, Change::Refresh { expected })
            .await
    }

    /// Safe to repeat until it succeeds. Report success only after Ok.
    pub async fn revoke(
        &self,
        scope: RealmScope,
        target: SessionTarget<'_>,
    ) -> Result<(), Refusal> {
        self.change(scope, target, Change::Revoke).await
    }

    /// End every session of one user and return how many were open. The row
    /// lock orders this against `issue_session`, so a concurrent sign-in
    /// either commits first and is revoked or starts afterwards.
    pub async fn revoke_user(&self, scope: RealmScope, user: RealmUser) -> Result<u64, Refusal> {
        let user = scope.user_id(user)?;
        let (found, count): (bool, i64) = self
            .bounded(async |connection| {
                let mut transaction = sqlx::Connection::begin(&mut **connection).await?;
                let found =
                    sqlx::query("SELECT 1 FROM users WHERE realm_id=$1 AND id=$2 FOR UPDATE")
                        .bind(scope.0)
                        .bind(user)
                        .fetch_optional(&mut *transaction)
                        .await?
                        .is_some();
                let result = sqlx::query(
                    "UPDATE auth_sessions SET revoked=true,version=version+1
                     WHERE realm_id=$1 AND user_id=$2 AND NOT revoked",
                )
                .bind(scope.0)
                .bind(user)
                .execute(&mut *transaction)
                .await?;
                transaction.commit().await?;
                Ok((found, result.rows_affected() as i64))
            })
            .await?;
        found.then_some(count as u64).ok_or(Refusal::Denied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{postgres::tests::local_repo, realm::RealmSlug};
    use sqlx::postgres::PgConnectOptions;
    use tokio::{
        io::copy_bidirectional,
        net::{TcpListener, TcpStream},
        sync::watch,
    };
    use uuid::Uuid;

    const DEADLINE: Duration = Duration::from_millis(600);

    fn options() -> PgConnectOptions {
        let url = std::env::var("AUTHIKA_TEST_DATABASE_URL").unwrap();
        url.parse().unwrap()
    }

    /// Forward to the database until told to stall. A stalled link keeps its
    /// sockets open and silent, like a partition without a reset.
    async fn proxy(upstream: String) -> (u16, watch::Sender<bool>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (stall, stalled) = watch::channel(false);
        tokio::spawn(async move {
            loop {
                let (mut near, _) = listener.accept().await.unwrap();
                let (upstream, mut stalled) = (upstream.clone(), stalled.clone());
                tokio::spawn(async move {
                    let pump = async {
                        let mut far = TcpStream::connect(upstream).await.unwrap();
                        let _ = copy_bidirectional(&mut near, &mut far).await;
                    };
                    let cut = async {
                        let _ = stalled.wait_for(|s| *s).await;
                    };
                    tokio::select! {
                        () = pump => return,
                        () = cut => {}
                    }
                    // Hold the near socket open without answering.
                    std::future::pending::<()>().await;
                });
            }
        });
        (port, stall)
    }

    struct Fixture {
        scope: RealmScope,
        user: Uuid,
    }

    impl Fixture {
        async fn new(repo: &RealmRepository) -> Self {
            let scope = RealmScope::fixture(Uuid::new_v4()).unwrap();
            let user = Uuid::new_v4();
            let slug = RealmSlug::parse(&scope.0.to_string()).unwrap();
            repo.create(scope.0, &slug).await.unwrap();
            repo.create_user(scope, scope.subject(user), "synthetic")
                .await
                .unwrap();
            repo.register_client(scope, scope.public("web"), "https://web.example.test/cb")
                .await
                .unwrap();
            Self { scope, user }
        }

        fn target(&self, session: Uuid) -> SessionTarget<'static> {
            SessionTarget {
                realm: self.scope.0,
                session,
                subject: self.scope.subject(self.user),
                client: self.scope.public("web"),
            }
        }

        async fn issue(&self, repo: &RealmRepository) -> SessionTarget<'static> {
            let target = self.target(Uuid::new_v4());
            repo.issue_session(self.scope, target).await.unwrap();
            target
        }
    }

    #[tokio::test]
    #[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
    async fn partition_refuses_then_observes_the_missed_revocation() {
        let upstream = options();
        let healthy = local_repo(upstream.clone()).await;
        let address = format!("127.0.0.1:{}", upstream.get_port());
        let (port, stall) = proxy(address).await;
        let isolated = local_repo(upstream.port(port)).await;
        assert!(SessionGate::new(&healthy, Duration::ZERO).is_none());
        assert!(SessionGate::new(&healthy, CEILING + Duration::from_nanos(1)).is_none());
        let near = SessionGate::new(&healthy, DEADLINE).unwrap();
        let far = SessionGate::new(&isolated, DEADLINE).unwrap();
        let east = Fixture::new(&healthy).await;
        let (kept, lost) = (east.issue(&healthy).await, east.issue(&healthy).await);
        assert_eq!(far.authorize(east.scope, lost).await, Ok(0));

        stall.send(true).unwrap();
        let start = tokio::time::Instant::now();
        // The earlier success does not carry over, for reads or for changes.
        assert_eq!(
            far.authorize(east.scope, lost).await,
            Err(Refusal::Unavailable)
        );
        assert_eq!(
            far.revoke(east.scope, kept).await,
            Err(Refusal::Unavailable)
        );
        assert!(start.elapsed() < DEADLINE * 3);
        assert_eq!(near.revoke(east.scope, lost).await, Ok(()));

        // Silent sockets from before the outage must not occupy the only slot.
        stall.send(false).unwrap();
        while far.authorize(east.scope, kept).await == Err(Refusal::Unavailable) {
            assert!(start.elapsed() < DEADLINE * 5);
        }
        assert_eq!(far.authorize(east.scope, lost).await, Err(Refusal::Denied));
        assert_eq!(far.authorize(east.scope, kept).await, Ok(0));
        assert_eq!(far.refresh(east.scope, lost, 1).await, Err(Refusal::Denied));
    }

    #[tokio::test]
    #[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
    async fn user_revocation_races_refresh_and_sign_in() {
        let (a, b) = (local_repo(options()).await, local_repo(options()).await);
        let (left, right) = (
            SessionGate::new(&a, CEILING).unwrap(),
            SessionGate::new(&b, CEILING).unwrap(),
        );
        let (east, west) = (Fixture::new(&a).await, Fixture::new(&a).await);
        let foreign = west.issue(&a).await;
        for _ in 0..10 {
            let (first, second) = (east.issue(&a).await, east.issue(&b).await);
            let late = east.target(Uuid::new_v4());
            let (count, _, issued) = tokio::join!(
                left.revoke_user(east.scope, east.scope.subject(east.user)),
                right.refresh(east.scope, first, 0),
                // The single slot of `b` serializes this after the refresh.
                b.issue_session(east.scope, late)
            );
            assert!((2..=3).contains(&count.unwrap()));
            issued.unwrap();
            for target in [first, second] {
                assert_eq!(
                    right.authorize(east.scope, target).await,
                    Err(Refusal::Denied)
                );
            }
            // A sign-in that lost the race is a new session, not a survivor.
            let _ = left.revoke(east.scope, late).await;
        }
        assert_eq!(
            left.revoke_user(east.scope, east.scope.subject(east.user))
                .await,
            Ok(0)
        );
        // Foreign and unknown users are refused without touching anything.
        for user in [west.scope.subject(west.user), east.scope.subject(west.user)] {
            assert_eq!(
                left.revoke_user(east.scope, user).await,
                Err(Refusal::Denied)
            );
        }
        assert_eq!(right.authorize(west.scope, foreign).await, Ok(0));
        assert_eq!(
            right.authorize(east.scope, foreign).await,
            Err(Refusal::Denied)
        );
    }

    #[tokio::test]
    #[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
    async fn every_node_uses_the_database_clock() {
        let (a, b) = (local_repo(options()).await, local_repo(options()).await);
        let east = Fixture::new(&a).await;
        let target = east.target(Uuid::new_v4());
        // Idle limit of one second inside a longer absolute lifetime.
        sqlx::query(
            "INSERT INTO auth_sessions SELECT $1,$2,$3,'web',t,t,1,t+interval '1 hour'
             FROM (SELECT clock_timestamp() AS t) AS sampled",
        )
        .bind(east.scope.0)
        .bind(target.session)
        .bind(east.user)
        .execute(&a.pool)
        .await
        .unwrap();
        let gates = [&a, &b].map(|r| SessionGate::new(r, CEILING).unwrap());
        for gate in &gates {
            assert_eq!(gate.authorize(east.scope, target).await, Ok(0));
        }
        tokio::time::sleep(Duration::from_millis(1050)).await;
        for gate in &gates {
            assert_eq!(
                gate.authorize(east.scope, target).await,
                Err(Refusal::Denied)
            );
            assert_eq!(
                gate.refresh(east.scope, target, 0).await,
                Err(Refusal::Denied)
            );
        }
    }
}
