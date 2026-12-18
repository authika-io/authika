//! Internal persistence adapter. The caller must enforce authorization.
use crate::realm::{RealmSlug, RealmState};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use sqlx::PgPool;
use std::time::Duration;
use uuid::Uuid;

#[derive(Debug, PartialEq, Eq)]
pub enum RepositoryError {
    Conflict,
    InvalidId,
    Internal,
}

#[derive(Debug, PartialEq, Eq)]
pub struct RealmRecord {
    pub id: Uuid,
    pub slug: RealmSlug,
    pub state: RealmState,
    pub version: i64,
}

/// A trusted application service supplies the verified realm, never a request ID.
#[derive(Clone, Copy)]
pub struct RealmScope(Uuid);

impl RealmScope {
    pub fn from_verified_realm(id: Uuid) -> Result<Self, RepositoryError> {
        if id.is_nil() {
            return Err(RepositoryError::InvalidId);
        }
        Ok(Self(id))
    }
}

type Row = (Uuid, String, String, i64);

fn record((id, slug, state, version): Row) -> Result<RealmRecord, RepositoryError> {
    let state = match state.as_str() {
        "active" => RealmState::Active,
        "disabled" => RealmState::Disabled,
        _ => return Err(RepositoryError::Internal),
    };
    Ok(RealmRecord {
        id,
        slug: RealmSlug::parse(&slug).map_err(|_| RepositoryError::Internal)?,
        state,
        version,
    })
}

pub struct RealmRepository {
    pool: PgPool,
}

impl RealmRepository {
    pub async fn connect(options: PgConnectOptions) -> Result<Self, RepositoryError> {
        let pool = PgPoolOptions::new()
            .max_connections(10)
            .acquire_timeout(Duration::from_secs(5))
            .connect_with(options.ssl_mode(PgSslMode::VerifyFull))
            .await
            .map_err(|_| RepositoryError::Internal)?;
        Ok(Self { pool })
    }

    /// Requires platform authorization at the calling application boundary.
    pub async fn create(&self, id: Uuid, slug: &RealmSlug) -> Result<RealmRecord, RepositoryError> {
        if id.is_nil() {
            return Err(RepositoryError::InvalidId);
        }
        let row = sqlx::query_as(
            "INSERT INTO realms (id, slug) VALUES ($1, $2) RETURNING id, slug, state, version",
        )
        .bind(id)
        .bind(slug.as_str())
        .fetch_one(&self.pool)
        .await
        .map_err(|err| match err {
            sqlx::Error::Database(db)
                if db.is_unique_violation() && db.constraint() == Some("realms_slug_key") =>
            {
                RepositoryError::Conflict
            }
            _ => RepositoryError::Internal,
        })?;
        record(row)
    }

    /// Internal lookup only. A successful lookup does not grant authorization.
    pub async fn resolve_active(&self, slug: &RealmSlug) -> Result<Option<Uuid>, RepositoryError> {
        sqlx::query_scalar("SELECT id FROM realms WHERE slug = $1 AND state = 'active'")
            .bind(slug.as_str())
            .fetch_optional(&self.pool)
            .await
            .map_err(|_| RepositoryError::Internal)
    }

    pub async fn read(
        &self,
        scope: RealmScope,
        target: Uuid,
    ) -> Result<Option<RealmRecord>, RepositoryError> {
        if scope.0 != target {
            return Ok(None);
        }
        sqlx::query_as("SELECT id, slug, state, version FROM realms WHERE id = $1")
            .bind(scope.0)
            .fetch_optional(&self.pool)
            .await
            .map_err(|_| RepositoryError::Internal)?
            .map(record)
            .transpose()
    }

    pub async fn disable(
        &self,
        scope: RealmScope,
        target: Uuid,
        expected: i64,
    ) -> Result<Option<RealmRecord>, RepositoryError> {
        if scope.0 != target {
            return Ok(None);
        }
        sqlx::query_as(
            "UPDATE realms SET state = 'disabled', version = version + 1
             WHERE id = $1 AND version = $2 AND state = 'active' AND version < 9223372036854775807
             RETURNING id, slug, state, version",
        )
        .bind(scope.0)
        .bind(expected)
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| RepositoryError::Internal)?
        .map(record)
        .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn local_repo(options: PgConnectOptions) -> RealmRepository {
        assert_eq!(options.get_host(), "127.0.0.1");
        assert!(options.get_socket().is_none());
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect_with(options.ssl_mode(PgSslMode::Disable))
            .await
            .unwrap();
        RealmRepository { pool }
    }

    fn slug() -> RealmSlug {
        RealmSlug::parse(&Uuid::new_v4().to_string()).unwrap()
    }

    #[tokio::test]
    #[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
    async fn realm_lifecycle() {
        let options: PgConnectOptions = std::env::var("AUTHIKA_TEST_DATABASE_URL")
            .expect("disposable PostgreSQL URL required")
            .parse()
            .unwrap();
        let a = local_repo(options.clone()).await;
        let b = local_repo(options).await;
        let shared = slug();
        let pair = tokio::join!(
            a.create(Uuid::new_v4(), &shared),
            b.create(Uuid::new_v4(), &shared)
        );
        let first = match pair {
            (Ok(row), Err(RepositoryError::Conflict))
            | (Err(RepositoryError::Conflict), Ok(row)) => row,
            other => panic!("unexpected insert results: {other:?}"),
        };
        assert_eq!(first.slug, shared);
        assert_eq!(first.version, 0);
        assert_eq!(first.state, RealmState::Active);
        assert_eq!(a.resolve_active(&shared).await.unwrap(), Some(first.id));
        assert_eq!(
            a.create(first.id, &slug()).await,
            Err(RepositoryError::Internal)
        );
        assert_eq!(
            a.create(Uuid::nil(), &slug()).await,
            Err(RepositoryError::InvalidId)
        );
        let scope = RealmScope::from_verified_realm(first.id).unwrap();
        let other = b.create(Uuid::new_v4(), &slug()).await.unwrap();
        let other_scope = RealmScope::from_verified_realm(other.id).unwrap();
        assert_eq!(a.read(scope, other.id).await.unwrap(), None);
        assert_eq!(a.disable(scope, other.id, 0).await.unwrap(), None);
        assert_eq!(
            b.read(other_scope, other.id).await.unwrap().as_ref(),
            Some(&other)
        );
        assert_eq!(a.disable(scope, first.id, 1).await.unwrap(), None);
        let mut tx = a.pool.begin().await.unwrap();
        sqlx::query("UPDATE realms SET state = 'disabled' WHERE id = $1")
            .bind(first.id)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        assert_eq!(
            a.read(scope, first.id).await.unwrap().as_ref(),
            Some(&first)
        );
        let pair = tokio::join!(a.disable(scope, first.id, 0), b.disable(scope, first.id, 0));
        let disabled = match pair {
            (Ok(Some(row)), Ok(None)) | (Ok(None), Ok(Some(row))) => row,
            other => panic!("unexpected disable results: {other:?}"),
        };
        assert_eq!(disabled.state, RealmState::Disabled);
        assert_eq!(disabled.version, 1);
        assert_eq!(a.read(scope, first.id).await.unwrap(), Some(disabled));
        assert_eq!(a.disable(scope, first.id, 1).await.unwrap(), None);
        assert_eq!(a.resolve_active(&shared).await.unwrap(), None);
        sqlx::query("UPDATE realms SET version = $1 WHERE id = $2")
            .bind(i64::MAX)
            .bind(other.id)
            .execute(&a.pool)
            .await
            .unwrap();
        assert_eq!(
            a.disable(other_scope, other.id, i64::MAX).await.unwrap(),
            None
        );
        assert_eq!(
            a.read(other_scope, other.id).await.unwrap(),
            Some(RealmRecord {
                version: i64::MAX,
                ..other
            })
        );
        a.pool.close().await;
        assert_eq!(
            a.resolve_active(&shared).await,
            Err(RepositoryError::Internal)
        );
    }
}
