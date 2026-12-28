//! Internal persistence adapter. The caller must enforce authorization.
pub mod accounts;
pub mod attempts;
pub mod client_access;
pub mod clients;
pub mod confidential;
#[cfg(test)]
mod consistency;
pub mod email;
pub mod first_login;
pub mod grants;
pub mod migration;
pub mod organizations;
pub mod policies;
pub mod pool;
pub mod privacy;
pub mod session_gate;
pub mod sessions;
pub mod sign_in;
pub mod users;
use crate::organization::RealmUser;
use crate::realm::{RealmSlug, RealmState};
use clients::PublicClient;
use pool::PoolLimits;
use sqlx::postgres::{PgConnectOptions, PgSslMode};
use sqlx::PgPool;
use uuid::Uuid;

#[derive(Debug, PartialEq, Eq)]
pub enum RepositoryError {
    Conflict,
    InvalidId,
    InvalidRegistration,
    Unavailable,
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
    /// Compare the independently authorized tenant with the resolved route.
    /// This does not authenticate callers or grant any operation permission.
    pub fn for_route(authorized: Uuid, routed: Uuid) -> Result<Self, RepositoryError> {
        if authorized.is_nil() || routed.is_nil() {
            return Err(RepositoryError::InvalidId);
        }
        if authorized != routed {
            return Err(RepositoryError::Unavailable);
        }
        Ok(Self(authorized))
    }

    fn user_id(self, target: RealmUser) -> Result<Uuid, RepositoryError> {
        if target.realm != self.0 {
            return Err(RepositoryError::Unavailable);
        }
        if target.user.is_nil() {
            return Err(RepositoryError::InvalidId);
        }
        Ok(target.user)
    }

    #[cfg(test)]
    fn fixture(id: Uuid) -> Result<Self, RepositoryError> {
        Self::for_route(id, id)
    }

    #[cfg(test)]
    fn subject(self, user: Uuid) -> RealmUser {
        RealmUser {
            realm: self.0,
            user,
        }
    }

    #[cfg(test)]
    fn public(self, id: &str) -> PublicClient<'_> {
        PublicClient::parse(self.0, "public", id).unwrap()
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

fn identity_error(err: sqlx::Error) -> RepositoryError {
    match err {
        sqlx::Error::Database(db) if db.is_unique_violation() => RepositoryError::Conflict,
        sqlx::Error::Database(db) if db.is_check_violation() => {
            RepositoryError::InvalidRegistration
        }
        _ => RepositoryError::Internal,
    }
}

impl RealmRepository {
    /// Registration eligibility only. The caller must separately authenticate
    /// the user and authorize the requested operation.
    pub async fn eligible(
        &self,
        scope: RealmScope,
        user: RealmUser,
        client: PublicClient<'_>,
        redirect: &str,
    ) -> Result<bool, RepositoryError> {
        let user = scope.user_id(user)?;
        let client = client.scoped_id(scope)?;
        sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM active_identities
             WHERE realm_id=$1 AND user_id=$2 AND client_id=$3 AND redirect_uri=$4)",
        )
        .bind(scope.0)
        .bind(user)
        .bind(client)
        .bind(redirect)
        .fetch_one(&self.pool)
        .await
        .map_err(|_| RepositoryError::Internal)
    }

    /// Requires a trusted platform or realm administrator. An inactive realm
    /// cannot be provisioned. The row lock serializes against realm disable.
    pub async fn create_user(
        &self,
        scope: RealmScope,
        user: RealmUser,
        login: &str,
    ) -> Result<(), RepositoryError> {
        let user = scope.user_id(user)?;
        let result = sqlx::query(
            "INSERT INTO users (realm_id,id,login)
             SELECT id,$2,$3 FROM realms WHERE id=$1 AND state='active' FOR SHARE",
        )
        .bind(scope.0)
        .bind(user)
        .bind(login)
        .execute(&self.pool)
        .await
        .map_err(identity_error)?;
        if result.rows_affected() == 1 {
            Ok(())
        } else {
            Err(RepositoryError::Unavailable)
        }
    }

    /// Requires a trusted administrator scope independent of the submitted target.
    pub async fn register_client(
        &self,
        scope: RealmScope,
        client: PublicClient<'_>,
        redirect: &str,
    ) -> Result<(), RepositoryError> {
        let client = client.scoped_id(scope)?;
        let result = sqlx::query(
            "WITH created AS (
              INSERT INTO public_clients (realm_id,client_id)
              SELECT id,$2 FROM realms WHERE id=$1 AND state='active' FOR SHARE
              RETURNING realm_id,client_id
             ) INSERT INTO client_redirects (realm_id,client_id,redirect_uri)
               SELECT realm_id,client_id,$3 FROM created",
        )
        .bind(scope.0)
        .bind(client)
        .bind(redirect)
        .execute(&self.pool)
        .await
        .map_err(identity_error)?;
        if result.rows_affected() == 1 {
            Ok(())
        } else {
            Err(RepositoryError::Unavailable)
        }
    }

    pub async fn connect(options: PgConnectOptions) -> Result<Self, RepositoryError> {
        Self::connect_with_limits(options, PoolLimits::default()).await
    }

    pub async fn connect_with_limits(
        options: PgConnectOptions,
        limits: PoolLimits,
    ) -> Result<Self, RepositoryError> {
        let pool = limits
            .options()
            .connect_with(options.ssl_mode(PgSslMode::VerifyFull))
            .await
            .map_err(|_| RepositoryError::Internal)?;
        Ok(Self { pool })
    }

    /// Dial on first use, so that a server can start before its database.
    pub fn connect_lazy(options: PgConnectOptions) -> Self {
        let options = options.ssl_mode(PgSslMode::VerifyFull);
        Self {
            pool: PoolLimits::default().options().connect_lazy_with(options),
        }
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
    pub async fn resolve_active(
        &self,
        scope: RealmScope,
        slug: &RealmSlug,
    ) -> Result<Option<Uuid>, RepositoryError> {
        sqlx::query_scalar("SELECT id FROM realms WHERE slug = $1 AND state = 'active' AND id=$2")
            .bind(slug.as_str())
            .bind(scope.0)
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
        self.transition(scope, target, expected, RealmState::Disabled)
            .await
    }

    /// Requires explicit lifecycle permission independent of disabled realm sessions.
    pub async fn reactivate(
        &self,
        scope: RealmScope,
        target: Uuid,
        expected: i64,
    ) -> Result<Option<RealmRecord>, RepositoryError> {
        self.transition(scope, target, expected, RealmState::Active)
            .await
    }

    async fn transition(
        &self,
        scope: RealmScope,
        target: Uuid,
        expected: i64,
        destination: RealmState,
    ) -> Result<Option<RealmRecord>, RepositoryError> {
        if scope.0 != target || expected < 0 {
            return Ok(None);
        }
        let (from, to) = match destination {
            RealmState::Disabled => ("active", "disabled"),
            RealmState::Active => ("disabled", "active"),
        };
        sqlx::query_as(
            "UPDATE realms SET state = $4, version = version + 1
             WHERE id = $1 AND version = $2 AND state = $3 AND version < 9223372036854775807
             RETURNING id, slug, state, version",
        )
        .bind(scope.0)
        .bind(expected)
        .bind(from)
        .bind(to)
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

    pub(super) async fn local_repo(options: PgConnectOptions) -> RealmRepository {
        assert_eq!(options.get_host(), "127.0.0.1");
        assert!(options.get_socket().is_none());
        let pool = PoolLimits::new(1, std::time::Duration::from_secs(5))
            .unwrap()
            .options()
            .connect_with(options.ssl_mode(PgSslMode::Disable))
            .await
            .unwrap();
        RealmRepository { pool }
    }

    #[tokio::test]
    #[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
    async fn identity_lifecycle() {
        let options: PgConnectOptions = std::env::var("AUTHIKA_TEST_DATABASE_URL")
            .unwrap()
            .parse()
            .unwrap();
        let a = local_repo(options.clone()).await;
        let b = local_repo(options).await;
        let east =
            RealmScope::fixture(a.create(Uuid::new_v4(), &slug()).await.unwrap().id).unwrap();
        let west =
            RealmScope::fixture(b.create(Uuid::new_v4(), &slug()).await.unwrap().id).unwrap();
        let user = Uuid::new_v4();
        let uri = "https://example.test/return";
        let results = tokio::join!(
            a.create_user(east, east.subject(user), "alice"),
            b.create_user(east, east.subject(user), "alice")
        );
        assert!(matches!(
            results,
            (Ok(()), Err(RepositoryError::Conflict)) | (Err(RepositoryError::Conflict), Ok(()))
        ));
        b.create_user(west, west.subject(user), "alice")
            .await
            .unwrap();
        assert_eq!(
            a.register_client(east, east.public("web"), "https://example.test/*")
                .await,
            Err(RepositoryError::InvalidRegistration)
        );
        let web = PublicClient::parse(east.0, "public", "web").unwrap();
        assert_eq!(
            b.register_client(west, web, uri).await,
            Err(RepositoryError::Unavailable)
        );
        let registrations = tokio::join!(
            a.register_client(east, web, uri),
            b.register_client(east, web, uri)
        );
        assert!(matches!(
            registrations,
            (Ok(()), Err(RepositoryError::Conflict)) | (Err(RepositoryError::Conflict), Ok(()))
        ));
        assert!(a
            .eligible(east, east.subject(user), east.public("web"), uri)
            .await
            .unwrap());
        assert!(!b
            .eligible(west, west.subject(user), west.public("web"), uri)
            .await
            .unwrap());
        assert!(!a
            .eligible(
                east,
                east.subject(user),
                east.public("web"),
                &format!("{uri}/")
            )
            .await
            .unwrap());
        b.register_client(west, west.public("web"), uri)
            .await
            .unwrap();
        a.disable(east, east.0, 0).await.unwrap().unwrap();
        assert!(!a
            .eligible(east, east.subject(user), east.public("web"), uri)
            .await
            .unwrap());
        assert!(b
            .eligible(west, west.subject(user), west.public("web"), uri)
            .await
            .unwrap());
        assert_eq!(
            a.register_client(east, east.public("disabled"), uri).await,
            Err(RepositoryError::Unavailable)
        );
        a.pool.close().await;
        assert_eq!(
            a.register_client(west, west.public("closed"), uri).await,
            Err(RepositoryError::Internal)
        );
        assert_eq!(
            b.create_user(east, east.subject(Uuid::new_v4()), "bob")
                .await,
            Err(RepositoryError::Unavailable)
        );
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
        let scope = RealmScope::fixture(first.id).unwrap();
        assert_eq!(first.slug, shared);
        assert_eq!(first.version, 0);
        assert_eq!(first.state, RealmState::Active);
        assert_eq!(
            a.resolve_active(scope, &shared).await.unwrap(),
            Some(first.id)
        );
        assert_eq!(
            a.create(first.id, &slug()).await,
            Err(RepositoryError::Internal)
        );
        assert_eq!(
            a.create(Uuid::nil(), &slug()).await,
            Err(RepositoryError::InvalidId)
        );
        let other = b.create(Uuid::new_v4(), &slug()).await.unwrap();
        let other_scope = RealmScope::fixture(other.id).unwrap();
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
        assert_eq!(a.resolve_active(scope, &shared).await.unwrap(), None);
        assert_eq!(a.reactivate(other_scope, first.id, 1).await.unwrap(), None);
        assert_eq!(a.reactivate(scope, first.id, -1).await.unwrap(), None);
        assert_eq!(a.reactivate(scope, first.id, 0).await.unwrap(), None);
        assert_eq!(a.resolve_active(scope, &shared).await.unwrap(), None);
        let pair = tokio::join!(
            a.reactivate(scope, first.id, 1),
            b.reactivate(scope, first.id, 1)
        );
        let active = match pair {
            (Ok(Some(row)), Ok(None)) | (Ok(None), Ok(Some(row))) => row,
            other => panic!("unexpected reactivation results: {other:?}"),
        };
        assert_eq!(active.state, RealmState::Active);
        assert_eq!(active.version, 2);
        assert_eq!(
            a.resolve_active(scope, &shared).await.unwrap(),
            Some(first.id)
        );
        assert_eq!(a.reactivate(scope, first.id, 2).await.unwrap(), None);
        assert_eq!(a.disable(scope, first.id, 0).await.unwrap(), None);
        assert_eq!(a.read(scope, first.id).await.unwrap(), Some(active));
        a.disable(scope, first.id, 2).await.unwrap().unwrap();
        sqlx::query("UPDATE realms SET version = $1 WHERE id = $2")
            .bind(i64::MAX)
            .bind(first.id)
            .execute(&a.pool)
            .await
            .unwrap();
        assert_eq!(a.reactivate(scope, first.id, i64::MAX).await.unwrap(), None);
        assert_eq!(a.resolve_active(scope, &shared).await.unwrap(), None);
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
            a.reactivate(scope, first.id, 3).await,
            Err(RepositoryError::Internal)
        );
        assert_eq!(
            a.resolve_active(scope, &shared).await,
            Err(RepositoryError::Internal)
        );
    }
}
