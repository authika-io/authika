//! No bearer material. The service supplies an authenticated session binding.
use super::{PublicClient, RealmRepository, RealmScope, RealmUser, RepositoryError};
use uuid::Uuid;

#[derive(Clone, Copy)]
pub struct SessionTarget<'a> {
    pub realm: Uuid,
    pub session: Uuid,
    pub subject: RealmUser,
    pub client: PublicClient<'a>,
}

impl<'a> SessionTarget<'a> {
    pub(super) fn validate(self, scope: RealmScope) -> Result<&'a str, RepositoryError> {
        if self.realm != scope.0 {
            return Err(RepositoryError::Unavailable);
        }
        if self.session.is_nil() {
            return Err(RepositoryError::InvalidId);
        }
        scope.user_id(self.subject)?;
        self.client.scoped_id(scope)
    }
}

#[derive(Clone, Copy)]
pub enum Change {
    Refresh { expected: i64 },
    Revoke,
}

impl RealmRepository {
    /// Synthetic policy: five minutes idle and one hour absolute. Lock all
    /// active parents through commit so concurrent disablement cannot be lost.
    pub async fn issue_session(
        &self,
        scope: RealmScope,
        target: SessionTarget<'_>,
    ) -> Result<(), RepositoryError> {
        let client = target.validate(scope)?;
        let result = sqlx::query(
            "INSERT INTO auth_sessions
             (realm_id,session_id,user_id,client_id,issued_at,last_activity,idle_seconds,expires_at)
             SELECT r.id,$2,u.id,c.client_id,statement_timestamp(),statement_timestamp(),300,
                    statement_timestamp()+interval '1 hour'
             FROM realms r JOIN users u ON u.realm_id=r.id
             JOIN public_clients c ON c.realm_id=r.id
             WHERE r.id=$1 AND u.id=$3 AND c.client_id=$4
             AND r.state='active' AND u.state='active' AND c.state='active'
             FOR SHARE OF r,u,c",
        )
        .bind(scope.0)
        .bind(target.session)
        .bind(target.subject.user)
        .bind(client)
        .execute(&self.pool)
        .await
        .map_err(super::identity_error)?;
        if result.rows_affected() != 1 {
            return Err(RepositoryError::Unavailable);
        }
        Ok(())
    }

    pub async fn session_version(
        &self,
        scope: RealmScope,
        target: SessionTarget<'_>,
    ) -> Result<Option<i64>, RepositoryError> {
        let client = target.validate(scope)?;
        sqlx::query_scalar(
            "SELECT version FROM active_sessions
            WHERE realm_id=$1 AND session_id=$2 AND user_id=$3 AND client_id=$4",
        )
        .bind(scope.0)
        .bind(target.session)
        .bind(target.subject.user)
        .bind(client)
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| RepositoryError::Internal)
    }

    pub async fn change_session(
        &self,
        scope: RealmScope,
        target: SessionTarget<'_>,
        change: Change,
    ) -> Result<bool, RepositoryError> {
        let client = target.validate(scope)?;
        let (version, revoke) = match change {
            Change::Refresh { expected } if expected >= 0 => (expected, false),
            Change::Refresh { .. } => return Err(RepositoryError::InvalidRegistration),
            Change::Revoke => (0, true),
        };
        sqlx::query_scalar("SELECT change_session($1,$2,$3,$4,$5,$6)")
            .bind(scope.0)
            .bind(target.session)
            .bind(target.subject.user)
            .bind(client)
            .bind(version)
            .bind(revoke)
            .fetch_one(&self.pool)
            .await
            .map_err(|_| RepositoryError::Internal)
    }
}
