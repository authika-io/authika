//! Internal user directory. The caller must verify directory read permission.
use super::{RealmRepository, RealmScope, RepositoryError};
use crate::organization::RealmUser;
use uuid::Uuid;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum UserFilter<'a> {
    Id(RealmUser),
    LoginPrefix(&'a str),
}

#[derive(Debug, PartialEq, Eq)]
pub enum SearchError {
    InvalidFilter,
    InvalidLimit,
    InvalidCursor,
    Internal,
}

// Keep the continuation internal. No caller-supplied SQL offsets, cursor
// deserialization or user identifiers in diagnostics.
pub struct UserCursor {
    realm: Uuid,
    prefix: String,
    after: Uuid,
}

pub struct UserSummary {
    pub id: Uuid,
    pub login: String,
}

pub struct UserPage {
    pub users: Vec<UserSummary>,
    pub next: Option<UserCursor>,
}

fn validate(
    scope: RealmScope,
    filter: UserFilter<'_>,
    limit: u16,
    cursor: Option<&UserCursor>,
) -> Result<(), SearchError> {
    if !(1..=100).contains(&limit) {
        return Err(SearchError::InvalidLimit);
    }
    match filter {
        UserFilter::Id(id) if scope.user_id(id).is_err() => return Err(SearchError::InvalidFilter),
        UserFilter::LoginPrefix(prefix)
            if prefix.len() > 63
                || !prefix.starts_with(|c: char| c.is_ascii_alphanumeric())
                || !prefix.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b)
                }) =>
        {
            return Err(SearchError::InvalidFilter);
        }
        _ => {}
    }
    if let Some(cursor) = cursor {
        if cursor.realm != scope.0
            || cursor.after.is_nil()
            || filter != UserFilter::LoginPrefix(&cursor.prefix)
        {
            return Err(SearchError::InvalidCursor);
        }
    }
    Ok(())
}

/// No physical deletion path exists until retention and revocation are integrated.
#[derive(Debug, PartialEq, Eq)]
pub enum DeletionBlock {
    RequiresDisablement,
    RetentionHold,
}

impl RealmRepository {
    /// Requires account-management permission. A retry never changes state.
    pub async fn disable_user(
        &self,
        scope: RealmScope,
        user: RealmUser,
    ) -> Result<bool, RepositoryError> {
        let user = scope.user_id(user)?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|_| RepositoryError::Internal)?;
        let result = sqlx::query(
            "UPDATE users SET state='disabled'
             WHERE realm_id=$1 AND id=$2 AND state='active'
             AND EXISTS (SELECT 1 FROM realms WHERE id=$1 AND state='active' FOR SHARE)",
        )
        .bind(scope.0)
        .bind(user)
        .execute(&mut *tx)
        .await
        .map_err(|_| RepositoryError::Internal)?;
        if result.rows_affected() == 1 {
            // A second statement sees issuances committed before the user lock.
            // Session issuers must lock and recheck the active user in their transaction.
            sqlx::query(
                "UPDATE auth_sessions SET revoked=true, version=version+1
                 WHERE realm_id=$1 AND user_id=$2 AND NOT revoked",
            )
            .bind(scope.0)
            .bind(user)
            .execute(&mut *tx)
            .await
            .map_err(|_| RepositoryError::Internal)?;
        }
        tx.commit().await.map_err(|_| RepositoryError::Internal)?;
        Ok(result.rows_affected() == 1)
    }

    /// Read-only evaluation. None means unavailable, never permission to delete.
    pub async fn deletion_block(
        &self,
        scope: RealmScope,
        user: RealmUser,
    ) -> Result<Option<DeletionBlock>, RepositoryError> {
        let user = scope.user_id(user)?;
        let active: Option<bool> = sqlx::query_scalar(
            "SELECT u.state='active' FROM users u JOIN realms r ON r.id=u.realm_id
             WHERE u.realm_id=$1 AND u.id=$2 AND r.state='active'",
        )
        .bind(scope.0)
        .bind(user)
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| RepositoryError::Internal)?;
        Ok(active.map(|is_active| {
            if is_active {
                DeletionBlock::RequiresDisablement
            } else {
                DeletionBlock::RetentionHold
            }
        }))
    }

    /// Search active users of one active realm in ascending immutable UUID order.
    pub async fn search_users(
        &self,
        scope: RealmScope,
        filter: UserFilter<'_>,
        limit: u16,
        cursor: Option<&UserCursor>,
    ) -> Result<UserPage, SearchError> {
        validate(scope, filter, limit, cursor)?;
        let (id, prefix) = match filter {
            UserFilter::Id(id) => (Some(id.user), ""),
            UserFilter::LoginPrefix(prefix) => (None, prefix),
        };
        let mut rows: Vec<(Uuid, String)> = sqlx::query_as(
            "SELECT u.id, u.login FROM users u
             JOIN realms r ON r.id = u.realm_id
             WHERE u.realm_id = $1 AND r.state = 'active' AND u.state = 'active'
             AND u.id > $2 AND ($3::uuid IS NULL OR u.id = $3)
             AND starts_with(u.login, $4)
             ORDER BY u.id LIMIT $5",
        )
        .bind(scope.0)
        .bind(cursor.map_or(Uuid::nil(), |c| c.after))
        .bind(id)
        .bind(prefix)
        .bind(i64::from(limit) + 1)
        .fetch_all(&self.pool)
        .await
        .map_err(|_| SearchError::Internal)?;
        let limit = usize::from(limit);
        let next = (rows.len() > limit).then(|| UserCursor {
            realm: scope.0,
            prefix: prefix.to_owned(),
            after: rows[limit - 1].0,
        });
        rows.truncate(limit);
        Ok(UserPage {
            users: rows
                .into_iter()
                .map(|(id, login)| UserSummary { id, login })
                .collect(),
            next,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::UserFilter::{Id, LoginPrefix};
    use super::*;
    use crate::realm::RealmSlug;

    #[test]
    fn invalid_inputs_fail_before_lookup() {
        let realm = Uuid::new_v4();
        let scope = RealmScope::fixture(realm).unwrap();
        for bad in ["", "A", "_", "a%", "a b", &"x".repeat(64)] {
            assert_eq!(
                validate(scope, LoginPrefix(bad), 1, None),
                Err(SearchError::InvalidFilter)
            );
        }
        assert_eq!(
            validate(scope, Id(scope.subject(Uuid::nil())), 1, None),
            Err(SearchError::InvalidFilter)
        );
        for limit in [0, 101] {
            assert_eq!(
                validate(scope, LoginPrefix("a"), limit, None),
                Err(SearchError::InvalidLimit)
            );
        }
        let cursor = UserCursor {
            realm,
            prefix: "a".into(),
            after: Uuid::new_v4(),
        };
        for filter in [Id(scope.subject(cursor.after)), LoginPrefix("b")] {
            assert_eq!(
                validate(scope, filter, 1, Some(&cursor)),
                Err(SearchError::InvalidCursor)
            );
        }
        let foreign = RealmScope::fixture(Uuid::new_v4()).unwrap();
        assert_eq!(
            validate(foreign, LoginPrefix("a"), 1, Some(&cursor)),
            Err(SearchError::InvalidCursor)
        );
    }

    #[tokio::test]
    #[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
    async fn scoped_user_search() {
        let repo = super::super::tests::local_repo(
            std::env::var("AUTHIKA_TEST_DATABASE_URL")
                .unwrap()
                .parse()
                .unwrap(),
        )
        .await;
        let east = Uuid::new_v4();
        let west = Uuid::new_v4();
        for id in [east, west] {
            repo.create(id, &RealmSlug::parse(&id.to_string()).unwrap())
                .await
                .unwrap();
        }
        let scope = RealmScope::fixture(east).unwrap();
        let other = RealmScope::fixture(west).unwrap();
        for (index, login) in [(5, "a_three"), (2, "alice"), (1, "a_one"), (4, "a_two")] {
            repo.create_user(scope, scope.subject(Uuid::from_u128(index)), login)
                .await
                .unwrap();
        }
        let foreign_id = Uuid::from_u128(3);
        repo.create_user(other, other.subject(foreign_id), "a_one")
            .await
            .unwrap();
        assert!(repo
            .search_users(scope, Id(scope.subject(foreign_id)), 1, None)
            .await
            .unwrap()
            .users
            .is_empty());
        assert_eq!(
            repo.search_users(other, Id(other.subject(foreign_id)), 1, None)
                .await
                .unwrap()
                .users[0]
                .login,
            "a_one"
        );
        let filter = LoginPrefix("a_");
        let first = repo.search_users(scope, filter, 2, None).await.unwrap();
        assert_eq!(
            first
                .users
                .iter()
                .map(|u| u.login.as_str())
                .collect::<Vec<_>>(),
            ["a_one", "a_two"]
        );
        let cursor = first.next.unwrap();
        assert!(matches!(
            repo.search_users(other, filter, 2, Some(&cursor)).await,
            Err(SearchError::InvalidCursor)
        ));
        let last = repo
            .search_users(scope, filter, 2, Some(&cursor))
            .await
            .unwrap();
        assert_eq!(last.users.len(), 1);
        assert_eq!(last.users[0].login, "a_three");
        assert!(last.next.is_none());
        sqlx::query("UPDATE users SET state='disabled' WHERE realm_id=$1")
            .bind(east)
            .execute(&repo.pool)
            .await
            .unwrap();
        assert!(repo
            .search_users(scope, filter, 2, None)
            .await
            .unwrap()
            .users
            .is_empty());
        repo.disable(other, west, 0).await.unwrap().unwrap();
        assert!(repo
            .search_users(other, filter, 2, None)
            .await
            .unwrap()
            .users
            .is_empty());
        repo.pool.close().await;
        assert!(matches!(
            repo.search_users(scope, filter, 2, None).await,
            Err(SearchError::Internal)
        ));
    }

    #[tokio::test]
    #[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
    async fn account_lifecycle() {
        let options: sqlx::postgres::PgConnectOptions = std::env::var("AUTHIKA_TEST_DATABASE_URL")
            .unwrap()
            .parse()
            .unwrap();
        let repo = super::super::tests::local_repo(options.clone()).await;
        let second = super::super::tests::local_repo(options).await;
        let east = Uuid::new_v4();
        let west = Uuid::new_v4();
        let user = Uuid::new_v4();
        let uri = "https://app.example.test/callback";
        for id in [east, west] {
            repo.create(id, &RealmSlug::parse(&id.to_string()).unwrap())
                .await
                .unwrap();
            let scope = RealmScope::fixture(id).unwrap();
            repo.create_user(scope, scope.subject(user), "alice")
                .await
                .unwrap();
            repo.register_client(scope, scope.public("web"), uri)
                .await
                .unwrap();
            assert!(repo
                .eligible(scope, scope.subject(user), scope.public("web"), uri)
                .await
                .unwrap());
        }
        let scope = RealmScope::fixture(east).unwrap();
        let other = RealmScope::fixture(west).unwrap();
        let missing = Uuid::new_v4();
        assert!(!repo
            .disable_user(scope, scope.subject(missing))
            .await
            .unwrap());
        assert_eq!(
            repo.disable_user(scope, scope.subject(Uuid::nil())).await,
            Err(RepositoryError::InvalidId)
        );
        let sid = Uuid::new_v4();
        let exhausted = Uuid::new_v4();
        for (realm, session, version) in [
            (east, sid, 0_i64),
            (west, sid, 0),
            (east, exhausted, i64::MAX),
        ] {
            sqlx::query("INSERT INTO auth_sessions
                (realm_id,session_id,user_id,client_id,issued_at,last_activity,idle_seconds,expires_at,version)
                VALUES ($1,$2,$3,'web',now(),now(),600,now()+interval '1 hour',$4)")
                .bind(realm).bind(session).bind(user).bind(version)
                .execute(&repo.pool).await.unwrap();
        }
        // Force revocation to fail. Neither the user nor any session may change.
        assert_eq!(
            repo.disable_user(scope, scope.subject(user)).await,
            Err(RepositoryError::Internal)
        );
        assert!(second
            .eligible(scope, scope.subject(user), scope.public("web"), uri)
            .await
            .unwrap());
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM active_sessions WHERE realm_id=$1 AND user_id=$2",
        )
        .bind(east)
        .bind(user)
        .fetch_one(&second.pool)
        .await
        .unwrap();
        assert_eq!(count, 2);
        sqlx::query("DELETE FROM auth_sessions WHERE realm_id=$1 AND session_id=$2")
            .bind(east)
            .bind(exhausted)
            .execute(&repo.pool)
            .await
            .unwrap();
        let pair = tokio::join!(
            repo.disable_user(scope, scope.subject(user)),
            second.disable_user(scope, scope.subject(user))
        );
        assert!(matches!(
            pair,
            (Ok(true), Ok(false)) | (Ok(false), Ok(true))
        ));
        assert!(!repo.disable_user(scope, scope.subject(user)).await.unwrap());
        assert!(!repo
            .eligible(scope, scope.subject(user), scope.public("web"), uri)
            .await
            .unwrap());
        assert!(repo
            .eligible(other, other.subject(user), other.public("web"), uri)
            .await
            .unwrap());
        assert!(repo
            .search_users(scope, Id(scope.subject(user)), 1, None)
            .await
            .unwrap()
            .users
            .is_empty());

        for _ in 0..2 {
            assert_eq!(
                repo.deletion_block(scope, scope.subject(user))
                    .await
                    .unwrap(),
                Some(DeletionBlock::RetentionHold)
            );
            assert_eq!(
                repo.deletion_block(other, other.subject(user))
                    .await
                    .unwrap(),
                Some(DeletionBlock::RequiresDisablement)
            );
        }
        assert_eq!(
            repo.deletion_block(scope, scope.subject(missing))
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            repo.deletion_block(scope, scope.subject(Uuid::nil())).await,
            Err(RepositoryError::InvalidId)
        );
        assert_eq!(
            repo.create_user(scope, scope.subject(Uuid::new_v4()), "alice")
                .await,
            Err(RepositoryError::Conflict)
        );
        // A fixture reactivation must not restore old access. The same identifiers
        // in another realm must retain their original session and version.
        sqlx::query("UPDATE users SET state='active' WHERE realm_id=$1 AND id=$2")
            .bind(east)
            .bind(user)
            .execute(&repo.pool)
            .await
            .unwrap();
        for (realm, expected) in [(east, (true, 1_i64)), (west, (false, 0))] {
            let actual: (bool, i64) = sqlx::query_as(
                "SELECT revoked,version FROM auth_sessions WHERE realm_id=$1 AND session_id=$2",
            )
            .bind(realm)
            .bind(sid)
            .fetch_one(&second.pool)
            .await
            .unwrap();
            assert_eq!(actual, expected);
            let accepted: bool =
                sqlx::query_scalar("SELECT change_session($1,$2,$3,'web',$4,false)")
                    .bind(realm)
                    .bind(sid)
                    .bind(user)
                    .bind(actual.1)
                    .fetch_one(&second.pool)
                    .await
                    .unwrap();
            assert_eq!(accepted, realm == west);
        }
        repo.disable(other, west, 0).await.unwrap().unwrap();
        assert!(!repo.disable_user(other, other.subject(user)).await.unwrap());
        assert_eq!(
            repo.deletion_block(other, other.subject(user))
                .await
                .unwrap(),
            None
        );
        repo.reactivate(other, west, 1).await.unwrap().unwrap();
        assert!(repo
            .eligible(other, other.subject(user), other.public("web"), uri)
            .await
            .unwrap());
        repo.pool.close().await;
        assert_eq!(
            repo.disable_user(scope, scope.subject(user)).await,
            Err(RepositoryError::Internal)
        );
        assert_eq!(
            repo.deletion_block(scope, scope.subject(user)).await,
            Err(RepositoryError::Internal)
        );
    }
}
