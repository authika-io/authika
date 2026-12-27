//! Versioned client constraints published to every node (#250). PostgreSQL
//! holds the current revision. A shared cache only saves the value lookup.
//! The caller authorizes readers and publishers.
use super::{RealmRepository, RealmScope, RepositoryError};
use crate::{
    cache::{self, invalidation::after_commit, lookup, Cache, Entry, Key, Scope},
    password_policy::ClientConstraint,
};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use uuid::Uuid;

const TTL: Duration = Duration::from_secs(60);

fn scope_of(scope: RealmScope, client: Uuid) -> Result<Scope, RepositoryError> {
    Scope::new(scope.0, client).map_err(|_| RepositoryError::InvalidId)
}

/// The cache client blocks. Keep it off the async workers.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, cache::Error> + Send + 'static,
) -> Result<T, RepositoryError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|_| RepositoryError::Internal)?
        .map_err(|error| match error {
            cache::Error::Conflict => RepositoryError::Conflict,
            _ => RepositoryError::Unavailable,
        })
}

impl RealmRepository {
    /// Publish one revision. The caller supplies the revision it read, or
    /// None to create the first. Returns None when another node won.
    pub async fn publish_constraint(
        &self,
        scope: RealmScope,
        client: Uuid,
        expected: Option<u64>,
        minimum: Option<u16>,
    ) -> Result<Option<Key>, RepositoryError> {
        let target = scope_of(scope, client)?;
        let sql = match expected {
            None => {
                "INSERT INTO demo_client_policies(realm_id,client_id,minimum)
                 SELECT id,$2,$3 FROM realms WHERE id=$1 AND state='active' AND $4::bigint IS NULL
                 FOR SHARE ON CONFLICT DO NOTHING RETURNING revision"
            }
            Some(_) => {
                "UPDATE demo_client_policies p SET minimum=$3,revision=revision+1
                 WHERE realm_id=$1 AND client_id=$2 AND revision=$4 AND EXISTS
                 (SELECT 1 FROM realms r WHERE r.id=p.realm_id AND r.state='active' FOR SHARE)
                 RETURNING revision"
            }
        };
        let expected = expected
            .map(i64::try_from)
            .transpose()
            .map_err(|_| RepositoryError::InvalidRegistration)?;
        let revision: Option<i64> = sqlx::query_scalar(sql)
            .bind(scope.0)
            .bind(client)
            .bind(minimum.map(i32::from))
            .bind(expected)
            .fetch_optional(&self.pool)
            .await
            .map_err(super::identity_error)?;
        Ok(revision.map(|v| Key {
            scope: target,
            version: v as u64,
        }))
    }

    async fn stored_constraint(
        &self,
        scope: RealmScope,
        client: Uuid,
    ) -> Result<(Key, ClientConstraint), RepositoryError> {
        let target = scope_of(scope, client)?;
        let row: Option<(i64, Option<i32>)> = sqlx::query_as(
            "SELECT p.revision,p.minimum FROM demo_client_policies p
             JOIN realms r ON r.id=p.realm_id
             WHERE p.realm_id=$1 AND p.client_id=$2 AND r.state='active'",
        )
        .bind(scope.0)
        .bind(client)
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| RepositoryError::Internal)?;
        let (revision, minimum) = row.ok_or(RepositoryError::Unavailable)?;
        let key = Key {
            scope: target,
            version: revision as u64,
        };
        let rule = ClientConstraint {
            realm: scope.0,
            client,
            minimum: minimum.map(|m| m as usize),
        };
        Ok((key, rule))
    }

    async fn current_revision(
        &self,
        scope: RealmScope,
        client: Uuid,
    ) -> Result<Key, RepositoryError> {
        let target = scope_of(scope, client)?;
        let revision: Option<i64> = sqlx::query_scalar(
            "SELECT p.revision FROM demo_client_policies p JOIN realms r ON r.id=p.realm_id
             WHERE p.realm_id=$1 AND p.client_id=$2 AND r.state='active'",
        )
        .bind(scope.0)
        .bind(client)
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| RepositoryError::Internal)?;
        Ok(Key {
            scope: target,
            version: revision.ok_or(RepositoryError::Unavailable)? as u64,
        })
    }

    /// Read the current constraint. A cached value counts only when its
    /// revision matches PostgreSQL before and after the cache read. A cache
    /// outage or conflict stops evaluation, as the cache contract requires.
    pub async fn cached_constraint(
        &self,
        cache: Arc<dyn Cache>,
        scope: RealmScope,
        client: Uuid,
    ) -> Result<(Key, ClientConstraint), RepositoryError> {
        let key = self.current_revision(scope, client).await?;
        let (reader, now) = (cache.clone(), Instant::now());
        let hit = blocking(move || lookup(&*reader, key.scope, |_| Ok(key), now)).await?;
        if let Some(rule) = hit {
            let after = self.current_revision(scope, client).await?;
            return (after == key)
                .then_some((key, rule))
                .ok_or(RepositoryError::Conflict);
        }
        let loaded = Instant::now();
        let (key, rule) = self.stored_constraint(scope, client).await?;
        let entry = Entry::new(key, rule, loaded, TTL).map_err(|_| RepositoryError::Internal)?;
        blocking(move || cache.insert(entry, Instant::now())).await?;
        Ok((key, rule))
    }

    /// Evict after a publish has committed. Losing this step is harmless.
    pub async fn announce_constraint(
        &self,
        cache: Arc<dyn Cache>,
        scope: RealmScope,
        client: Uuid,
        previous: Key,
        committed: Key,
    ) -> Result<(), RepositoryError> {
        let head = self.current_revision(scope, client).await?;
        blocking(move || after_commit(&*cache, previous, committed, |_| Ok(head))).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{cache::memory::Memory, postgres::tests::local_repo, realm::RealmSlug};
    use sqlx::postgres::PgConnectOptions;

    struct Offline;
    impl Cache for Offline {
        fn get(&self, _: Key, _: Instant) -> Result<Option<Entry>, cache::Error> {
            Err(cache::Error::Unavailable)
        }
        fn insert(&self, _: Entry, _: Instant) -> Result<(), cache::Error> {
            Err(cache::Error::Unavailable)
        }
        fn invalidate_through(&self, _: Key) -> Result<(), cache::Error> {
            Err(cache::Error::Unavailable)
        }
    }

    #[tokio::test]
    #[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
    async fn published_revisions_reach_every_node() {
        let url = std::env::var("AUTHIKA_TEST_DATABASE_URL").unwrap();
        let options: PgConnectOptions = url.parse().unwrap();
        let (a, b) = (local_repo(options.clone()).await, local_repo(options).await);
        sqlx::raw_sql(include_str!(
            "../../../../examples/authentication/client-policies.sql"
        ))
        .execute(&a.pool)
        .await
        .unwrap();
        let (east, west) = (
            RealmScope::fixture(Uuid::new_v4()).unwrap(),
            RealmScope::fixture(Uuid::new_v4()).unwrap(),
        );
        for scope in [east, west] {
            let slug = RealmSlug::parse(&scope.0.to_string()).unwrap();
            a.create(scope.0, &slug).await.unwrap();
        }
        let client = Uuid::new_v4();
        // Each node keeps its own cache, the worst case for lost events.
        let caches: [Arc<dyn Cache>; 2] = [
            Arc::new(Memory::new(8).unwrap()),
            Arc::new(Memory::new(8).unwrap()),
        ];
        let read = async |node: usize, scope| {
            let repo = [&a, &b][node];
            let result = repo.cached_constraint(caches[node].clone(), scope, client);
            result.await.map(|(key, rule)| (key.version, rule.minimum))
        };
        assert_eq!(read(0, east).await, Err(RepositoryError::Unavailable));
        for scope in [east, west] {
            let first = a.publish_constraint(scope, client, None, Some(18)).await;
            assert!(first.unwrap().is_some());
        }
        for node in [0, 1, 0, 1] {
            assert_eq!(read(node, east).await, Ok((0, Some(18))));
        }
        for expected in 0..5 {
            let (left, right) = tokio::join!(
                a.publish_constraint(east, client, Some(expected), Some(20)),
                b.publish_constraint(east, client, Some(expected), Some(21))
            );
            let (left, right) = (left.unwrap(), right.unwrap());
            assert_ne!(left.is_some(), right.is_some());
            let minimum = if left.is_some() { 20 } else { 21 };
            // No event was delivered, yet neither node may use the old value.
            for node in [0, 1, 0, 1] {
                assert_eq!(read(node, east).await, Ok((expected + 1, Some(minimum))));
            }
        }
        let stale = b.publish_constraint(east, client, Some(0), None).await;
        assert!(stale.unwrap().is_none());
        assert_eq!(
            a.publish_constraint(east, client, Some(5), Some(14))
                .await
                .err(),
            Some(RepositoryError::InvalidRegistration)
        );
        let scope = Scope::new(east.0, client).unwrap();
        let version = |version| Key { scope, version };
        let announce = |cache: &Arc<dyn Cache>, from, to| {
            a.announce_constraint(cache.clone(), east, client, version(from), version(to))
        };
        assert_eq!(announce(&caches[0], 4, 5).await, Ok(()));
        assert_eq!(
            announce(&caches[0], 5, 6).await,
            Err(RepositoryError::Conflict)
        );
        assert_eq!(read(1, west).await, Ok((0, Some(18))));
        // An unavailable cache or a disabled realm stops evaluation.
        let offline = b.cached_constraint(Arc::new(Offline), east, client).await;
        assert_eq!(offline.err(), Some(RepositoryError::Unavailable));
        a.disable(east, east.0, 0).await.unwrap().unwrap();
        for node in [0, 1] {
            assert_eq!(read(node, east).await, Err(RepositoryError::Unavailable));
        }
        let refused = b.publish_constraint(east, client, Some(5), None).await;
        assert!(refused.unwrap().is_none());
        assert_eq!(read(0, west).await, Ok((0, Some(18))));
    }
}
