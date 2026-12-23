//! Optional confidential client fixture. The authorization service authenticates
//! the manager and resolves the independent realm and client registration.
use super::{RealmRepository, RealmScope};
use crate::{
    client_secrets::{verify_digests, Action, Denied, Issued, Management, Scope, MAX_OVERLAP},
    realm::RealmState,
};
use argon2::password_hash::Output;

impl RealmRepository {
    pub async fn change_secret(
        &self,
        scope: RealmScope,
        admin: Management,
        action: Action,
    ) -> Result<Option<Issued>, Denied> {
        let client = admin.scope.target(scope.0)?;
        if admin.state != RealmState::Active || admin.actor.is_nil() {
            return Err(Denied);
        }
        let expected = i64::try_from(admin.expected_revision).map_err(|_| Denied)?;
        let (issued, digest, seconds, operation) = match action {
            Action::Rotate { overlap } if overlap <= MAX_OVERLAP && overlap.subsec_nanos() == 0 => {
                let (issued, hash) = Issued::generate()?;
                (Some(issued), Some(hash), overlap.as_secs() as i32, "rotate")
            }
            Action::RevokeAll => (None, None, 0, "revoke"),
            _ => return Err(Denied),
        };
        // One statement publishes the new revision only if the protected event
        // is accepted. A failed or stale write never returns delivery material.
        let result=sqlx::query(
            "WITH authorized AS MATERIALIZED (
                SELECT c.realm_id,c.client_id,c.revision FROM demo_confidential_clients c
                JOIN realms r ON r.id=c.realm_id
                JOIN users u ON u.realm_id=r.id AND u.id=c.manager_id
                WHERE c.realm_id=$1 AND c.client_id=$2 AND c.manager_id=$3 AND c.revision=$4
                  AND c.enabled AND r.state='active' AND u.state='active'
                  AND ($6::integer=0 OR c.current_digest IS NOT NULL)
                FOR UPDATE OF c FOR SHARE OF r,u
             ), sampled AS MATERIALIZED (SELECT *,clock_timestamp() AS ts FROM authorized),
             changed AS (
                UPDATE demo_confidential_clients c
                SET revision=c.revision+1, current_digest=$5,
                    previous_digest=CASE WHEN $6>0 THEN c.current_digest END,
                    changed_at=s.ts,
                    previous_until=CASE WHEN $6>0 THEN s.ts+$6*interval '1 second' END
                FROM sampled s WHERE (c.realm_id,c.client_id,c.revision)=(s.realm_id,s.client_id,s.revision)
                  AND s.ts>=c.changed_at
                RETURNING c.realm_id,c.client_id,c.revision,c.manager_id,c.changed_at
             ) INSERT INTO demo_client_audit(realm_id,client_id,revision,actor_id,operation,occurred_at)
               SELECT realm_id,client_id,revision,manager_id,$7,changed_at FROM changed")
            .bind(scope.0).bind(client).bind(admin.actor).bind(expected)
            .bind(digest.as_ref().map(Output::as_bytes)).bind(seconds).bind(operation)
            .execute(&self.pool).await.map_err(|_|Denied)?;
        if result.rows_affected() != 1 {
            return Err(Denied);
        }
        Ok(issued)
    }

    pub async fn verify_secret(
        &self,
        scope: RealmScope,
        registration: Scope,
        supplied: &[u8],
    ) -> Result<(), Denied> {
        let client = registration.target(scope.0)?;
        let (current,previous):(Vec<u8>,Option<Vec<u8>>)=sqlx::query_as(
            "SELECT c.current_digest,CASE WHEN c.previous_until>statement_timestamp() THEN c.previous_digest END
             FROM demo_confidential_clients c JOIN realms r ON r.id=c.realm_id
             WHERE c.realm_id=$1 AND c.client_id=$2 AND r.state='active' AND c.enabled
               AND c.current_digest IS NOT NULL AND c.changed_at<=statement_timestamp()")
            .bind(scope.0).bind(client).fetch_one(&self.pool).await.map_err(|_|Denied)?;
        let current = Output::new(&current).map_err(|_| Denied)?;
        let previous = previous
            .as_deref()
            .map(Output::new)
            .transpose()
            .map_err(|_| Denied)?;
        verify_digests(Some(&current), previous.as_ref(), supplied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{postgres::tests::local_repo, realm::RealmSlug};
    use std::time::Duration;
    use uuid::Uuid;

    #[tokio::test]
    #[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
    async fn rotation_and_audit() {
        let options: sqlx::postgres::PgConnectOptions = std::env::var("AUTHIKA_TEST_DATABASE_URL")
            .unwrap()
            .parse()
            .unwrap();
        let a = local_repo(options.clone()).await;
        let b = local_repo(options.clone()).await;
        sqlx::raw_sql(include_str!(
            "../../../../examples/authentication/client-secrets.sql"
        ))
        .execute(&a.pool)
        .await
        .unwrap();
        let east = RealmScope::fixture(Uuid::new_v4()).unwrap();
        let west = RealmScope::fixture(Uuid::new_v4()).unwrap();
        let actor = Uuid::new_v4();
        let id = Uuid::new_v4();
        for scope in [east, west] {
            a.create(scope.0, &RealmSlug::parse(&scope.0.to_string()).unwrap())
                .await
                .unwrap();
            a.create_user(scope, scope.subject(actor), "manager")
                .await
                .unwrap();
            sqlx::query("INSERT INTO demo_confidential_clients(realm_id,client_id,manager_id) VALUES ($1,$2,$3)")
                .bind(scope.0).bind(id).bind(actor).execute(&a.pool).await.unwrap();
        }
        let client = Scope::confidential(east.0, id, "confidential").unwrap();
        let other = Scope::confidential(west.0, id, "confidential").unwrap();
        let mut admin = Management {
            scope: client,
            actor,
            state: RealmState::Active,
            expected_revision: 0,
        };
        let rotate = Action::Rotate {
            overlap: Duration::ZERO,
        };
        let overlap = Action::Rotate {
            overlap: MAX_OVERLAP,
        };
        assert!(a.change_secret(west, admin, rotate).await.is_err());
        assert!(a
            .change_secret(
                east,
                Management {
                    actor: Uuid::new_v4(),
                    ..admin
                },
                rotate
            )
            .await
            .is_err());
        assert!(a.change_secret(east, admin, overlap).await.is_err());
        let initial = a
            .change_secret(east, admin, rotate)
            .await
            .unwrap()
            .unwrap()
            .into_bytes();
        assert!(b.verify_secret(west, other, &initial).await.is_err());
        assert!(b.verify_secret(west, client, &initial).await.is_err());
        assert!(b.verify_secret(east, client, &initial[..31]).await.is_err());
        admin.expected_revision = 1;
        let (left, right) = tokio::join!(
            a.change_secret(east, admin, overlap),
            b.change_secret(east, admin, overlap)
        );
        assert_ne!(left.is_ok(), right.is_ok());
        let next = left.or(right).unwrap().unwrap().into_bytes();
        a.pool.close().await;
        let recovered = local_repo(options).await;
        for value in [&initial, &next] {
            recovered.verify_secret(east, client, value).await.unwrap();
        }
        // Advance the disposable record to the exact end of its overlap.
        sqlx::query("UPDATE demo_confidential_clients SET changed_at=statement_timestamp()-interval '300 seconds',previous_until=statement_timestamp() WHERE realm_id=$1")
            .bind(east.0).execute(&b.pool).await.unwrap();
        assert!(b.verify_secret(east, client, &initial).await.is_err());
        admin.expected_revision = 2;
        sqlx::query("ALTER TABLE demo_client_audit ADD CONSTRAINT unavailable CHECK (revision<3)")
            .execute(&b.pool)
            .await
            .unwrap();
        assert!(b
            .change_secret(east, admin, Action::RevokeAll)
            .await
            .is_err());
        recovered.verify_secret(east, client, &next).await.unwrap();
        sqlx::query("ALTER TABLE demo_client_audit DROP CONSTRAINT unavailable")
            .execute(&b.pool)
            .await
            .unwrap();
        assert!(b
            .change_secret(east, admin, Action::RevokeAll)
            .await
            .unwrap()
            .is_none());
        assert!(recovered.verify_secret(east, client, &next).await.is_err());
        assert!(b.change_secret(east, admin, rotate).await.is_err());
        assert!(sqlx::query("DELETE FROM demo_client_audit")
            .execute(&b.pool)
            .await
            .is_err());
        let events:Vec<String>=sqlx::query_scalar("SELECT operation FROM demo_client_audit WHERE realm_id=$1 AND client_id=$2 AND actor_id=$3 ORDER BY revision")
            .bind(east.0).bind(id).bind(actor).fetch_all(&b.pool).await.unwrap();
        assert_eq!(events, ["rotate", "rotate", "revoke"]);
        admin.expected_revision = 3;
        assert!(b.disable_user(east, east.subject(actor)).await.unwrap());
        assert!(b.change_secret(east, admin, rotate).await.is_err());
    }
}
