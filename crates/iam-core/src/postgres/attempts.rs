//! Optional shared admission for a directly connected, allowlisted test peer.
//! No request fields, usernames or addresses are stored in the budget table.
use super::{PublicClient, RealmRepository, RealmScope};
use crate::rate_limit::{failures::Outcome, Denied};
use std::net::IpAddr;
use uuid::Uuid;

pub struct Peer {
    address: IpAddr,
    source: Uuid,
}

impl Peer {
    /// Provision from trusted ingress configuration. Reuse the same source ID
    /// on every replica. Never derive it from a login, header or source port.
    pub fn configured(address: IpAddr, source: Uuid) -> Result<Self, Denied> {
        if source.is_nil() || address.is_unspecified() || address.is_multicast() {
            return Err(Denied);
        }
        Ok(Self { address, source })
    }
}

impl RealmRepository {
    /// Call after ordinary request admission. Commit the reservation before
    /// running the verifier, even when its worker is cancelled or terminates.
    pub async fn verify_limited(
        &self,
        scope: RealmScope,
        client: PublicClient<'_>,
        peer: &Peer,
        direct_address: IpAddr,
        verify: impl FnOnce() -> Outcome,
    ) -> Result<(), Denied> {
        if peer.address != direct_address {
            return Err(Denied);
        }
        let client = client.scoped_id(scope).map_err(|_| Denied)?;
        let id = Uuid::new_v4();
        let result=sqlx::query(
            "WITH locked AS MATERIALIZED (
               SELECT b.realm_id,b.client_id,b.source_id,b.opened_at,b.reservations
               FROM demo_attempt_budgets b JOIN realms r ON r.id=b.realm_id
               JOIN public_clients c ON c.realm_id=b.realm_id AND c.client_id=b.client_id
               WHERE b.realm_id=$1 AND b.client_id=$2 AND b.source_id=$3
                 AND r.state='active' AND c.state='active'
               FOR UPDATE OF b FOR SHARE OF r,c
             ), sampled AS MATERIALIZED (SELECT *,clock_timestamp() AS ts FROM locked)
             UPDATE demo_attempt_budgets b SET
               reservations=CASE WHEN s.ts>=s.opened_at+interval '60 seconds'
                  THEN ARRAY[$4::uuid] ELSE array_append(s.reservations,$4) END,
               opened_at=CASE WHEN s.ts>=s.opened_at+interval '60 seconds'
                  THEN s.ts ELSE s.opened_at END
             FROM sampled s WHERE (b.realm_id,b.client_id,b.source_id)=(s.realm_id,s.client_id,s.source_id)
               AND s.ts>=s.opened_at AND (cardinality(s.reservations)<8 OR s.ts>=s.opened_at+interval '60 seconds')")
            .bind(scope.0).bind(client).bind(peer.source).bind(id)
            .execute(&self.pool).await.map_err(|_|Denied)?;
        if result.rows_affected() != 1 || !matches!(verify(), Outcome::Verified) {
            return Err(Denied);
        }
        // Never refund a newer window. Expired and ambiguous attempts fail closed.
        let result=sqlx::query(
            "UPDATE demo_attempt_budgets b SET reservations=array_remove(reservations,$4)
             WHERE realm_id=$1 AND client_id=$2 AND source_id=$3 AND $4=ANY(reservations)
               AND clock_timestamp()>=opened_at AND clock_timestamp()<opened_at+interval '60 seconds'
               AND EXISTS (SELECT 1 FROM realms r JOIN public_clients c ON r.id=c.realm_id
                 WHERE r.id=$1 AND c.client_id=$2 AND r.state='active' AND c.state='active')")
            .bind(scope.0).bind(client).bind(peer.source).bind(id)
            .execute(&self.pool).await.map_err(|_|Denied)?;
        (result.rows_affected() == 1).then_some(()).ok_or(Denied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{postgres::tests::local_repo, realm::RealmSlug};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    #[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
    async fn cross_node_failures() {
        let options: sqlx::postgres::PgConnectOptions = std::env::var("AUTHIKA_TEST_DATABASE_URL")
            .unwrap()
            .parse()
            .unwrap();
        let a = local_repo(options.clone()).await;
        let b = local_repo(options).await;
        sqlx::raw_sql(include_str!(
            "../../../../examples/authentication/attempts.sql"
        ))
        .execute(&a.pool)
        .await
        .unwrap();
        let east = RealmScope::fixture(Uuid::new_v4()).unwrap();
        let west = RealmScope::fixture(Uuid::new_v4()).unwrap();
        let ip = "127.0.0.1".parse().unwrap();
        let peer = Peer::configured(ip, Uuid::new_v4()).unwrap();
        for scope in [east, west] {
            a.create(scope.0, &RealmSlug::parse(&scope.0.to_string()).unwrap())
                .await
                .unwrap();
            a.register_client(scope, scope.public("web"), "https://example.test/")
                .await
                .unwrap();
            sqlx::query("INSERT INTO demo_attempt_budgets(realm_id,client_id,source_id) VALUES ($1,'web',$2)")
                .bind(scope.0).bind(peer.source).execute(&a.pool).await.unwrap();
        }
        let web = east.public("web");
        assert!(a
            .verify_limited(east, west.public("web"), &peer, ip, || panic!())
            .await
            .is_err());
        assert!(a
            .verify_limited(east, web, &peer, "127.0.0.2".parse().unwrap(), || panic!())
            .await
            .is_err());
        for _ in 0..10 {
            a.verify_limited(east, web, &peer, ip, || Outcome::Verified)
                .await
                .unwrap();
        }
        assert!(a
            .verify_limited(east, web, &peer, ip, || Outcome::Unavailable)
            .await
            .is_err());
        let attempts = AtomicUsize::new(0);
        let invalid = || {
            attempts.fetch_add(1, Ordering::SeqCst);
            Outcome::Invalid
        };
        for _ in 0..6 {
            let (left, right) = tokio::join!(
                a.verify_limited(east, web, &peer, ip, invalid),
                b.verify_limited(east, web, &peer, ip, invalid)
            );
            assert!(left.is_err() && right.is_err());
        }
        assert_eq!(attempts.load(Ordering::SeqCst), 7);
        b.verify_limited(west, west.public("web"), &peer, ip, || Outcome::Verified)
            .await
            .unwrap();
        sqlx::query("UPDATE demo_attempt_budgets SET opened_at=clock_timestamp()-interval '61 seconds' WHERE realm_id=$1").bind(east.0).execute(&a.pool).await.unwrap();
        b.verify_limited(east, web, &peer, ip, || Outcome::Verified)
            .await
            .unwrap();
        a.disable(east, east.0, 0).await.unwrap().unwrap();
        assert!(b
            .verify_limited(east, web, &peer, ip, || panic!())
            .await
            .is_err());
        a.pool.close().await;
        assert!(a
            .verify_limited(west, west.public("web"), &peer, ip, || panic!())
            .await
            .is_err());
    }
}
