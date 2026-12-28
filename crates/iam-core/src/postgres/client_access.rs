//! Client secrets and sign-out destinations. Needs migration 0007.
use super::{
    clients::PublicClient,
    sign_in::{denied, unavailable, Failure, SignIn},
};
use crate::client_secrets::{verify_digests, Issued, MAX_OVERLAP};
use argon2::password_hash::Output;

impl SignIn<'_> {
    /// Issue a secret. The first one makes the client confidential for good.
    /// The replaced one works for five more minutes, so that applications can
    /// switch. Rotate twice after a leak. Requires client management permission.
    pub async fn rotate_secret(&self, client: PublicClient<'_>) -> Result<Issued, Failure> {
        let client = client.scoped_id(self.scope).map_err(denied)?;
        let (issued, digest) = Issued::generate().map_err(unavailable)?;
        let changed = sqlx::query(
            "INSERT INTO client_secrets AS s(realm_id,client_id,current_digest)
             SELECT r.id,c.client_id,$3 FROM realms r JOIN public_clients c ON c.realm_id=r.id
             WHERE r.id=$1 AND c.client_id=$2 AND r.state='active' AND c.state='active'
             FOR SHARE OF r,c
             ON CONFLICT (realm_id,client_id) DO UPDATE SET
               current_digest=excluded.current_digest,previous_digest=s.current_digest,
               previous_until=clock_timestamp()+$4*interval '1 second',changed_at=clock_timestamp()",
        )
        .bind(self.scope.0)
        .bind(client)
        .bind(digest.as_bytes())
        .bind(MAX_OVERLAP.as_secs() as i32)
        .execute(&self.repository.pool)
        .await
        .map_err(unavailable)?;
        if changed.rows_affected() == 1 {
            Ok(issued)
        } else {
            Err(Failure::Denied)
        }
    }

    /// Check who calls the token endpoint. A confidential client must present
    /// a live secret, and a public client must not present any.
    pub async fn identify(
        &self,
        client: PublicClient<'_>,
        secret: Option<&[u8]>,
    ) -> Result<(), Failure> {
        let client = client.scoped_id(self.scope).map_err(denied)?;
        let (current, previous): (Option<Vec<u8>>, Option<Vec<u8>>) = sqlx::query_as(
            "SELECT s.current_digest,
               CASE WHEN s.previous_until>statement_timestamp() THEN s.previous_digest END
             FROM realms r JOIN public_clients c ON c.realm_id=r.id
             LEFT JOIN client_secrets s ON s.realm_id=c.realm_id AND s.client_id=c.client_id
             WHERE r.id=$1 AND c.client_id=$2 AND r.state='active' AND c.state='active'",
        )
        .bind(self.scope.0)
        .bind(client)
        .fetch_optional(&self.repository.pool)
        .await
        .map_err(unavailable)?
        .ok_or(Failure::Denied)?;
        let load = |bytes: Option<Vec<u8>>| bytes.map(|b| Output::new(&b)).transpose();
        match (load(current).map_err(unavailable)?, secret) {
            (None, None) => Ok(()),
            (Some(current), Some(secret)) => {
                let previous = load(previous).map_err(unavailable)?;
                verify_digests(Some(&current), previous.as_ref(), secret).map_err(denied)
            }
            _ => Err(Failure::Denied),
        }
    }

    /// Register where the browser may return after sign-out. Requires client
    /// management permission.
    pub async fn add_logout_redirect(
        &self,
        client: PublicClient<'_>,
        redirect: &str,
    ) -> Result<(), Failure> {
        let client = client.scoped_id(self.scope).map_err(denied)?;
        let added = sqlx::query(
            "INSERT INTO client_logout_redirects(realm_id,client_id,redirect_uri)
             SELECT r.id,c.client_id,$3 FROM realms r JOIN public_clients c ON c.realm_id=r.id
             WHERE r.id=$1 AND c.client_id=$2 AND r.state='active' AND c.state='active'
             FOR SHARE OF r,c",
        )
        .bind(self.scope.0)
        .bind(client)
        .bind(redirect)
        .execute(&self.repository.pool)
        .await
        .map_err(|error| match error.as_database_error() {
            Some(e) if e.is_check_violation() || e.is_unique_violation() => Failure::Denied,
            _ => Failure::Unavailable,
        })?;
        if added.rows_affected() == 1 {
            Ok(())
        } else {
            Err(Failure::Denied)
        }
    }

    /// Whether an active client registered exactly this sign-out destination.
    pub async fn logout_registered(
        &self,
        client: PublicClient<'_>,
        redirect: &str,
    ) -> Result<bool, Failure> {
        let client = client.scoped_id(self.scope).map_err(denied)?;
        sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM realms r JOIN public_clients c ON c.realm_id=r.id
             JOIN client_logout_redirects d ON d.realm_id=c.realm_id AND d.client_id=c.client_id
             WHERE r.id=$1 AND c.client_id=$2 AND d.redirect_uri=$3
               AND r.state='active' AND c.state='active')",
        )
        .bind(self.scope.0)
        .bind(client)
        .bind(redirect)
        .fetch_one(&self.repository.pool)
        .await
        .map_err(unavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        postgres::{tests::local_repo, RealmRepository, RealmScope},
        realm::RealmSlug,
    };
    use uuid::Uuid;

    const URI: &str = "https://app.example.test/return";

    async fn realm(repo: &RealmRepository) -> RealmScope {
        let id = Uuid::new_v4();
        let slug = RealmSlug::parse(&id.to_string()).unwrap();
        repo.create(id, &slug).await.unwrap();
        let scope = repo.public_route(&slug).await.unwrap().unwrap();
        for client in ["web", "other"] {
            repo.register_client(scope, scope.public(client), URI)
                .await
                .unwrap();
        }
        scope
    }

    async fn sql(repo: &RealmRepository, scope: RealmScope, statement: &'static str) {
        sqlx::query(statement)
            .bind(scope.0)
            .execute(&repo.pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
    async fn secrets_rotate_and_never_become_optional() {
        let options: sqlx::postgres::PgConnectOptions = std::env::var("AUTHIKA_TEST_DATABASE_URL")
            .unwrap()
            .parse()
            .unwrap();
        let repo = local_repo(options.clone()).await;
        let second = local_repo(options).await;
        let (east, west) = (realm(&repo).await, realm(&repo).await);
        let on = |scope| SignIn {
            repository: &repo,
            scope,
        };
        let peer = SignIn {
            repository: &second,
            scope: east,
        };
        let web = east.public("web");
        assert_eq!(on(east).identify(web, None).await, Ok(()));
        for (client, secret) in [("web", Some(&[7; 32][..])), ("unknown", None)] {
            let answer = on(east).identify(east.public(client), secret).await;
            assert_eq!(answer, Err(Failure::Denied));
        }
        let first = on(east).rotate_secret(web).await.unwrap().into_bytes();
        for secret in [None, Some(&[7; 32][..]), Some(&first[..31]), Some(b"")] {
            assert_eq!(peer.identify(web, secret).await, Err(Failure::Denied));
        }
        assert_eq!(peer.identify(web, Some(&first)).await, Ok(()));
        // The secret belongs to one client in one realm.
        let foreign = [(east, "other"), (west, "web")];
        for (scope, client) in foreign {
            let answer = on(scope).identify(scope.public(client), Some(&first)).await;
            assert_eq!(answer, Err(Failure::Denied));
        }
        assert_eq!(on(west).identify(web, None).await, Err(Failure::Denied));

        let next = peer.rotate_secret(web).await.unwrap().into_bytes();
        for secret in [&first, &next] {
            assert_eq!(on(east).identify(web, Some(secret)).await, Ok(()));
        }
        sql(
            &repo,
            east,
            "UPDATE client_secrets SET previous_until=statement_timestamp() WHERE realm_id=$1",
        )
        .await;
        let answer = on(east).identify(web, Some(&first)).await;
        assert_eq!(answer, Err(Failure::Denied));

        // Competing rotations keep the last two results.
        let near = on(east);
        let (left, right) = tokio::join!(near.rotate_secret(web), peer.rotate_secret(web));
        for secret in [left.unwrap().into_bytes(), right.unwrap().into_bytes()] {
            assert_eq!(on(east).identify(web, Some(&secret)).await, Ok(()));
        }
        let answer = on(east).identify(web, Some(&next)).await;
        assert_eq!(answer, Err(Failure::Denied));

        let last = on(east).rotate_secret(web).await.unwrap().into_bytes();
        sql(
            &repo,
            east,
            "UPDATE public_clients SET state='disabled' WHERE realm_id=$1",
        )
        .await;
        let answer = on(east).identify(web, Some(&last)).await;
        assert_eq!(answer, Err(Failure::Denied));
        assert!(on(east).rotate_secret(web).await.is_err());
    }

    #[tokio::test]
    #[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
    async fn sign_out_destinations_are_exact() {
        let options: sqlx::postgres::PgConnectOptions = std::env::var("AUTHIKA_TEST_DATABASE_URL")
            .unwrap()
            .parse()
            .unwrap();
        let repo = local_repo(options).await;
        let scope = realm(&repo).await;
        let on = SignIn {
            repository: &repo,
            scope,
        };
        let web = scope.public("web");
        // A callback is not a sign-out destination.
        assert_eq!(on.logout_registered(web, URI).await, Ok(false));
        let end = "https://app.example.test/bye";
        on.add_logout_redirect(web, end).await.unwrap();
        assert_eq!(on.logout_registered(web, end).await, Ok(true));
        for (client, uri) in [
            ("other", end),
            ("web", "https://app.example.test/bye/"),
            ("web", "https://app.example.test/Bye"),
        ] {
            assert_eq!(
                on.logout_registered(scope.public(client), uri).await,
                Ok(false)
            );
        }
        for uri in [
            end,
            "http://app.example.test/bye",
            "https://*.example.test/",
            "https://app.example.test/bye?x=1",
            "https://app.example.test/a/../b",
            "javascript:alert(1)",
            "",
        ] {
            let answer = on.add_logout_redirect(web, uri).await;
            assert_eq!(answer, Err(Failure::Denied), "{uri}");
        }
        let unknown = scope.public("unknown");
        let answer = on
            .add_logout_redirect(unknown, "https://app.example.test/")
            .await;
        assert_eq!(answer, Err(Failure::Denied));
    }
}
