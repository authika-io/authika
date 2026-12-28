//! Durable, short-lived S256 grants for the synthetic repository.
//! The protocol adapter supplies canonical decoded challenge bytes.
use super::{sessions::SessionTarget, RealmRepository, RealmScope};
use crate::{
    activation::{Challenge, Delivery},
    password_policy::history::Denied,
};
use argon2::password_hash::Output;
use sha2::{Digest, Sha256};
use std::time::Instant;

pub struct S256([u8; 32]);

impl S256 {
    pub fn parse(method: &str, decoded: &[u8]) -> Result<Self, Denied> {
        if method != "S256" {
            return Err(Denied);
        }
        Ok(Self(decoded.try_into().map_err(|_| Denied)?))
    }

    pub(super) fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub(super) fn verify(&self, verifier: &str) -> Result<(), Denied> {
        if !(43..=128).contains(&verifier.len())
            || !verifier
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-._~".contains(&c))
        {
            return Err(Denied);
        }
        // RFC 7636 section 4.6, compare decoded bytes with RustCrypto Output.
        let expected = Output::new(&self.0).map_err(|_| Denied)?;
        let actual = Output::new(&Sha256::digest(verifier.as_bytes())).map_err(|_| Denied)?;
        (expected == actual).then_some(()).ok_or(Denied)
    }
}

impl RealmRepository {
    pub async fn issue_code(
        &self,
        scope: RealmScope,
        target: SessionTarget<'_>,
        redirect: &str,
        challenge: S256,
    ) -> Result<Delivery, Denied> {
        let client = target.validate(scope).map_err(|_| Denied)?;
        let (proof, delivery) = Challenge::issue(Instant::now())?;
        let result = sqlx::query(
            "INSERT INTO demo_grants(realm_id,code_digest,session_id,client_id,redirect_uri,challenge)
          SELECT s.realm_id,$5,s.session_id,s.client_id,d.redirect_uri,$7 FROM active_sessions s
          JOIN client_redirects d ON d.realm_id=s.realm_id AND d.client_id=s.client_id
          WHERE s.realm_id=$1 AND s.session_id=$2 AND s.user_id=$3 AND s.client_id=$4 AND d.redirect_uri=$6",
        )
        .bind(scope.0)
        .bind(target.session)
        .bind(target.subject.user)
        .bind(client)
        .bind(proof.storage())
        .bind(redirect)
        .bind(challenge.0.as_slice())
        .execute(&self.pool)
        .await
        .map_err(|_| Denied)?;
        if result.rows_affected() != 1 {
            return Err(Denied);
        }
        Ok(delivery)
    }

    /// The caller must recheck the active session before token issuance.
    /// Even a malformed proof consumes its code. A second redemption revokes the grant.
    pub async fn redeem_code(
        &self,
        scope: RealmScope,
        target: SessionTarget<'_>,
        redirect: &str,
        code: &[u8],
        verifier: Option<&str>,
    ) -> Result<(), Denied> {
        let digest = Challenge::digest(code)?;
        let client = target.validate(scope).map_err(|_| Denied)?;
        let mut tx = self.pool.begin().await.map_err(|_| Denied)?;
        let used: bool = sqlx::query_scalar(
            "SELECT g.redeemed FROM demo_grants g JOIN auth_sessions s
            ON (s.realm_id,s.session_id,s.client_id)=(g.realm_id,g.session_id,g.client_id)
            WHERE g.realm_id=$1 AND g.code_digest=$2 AND g.session_id=$3 AND g.client_id=$4 AND s.user_id=$5
            FOR UPDATE OF g",
        )
        .bind(scope.0)
        .bind(digest.as_bytes())
        .bind(target.session)
        .bind(client)
        .bind(target.subject.user)
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| Denied)?;
        if used {
            sqlx::query(
                "UPDATE auth_sessions SET revoked=true,version=version+1
                WHERE realm_id=$1 AND session_id=$2 AND NOT revoked",
            )
            .bind(scope.0)
            .bind(target.session)
            .execute(&mut *tx)
            .await
            .map_err(|_| Denied)?;
            tx.commit().await.map_err(|_| Denied)?;
            return Err(Denied);
        }
        let (challenge, valid): (Vec<u8>, bool) = sqlx::query_as(
            "UPDATE demo_grants g SET redeemed=true
            WHERE realm_id=$1 AND code_digest=$2
            RETURNING challenge, redirect_uri=$3 AND issued_at<=clock_timestamp()
              AND clock_timestamp()<issued_at+interval '60 seconds'
              AND EXISTS(SELECT 1 FROM active_sessions s WHERE s.realm_id=g.realm_id AND s.session_id=g.session_id)",
        )
        .bind(scope.0)
        .bind(digest.as_bytes())
        .bind(redirect)
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| Denied)?;
        tx.commit().await.map_err(|_| Denied)?;
        if !valid {
            return Err(Denied);
        }
        S256::parse("S256", &challenge)?.verify(verifier.ok_or(Denied)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{postgres::tests::local_repo, realm::RealmSlug};
    use uuid::Uuid;
    const URI: &str = "https://app.example.test/return";
    // RFC 7636 Appendix B
    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const HASH: [u8; 32] = [
        19, 211, 30, 150, 26, 26, 216, 236, 47, 22, 177, 12, 76, 152, 46, 8, 118, 168, 120, 173,
        109, 241, 68, 86, 110, 225, 137, 74, 203, 112, 249, 195,
    ];

    #[test]
    fn published_vector() {
        assert!(S256::parse("plain", &HASH).is_err());
        assert!(S256::parse("S256", &HASH[..31]).is_err());
        let challenge = S256::parse("S256", &HASH).unwrap();
        challenge.verify(VERIFIER).unwrap();
        assert!(challenge.verify("invalid").is_err());
        assert!(challenge.verify(&"a".repeat(43)).is_err());
    }

    #[tokio::test]
    #[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
    async fn concurrent_exchange() {
        let options: sqlx::postgres::PgConnectOptions = std::env::var("AUTHIKA_TEST_DATABASE_URL")
            .unwrap()
            .parse()
            .unwrap();
        let db = local_repo(options.clone()).await;
        sqlx::raw_sql(include_str!(
            "../../../../examples/authentication/grants.sql"
        ))
        .execute(&db.pool)
        .await
        .unwrap();
        let realm = Uuid::new_v4();
        let scope = RealmScope::fixture(realm).unwrap();
        db.create(realm, &RealmSlug::parse(&realm.to_string()).unwrap())
            .await
            .unwrap();
        let subject = scope.subject(Uuid::new_v4());
        db.create_user(scope, subject, "synthetic").await.unwrap();
        let client = scope.public("app");
        db.register_client(scope, client, URI).await.unwrap();
        let target = SessionTarget {
            realm,
            session: Uuid::new_v4(),
            subject,
            client,
        };
        db.issue_session(scope, target).await.unwrap();
        let create = || db.issue_code(scope, target, URI, S256(HASH));
        let code = create().await.unwrap().into_bytes();
        let other = local_repo(options).await;
        let foreign = RealmScope::fixture(Uuid::new_v4()).unwrap();
        assert!(other
            .redeem_code(foreign, target, URI, &code, Some(VERIFIER))
            .await
            .is_err());
        let (left, right) = tokio::join!(
            db.redeem_code(scope, target, URI, &code, Some(VERIFIER)),
            other.redeem_code(scope, target, URI, &code, Some(VERIFIER))
        );
        assert_ne!(left.is_ok(), right.is_ok());
        assert_eq!(other.session_version(scope, target).await, Ok(None));
        assert!(create().await.is_err());
        for case in ["missing", "wrong", "redirect", "expiry"] {
            let session = SessionTarget {
                session: Uuid::new_v4(),
                ..target
            };
            db.issue_session(scope, session).await.unwrap();
            let code = db
                .issue_code(scope, session, URI, S256(HASH))
                .await
                .unwrap()
                .into_bytes();
            if case == "expiry" {
                sqlx::query(
            "UPDATE demo_grants SET issued_at=clock_timestamp()-interval '60 seconds' WHERE realm_id=$1 AND session_id=$2",
        )
                    .bind(realm).bind(session.session).execute(&db.pool).await.unwrap();
            }
            let verifier = match case {
                "missing" => None,
                "wrong" => Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                _ => Some(VERIFIER),
            };
            let redirect = if case == "redirect" {
                "https://invalid.example/"
            } else {
                URI
            };
            assert!(db
                .redeem_code(scope, session, redirect, &code, verifier)
                .await
                .is_err());
            assert!(other
                .redeem_code(scope, session, URI, &code, Some(VERIFIER))
                .await
                .is_err());
        }
    }
}
