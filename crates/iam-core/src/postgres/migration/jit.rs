//! First login of a source account that was not imported in bulk.
use super::{database, synthetic_issuer, Done, Duty, Error, Migrations};
use crate::{legacy_password::Evidence, organization::RealmUser};
use uuid::Uuid;

/// Identifies the local account only. Issuing a session is a separate decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Login {
    Created(RealmUser),
    Existing(RealmUser),
}

impl Migrations<'_> {
    /// A reviewer names the single verifier and issuer this realm accepts.
    pub async fn configure_first_login(
        &self,
        actor: RealmUser,
        verifier: Uuid,
        issuer: &str,
        enabled: bool,
    ) -> Result<(), Error> {
        let result = self.try_configure(actor, verifier, issuer, enabled).await;
        self.refused(self.local(actor), None, "configure", result)
            .await
    }

    async fn try_configure(
        &self,
        actor: RealmUser,
        verifier: Uuid,
        issuer: &str,
        enabled: bool,
    ) -> Result<(), Error> {
        let mut tx = self.begin().await?;
        self.authorize(&mut tx, actor, &[Duty::Review]).await?;
        if verifier.is_nil() || !synthetic_issuer(issuer) {
            return Err(Error::Invalid);
        }
        sqlx::query(
            "INSERT INTO demo_migration_jit(realm_id,issuer,verifier,enabled,reviewer)
             VALUES ($1,$2,$3,$4,$5) ON CONFLICT (realm_id) DO UPDATE SET
             (issuer,verifier,enabled,reviewer)=ROW(excluded.issuer,excluded.verifier,excluded.enabled,excluded.reviewer)",
        )
        .bind(self.scope.0)
        .bind(issuer)
        .bind(verifier)
        .bind(enabled)
        .bind(actor.user)
        .execute(&mut *tx)
        .await
        .map_err(database)?;
        let outcome = Done::Committed.outcome();
        self.event(
            &mut tx,
            Some(actor.user),
            None,
            "configure",
            outcome,
            (0, 0),
        )
        .await?;
        tx.commit().await.map_err(database)
    }

    /// Consume fresh evidence once. The account, its source link and the audit
    /// event commit together. An existing login is never linked by name.
    pub async fn first_login(&self, evidence: Evidence) -> Result<Login, Error> {
        let result = self.try_first_login(evidence).await;
        self.refused(None, None, "first_login", result).await
    }

    async fn try_first_login(&self, evidence: Evidence) -> Result<Login, Error> {
        if evidence.realm != self.scope.0 {
            return Err(Error::Denied);
        }
        let mut tx = self.begin().await?;
        // The share lock serializes with bulk imports, realm disablement and policy edits.
        sqlx::query(
            "SELECT 1 FROM realms r JOIN demo_migration_jit p ON p.realm_id=r.id
             WHERE r.id=$1 AND r.state='active' AND p.enabled AND p.issuer=$2 AND p.verifier=$3
             FOR SHARE OF r,p",
        )
        .bind(self.scope.0)
        .bind(&evidence.issuer)
        .bind(evidence.verifier)
        .fetch_optional(&mut *tx)
        .await
        .map_err(database)?
        .ok_or(Error::Denied)?;
        // Parallel first logins of one subject wait here and then find the link.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended(concat_ws(' ',$1,$2,$3),0))")
            .bind(self.scope.0.to_string())
            .bind(&evidence.issuer)
            .bind(&evidence.subject)
            .execute(&mut *tx)
            .await
            .map_err(database)?;
        // Checked after both waits, so time spent queueing counts.
        if !evidence.fresh() {
            return Err(Error::Denied);
        }
        let linked: Option<(Uuid, String)> = sqlx::query_as(
            "SELECT u.id,u.state FROM demo_migration_links l
             JOIN users u ON (u.realm_id,u.id)=(l.realm_id,l.user_id)
             WHERE l.realm_id=$1 AND l.issuer=$2 AND l.source=$3 FOR SHARE OF l,u",
        )
        .bind(self.scope.0)
        .bind(&evidence.issuer)
        .bind(&evidence.subject)
        .fetch_optional(&mut *tx)
        .await
        .map_err(database)?;
        let realm = self.scope.0;
        let (login, outcome, created) = match linked {
            Some((user, state)) if state == "active" => (
                Login::Existing(RealmUser { realm, user }),
                Done::Replayed.outcome(),
                0,
            ),
            // A bulk import awaiting activation, or an account someone disabled.
            Some(_) => return Err(Error::Denied),
            None => {
                let user = Uuid::new_v4();
                sqlx::query("INSERT INTO users(realm_id,id,login) VALUES ($1,$2,$3)")
                    .bind(realm)
                    .bind(user)
                    .bind(&evidence.login)
                    .execute(&mut *tx)
                    .await
                    .map_err(database)?;
                sqlx::query(
                    "INSERT INTO demo_migration_links(realm_id,issuer,source,user_id) VALUES ($1,$2,$3,$4)",
                )
                .bind(realm)
                .bind(&evidence.issuer)
                .bind(&evidence.subject)
                .bind(user)
                .execute(&mut *tx)
                .await
                .map_err(database)?;
                (
                    Login::Created(RealmUser { realm, user }),
                    Done::Committed.outcome(),
                    1,
                )
            }
        };
        let (Login::Created(subject) | Login::Existing(subject)) = login;
        self.event(
            &mut tx,
            Some(subject.user),
            None,
            "first_login",
            outcome,
            (created, 0),
        )
        .await?;
        // The user lock, unique login check and audit insert can also wait.
        // Roll back the entire transaction if that consumed the remaining time.
        if !evidence.fresh() {
            return Err(Error::Denied);
        }
        tx.commit().await.map_err(database)?;
        Ok(login)
    }
}
