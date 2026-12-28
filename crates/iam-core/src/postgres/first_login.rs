//! Accounts that move from an old identity system at their first sign-in.
//! Needs migration 0009. Locks follow the order in `sign_in`.
use super::sign_in::{
    denied, secret, unavailable, worker, Authenticated, Charge, Checked, Failure, SignIn,
};
use crate::{
    activation::Delivery,
    legacy_password::{Evidence, Password, Refused, Transport, Validator},
    password_policy::{credential::Credential, history::Account, PasswordPolicy, Screening},
    rate_limit::Limiter,
    realm::RealmState::Active,
};
use std::ops::Deref;
use uuid::Uuid;

/// What a correct password leads to.
pub enum Entry {
    SignedIn(Authenticated),
    /// The old password is correct but too weak to keep. This secret opens the
    /// page for a new one, for 30 minutes and once.
    ChooseNew(Delivery),
}

enum Moved {
    Entry(Entry),
    /// Another request of the same person was faster.
    Raced,
}

enum Standing {
    /// Unknown here, or moved before without choosing a password.
    Movable,
    JustMoved,
    Local,
}

impl SignIn<'_> {
    /// Accept accounts of this source. Requires realm administration
    /// permission and a reviewed source.
    pub async fn enable_source(&self, issuer: &str, client: &str) -> Result<(), Failure> {
        sqlx::query(
            "INSERT INTO legacy_sources(realm_id,issuer,client_id) VALUES ($1,$2,$3)
             ON CONFLICT (realm_id) DO UPDATE
             SET issuer=excluded.issuer,client_id=excluded.client_id,enabled=true",
        )
        .bind(self.scope.0)
        .bind(issuer)
        .bind(client)
        .execute(&self.repository.pool)
        .await
        .map_err(|error| match error {
            sqlx::Error::Database(db) if db.is_check_violation() => Failure::Denied,
            _ => Failure::Unavailable,
        })?;
        Ok(())
    }

    /// Takes effect at once on every node. Accounts that moved stay.
    pub async fn disable_source(&self) -> Result<(), Failure> {
        sqlx::query("UPDATE legacy_sources SET enabled=false WHERE realm_id=$1")
            .bind(self.scope.0)
            .execute(&self.repository.pool)
            .await
            .map_err(unavailable)?;
        Ok(())
    }

    async fn source_enabled(&self, issuer: &str, client: &str) -> Result<bool, Failure> {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM legacy_sources
             WHERE realm_id=$1 AND issuer=$2 AND client_id=$3 AND enabled)",
        )
        .bind(self.scope.0)
        .bind(issuer)
        .bind(client)
        .fetch_one(&self.repository.pool)
        .await
        .map_err(unavailable)
    }

    /// Check a password here and, only for a login name without a local
    /// password, with the old system. That attempt is counted like any other.
    /// Every refusal looks the same to the caller.
    pub async fn authenticate_or_move<L: Deref<Target = Limiter>, T: Transport>(
        &self,
        login: &str,
        password: String,
        minimum: usize,
        screen: fn(&str) -> Screening,
        source: (&Validator<L, T>, &str),
    ) -> Result<Entry, Failure> {
        let (validator, client) = source;
        let charge = match self.check(login, password.clone()).await? {
            Checked::Correct(proof) => return Ok(Entry::SignedIn(proof)),
            Checked::Wrong(charge) => charge,
        };
        // A spent budget must never reach the old system.
        let Some(charge) = charge else {
            return Err(Failure::Denied);
        };
        match self.standing(login).await? {
            Standing::Movable => {}
            Standing::JustMoved => return self.retry(login, password, charge).await,
            Standing::Local => return Err(Failure::Denied),
        }
        if !self.source_enabled(validator.issuer(), client).await? {
            return Err(Failure::Denied);
        }
        let evidence = validator
            .verify(Active, login, Password::new(password.clone()))
            .await
            .map_err(|refused| match refused {
                Refused::Invalid => Failure::Denied,
                Refused::Limited | Refused::Unavailable => Failure::Unavailable,
            })?;
        let moved = self
            .move_account(evidence, client, &password, minimum, screen)
            .await?;
        match moved {
            Moved::Entry(entry) => {
                self.refund(charge).await?;
                Ok(entry)
            }
            Moved::Raced => self.retry(login, password, charge).await,
        }
    }

    /// A parallel request finished the move after this one had looked.
    async fn retry(&self, login: &str, password: String, charge: Charge) -> Result<Entry, Failure> {
        // The retry pays for itself, so a wrong password counts once.
        self.refund(charge).await?;
        self.authenticate(login, password)
            .await
            .map(Entry::SignedIn)
    }

    async fn standing(&self, login: &str) -> Result<Standing, Failure> {
        let found: Option<(bool, bool, bool)> = sqlx::query_as(
            "SELECT u.state='active' AND l.user_id IS NOT NULL,p.user_id IS NOT NULL,
                    coalesce(l.linked_at>clock_timestamp()-interval '1 minute',false)
             FROM users u
             LEFT JOIN legacy_links l ON l.realm_id=u.realm_id AND l.user_id=u.id
             LEFT JOIN user_passwords p ON p.realm_id=u.realm_id AND p.user_id=u.id
             WHERE u.realm_id=$1 AND u.login=$2",
        )
        .bind(self.scope.0)
        .bind(login)
        .fetch_optional(&self.repository.pool)
        .await
        .map_err(unavailable)?;
        Ok(match found {
            None | Some((true, false, _)) => Standing::Movable,
            Some((true, true, true)) => Standing::JustMoved,
            Some(_) => Standing::Local,
        })
    }

    /// The account, its link and its password commit together.
    async fn move_account(
        &self,
        evidence: Evidence,
        client: &str,
        password: &str,
        minimum: usize,
        screen: fn(&str) -> Screening,
    ) -> Result<Moved, Failure> {
        let realm = self.scope.0;
        if evidence.realm != realm {
            return Err(Failure::Denied);
        }
        let find =
            "SELECT user_id FROM legacy_links WHERE realm_id=$1 AND issuer=$2 AND subject=$3";
        let known: Option<Uuid> = sqlx::query_scalar(find)
            .bind(realm)
            .bind(&evidence.issuer)
            .bind(&evidence.subject)
            .fetch_optional(&self.repository.pool)
            .await
            .map_err(unavailable)?;
        let user = known.unwrap_or_else(Uuid::new_v4);
        let policy = PasswordPolicy::new(realm, minimum).map_err(denied)?;
        let account = Account { realm, user };
        // The policy of this server applies. A weak password is not kept.
        let hashes = if password.to_lowercase().contains(&evidence.login) {
            None
        } else {
            let password = Password::new(password.to_owned());
            worker(move || {
                Credential::enroll(account, Active, &policy, 3, password.expose(), screen)
                    .and_then(|credential| credential.storage())
                    .ok()
            })
            .await?
        };
        let mut tx = self.repository.pool.begin().await.map_err(unavailable)?;
        // The kill switch and the realm state are checked under a lock.
        let open = sqlx::query(
            "SELECT 1 FROM realms r JOIN legacy_sources s ON s.realm_id=r.id
             WHERE r.id=$1 AND r.state='active' AND s.enabled AND s.issuer=$2 AND s.client_id=$3
             FOR SHARE OF r,s",
        )
        .bind(realm)
        .bind(&evidence.issuer)
        .bind(client)
        .fetch_optional(&mut *tx)
        .await
        .map_err(unavailable)?;
        if open.is_none() {
            return Err(Failure::Denied);
        }
        // Parallel first sign-ins of one person wait here.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended(concat_ws(' ',$1,$2,$3),0))")
            .bind(realm.to_string())
            .bind(&evidence.issuer)
            .bind(&evidence.subject)
            .execute(&mut *tx)
            .await
            .map_err(unavailable)?;
        let linked: Option<Uuid> = sqlx::query_scalar(find)
            .bind(realm)
            .bind(&evidence.issuer)
            .bind(&evidence.subject)
            .fetch_optional(&mut *tx)
            .await
            .map_err(unavailable)?;
        if linked != known {
            return Ok(Moved::Raced);
        }
        if linked.is_some() {
            let state: Option<(String, bool)> = sqlx::query_as(
                "SELECT u.state,EXISTS (SELECT 1 FROM user_passwords p
                        WHERE p.realm_id=u.realm_id AND p.user_id=u.id)
                 FROM users u WHERE u.realm_id=$1 AND u.id=$2 AND u.login=$3 FOR UPDATE",
            )
            .bind(realm)
            .bind(user)
            .bind(&evidence.login)
            .fetch_optional(&mut *tx)
            .await
            .map_err(unavailable)?;
            match state {
                Some((state, false)) if state == "active" => {}
                Some((state, true)) if state == "active" => return Ok(Moved::Raced),
                // Disabled here, or renamed in one of the two systems.
                _ => return Err(Failure::Denied),
            }
        } else {
            // A login name that exists here is never taken over.
            let created = sqlx::query(
                "INSERT INTO users(realm_id,id,login) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING",
            )
            .bind(realm)
            .bind(user)
            .bind(&evidence.login)
            .execute(&mut *tx)
            .await
            .map_err(unavailable)?;
            if created.rows_affected() != 1 {
                return Err(Failure::Denied);
            }
            sqlx::query(
                "INSERT INTO legacy_links(realm_id,issuer,subject,user_id) VALUES ($1,$2,$3,$4)",
            )
            .bind(realm)
            .bind(&evidence.issuer)
            .bind(&evidence.subject)
            .bind(user)
            .execute(&mut *tx)
            .await
            .map_err(unavailable)?;
        }
        let entry = match hashes {
            Some(hashes) => {
                sqlx::query(
                    "INSERT INTO user_passwords(realm_id,user_id,minimum,hashes) VALUES ($1,$2,$3,$4)",
                )
                .bind(realm)
                .bind(user)
                .bind(minimum as i32)
                .bind(hashes)
                .execute(&mut *tx)
                .await
                .map_err(unavailable)?;
                Entry::SignedIn(Authenticated::first(realm, user))
            }
            None => {
                let (challenge, delivery) = secret()?;
                sqlx::query(
                    "UPDATE legacy_links SET proof_digest=$3,
                       proof_until=clock_timestamp()+interval '30 minutes'
                     WHERE realm_id=$1 AND user_id=$2",
                )
                .bind(realm)
                .bind(user)
                .bind(challenge.storage())
                .execute(&mut *tx)
                .await
                .map_err(unavailable)?;
                Entry::ChooseNew(delivery)
            }
        };
        // Waiting for a lock or a password worker can use up the time.
        if !evidence.fresh() {
            return Err(Failure::Denied);
        }
        tx.commit().await.map_err(unavailable)?;
        Ok(Moved::Entry(entry))
    }
}

#[cfg(test)]
mod tests;
