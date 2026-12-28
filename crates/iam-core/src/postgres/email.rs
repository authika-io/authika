//! Confirmed addresses, the durable outbox and password reset links. Needs
//! migrations 0008 and 0009.
//!
//! The web process only queues messages. A separate worker claims them, creates
//! the secret of a reset link and talks to the provider. It locks nothing but
//! the message, so it can run at any point of the order in `sign_in`.
use super::{
    sign_in::{bucket, denied, secret, unavailable, Failure, SignIn},
    RealmRepository,
};
use crate::{
    activation::Challenge,
    notifications::{
        self,
        delivery::{Address, Directory, Unresolved},
        DeviceClass, Intent, Key, Language, Location, LoginContext, ResetProof, Status, Template,
    },
    organization::RealmUser,
    password_policy::Screening,
    realm::RealmSlug,
};
use sqlx::{postgres::PgRow, Postgres, Row, Transaction};
use std::time::{Duration, Instant};
use uuid::Uuid;

/// Reset messages for one bucket of login names in one hour.
const REQUESTS: i32 = 3;
const ATTEMPTS: i16 = 3;

#[derive(Clone, Copy)]
pub(super) enum Notice {
    SignIn,
    PasswordChanged,
}

/// Queue a notice in the transaction of the event it reports. Nothing happens
/// without an enabled sender and a confirmed address.
pub(super) async fn queue(
    tx: &mut Transaction<'_, Postgres>,
    realm: Uuid,
    user: Uuid,
    notice: Notice,
) -> Result<(), Failure> {
    sqlx::query(
        "INSERT INTO email_messages(realm_id,message_id,user_id,destination,template,utc_hour,expires_at)
         SELECT c.realm_id,$3,c.user_id,c.destination,
                CASE WHEN $4 THEN 'sign_in' ELSE 'password_changed' END,
                CASE WHEN $4 THEN extract(hour FROM clock_timestamp() AT TIME ZONE 'UTC')::smallint END,
                clock_timestamp()+interval '1 day'
         FROM user_contacts c JOIN email_settings s ON s.realm_id=c.realm_id AND s.enabled
         WHERE c.realm_id=$1 AND c.user_id=$2",
    )
    .bind(realm)
    .bind(user)
    .bind(Uuid::new_v4())
    .bind(matches!(notice, Notice::SignIn))
    .execute(&mut **tx)
    .await
    .map_err(unavailable)?;
    Ok(())
}

/// The caller holds the lock on the user. A given proof must still be valid.
/// Every other link of the user stops working too.
pub(super) async fn spend_links(
    tx: &mut Transaction<'_, Postgres>,
    realm: Uuid,
    user: Uuid,
    proof: Option<&[u8]>,
) -> Result<(), Failure> {
    if let Some(proof) = proof {
        // This lock makes a parallel `disable_email` wait or be seen here.
        sqlx::query("SELECT 1 FROM email_settings WHERE realm_id=$1 FOR SHARE")
            .bind(realm)
            .execute(&mut **tx)
            .await
            .map_err(unavailable)?;
        let valid: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM email_messages m
               JOIN user_contacts c USING (realm_id,user_id,destination)
               JOIN email_settings s ON s.realm_id=m.realm_id AND s.enabled
             WHERE m.realm_id=$1 AND m.user_id=$2 AND m.proof_digest=$3
               AND m.proof_until>clock_timestamp())
             OR EXISTS (SELECT 1 FROM legacy_links WHERE realm_id=$1 AND user_id=$2
               AND proof_digest=$3 AND proof_until>clock_timestamp())",
        )
        .bind(realm)
        .bind(user)
        .bind(proof)
        .fetch_one(&mut **tx)
        .await
        .map_err(unavailable)?;
        if !valid {
            return Err(Failure::Denied);
        }
    }
    for statement in [
        "UPDATE legacy_links SET proof_digest=NULL,proof_until=NULL
         WHERE realm_id=$1 AND user_id=$2 AND proof_digest IS NOT NULL",
        // Queued rows are included to wait for a worker that is creating a proof.
        "UPDATE email_messages SET proof_digest=NULL,proof_until=NULL
         WHERE realm_id=$1 AND user_id=$2 AND (state='queued' OR proof_digest IS NOT NULL)",
    ] {
        sqlx::query(statement)
            .bind(realm)
            .bind(user)
            .execute(&mut **tx)
            .await
            .map_err(unavailable)?;
    }
    Ok(())
}

fn language_tag(language: Language) -> &'static str {
    match language {
        Language::English => "en",
        Language::French => "fr",
    }
}

impl SignIn<'_> {
    /// Turn email on for this realm. Requires realm administration permission
    /// and a sender that the provider accepts.
    pub async fn enable_email(&self, sender: &str, label: &str) -> Result<(), Failure> {
        let sender = Address::new(sender).map_err(denied)?;
        if !notifications::valid_label(label) {
            return Err(Failure::Denied);
        }
        sqlx::query(
            "INSERT INTO email_settings(realm_id,sender,label) VALUES ($1,$2,$3)
             ON CONFLICT (realm_id) DO UPDATE
             SET sender=excluded.sender,label=excluded.label,enabled=true",
        )
        .bind(self.scope.0)
        .bind(sender.as_str())
        .bind(label)
        .execute(&self.repository.pool)
        .await
        .map_err(unavailable)?;
        Ok(())
    }

    /// Queued messages are cancelled and open reset links stop working.
    pub async fn disable_email(&self) -> Result<(), Failure> {
        sqlx::query("UPDATE email_settings SET enabled=false WHERE realm_id=$1")
            .bind(self.scope.0)
            .execute(&self.repository.pool)
            .await
            .map_err(unavailable)?;
        Ok(())
    }

    pub async fn email_enabled(&self) -> Result<bool, Failure> {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM email_settings WHERE realm_id=$1 AND enabled)",
        )
        .bind(self.scope.0)
        .fetch_one(&self.repository.pool)
        .await
        .map_err(unavailable)
    }

    /// The caller has confirmed that the address belongs to the account holder,
    /// who can take over the account with it. A new address cancels messages
    /// and links for the old one.
    pub async fn set_contact(
        &self,
        user: RealmUser,
        address: &str,
        language: Language,
    ) -> Result<(), Failure> {
        let user = self.scope.user_id(user).map_err(denied)?;
        let address = Address::new(address).map_err(denied)?;
        let stored = sqlx::query(
            "INSERT INTO user_contacts AS c (realm_id,user_id,destination,address,language)
             SELECT realm_id,id,$3,$4,$5 FROM users WHERE realm_id=$1 AND id=$2 AND state='active'
             ON CONFLICT (realm_id,user_id) DO UPDATE SET
               destination=CASE WHEN c.address=excluded.address THEN c.destination
                                ELSE excluded.destination END,
               address=excluded.address,language=excluded.language,confirmed_at=clock_timestamp()",
        )
        .bind(self.scope.0)
        .bind(user)
        .bind(Uuid::new_v4())
        .bind(address.as_str())
        .bind(language_tag(language))
        .execute(&self.repository.pool)
        .await
        .map_err(unavailable)?;
        if stored.rows_affected() == 1 {
            Ok(())
        } else {
            Err(Failure::Denied)
        }
    }

    /// Queue a reset link for an active account with a password and a confirmed
    /// address. The caller learns nothing about the account. One statement does
    /// the same write for every login name.
    pub async fn request_reset(&self, login: &str) -> Result<(), Failure> {
        sqlx::query(
            "WITH charged AS (
               INSERT INTO email_budgets AS b (realm_id,bucket,opened_at,requests)
               SELECT id,$2,clock_timestamp(),1 FROM realms WHERE id=$1 AND state='active'
               ON CONFLICT (realm_id,bucket) DO UPDATE SET
                 requests=CASE WHEN clock_timestamp()>=b.opened_at+interval '1 hour'
                          THEN 1 ELSE least(b.requests+1,1000) END,
                 opened_at=CASE WHEN clock_timestamp()>=b.opened_at+interval '1 hour'
                           THEN clock_timestamp() ELSE b.opened_at END
               RETURNING requests)
             INSERT INTO email_messages(realm_id,message_id,user_id,destination,template,expires_at)
             SELECT u.realm_id,$3,u.id,c.destination,'password_reset',
                    clock_timestamp()+interval '15 minutes'
             FROM charged
             JOIN users u ON u.realm_id=$1 AND u.login=$4 AND u.state='active'
             JOIN user_passwords p ON p.realm_id=u.realm_id AND p.user_id=u.id
             JOIN user_contacts c ON c.realm_id=u.realm_id AND c.user_id=u.id
             JOIN email_settings s ON s.realm_id=u.realm_id AND s.enabled
             WHERE charged.requests<=$5",
        )
        .bind(self.scope.0)
        .bind(bucket(self.scope, login))
        .bind(Uuid::new_v4())
        .bind(login)
        .bind(REQUESTS)
        .execute(&self.repository.pool)
        .await
        .map_err(unavailable)?;
        Ok(())
    }

    /// The account and login name behind a link that still works. This does
    /// not use it up, because mail scanners open links.
    pub async fn reset_link(&self, proof: &[u8]) -> Result<(RealmUser, String), Failure> {
        let digest = Challenge::digest(proof).map_err(denied)?;
        let found: Option<(Uuid, String)> = sqlx::query_as(
            "SELECT u.id,u.login FROM email_messages m
             JOIN user_contacts c USING (realm_id,user_id,destination)
             JOIN email_settings s ON s.realm_id=m.realm_id AND s.enabled
             JOIN users u ON u.realm_id=m.realm_id AND u.id=m.user_id AND u.state='active'
             WHERE m.realm_id=$1 AND m.proof_digest=$2 AND m.proof_until>clock_timestamp()
             UNION ALL
             SELECT u.id,u.login FROM legacy_links l
             JOIN users u ON u.realm_id=l.realm_id AND u.id=l.user_id AND u.state='active'
             WHERE l.realm_id=$1 AND l.proof_digest=$2 AND l.proof_until>clock_timestamp()",
        )
        .bind(self.scope.0)
        .bind(digest.as_bytes())
        .fetch_optional(&self.repository.pool)
        .await
        .map_err(unavailable)?;
        let (user, login) = found.ok_or(Failure::Denied)?;
        let realm = self.scope.0;
        Ok((RealmUser { realm, user }, login))
    }

    /// Replace the password and use up the link. A refused password leaves the
    /// link usable. Success ends every session of the account.
    pub async fn reset_password(
        &self,
        proof: &[u8],
        minimum: usize,
        password: String,
        screen: fn(&str) -> Screening,
    ) -> Result<(), Failure> {
        let digest = Challenge::digest(proof).map_err(denied)?;
        let (user, _) = self.reset_link(proof).await?;
        self.change_password(user, minimum, password, screen, Some(digest.as_bytes()))
            .await
    }
}

/// The confirmed address of one message, read when it was claimed.
#[derive(Clone)]
pub struct Recipient {
    key: (Uuid, Uuid),
    address: Address,
}

impl Directory for Recipient {
    fn resolve(&self, realm: Uuid, destination: Uuid, _: Instant) -> Result<Address, Unresolved> {
        if self.key == (realm, destination) {
            Ok(self.address.clone())
        } else {
            Err(Unresolved::Missing)
        }
    }
}

/// One claimed message. It is already recorded as unknown, so losing this
/// value never sends it twice.
#[derive(Clone)]
pub struct Job {
    pub intent: Intent,
    pub slug: RealmSlug,
    pub sender: Address,
    pub label: String,
    pub recipient: Recipient,
    pub attempt: i16,
}

impl Job {
    /// Name for logs. No template carries more than this.
    pub fn template(&self) -> &'static str {
        match self.intent.template {
            Template::Login(_) | Template::NewDevice => "sign_in",
            Template::PasswordChanged => "password_changed",
            Template::PasswordReset(_) => "password_reset",
        }
    }
}

pub enum Claim {
    Idle,
    /// A message expired or lost its recipient. Ask again at once.
    Closed,
    Send(Box<Job>),
}

struct Due {
    realm_id: Uuid,
    message_id: Uuid,
    destination: Uuid,
    template: String,
    utc_hour: Option<i16>,
    attempts: i16,
    left_ms: i64,
    slug: String,
    address: Option<String>,
    language: Option<String>,
    sender: Option<String>,
    label: Option<String>,
}

impl Due {
    fn load(row: &PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            realm_id: row.try_get("realm_id")?,
            message_id: row.try_get("message_id")?,
            destination: row.try_get("destination")?,
            template: row.try_get("template")?,
            utc_hour: row.try_get("utc_hour")?,
            attempts: row.try_get("attempts")?,
            left_ms: row.try_get("left_ms")?,
            slug: row.try_get("slug")?,
            address: row.try_get("address")?,
            language: row.try_get("language")?,
            sender: row.try_get("sender")?,
            label: row.try_get("label")?,
        })
    }

    /// None when the message may no longer be sent.
    fn job(self, template: Template) -> Option<Job> {
        let language = match self.language?.as_str() {
            "fr" => Language::French,
            _ => Language::English,
        };
        Some(Job {
            intent: Intent {
                key: Key {
                    realm: self.realm_id,
                    intent: self.message_id,
                },
                destination: self.destination,
                template,
                language,
                expires: Instant::now() + Duration::from_millis(self.left_ms.try_into().ok()?),
            },
            slug: RealmSlug::parse(&self.slug).ok()?,
            sender: Address::new(&self.sender?).ok()?,
            label: self.label?,
            recipient: Recipient {
                key: (self.realm_id, self.destination),
                address: Address::new(&self.address?).ok()?,
            },
            attempt: self.attempts + 1,
        })
    }
}

/// For the email worker, with the database role in deploy/postgres/email-role.sql.
/// It serves every realm. Nothing in a request selects one.
pub struct Outbox<'a> {
    pub repository: &'a RealmRepository,
}

impl Outbox<'_> {
    /// Take the oldest due message. Workers skip each other's claims.
    pub async fn claim(&self) -> Result<Claim, Failure> {
        let mut tx = self.repository.pool.begin().await.map_err(unavailable)?;
        let due = sqlx::query(
            "SELECT m.realm_id,m.message_id,m.destination,m.template,m.utc_hour,m.attempts,
                    (extract(epoch FROM m.expires_at-clock_timestamp())*1000)::bigint AS left_ms,
                    r.slug,c.address,c.language,s.sender,s.label
             FROM email_messages m JOIN realms r ON r.id=m.realm_id
             LEFT JOIN users u ON u.realm_id=m.realm_id AND u.id=m.user_id
                  AND u.state='active' AND r.state='active'
             LEFT JOIN user_contacts c ON c.realm_id=u.realm_id AND c.user_id=u.id
                  AND c.destination=m.destination
             LEFT JOIN email_settings s ON s.realm_id=m.realm_id AND s.enabled
             WHERE m.state='queued' AND m.due_at<=clock_timestamp()
             ORDER BY m.due_at LIMIT 1 FOR UPDATE OF m SKIP LOCKED",
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(unavailable)?;
        let Some(due) = due else {
            return Ok(Claim::Idle);
        };
        let due = Due::load(&due).map_err(unavailable)?;
        let (realm, message, expired) = (due.realm_id, due.message_id, due.left_ms <= 0);
        let mut digest = None;
        let template = match (due.template.as_str(), due.utc_hour) {
            ("password_changed", _) => Template::PasswordChanged,
            ("password_reset", _) => {
                let (challenge, proof) = secret()?;
                digest = Some(challenge.storage().to_vec());
                Template::PasswordReset(ResetProof::new(proof))
            }
            ("sign_in", Some(hour)) => Template::Login(
                LoginContext::new(hour as u8, DeviceClass::Browser, Location::Withheld)
                    .map_err(unavailable)?,
            ),
            _ => return Err(Failure::Unavailable),
        };
        // This row is locked, so a password change is either visible to this
        // statement or removes the new proof afterwards.
        let outdated: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM email_messages m
               JOIN user_passwords p USING (realm_id,user_id)
             WHERE m.realm_id=$1 AND m.message_id=$2 AND m.template='password_reset'
               AND p.changed_at>=m.created_at)",
        )
        .bind(realm)
        .bind(message)
        .fetch_one(&mut *tx)
        .await
        .map_err(unavailable)?;
        let job = if expired || outdated {
            None
        } else {
            due.job(template)
        };
        let query = match &job {
            None => sqlx::query(
                "UPDATE email_messages SET state=CASE WHEN $3 THEN 'expired' ELSE 'cancelled' END
                 WHERE realm_id=$1 AND message_id=$2",
            )
            .bind(realm)
            .bind(message)
            .bind(expired),
            // A sign-in notice says when it happened, a link when it ends.
            Some(_) => sqlx::query(
                "UPDATE email_messages SET state='unknown',attempts=attempts+1,proof_digest=$3,
                   proof_until=CASE WHEN $3::bytea IS NOT NULL
                               THEN clock_timestamp()+interval '30 minutes' END
                 WHERE realm_id=$1 AND message_id=$2",
            )
            .bind(realm)
            .bind(message)
            .bind(digest),
        };
        query.execute(&mut *tx).await.map_err(unavailable)?;
        tx.commit().await.map_err(unavailable)?;
        Ok(job.map_or(Claim::Closed, |job| Claim::Send(Box::new(job))))
    }

    /// Record the result of one attempt and return the stored state. Only a
    /// message that was certainly not sent is queued again, after 30 seconds
    /// and then after two minutes.
    pub async fn finish(&self, job: &Job, status: Status) -> Result<&'static str, Failure> {
        let state = match status {
            Status::Accepted => "accepted",
            Status::Permanent => "refused",
            Status::Expired => "expired",
            Status::Ready if job.attempt < ATTEMPTS => "queued",
            Status::Ready | Status::Exhausted => "exhausted",
            // Already stored. The link may have arrived, so it stays valid.
            Status::Unknown | Status::Busy => return Ok("unknown"),
        };
        sqlx::query(
            "UPDATE email_messages SET state=$4,
               due_at=CASE WHEN $4='queued'
                      THEN clock_timestamp()+(30*4^($3-1))*interval '1 second' ELSE due_at END,
               proof_digest=CASE WHEN $4='accepted' THEN proof_digest END,
               proof_until=CASE WHEN $4='accepted' THEN proof_until END
             WHERE realm_id=$1 AND message_id=$2 AND attempts=$3 AND state='unknown'",
        )
        .bind(job.intent.key.realm)
        .bind(job.intent.key.intent)
        .bind(job.attempt)
        .bind(state)
        .execute(&self.repository.pool)
        .await
        .map_err(unavailable)?;
        Ok(state)
    }
}

#[cfg(test)]
mod tests;
