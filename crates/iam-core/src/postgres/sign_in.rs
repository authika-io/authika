//! Interactive sign-in for the OIDC endpoints. Needs migration 0006.
//!
//! The HTTP adapter validates the protocol syntax and owns cookies. Everything
//! that decides who is signed in happens here, under the database clock.
//! Locks are always taken in the order realm, user, client, browser, session.
use super::{
    accounts::WORKERS,
    clients::PublicClient,
    email::{self, Notice},
    grants::S256,
    RealmRepository, RealmScope, RepositoryError,
};
use crate::{
    activation::{Challenge, Delivery},
    organization::RealmUser,
    password_policy::{
        credential::{self, Credential},
        history::Account,
        PasswordPolicy, Screening,
    },
    realm::{RealmSlug, RealmState::Active},
};
use sha2::{Digest, Sha256};
use sqlx::{Postgres, Transaction};
use std::time::{Duration, Instant};
use uuid::Uuid;

/// Lifetime of an access token in seconds.
pub const ACCESS_SECONDS: i32 = 300;
const CLIENT_IDLE: i32 = 1800;
const BROWSER_IDLE: i32 = 3600;
const ABSOLUTE: i32 = 36000;
const BUCKETS: u32 = 4096;
/// Longest wait for one of the password workers.
const QUEUE: Duration = Duration::from_secs(3);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The database answered and refuses. Never tell the caller why.
    Denied,
    /// No usable answer, or too many password checks at once. A change may
    /// have been committed.
    Unavailable,
}

pub(super) fn unavailable<E>(_: E) -> Failure {
    Failure::Unavailable
}

pub(super) fn denied<E>(_: E) -> Failure {
    Failure::Denied
}

/// Proof of a password check. It becomes useless when the password changes.
pub struct Authenticated {
    /// Realms may reuse a user ID, so the proof counts in one realm only.
    realm: Uuid,
    user: Uuid,
    revision: i64,
}

impl Authenticated {
    /// For a password that the same transaction stored for the first time.
    pub(super) fn first(realm: Uuid, user: Uuid) -> Self {
        Self {
            realm,
            user,
            revision: 0,
        }
    }
}

/// The attempt that a login name paid for: its bucket and that bucket's window.
pub(super) struct Charge(i32, i64);

pub(super) enum Checked {
    Correct(Authenticated),
    /// None when the budget was spent.
    Wrong(Option<Charge>),
}

/// A live browser session.
#[derive(Debug, PartialEq, Eq)]
pub struct Browser {
    pub user: Uuid,
    /// Whole seconds since the password was checked.
    pub age: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    OpenId,
    /// Also releases the login name.
    Profile,
}

impl Scope {
    fn stored(self) -> &'static str {
        match self {
            Self::OpenId => "openid",
            Self::Profile => "openid profile",
        }
    }

    fn load(value: &str) -> Result<Self, Failure> {
        match value {
            "openid" => Ok(Self::OpenId),
            "openid profile" => Ok(Self::Profile),
            _ => Err(Failure::Unavailable),
        }
    }
}

pub struct CodeRequest<'a> {
    pub client: PublicClient<'a>,
    pub redirect: &'a str,
    pub scope: Scope,
    pub nonce: Option<&'a str>,
    pub challenge: S256,
}

/// New credentials of one client session. Deliver them once.
pub struct Tokens {
    pub access: Delivery,
    pub refresh: Delivery,
    pub user: Uuid,
    pub scope: Scope,
    pub nonce: Option<String>,
    /// Seconds since the Unix epoch.
    pub auth_time: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Subject {
    pub user: Uuid,
    /// Present only when the client was granted the profile scope.
    pub login: Option<String>,
}

pub struct SignIn<'a> {
    pub repository: &'a RealmRepository,
    pub scope: RealmScope,
}

pub(super) fn secret() -> Result<(Challenge, Delivery), Failure> {
    Challenge::issue(Instant::now()).map_err(unavailable)
}

/// Logins are hashed only to spread them. This is not a secret.
pub(super) fn bucket(scope: RealmScope, login: &str) -> i32 {
    let mut hash = Sha256::new();
    hash.update(scope.0.as_bytes());
    hash.update(login.as_bytes());
    let digest = hash.finalize();
    (u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % BUCKETS) as i32
}

/// Argon2id holds tens of MiB and a CPU core. Wait briefly, then shed.
pub(super) async fn worker<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, Failure> {
    let permit = tokio::time::timeout(QUEUE, WORKERS.acquire())
        .await
        .map_err(unavailable)?
        .map_err(unavailable)?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await
    .map_err(unavailable)
}

/// The locked state of one client session.
struct Session {
    id: Uuid,
    user: Uuid,
    client: String,
    version: i64,
    usable: bool,
}

impl RealmRepository {
    /// Resolve the realm named by a public route. The scope selects a tenant.
    /// It does not authenticate anyone or permit administration.
    pub async fn public_route(
        &self,
        slug: &RealmSlug,
    ) -> Result<Option<RealmScope>, RepositoryError> {
        let id: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM realms WHERE slug=$1 AND state='active'")
                .bind(slug.as_str())
                .fetch_optional(&self.pool)
                .await
                .map_err(|_| RepositoryError::Internal)?;
        Ok(id.map(RealmScope))
    }
}

impl SignIn<'_> {
    pub fn realm(&self) -> Uuid {
        self.scope.0
    }

    async fn begin(&self) -> Result<Transaction<'_, Postgres>, Failure> {
        self.repository.pool.begin().await.map_err(unavailable)
    }

    /// Set the first password or replace the current one. Requires account
    /// management permission. A replacement ends every session of the user.
    pub async fn set_password(
        &self,
        user: RealmUser,
        minimum: usize,
        password: String,
        screen: fn(&str) -> Screening,
    ) -> Result<(), Failure> {
        self.change_password(user, minimum, password, screen, None)
            .await
    }

    /// With the digest of a reset link, the change happens only if the link
    /// still works at that moment, and it is used up.
    pub(super) async fn change_password(
        &self,
        user: RealmUser,
        minimum: usize,
        password: String,
        screen: fn(&str) -> Screening,
        link: Option<&[u8]>,
    ) -> Result<(), Failure> {
        let realm = self.scope.0;
        let user = self.scope.user_id(user).map_err(denied)?;
        let policy = PasswordPolicy::new(realm, minimum).map_err(denied)?;
        let stored: Option<(i64, i32, Vec<String>)> = sqlx::query_as(
            "SELECT revision,minimum,hashes FROM user_passwords WHERE realm_id=$1 AND user_id=$2",
        )
        .bind(realm)
        .bind(user)
        .fetch_optional(&self.repository.pool)
        .await
        .map_err(unavailable)?;
        let expected = stored.as_ref().map(|row| row.0);
        let account = Account { realm, user };
        let hashes = worker(move || match stored {
            None => Credential::enroll(account, Active, &policy, 3, &password, screen)?.storage(),
            Some((revision, minimum, hashes)) => {
                let revision = revision as u64;
                let mut credential =
                    Credential::from_storage(account, revision, minimum as usize, hashes)?;
                credential.replace(account, Active, revision, &policy, &password, screen)?;
                credential.storage()
            }
        })
        .await?
        .map_err(denied)?;
        let mut tx = self.begin().await?;
        let found = sqlx::query(
            "SELECT 1 FROM realms r JOIN users u ON u.realm_id=r.id
             WHERE r.id=$1 AND u.id=$2 AND r.state='active' AND u.state='active'
             FOR SHARE OF r FOR UPDATE OF u",
        )
        .bind(realm)
        .bind(user)
        .fetch_optional(&mut *tx)
        .await
        .map_err(unavailable)?;
        if found.is_none() {
            return Err(Failure::Denied);
        }
        email::spend_links(&mut tx, realm, user, link).await?;
        let changed = match expected {
            None => sqlx::query(
                "INSERT INTO user_passwords(realm_id,user_id,minimum,hashes)
                 VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING",
            ),
            Some(_) => sqlx::query(
                "UPDATE user_passwords SET minimum=$3,hashes=$4,revision=revision+1,
                 changed_at=clock_timestamp() WHERE realm_id=$1 AND user_id=$2 AND revision=$5",
            ),
        }
        .bind(realm)
        .bind(user)
        .bind(minimum as i32)
        .bind(hashes);
        let changed = match expected {
            None => changed,
            Some(revision) => changed.bind(revision),
        }
        .execute(&mut *tx)
        .await
        .map_err(unavailable)?;
        if changed.rows_affected() != 1 {
            return Err(Failure::Denied);
        }
        end_user_sessions(&mut tx, realm, user)
            .await
            .map_err(unavailable)?;
        if expected.is_some() {
            email::queue(&mut tx, realm, user, Notice::PasswordChanged).await?;
        }
        tx.commit().await.map_err(unavailable)
    }

    /// Check a password. Unknown, disabled and locked accounts cost the same
    /// work and give the same answer as a wrong password.
    pub async fn authenticate(
        &self,
        login: &str,
        password: String,
    ) -> Result<Authenticated, Failure> {
        match self.check(login, password).await? {
            Checked::Correct(proof) => Ok(proof),
            Checked::Wrong(_) => Err(Failure::Denied),
        }
    }

    pub(super) async fn check(&self, login: &str, password: String) -> Result<Checked, Failure> {
        let (realm, bucket) = (self.scope.0, bucket(self.scope, login));
        // Charge before checking, so that a cancelled request still counts.
        let window: Option<i64> = sqlx::query_scalar(
            "INSERT INTO sign_in_budgets AS b (realm_id,bucket,opened_at,attempts)
             SELECT id,$2,clock_timestamp(),1 FROM realms WHERE id=$1 AND state='active'
             ON CONFLICT (realm_id,bucket) DO UPDATE SET
               attempts=CASE WHEN clock_timestamp()>=b.opened_at+interval '5 minutes'
                        THEN 1 ELSE b.attempts+1 END,
               opened_at=CASE WHEN clock_timestamp()>=b.opened_at+interval '5 minutes'
                         THEN clock_timestamp() ELSE b.opened_at END
             WHERE b.attempts<10 OR clock_timestamp()>=b.opened_at+interval '5 minutes'
             RETURNING (extract(epoch FROM opened_at)*1000000)::bigint",
        )
        .bind(realm)
        .bind(bucket)
        .fetch_optional(&self.repository.pool)
        .await
        .map_err(unavailable)?;
        let stored: Option<(Uuid, i64, i32, Vec<String>)> = sqlx::query_as(
            "SELECT u.id,p.revision,p.minimum,p.hashes FROM users u
             JOIN realms r ON r.id=u.realm_id
             JOIN user_passwords p ON p.realm_id=u.realm_id AND p.user_id=u.id
             WHERE u.realm_id=$1 AND u.login=$2 AND u.state='active' AND r.state='active'",
        )
        .bind(realm)
        .bind(login)
        .fetch_optional(&self.repository.pool)
        .await
        .map_err(unavailable)?;
        // A spent budget still runs the decoy, so the answer takes as long.
        let stored = stored.filter(|_| window.is_some());
        let checked = worker(move || {
            let Some((user, revision, minimum, hashes)) = stored else {
                credential::decoy(&password);
                return None;
            };
            let account = Account { realm, user };
            let mut credential =
                Credential::from_storage(account, revision as u64, minimum as usize, hashes)
                    .ok()?;
            credential.verify(account, Active, &password).ok()?;
            Some((user, revision, credential.storage().ok()?))
        })
        .await?;
        let charge = window.map(|window| Charge(bucket, window));
        let Some((user, revision, hashes)) = checked else {
            return Ok(Checked::Wrong(charge));
        };
        // Keep an upgraded verifier unless the password changed meanwhile.
        let kept = sqlx::query(
            "UPDATE user_passwords SET hashes=$4 WHERE realm_id=$1 AND user_id=$2 AND revision=$3",
        )
        .bind(realm)
        .bind(user)
        .bind(revision)
        .bind(hashes)
        .execute(&self.repository.pool)
        .await
        .map_err(unavailable)?;
        if kept.rows_affected() != 1 {
            return Err(Failure::Denied);
        }
        if let Some(charge) = charge {
            self.refund(charge).await?;
        }
        Ok(Checked::Correct(Authenticated {
            realm: self.scope.0,
            user,
            revision,
        }))
    }

    /// Return only this attempt, and only to the window that it was taken from.
    pub(super) async fn refund(&self, charge: Charge) -> Result<(), Failure> {
        sqlx::query(
            "UPDATE sign_in_budgets SET attempts=attempts-1 WHERE realm_id=$1 AND bucket=$2
             AND attempts>0 AND (extract(epoch FROM opened_at)*1000000)::bigint=$3",
        )
        .bind(self.scope.0)
        .bind(charge.0)
        .bind(charge.1)
        .execute(&self.repository.pool)
        .await
        .map_err(unavailable)?;
        Ok(())
    }

    /// Find an active account for an operator. Never expose this to visitors.
    pub async fn account(&self, login: &str) -> Result<Option<RealmUser>, Failure> {
        let user: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM users WHERE realm_id=$1 AND login=$2 AND state='active'",
        )
        .bind(self.scope.0)
        .bind(login)
        .fetch_optional(&self.repository.pool)
        .await
        .map_err(unavailable)?;
        Ok(user.map(|user| RealmUser {
            realm: self.scope.0,
            user,
        }))
    }

    /// Start a browser session with a fresh secret. It replaces the session of
    /// `previous`: the same user keeps their client sessions, and those of
    /// another user end.
    pub async fn open_browser(
        &self,
        proof: Authenticated,
        previous: Option<&[u8]>,
    ) -> Result<Delivery, Failure> {
        if proof.realm != self.scope.0 {
            return Err(Failure::Denied);
        }
        let (digest, delivery) = secret()?;
        let browser = Uuid::new_v4();
        let mut tx = self.begin().await?;
        let opened = sqlx::query(
            "INSERT INTO browser_sessions(realm_id,browser_id,user_id,token_digest,
               authenticated_at,last_activity,idle_seconds,expires_at)
             SELECT r.id,$2,u.id,$5,statement_timestamp(),statement_timestamp(),$6,
                    statement_timestamp()+$7*interval '1 second'
             FROM realms r JOIN users u ON u.realm_id=r.id
             JOIN user_passwords p ON p.realm_id=u.realm_id AND p.user_id=u.id
             WHERE r.id=$1 AND u.id=$3 AND p.revision=$4
               AND r.state='active' AND u.state='active' FOR SHARE OF r,u,p",
        )
        .bind(self.scope.0)
        .bind(browser)
        .bind(proof.user)
        .bind(proof.revision)
        .bind(digest.storage())
        .bind(BROWSER_IDLE)
        .bind(ABSOLUTE)
        .execute(&mut *tx)
        .await
        .map_err(unavailable)?;
        if opened.rows_affected() != 1 {
            return Err(Failure::Denied);
        }
        let previous = previous.and_then(|token| Challenge::digest(token).ok());
        // The secret of an earlier session, even an ended one, shows that this
        // browser signed in to the account before.
        let familiar: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM browser_sessions
             WHERE realm_id=$1 AND token_digest=$2 AND user_id=$3)",
        )
        .bind(self.scope.0)
        .bind(previous.as_ref().map(|digest| digest.as_bytes()))
        .bind(proof.user)
        .fetch_one(&mut *tx)
        .await
        .map_err(unavailable)?;
        if !familiar {
            email::queue(&mut tx, self.scope.0, proof.user, Notice::SignIn).await?;
        }
        if let Some(digest) = previous {
            sqlx::query(
                "UPDATE session_grants g SET browser_id=$3 FROM browser_sessions b
                 WHERE b.realm_id=$1 AND b.token_digest=$2 AND b.user_id=$4 AND NOT b.revoked
                   AND g.realm_id=b.realm_id AND g.browser_id=b.browser_id",
            )
            .bind(self.scope.0)
            .bind(digest.as_bytes())
            .bind(browser)
            .bind(proof.user)
            .execute(&mut *tx)
            .await
            .map_err(unavailable)?;
            self.end_browser(&mut tx, digest.as_bytes()).await?;
        }
        tx.commit().await.map_err(unavailable)?;
        Ok(delivery)
    }

    /// Read a browser session without extending it.
    pub async fn browser(&self, token: &[u8]) -> Result<Option<Browser>, Failure> {
        let Ok(digest) = Challenge::digest(token) else {
            return Ok(None);
        };
        let row: Option<(Uuid, i64)> = sqlx::query_as(
            "SELECT b.user_id,floor(extract(epoch FROM statement_timestamp()-b.authenticated_at))::bigint
             FROM browser_sessions b JOIN realms r ON r.id=b.realm_id
             JOIN users u ON u.realm_id=b.realm_id AND u.id=b.user_id
             WHERE b.realm_id=$1 AND b.token_digest=$2 AND NOT b.revoked
               AND r.state='active' AND u.state='active'
               AND statement_timestamp()>=b.last_activity AND statement_timestamp()<b.expires_at
               AND statement_timestamp()<b.last_activity+b.idle_seconds*interval '1 second'",
        )
        .bind(self.scope.0)
        .bind(digest.as_bytes())
        .fetch_optional(&self.repository.pool)
        .await
        .map_err(unavailable)?;
        Ok(row.map(|(user, age)| Browser { user, age }))
    }

    /// Whether an active client registered exactly this callback. Check it
    /// before showing a sign-in page or redirecting an error.
    pub async fn registered(
        &self,
        client: PublicClient<'_>,
        redirect: &str,
    ) -> Result<bool, Failure> {
        let client = client.scoped_id(self.scope).map_err(denied)?;
        sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM realms r JOIN public_clients c ON c.realm_id=r.id
             JOIN client_redirects d ON d.realm_id=c.realm_id AND d.client_id=c.client_id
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

    /// Start a client session from a signed-in browser and return its code.
    pub async fn authorize(
        &self,
        token: &[u8],
        request: CodeRequest<'_>,
    ) -> Result<Delivery, Failure> {
        let realm = self.scope.0;
        let client = request.client.scoped_id(self.scope).map_err(denied)?;
        let digest = Challenge::digest(token).map_err(denied)?;
        let (code, delivery) = secret()?;
        let session = Uuid::new_v4();
        let mut tx = self.begin().await?;
        let parents: Option<(Uuid, Uuid)> = sqlx::query_as(
            "SELECT b.browser_id,b.user_id FROM realms r
             JOIN browser_sessions b ON b.realm_id=r.id
             JOIN users u ON u.realm_id=r.id AND u.id=b.user_id
             JOIN public_clients c ON c.realm_id=r.id
             WHERE r.id=$1 AND b.token_digest=$2 AND c.client_id=$3 AND NOT b.revoked
               AND r.state='active' AND u.state='active' AND c.state='active'
             FOR SHARE OF r,u,c",
        )
        .bind(realm)
        .bind(digest.as_bytes())
        .bind(client)
        .fetch_optional(&mut *tx)
        .await
        .map_err(unavailable)?;
        let (browser, user) = parents.ok_or(Failure::Denied)?;
        // Decide expiry after every lock has been granted.
        let live = sqlx::query(
            "UPDATE browser_sessions SET last_activity=clock_timestamp()
             WHERE realm_id=$1 AND browser_id=$2 AND NOT revoked
               AND clock_timestamp()>=last_activity AND clock_timestamp()<expires_at
               AND clock_timestamp()<last_activity+idle_seconds*interval '1 second'",
        )
        .bind(realm)
        .bind(browser)
        .execute(&mut *tx)
        .await
        .map_err(unavailable)?;
        if live.rows_affected() != 1 {
            return Err(Failure::Denied);
        }
        sqlx::query(
            "INSERT INTO auth_sessions(realm_id,session_id,user_id,client_id,issued_at,
               last_activity,idle_seconds,expires_at)
             SELECT $1,$2,$3,$4,t,t,$5,t+$6*interval '1 second'
             FROM (SELECT clock_timestamp() AS t) AS sampled",
        )
        .bind(realm)
        .bind(session)
        .bind(user)
        .bind(client)
        .bind(CLIENT_IDLE)
        .bind(ABSOLUTE)
        .execute(&mut *tx)
        .await
        .map_err(unavailable)?;
        // Joining the registration makes an unknown callback insert nothing.
        let granted = sqlx::query(
            "INSERT INTO session_grants(realm_id,session_id,browser_id,client_id,redirect_uri,
               scope,nonce,challenge,code_digest,issued_at)
             SELECT realm_id,$2,$3,client_id,redirect_uri,$6,$7,$8,$9,clock_timestamp()
             FROM client_redirects WHERE realm_id=$1 AND client_id=$4 AND redirect_uri=$5",
        )
        .bind(realm)
        .bind(session)
        .bind(browser)
        .bind(client)
        .bind(request.redirect)
        .bind(request.scope.stored())
        .bind(request.nonce)
        .bind(request.challenge.as_bytes())
        .bind(code.storage())
        .execute(&mut *tx)
        .await
        .map_err(unavailable)?;
        if granted.rows_affected() != 1 {
            return Err(Failure::Denied);
        }
        tx.commit().await.map_err(unavailable)?;
        Ok(delivery)
    }

    /// Lock one client session after its realm, user and client.
    async fn lock(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        session: Uuid,
    ) -> Result<Session, Failure> {
        let realm = self.scope.0;
        let (user, client): (Uuid, String) = sqlx::query_as(
            "SELECT user_id,client_id FROM auth_sessions WHERE realm_id=$1 AND session_id=$2",
        )
        .bind(realm)
        .bind(session)
        .fetch_optional(&mut **tx)
        .await
        .map_err(unavailable)?
        .ok_or(Failure::Denied)?;
        let active = sqlx::query(
            "SELECT 1 FROM realms r JOIN users u ON u.realm_id=r.id
             JOIN public_clients c ON c.realm_id=r.id
             WHERE r.id=$1 AND u.id=$2 AND c.client_id=$3
               AND r.state='active' AND u.state='active' AND c.state='active'
             FOR SHARE OF r,u,c",
        )
        .bind(realm)
        .bind(user)
        .bind(&client)
        .fetch_optional(&mut **tx)
        .await
        .map_err(unavailable)?
        .is_some();
        let (version, revoked): (i64, bool) = sqlx::query_as(
            "SELECT version,revoked FROM auth_sessions
             WHERE realm_id=$1 AND session_id=$2 FOR UPDATE",
        )
        .bind(realm)
        .bind(session)
        .fetch_optional(&mut **tx)
        .await
        .map_err(unavailable)?
        .ok_or(Failure::Denied)?;
        Ok(Session {
            id: session,
            user,
            client,
            version,
            usable: active && !revoked,
        })
    }

    /// End the session that a misused credential belongs to and refuse.
    async fn reject<T>(
        &self,
        mut tx: Transaction<'_, Postgres>,
        session: &Session,
    ) -> Result<T, Failure> {
        sqlx::query(
            "UPDATE auth_sessions SET revoked=true,version=version+1
             WHERE realm_id=$1 AND session_id=$2 AND NOT revoked",
        )
        .bind(self.scope.0)
        .bind(session.id)
        .execute(&mut *tx)
        .await
        .map_err(unavailable)?;
        tx.commit().await.map_err(unavailable)?;
        Err(Failure::Denied)
    }

    /// Record activity and replace both tokens inside the caller's transaction.
    async fn rotate(
        &self,
        mut tx: Transaction<'_, Postgres>,
        session: Session,
        narrowed: Option<Scope>,
    ) -> Result<Tokens, Failure> {
        let realm = self.scope.0;
        let live: bool = sqlx::query_scalar("SELECT change_session($1,$2,$3,$4,$5,false)")
            .bind(realm)
            .bind(session.id)
            .bind(session.user)
            .bind(&session.client)
            .bind(session.version)
            .fetch_one(&mut *tx)
            .await
            .map_err(unavailable)?;
        if !live {
            return Err(Failure::Denied);
        }
        let ((access, access_token), (refresh, refresh_token)) = (secret()?, secret()?);
        sqlx::query(
            "INSERT INTO refresh_tokens(realm_id,token_digest,session_id) VALUES ($1,$2,$3)",
        )
        .bind(realm)
        .bind(refresh.storage())
        .bind(session.id)
        .execute(&mut *tx)
        .await
        .map_err(unavailable)?;
        let (scope, nonce, auth_time): (String, Option<String>, i64) = sqlx::query_as(
            "UPDATE session_grants g SET access_digest=$3,
               access_until=clock_timestamp()+$4*interval '1 second',access_scope=$5
             FROM browser_sessions b WHERE g.realm_id=$1 AND g.session_id=$2
               AND b.realm_id=g.realm_id AND b.browser_id=g.browser_id
             RETURNING coalesce(g.access_scope,g.scope),g.nonce,floor(extract(epoch FROM b.authenticated_at))::bigint",
        )
        .bind(realm)
        .bind(session.id)
        .bind(access.storage())
        .bind(ACCESS_SECONDS)
        .bind(narrowed.map(Scope::stored))
        .fetch_one(&mut *tx)
        .await
        .map_err(unavailable)?;
        tx.commit().await.map_err(unavailable)?;
        Ok(Tokens {
            access: access_token,
            refresh: refresh_token,
            user: session.user,
            scope: Scope::load(&scope)?,
            nonce,
            auth_time,
        })
    }

    /// Exchange a code once. Any mistake with a genuine code, including a
    /// second use, ends the session that the code belongs to.
    pub async fn redeem(
        &self,
        client: PublicClient<'_>,
        code: &[u8],
        redirect: &str,
        verifier: &str,
    ) -> Result<Tokens, Failure> {
        let client = client.scoped_id(self.scope).map_err(denied)?;
        let digest = Challenge::digest(code).map_err(denied)?;
        let mut tx = self.begin().await?;
        let session: Option<Uuid> = sqlx::query_scalar(
            "SELECT session_id FROM session_grants WHERE realm_id=$1 AND code_digest=$2",
        )
        .bind(self.scope.0)
        .bind(digest.as_bytes())
        .fetch_optional(&mut *tx)
        .await
        .map_err(unavailable)?;
        let session = self.lock(&mut tx, session.ok_or(Failure::Denied)?).await?;
        // The session lock serializes competing exchanges of one code.
        let (challenge, fresh): (Vec<u8>, bool) = sqlx::query_as(
            "UPDATE session_grants g SET redeemed=true FROM session_grants o
             WHERE g.realm_id=$1 AND g.session_id=$2
               AND o.realm_id=g.realm_id AND o.session_id=g.session_id
             RETURNING g.challenge,NOT o.redeemed AND g.redirect_uri=$3
               AND clock_timestamp()>=g.issued_at
               AND clock_timestamp()<g.issued_at+interval '60 seconds'",
        )
        .bind(self.scope.0)
        .bind(session.id)
        .bind(redirect)
        .fetch_one(&mut *tx)
        .await
        .map_err(unavailable)?;
        let proven = S256::parse("S256", &challenge)
            .and_then(|challenge| challenge.verify(verifier))
            .is_ok();
        if !fresh || !proven || !session.usable || session.client != client {
            return self.reject(tx, &session).await;
        }
        self.rotate(tx, session, None).await
    }

    /// Replace a refresh token once. Presenting a spent one ends the session.
    /// `scope` limits the new access token only. None as the answer means that
    /// it exceeds the grant, and the refresh token stays usable.
    pub async fn refresh(
        &self,
        client: PublicClient<'_>,
        token: &[u8],
        scope: Option<Scope>,
    ) -> Result<Option<Tokens>, Failure> {
        let client = client.scoped_id(self.scope).map_err(denied)?;
        let digest = Challenge::digest(token).map_err(denied)?;
        let mut tx = self.begin().await?;
        let session: Option<Uuid> = sqlx::query_scalar(
            "SELECT session_id FROM refresh_tokens WHERE realm_id=$1 AND token_digest=$2",
        )
        .bind(self.scope.0)
        .bind(digest.as_bytes())
        .fetch_optional(&mut *tx)
        .await
        .map_err(unavailable)?;
        let session = self.lock(&mut tx, session.ok_or(Failure::Denied)?).await?;
        // Another client learned the token. It is no longer a secret.
        if !session.usable || session.client != client {
            return self.reject(tx, &session).await;
        }
        let spent = sqlx::query(
            "UPDATE refresh_tokens SET spent=true
             WHERE realm_id=$1 AND token_digest=$2 AND NOT spent",
        )
        .bind(self.scope.0)
        .bind(digest.as_bytes())
        .execute(&mut *tx)
        .await
        .map_err(unavailable)?;
        if spent.rows_affected() != 1 {
            return self.reject(tx, &session).await;
        }
        if scope == Some(Scope::Profile) {
            let granted: String = sqlx::query_scalar(
                "SELECT scope FROM session_grants WHERE realm_id=$1 AND session_id=$2",
            )
            .bind(self.scope.0)
            .bind(session.id)
            .fetch_one(&mut *tx)
            .await
            .map_err(unavailable)?;
            if Scope::load(&granted)? != Scope::Profile {
                tx.rollback().await.map_err(unavailable)?;
                return Ok(None);
            }
        }
        self.rotate(tx, session, scope).await.map(Some)
    }

    /// Resolve a current access token. Reading does not extend the session.
    pub async fn subject(&self, token: &[u8]) -> Result<Subject, Failure> {
        let digest = Challenge::digest(token).map_err(denied)?;
        let (user, login, scope): (Uuid, String, String) = sqlx::query_as(
            "SELECT s.user_id,u.login,coalesce(g.access_scope,g.scope) FROM session_grants g
             JOIN active_sessions s ON s.realm_id=g.realm_id AND s.session_id=g.session_id
             JOIN users u ON u.realm_id=s.realm_id AND u.id=s.user_id
             WHERE g.realm_id=$1 AND g.access_digest=$2 AND statement_timestamp()<g.access_until",
        )
        .bind(self.scope.0)
        .bind(digest.as_bytes())
        .fetch_optional(&self.repository.pool)
        .await
        .map_err(unavailable)?
        .ok_or(Failure::Denied)?;
        Ok(Subject {
            user,
            login: (Scope::load(&scope)? == Scope::Profile).then_some(login),
        })
    }

    /// End the client session of an access or refresh token, current or spent.
    /// Unknown and foreign tokens succeed without a change (RFC 7009).
    pub async fn revoke(&self, client: PublicClient<'_>, token: &[u8]) -> Result<(), Failure> {
        let client = client.scoped_id(self.scope).map_err(denied)?;
        let Ok(digest) = Challenge::digest(token) else {
            return Ok(());
        };
        sqlx::query(
            "UPDATE auth_sessions SET revoked=true,version=version+1
             WHERE realm_id=$1 AND client_id=$2 AND NOT revoked AND session_id IN (
               SELECT session_id FROM refresh_tokens WHERE realm_id=$1 AND token_digest=$3
               UNION ALL
               SELECT session_id FROM session_grants WHERE realm_id=$1 AND access_digest=$3)",
        )
        .bind(self.scope.0)
        .bind(client)
        .bind(digest.as_bytes())
        .execute(&self.repository.pool)
        .await
        .map_err(unavailable)?;
        Ok(())
    }

    /// Sign the browser out everywhere: its own session and every client
    /// session that started from it. Repeating it is safe.
    pub async fn sign_out(&self, token: &[u8]) -> Result<(), Failure> {
        let Ok(digest) = Challenge::digest(token) else {
            return Ok(());
        };
        let mut tx = self.begin().await?;
        self.end_browser(&mut tx, digest.as_bytes()).await?;
        tx.commit().await.map_err(unavailable)
    }

    async fn end_browser(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        digest: &[u8],
    ) -> Result<(), Failure> {
        let browser: Option<Uuid> = sqlx::query_scalar(
            "SELECT browser_id FROM browser_sessions
             WHERE realm_id=$1 AND token_digest=$2 FOR UPDATE",
        )
        .bind(self.scope.0)
        .bind(digest)
        .fetch_optional(&mut **tx)
        .await
        .map_err(unavailable)?;
        let Some(browser) = browser else {
            return Ok(());
        };
        for statement in [
            "UPDATE browser_sessions SET revoked=true
             WHERE realm_id=$1 AND browser_id=$2 AND NOT revoked",
            "UPDATE auth_sessions s SET revoked=true,version=version+1
             FROM session_grants g WHERE g.realm_id=$1 AND g.browser_id=$2
               AND s.realm_id=g.realm_id AND s.session_id=g.session_id AND NOT s.revoked",
        ] {
            sqlx::query(statement)
                .bind(self.scope.0)
                .bind(browser)
                .execute(&mut **tx)
                .await
                .map_err(unavailable)?;
        }
        Ok(())
    }
}

/// The caller holds a lock on the user that orders this against new sessions.
/// Returns how many client sessions were open.
pub(super) async fn end_user_sessions(
    tx: &mut Transaction<'_, Postgres>,
    realm: Uuid,
    user: Uuid,
) -> Result<u64, sqlx::Error> {
    sqlx::query(
        "UPDATE browser_sessions SET revoked=true WHERE realm_id=$1 AND user_id=$2 AND NOT revoked",
    )
    .bind(realm)
    .bind(user)
    .execute(&mut **tx)
    .await?;
    let ended = sqlx::query(
        "UPDATE auth_sessions SET revoked=true,version=version+1
         WHERE realm_id=$1 AND user_id=$2 AND NOT revoked",
    )
    .bind(realm)
    .bind(user)
    .execute(&mut **tx)
    .await?;
    Ok(ended.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::postgres::{session_gate::SessionGate, tests::local_repo};
    use sqlx::postgres::PgConnectOptions;

    const URI: &str = "https://app.example.test/return";
    /// Unoptimized password checks of several tests would exhaust the workers.
    static TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    const PASSWORD: &str = "synthetic credential alpha";
    const OTHER: &str = "synthetic credential beta";
    // RFC 7636 Appendix B
    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

    fn clear(_: &str) -> Screening {
        Screening::Clear
    }

    fn blocked(_: &str) -> Screening {
        Screening::Blocked
    }

    struct Fixture {
        repo: RealmRepository,
        second: RealmRepository,
        scope: RealmScope,
        user: RealmUser,
    }

    impl Fixture {
        async fn new() -> Self {
            let options: PgConnectOptions = std::env::var("AUTHIKA_TEST_DATABASE_URL")
                .unwrap()
                .parse()
                .unwrap();
            let repo = local_repo(options.clone()).await;
            let second = local_repo(options).await;
            let realm = Uuid::new_v4();
            let slug = RealmSlug::parse(&realm.to_string()).unwrap();
            repo.create(realm, &slug).await.unwrap();
            let scope = repo.public_route(&slug).await.unwrap().unwrap();
            assert_eq!(scope.0, realm);
            let user = scope.subject(Uuid::new_v4());
            repo.create_user(scope, user, "alice").await.unwrap();
            for client in ["web", "other"] {
                repo.register_client(scope, scope.public(client), URI)
                    .await
                    .unwrap();
            }
            let fixture = Self {
                repo,
                second,
                scope,
                user,
            };
            fixture
                .on()
                .set_password(user, 15, PASSWORD.into(), clear)
                .await
                .unwrap();
            fixture
        }

        fn on(&self) -> SignIn<'_> {
            SignIn {
                repository: &self.repo,
                scope: self.scope,
            }
        }

        /// The same realm through another connection, like a second node.
        fn peer(&self) -> SignIn<'_> {
            SignIn {
                repository: &self.second,
                scope: self.scope,
            }
        }

        async fn browser(&self) -> [u8; 32] {
            let proof = self.on().authenticate("alice", PASSWORD.into()).await;
            let opened = self.on().open_browser(proof.unwrap(), None).await;
            opened.unwrap().into_bytes()
        }

        async fn code(&self, browser: &[u8]) -> [u8; 32] {
            let code = self.on().authorize(browser, self.request(URI)).await;
            code.unwrap().into_bytes()
        }

        fn request(&self, redirect: &'static str) -> CodeRequest<'static> {
            CodeRequest {
                client: self.scope.public("web"),
                redirect,
                scope: Scope::Profile,
                nonce: Some("fixture-nonce"),
                challenge: S256::parse("S256", &Sha256::digest(VERIFIER)).unwrap(),
            }
        }

        async fn redeem(&self, code: &[u8]) -> Result<Tokens, Failure> {
            self.on()
                .redeem(self.scope.public("web"), code, URI, VERIFIER)
                .await
        }

        async fn sql(&self, statement: &'static str) {
            sqlx::query(statement)
                .bind(self.scope.0)
                .execute(&self.repo.pool)
                .await
                .unwrap();
        }
    }

    #[test]
    fn buckets_are_bounded_and_realm_scoped() {
        let scopes = [
            RealmScope(Uuid::from_u128(1)),
            RealmScope(Uuid::from_u128(2)),
        ];
        assert_ne!(bucket(scopes[0], "alice"), bucket(scopes[1], "alice"));
        for login in ["", "alice", "\0", &"x".repeat(4096)] {
            assert!((0..4096).contains(&bucket(scopes[0], login)));
        }
    }

    #[tokio::test]
    #[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
    async fn complete_flow_and_token_lifecycle() {
        let _turn = TURN.lock().await;
        let f = Fixture::new().await;
        let (on, web) = (f.on(), f.scope.public("web"));
        let browser = f.browser().await;
        assert_eq!(
            on.browser(&browser).await.unwrap().unwrap().user,
            f.user.user
        );
        let first = f.redeem(&f.code(&browser).await).await.unwrap();
        assert_eq!(first.nonce.as_deref(), Some("fixture-nonce"));
        assert_eq!((first.user, first.scope), (f.user.user, Scope::Profile));
        let old = (first.access.into_bytes(), first.refresh.into_bytes());
        let subject = f.peer().subject(&old.0).await.unwrap();
        assert_eq!(subject.login.as_deref(), Some("alice"));
        // An access token is not a refresh token and the reverse.
        assert_eq!(on.subject(&old.1).await, Err(Failure::Denied));
        assert!(on.refresh(web, &old.0, None).await.is_err());
        let next = on.refresh(web, &old.1, None).await.unwrap().unwrap();
        assert_eq!(next.auth_time, first.auth_time);
        let next = (next.access.into_bytes(), next.refresh.into_bytes());
        assert_eq!(on.subject(&old.0).await, Err(Failure::Denied));
        on.subject(&next.0).await.unwrap();
        // A replayed refresh token ends the whole session.
        assert!(f.peer().refresh(web, &old.1, None).await.is_err());
        assert_eq!(on.subject(&next.0).await, Err(Failure::Denied));
        assert!(on.refresh(web, &next.1, None).await.is_err());

        // Revocation belongs to the client and leaves its sibling alone.
        let left = f.redeem(&f.code(&browser).await).await.unwrap();
        let right = f.redeem(&f.code(&browser).await).await.unwrap();
        let (left, right) = (left.access.into_bytes(), right.access.into_bytes());
        for (client, token) in [("other", &left[..]), ("web", &[7; 32]), ("web", b"short")] {
            on.revoke(f.scope.public(client), token).await.unwrap();
        }
        on.subject(&left).await.unwrap();
        on.revoke(web, &left).await.unwrap();
        on.revoke(web, &left).await.unwrap();
        assert_eq!(on.subject(&left).await, Err(Failure::Denied));
        on.subject(&right).await.unwrap();

        // Signing in again keeps the applications and retires the old secret.
        let proof = on.authenticate("alice", PASSWORD.into()).await.unwrap();
        let renewed = on.open_browser(proof, Some(&browser)).await.unwrap();
        assert_eq!(on.browser(&browser).await, Ok(None));
        on.subject(&right).await.unwrap();
        let browser = renewed.into_bytes();

        // Another person on the same browser ends them.
        let bob = f.scope.subject(Uuid::new_v4());
        f.repo.create_user(f.scope, bob, "bob").await.unwrap();
        on.set_password(bob, 15, OTHER.into(), clear).await.unwrap();
        let switched = f.browser().await;
        let access = f.redeem(&f.code(&switched).await).await.unwrap().access;
        let access = access.into_bytes();
        let proof = on.authenticate("bob", OTHER.into()).await.unwrap();
        on.open_browser(proof, Some(&switched)).await.unwrap();
        assert_eq!(on.subject(&access).await, Err(Failure::Denied));
        on.subject(&right).await.unwrap();

        let another = f.browser().await;
        on.sign_out(&browser).await.unwrap();
        on.sign_out(&browser).await.unwrap();
        assert_eq!(on.subject(&right).await, Err(Failure::Denied));
        assert_eq!(on.browser(&browser).await, Ok(None));
        assert!(on.authorize(&browser, f.request(URI)).await.is_err());
        assert!(on.browser(&another).await.unwrap().is_some());
    }

    #[tokio::test]
    #[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
    async fn codes_work_once_and_only_for_their_request() {
        let _turn = TURN.lock().await;
        let f = Fixture::new().await;
        let (on, browser) = (f.on(), f.browser().await);
        let (web, other) = (f.scope.public("web"), f.scope.public("other"));
        for unregistered in [
            "https://app.example.test/",
            "https://evil.example.test/return",
        ] {
            assert!(!on.registered(web, unregistered).await.unwrap());
            assert!(on
                .authorize(&browser, f.request(unregistered))
                .await
                .is_err());
        }
        let wrong = "a".repeat(43);
        for (client, redirect, verifier) in [
            (other, URI, VERIFIER),
            (web, "https://app.example.test/", VERIFIER),
            (web, URI, wrong.as_str()),
            (web, URI, ""),
        ] {
            let code = f.code(&browser).await;
            assert!(on.redeem(client, &code, redirect, verifier).await.is_err());
            // The failed attempt consumed the code.
            assert!(f.redeem(&code).await.is_err());
        }
        let expired = f.code(&browser).await;
        f.sql(
            "UPDATE session_grants SET issued_at=issued_at-interval '60 seconds' WHERE realm_id=$1",
        )
        .await;
        assert!(f.redeem(&expired).await.is_err());

        // Two nodes race for one code. The loser ends the winner's session.
        for _ in 0..5 {
            let code = f.code(&browser).await;
            let peer = f.peer();
            let (left, right) =
                tokio::join!(f.redeem(&code), peer.redeem(web, &code, URI, VERIFIER));
            assert_ne!(left.is_ok(), right.is_ok());
            let winner = left.or(right).unwrap().access.into_bytes();
            assert_eq!(on.subject(&winner).await, Err(Failure::Denied));
        }
        // The same holds for one refresh token.
        let tokens = f.redeem(&f.code(&browser).await).await.unwrap();
        let refresh = tokens.refresh.into_bytes();
        let peer = f.peer();
        let (left, right) = tokio::join!(
            on.refresh(web, &refresh, None),
            peer.refresh(web, &refresh, None)
        );
        assert_ne!(left.is_ok(), right.is_ok());
        let winner = left.or(right).unwrap().unwrap().access.into_bytes();
        assert_eq!(on.subject(&winner).await, Err(Failure::Denied));

        // Credentials of one realm mean nothing in another.
        let west = Fixture::new().await;
        assert_eq!(west.on().browser(&browser).await, Ok(None));
        let code = f.code(&browser).await;
        assert!(west.redeem(&code).await.is_err());
        assert!(west.on().redeem(web, &code, URI, VERIFIER).await.is_err());
        f.redeem(&code).await.unwrap();
    }

    #[tokio::test]
    #[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
    async fn failures_are_uniform_and_budgeted() {
        let _turn = TURN.lock().await;
        let f = Fixture::new().await;
        let on = f.on();
        let attempt =
            async |login: &str, password: &str| on.authenticate(login, password.into()).await.err();
        // Success returns its attempt, so ordinary use never runs out.
        for _ in 0..12 {
            assert_eq!(attempt("alice", PASSWORD).await, None);
        }
        for login in ["alice", "nobody"] {
            for _ in 0..10 {
                assert_eq!(attempt(login, OTHER).await, Some(Failure::Denied));
            }
        }
        assert_eq!(attempt("alice", PASSWORD).await, Some(Failure::Denied));
        let rows: (i64, i32) =
            sqlx::query_as("SELECT count(*),max(attempts) FROM sign_in_budgets WHERE realm_id=$1")
                .bind(f.scope.0)
                .fetch_one(&f.repo.pool)
                .await
                .unwrap();
        assert_eq!(rows, (2, 10));
        f.sql(
            "UPDATE sign_in_budgets SET opened_at=opened_at-interval '5 minutes' WHERE realm_id=$1",
        )
        .await;
        assert_eq!(attempt("alice", PASSWORD).await, None);
        for (login, password) in [("Alice", PASSWORD), ("", PASSWORD), ("alice", "")] {
            assert_eq!(attempt(login, password).await, Some(Failure::Denied));
        }
        f.repo.pool.close().await;
        assert_eq!(attempt("alice", PASSWORD).await, Some(Failure::Unavailable));
    }

    #[tokio::test]
    #[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
    async fn password_proofs_stay_in_their_realm() {
        let _turn = TURN.lock().await;
        let (east, west) = (Fixture::new().await, Fixture::new().await);
        // The same user ID and password revision in both realms.
        let twin = west.scope.subject(east.user.user);
        west.repo
            .create_user(west.scope, twin, "twin")
            .await
            .unwrap();
        west.on()
            .set_password(twin, 15, OTHER.into(), clear)
            .await
            .unwrap();
        let proof = || async {
            east.on()
                .authenticate("alice", PASSWORD.into())
                .await
                .unwrap()
        };
        let crossed = west.on().open_browser(proof().await, None).await;
        assert_eq!(crossed.err(), Some(Failure::Denied));
        assert!(east.on().open_browser(proof().await, None).await.is_ok());
    }

    #[tokio::test]
    #[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
    async fn account_changes_end_browsers_and_clients() {
        let _turn = TURN.lock().await;
        let f = Fixture::new().await;
        let on = f.on();
        let open = async || {
            let browser = f.browser().await;
            let tokens = f.redeem(&f.code(&browser).await).await.unwrap();
            (browser, tokens.access.into_bytes())
        };
        let ended = async |(browser, access): ([u8; 32], [u8; 32])| {
            on.browser(&browser).await.unwrap().is_none()
                && on.subject(&access).await == Err(Failure::Denied)
        };
        let live = open().await;
        // A rejected replacement changes nothing.
        for (password, screen) in [
            (PASSWORD, clear as fn(&str) -> Screening),
            ("short", clear),
            (OTHER, blocked),
        ] {
            assert!(on
                .set_password(f.user, 15, password.into(), screen)
                .await
                .is_err());
        }
        assert!(!ended(live).await);
        // A password check that finished before the change opens nothing.
        let stale = on.authenticate("alice", PASSWORD.into()).await.unwrap();
        on.set_password(f.user, 15, OTHER.into(), clear)
            .await
            .unwrap();
        assert!(on.open_browser(stale, None).await.is_err());
        assert!(ended(live).await);
        assert!(on.authenticate("alice", PASSWORD.into()).await.is_err());
        f.sql("DELETE FROM user_passwords WHERE realm_id=$1").await;
        on.set_password(f.user, 15, PASSWORD.into(), clear)
            .await
            .unwrap();

        let live = open().await;
        let gate = SessionGate::new(&f.repo, Duration::from_secs(2)).unwrap();
        assert_eq!(gate.revoke_user(f.scope, f.user).await, Ok(1));
        assert!(ended(live).await);

        // Reactivation must not bring an old browser back.
        let live = open().await;
        assert!(f.repo.disable_user(f.scope, f.user).await.unwrap());
        assert!(on.authenticate("alice", PASSWORD.into()).await.is_err());
        f.sql("UPDATE users SET state='active' WHERE realm_id=$1")
            .await;
        assert!(ended(live).await);

        let live = open().await;
        f.sql("UPDATE public_clients SET state='disabled' WHERE realm_id=$1")
            .await;
        assert_eq!(on.subject(&live.1).await, Err(Failure::Denied));
        assert!(on.authorize(&live.0, f.request(URI)).await.is_err());
        f.sql("UPDATE realms SET state='disabled' WHERE id=$1")
            .await;
        assert_eq!(on.browser(&live.0).await, Ok(None));
        assert!(on.authenticate("alice", PASSWORD.into()).await.is_err());
        let slug = RealmSlug::parse(&f.scope.0.to_string()).unwrap();
        assert!(f.repo.public_route(&slug).await.unwrap().is_none());
    }

    #[tokio::test]
    #[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
    async fn database_clock_ends_idle_and_old_sessions() {
        let _turn = TURN.lock().await;
        let f = Fixture::new().await;
        let (on, web) = (f.on(), f.scope.public("web"));
        // The guards forbid changing a lifetime, so switch them off to do it.
        for (idle, left) in [(1, "1 hour"), (3600, "1 second")] {
            let browser = f.browser().await;
            let tokens = f.redeem(&f.code(&browser).await).await.unwrap();
            let refresh = tokens.refresh.into_bytes();
            sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
                "BEGIN; SET LOCAL session_replication_role=replica;
                 UPDATE browser_sessions SET idle_seconds={idle},
                   expires_at=clock_timestamp()+interval '{left}' WHERE realm_id='{0}' AND NOT revoked;
                 UPDATE auth_sessions SET idle_seconds=1,
                   expires_at=clock_timestamp()+interval '{left}' WHERE realm_id='{0}' AND NOT revoked;
                 COMMIT",
                f.scope.0
            )))
            .execute(&f.repo.pool)
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(1100)).await;
            assert_eq!(on.browser(&browser).await, Ok(None));
            assert!(on.authorize(&browser, f.request(URI)).await.is_err());
            assert!(on.refresh(web, &refresh, None).await.is_err());
        }
    }
}
