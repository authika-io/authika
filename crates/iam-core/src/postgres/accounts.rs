//! Optional synthetic account store. No HTTP, real addresses or public credentials.
use super::{sessions::SessionTarget, RealmRepository, RealmScope, RealmUser};
use crate::{
    activation::{Challenge, Delivery},
    password_policy::{
        credential::Credential,
        history::{Account, Denied},
        PasswordPolicy, Screening,
    },
    rate_limit::{Limiter, Risk},
    realm::RealmState::Active,
};
use std::time::Instant;
use tokio::sync::{mpsc, Semaphore};
use uuid::Uuid;

// Bound CPU and memory even when requests are cancelled.
pub(super) static WORKERS: Semaphore = Semaphore::const_new(2);
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, Denied> + Send + 'static,
) -> Result<T, Denied> {
    let permit = WORKERS.try_acquire().map_err(|_| Denied)?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await
    .map_err(|_| Denied)?
}

/// Only the delivery worker may resolve this immutable, realm-local address reference.
pub struct Envelope {
    pub subject: RealmUser,
    pub destination: Uuid,
    pub delivery: Delivery,
}

pub struct Accounts<'a> {
    pub repository: &'a RealmRepository,
    pub scope: RealmScope,
    pub limiter: &'a Limiter,
    pub client: Uuid,
}

pub struct ResetRequest {
    realm: Uuid,
    client: Uuid,
    login: String,
}

impl Accounts<'_> {
    fn admit(&self) -> Result<(), Denied> {
        self.limiter
            .admit(self.scope.0, Active, self.client, Some(Risk::Elevated))
            .map_err(|_| Denied)
    }

    /// The caller resolves the approved address handle and screening function.
    pub async fn register(
        &self,
        login: &str,
        destination: Uuid,
        password: String,
        screen: fn(&str) -> Screening,
    ) -> Result<Envelope, Denied> {
        self.admit()?;
        if destination.is_nil() || !(1..=63).contains(&login.len()) {
            return Err(Denied);
        }
        let pool = &self.repository.pool;
        let realm = self.scope.0;
        let minimum: i32 = sqlx::query_scalar(
            "SELECT p.minimum FROM demo_registration p
            JOIN realms r ON r.id=p.realm_id WHERE p.realm_id=$1 AND p.registration_open AND r.state='active'",
        )
        .bind(realm)
        .fetch_one(pool)
        .await
        .map_err(|_| Denied)?;
        let user = Uuid::new_v4();
        let hashes = blocking(move || {
            let policy = PasswordPolicy::new(realm, minimum as usize).map_err(|_| Denied)?;
            Credential::enroll(
                Account { realm, user },
                Active,
                &policy,
                3,
                &password,
                screen,
            )?
            .storage()
        })
        .await?;
        let (proof, delivery) = Challenge::issue(Instant::now())?;
        // Reserve the login while keeping it ineligible for sessions until confirmed.
        let result = sqlx::query(
            "WITH pending AS (
            INSERT INTO users(realm_id,id,login,state)
            SELECT r.id,$2,$3,'disabled' FROM realms r JOIN demo_registration p ON p.realm_id=r.id
            WHERE r.id=$1 AND r.state='active' AND p.registration_open AND p.minimum=$4
            FOR SHARE OF r,p RETURNING realm_id,id)
            INSERT INTO demo_accounts(realm_id,user_id,destination,minimum,hashes,proof,issued_at)
            SELECT realm_id,id,$5,$4,$6,$7,clock_timestamp() FROM pending",
        )
        .bind(realm)
        .bind(user)
        .bind(login)
        .bind(minimum)
        .bind(destination)
        .bind(hashes)
        .bind(proof.storage())
        .execute(pool)
        .await
        .map_err(|_| Denied)?;
        if result.rows_affected() != 1 {
            return Err(Denied);
        }
        Ok(Envelope {
            subject: RealmUser { realm, user },
            destination,
            delivery,
        })
    }

    /// Resending or changing a pending address always supersedes the earlier proof.
    pub async fn reissue(&self, subject: RealmUser, destination: Uuid) -> Result<Envelope, Denied> {
        self.admit()?;
        let user = self.scope.user_id(subject).map_err(|_| Denied)?;
        let (proof, delivery) = Challenge::issue(Instant::now())?;
        let result = sqlx::query(
            "UPDATE demo_accounts a SET destination=$3,proof=$4,issued_at=clock_timestamp()
            WHERE realm_id=$1 AND user_id=$2 AND NOT verified
            AND EXISTS (SELECT 1 FROM realms WHERE id=$1 AND state='active' FOR SHARE)",
        )
        .bind(self.scope.0)
        .bind(user)
        .bind(destination)
        .bind(proof.storage())
        .execute(&self.repository.pool)
        .await
        .map_err(|_| Denied)?;
        if result.rows_affected() != 1 {
            return Err(Denied);
        }
        Ok(Envelope {
            subject,
            destination,
            delivery,
        })
    }

    /// Public response is independent of lookup, enqueue failure and delivery.
    /// The controller must return immediately and never await the worker.
    pub fn request_reset(&self, login: &str, queue: &mpsc::Sender<ResetRequest>) -> &'static str {
        if self.admit().is_ok() && (1..=63).contains(&login.len()) {
            let _ = queue.try_send(ResetRequest {
                realm: self.scope.0,
                client: self.client,
                login: login.into(),
            });
        }
        "If eligible, the account will receive recovery instructions."
    }

    pub async fn prepare_reset(&self, request: ResetRequest) -> Result<Envelope, Denied> {
        if request.realm != self.scope.0 || request.client != self.client {
            return Err(Denied);
        }
        let (proof, delivery) = Challenge::issue(Instant::now())?;
        let (user, destination): (Uuid, Uuid) = sqlx::query_as(
            "UPDATE demo_accounts a SET proof=$3,issued_at=clock_timestamp()
            WHERE a.realm_id=$1 AND a.verified AND EXISTS (
            SELECT 1 FROM users u JOIN realms r ON r.id=u.realm_id
            WHERE u.realm_id=$1 AND u.id=a.user_id AND u.login=$2 AND u.state='active' AND r.state='active'
            FOR SHARE OF u,r) RETURNING user_id,destination",
        )
        .bind(self.scope.0)
        .bind(request.login)
        .bind(proof.storage())
        .fetch_one(&self.repository.pool)
        .await
        .map_err(|_| Denied)?;
        Ok(Envelope {
            subject: RealmUser {
                realm: self.scope.0,
                user,
            },
            destination,
            delivery,
        })
    }

    /// Lock the account before sampling expiry. One proof has exactly one purpose.
    async fn consume(
        &self,
        subject: RealmUser,
        destination: Uuid,
        proof: &[u8],
        reset: bool,
    ) -> Result<sqlx::Transaction<'_, sqlx::Postgres>, Denied> {
        self.admit()?;
        let user = self.scope.user_id(subject).map_err(|_| Denied)?;
        let mut tx = self.repository.pool.begin().await.map_err(|_| Denied)?;
        let stored: Vec<u8> = sqlx::query_scalar(
            "SELECT a.proof FROM demo_accounts a
            JOIN users u ON (u.realm_id,u.id)=(a.realm_id,a.user_id)
            JOIN realms r ON r.id=u.realm_id
            WHERE a.realm_id=$1 AND a.user_id=$2 AND a.destination=$3 AND a.verified=$4
            AND r.state='active' AND (u.state='active')=$4 AND a.proof IS NOT NULL
            FOR UPDATE OF a,u FOR SHARE OF r",
        )
        .bind(self.scope.0)
        .bind(user)
        .bind(destination)
        .bind(reset)
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| Denied)?;
        Challenge::check_stored(&stored, proof)?;
        let changed = sqlx::query(
            "UPDATE demo_accounts SET proof=NULL,issued_at=NULL,verified=true
            WHERE realm_id=$1 AND user_id=$2 AND clock_timestamp()>=issued_at
              AND clock_timestamp()<issued_at+interval '15 minutes'",
        )
        .bind(self.scope.0)
        .bind(user)
        .execute(&mut *tx)
        .await
        .map_err(|_| Denied)?;
        if changed.rows_affected() != 1 {
            return Err(Denied);
        }
        Ok(tx)
    }

    pub async fn activate(
        &self,
        subject: RealmUser,
        destination: Uuid,
        proof: &[u8],
    ) -> Result<(), Denied> {
        let mut tx = self.consume(subject, destination, proof, false).await?;
        sqlx::query("UPDATE users SET state='active' WHERE realm_id=$1 AND id=$2")
            .bind(self.scope.0)
            .bind(subject.user)
            .execute(&mut *tx)
            .await
            .map_err(|_| Denied)?;
        tx.commit().await.map_err(|_| Denied)
    }
}

impl Accounts<'_> {
    /// Internal worker only. Do not expose lookup timing to anonymous callers.
    pub async fn sign_in(&self, target: SessionTarget<'_>, password: String) -> Result<(), Denied> {
        let client = target.validate(self.scope).map_err(|_| Denied)?;
        let revision = self.verify_password(target.subject, password).await?;
        // Serialize the revision check and issuance with password recovery.
        let issued = sqlx::query(
            "INSERT INTO auth_sessions
            (realm_id,session_id,user_id,client_id,issued_at,last_activity,idle_seconds,expires_at)
            SELECT r.id,$2,u.id,c.client_id,statement_timestamp(),statement_timestamp(),300,
                   statement_timestamp()+interval '1 hour'
            FROM realms r JOIN users u ON u.realm_id=r.id
            JOIN public_clients c ON c.realm_id=r.id
            JOIN demo_accounts a ON (a.realm_id,a.user_id)=(u.realm_id,u.id)
            WHERE r.id=$1 AND u.id=$3 AND c.client_id=$4 AND a.revision=$5 AND a.verified
              AND r.state='active' AND u.state='active' AND c.state='active'
            FOR SHARE OF a,r,u,c",
        )
        .bind(self.scope.0)
        .bind(target.session)
        .bind(target.subject.user)
        .bind(client)
        .bind(revision as i64)
        .execute(&self.repository.pool)
        .await
        .map_err(|_| Denied)?;
        (issued.rows_affected() == 1).then_some(()).ok_or(Denied)
    }

    async fn verify_password(&self, subject: RealmUser, password: String) -> Result<u64, Denied> {
        self.admit()?;
        let user = self.scope.user_id(subject).map_err(|_| Denied)?;
        let realm = self.scope.0;
        let (revision, minimum, hashes): (i64, i32, Vec<String>) = sqlx::query_as(
            "SELECT a.revision,a.minimum,a.hashes FROM demo_accounts a
             JOIN users u ON (u.realm_id,u.id)=(a.realm_id,a.user_id)
             JOIN realms r ON r.id=a.realm_id WHERE a.realm_id=$1 AND a.user_id=$2
             AND a.verified AND r.state='active' AND u.state='active'",
        )
        .bind(realm)
        .bind(user)
        .fetch_one(&self.repository.pool)
        .await
        .map_err(|_| Denied)?;
        let updated = blocking(move || {
            let account = Account { realm, user };
            let mut c =
                Credential::from_storage(account, revision as u64, minimum as usize, hashes)?;
            c.verify(account, Active, &password)?;
            c.storage()
        })
        .await?;
        // Never overwrite a password changed while verification was running.
        let result = sqlx::query(
            "UPDATE demo_accounts a SET hashes=$4
            WHERE realm_id=$1 AND user_id=$2 AND revision=$3 AND verified
            AND EXISTS (SELECT 1 FROM users u JOIN realms r ON r.id=u.realm_id
              WHERE u.realm_id=$1 AND u.id=$2 AND u.state='active' AND r.state='active' FOR SHARE OF u,r)",
        )
        .bind(realm)
        .bind(user)
        .bind(revision)
        .bind(updated)
        .execute(&self.repository.pool)
        .await
        .map_err(|_| Denied)?;
        if result.rows_affected() != 1 {
            return Err(Denied);
        }
        Ok(revision as u64)
    }

    pub async fn reset(
        &self,
        subject: RealmUser,
        destination: Uuid,
        proof: &[u8],
        password: String,
        screen: fn(&str) -> Screening,
    ) -> Result<(), Denied> {
        let mut tx = self.consume(subject, destination, proof, true).await?;
        let (revision, minimum, hashes, required): (i64, i32, Vec<String>, i32) = sqlx::query_as(
            "SELECT a.revision,a.minimum,a.hashes,p.minimum FROM demo_accounts a
             JOIN demo_registration p ON p.realm_id=a.realm_id
             WHERE a.realm_id=$1 AND a.user_id=$2 FOR SHARE OF p",
        )
        .bind(subject.realm)
        .bind(subject.user)
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| Denied)?;
        let changed = blocking(move || {
            let account = Account {
                realm: subject.realm,
                user: subject.user,
            };
            let policy =
                PasswordPolicy::new(account.realm, required as usize).map_err(|_| Denied)?;
            let mut c =
                Credential::from_storage(account, revision as u64, minimum as usize, hashes)?;
            c.replace(account, Active, revision as u64, &policy, &password, screen)?;
            c.storage()
        })
        .await;
        let Ok(next) = changed else {
            // A valid challenge buys one attempt, including a rejected password.
            tx.commit().await.map_err(|_| Denied)?;
            return Err(Denied);
        };
        sqlx::query(
            "UPDATE demo_accounts SET revision=revision+1,hashes=$3,minimum=$4
                     WHERE realm_id=$1 AND user_id=$2",
        )
        .bind(subject.realm)
        .bind(subject.user)
        .bind(next)
        .bind(required)
        .execute(&mut *tx)
        .await
        .map_err(|_| Denied)?;
        sqlx::query(
            "UPDATE auth_sessions SET revoked=true,version=version+1
                     WHERE realm_id=$1 AND user_id=$2 AND NOT revoked",
        )
        .bind(subject.realm)
        .bind(subject.user)
        .execute(&mut *tx)
        .await
        .map_err(|_| Denied)?;
        tx.commit().await.map_err(|_| Denied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        postgres::{sessions::SessionTarget, tests::local_repo},
        rate_limit::Limits,
        realm::RealmSlug,
    };
    use std::time::Duration;

    const FIRST: &str = "synthetic first test password";
    const SECOND: &str = "synthetic second test password";
    fn clear(_: &str) -> Screening {
        Screening::Clear
    }

    #[tokio::test]
    #[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
    async fn durable_account_lifecycle() {
        let options: sqlx::postgres::PgConnectOptions = std::env::var("AUTHIKA_TEST_DATABASE_URL")
            .unwrap()
            .parse()
            .unwrap();
        let db = local_repo(options.clone()).await;
        sqlx::raw_sql(include_str!(
            "../../../../examples/authentication/accounts.sql"
        ))
        .execute(&db.pool)
        .await
        .unwrap();
        let realm = Uuid::new_v4();
        let client = Uuid::new_v4();
        let scope = RealmScope::fixture(realm).unwrap();
        let quota = |n| {
            Limiter::new(
                realm,
                Limits {
                    window: Duration::from_secs(300),
                    realm: n,
                    client: n,
                    elevated: n,
                },
                &[client],
            )
            .unwrap()
        };
        let limiter = quota(64);
        db.create(realm, &RealmSlug::parse(&realm.to_string()).unwrap())
            .await
            .unwrap();
        db.register_client(scope, scope.public("web"), "https://example.test/")
            .await
            .unwrap();
        sqlx::query("INSERT INTO demo_registration(realm_id,minimum) VALUES ($1,15)")
            .bind(realm)
            .execute(&db.pool)
            .await
            .unwrap();
        let a = Accounts {
            repository: &db,
            scope,
            limiter: &limiter,
            client,
        };
        let destination = Uuid::new_v4();
        assert!(a
            .register("alice", destination, FIRST.into(), clear)
            .await
            .is_err());
        sqlx::query("UPDATE demo_registration SET registration_open=true WHERE realm_id=$1")
            .bind(realm)
            .execute(&db.pool)
            .await
            .unwrap();
        let one = quota(1);
        let limited = Accounts { limiter: &one, ..a };
        let initial = limited
            .register("alice", destination, FIRST.into(), clear)
            .await
            .unwrap();
        assert!(limited
            .register("other", Uuid::new_v4(), FIRST.into(), |_| panic!())
            .await
            .is_err());
        assert!(a
            .register("alice", Uuid::new_v4(), FIRST.into(), clear)
            .await
            .is_err());
        let subject = initial.subject;
        let old = initial.delivery.into_bytes();
        assert!(a.verify_password(subject, FIRST.into()).await.is_err());
        let address = Uuid::new_v4();
        let expired = a
            .reissue(subject, address)
            .await
            .unwrap()
            .delivery
            .into_bytes();
        assert!(a.activate(subject, destination, &old).await.is_err());
        assert!(a.activate(subject, address, &old).await.is_err());
        sqlx::query(
            "UPDATE demo_accounts SET issued_at=clock_timestamp()-interval '15 minutes' WHERE realm_id=$1",
        ).bind(realm).execute(&db.pool).await.unwrap();
        assert!(a.activate(subject, address, &expired).await.is_err());
        let valid = a
            .reissue(subject, address)
            .await
            .unwrap()
            .delivery
            .into_bytes();
        let other = local_repo(options.clone()).await;
        let b = Accounts {
            repository: &other,
            ..a
        };
        let (x, y) = tokio::join!(
            a.activate(subject, address, &valid),
            b.activate(subject, address, &valid)
        );
        assert_ne!(x.is_ok(), y.is_ok());
        assert!(a.activate(subject, address, &valid).await.is_err());
        // Observe persistence from an independent connection. Never print
        // verifier strings in assertion failures or SQL diagnostics.
        let legacy = Credential::legacy_fixture(FIRST);
        sqlx::query("UPDATE demo_accounts SET hashes[1]=$3 WHERE realm_id=$1 AND user_id=$2")
            .bind(realm)
            .bind(subject.user)
            .bind(&legacy)
            .execute(&db.pool)
            .await
            .unwrap();
        let stored = || async {
            sqlx::query_scalar::<_, String>(
                "SELECT hashes[1] FROM demo_accounts WHERE realm_id=$1 AND user_id=$2 AND revision=0",
            )
            .bind(realm)
            .bind(subject.user)
            .fetch_one(&db.pool)
            .await
            .unwrap()
        };
        let rejected = b.verify_password(subject, SECOND.into()).await.unwrap_err();
        assert_eq!(format!("{rejected:?}"), "Denied");
        assert!(stored().await == legacy);
        assert_eq!(b.verify_password(subject, FIRST.into()).await, Ok(0));
        let upgraded = stored().await;
        assert!(upgraded.starts_with("$argon2id$v=19$m=32768,t=3,p=1$"));
        assert!(upgraded != legacy && !upgraded.contains(FIRST));
        assert_eq!(a.verify_password(subject, FIRST.into()).await, Ok(0));
        assert!(stored().await == upgraded);
        assert_eq!(
            a.verify_password(
                RealmUser {
                    realm: Uuid::new_v4(),
                    ..subject
                },
                FIRST.into()
            )
            .await,
            Err(Denied)
        );
        let target = SessionTarget {
            realm,
            session: Uuid::new_v4(),
            subject,
            client: scope.public("web"),
        };
        a.sign_in(target, FIRST.into()).await.unwrap();
        let (sender, mut queue) = mpsc::channel(2);
        let response = a.request_reset("unknown", &sender);
        assert_eq!(response, a.request_reset("alice", &sender));
        assert_eq!(response, a.request_reset("alice", &sender)); // full queue
        assert!(a.prepare_reset(queue.recv().await.unwrap()).await.is_err());
        let rejected = b
            .prepare_reset(queue.recv().await.unwrap())
            .await
            .unwrap()
            .delivery
            .into_bytes();
        assert!(a
            .reset(subject, address, &rejected, FIRST.into(), clear)
            .await
            .is_err());
        assert!(a
            .reset(subject, address, &rejected, SECOND.into(), clear)
            .await
            .is_err());
        assert_eq!(db.session_version(scope, target).await, Ok(Some(0)));
        a.request_reset("alice", &sender);
        let proof = a
            .prepare_reset(queue.recv().await.unwrap())
            .await
            .unwrap()
            .delivery
            .into_bytes();
        assert!(a.activate(subject, address, &proof).await.is_err());
        let (left, right) = tokio::join!(
            a.reset(subject, address, &proof, SECOND.into(), clear),
            b.reset(subject, address, &proof, SECOND.into(), clear)
        );
        assert_ne!(left.is_ok(), right.is_ok());
        db.pool.close().await;
        other.pool.close().await;
        let recovered = local_repo(options).await;
        let c = Accounts {
            repository: &recovered,
            ..a
        };
        assert_eq!(recovered.session_version(scope, target).await, Ok(None));
        assert_eq!(c.verify_password(subject, FIRST.into()).await, Err(Denied));
        assert_eq!(c.verify_password(subject, SECOND.into()).await, Ok(1));
        assert!(c
            .reset(subject, address, &proof, FIRST.into(), clear)
            .await
            .is_err());
        recovered.disable(scope, realm, 0).await.unwrap().unwrap();
        assert!(c
            .register("next", Uuid::new_v4(), FIRST.into(), clear)
            .await
            .is_err());
        assert_eq!(c.verify_password(subject, SECOND.into()).await, Err(Denied));
        drop(queue);
        assert_eq!(response, c.request_reset("alice", &sender));
    }
}
