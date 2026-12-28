use super::*;
use crate::{
    legacy_password::{Answer, Attempt, Decision, Endpoint, Outage},
    postgres::{tests::local_repo, RealmRepository, RealmScope},
    rate_limit::Limits,
    realm::RealmSlug,
};
use std::{
    sync::{
        atomic::{AtomicUsize, Ordering::SeqCst},
        Mutex,
    },
    time::Duration,
};

/// Unoptimized password checks of several tests would exhaust the workers.
static TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const PASSWORD: &str = "synthetic credential alpha";
const OTHER: &str = "synthetic credential beta";
const ISSUER: &str = "https://old.example.test/realms/main";
const CLIENT: &str = "mover";

fn clear(_: &str) -> Screening {
    Screening::Clear
}

struct Old {
    calls: AtomicUsize,
    password: Mutex<&'static str>,
    down: Mutex<bool>,
    /// Statement that runs while the old system answers.
    meanwhile: Mutex<Option<&'static str>>,
    repo: RealmRepository,
    realm: Uuid,
}

impl Transport for &Old {
    async fn check(&self, _: &Endpoint, attempt: Attempt<'_>) -> Result<Answer, Outage> {
        self.calls.fetch_add(1, SeqCst);
        if *self.down.lock().unwrap() {
            return Err(Outage);
        }
        let statement = self.meanwhile.lock().unwrap().take();
        if let Some(statement) = statement {
            sqlx::query(statement)
                .bind(self.realm)
                .execute(&self.repo.pool)
                .await
                .unwrap();
        }
        let right = attempt.password.expose() == *self.password.lock().unwrap();
        Ok(Answer {
            attempt: attempt.id,
            issuer: ISSUER.into(),
            decision: if right {
                Decision::Accepted {
                    subject: format!("subject-{}", attempt.login),
                    login: attempt.login.into(),
                    enabled: true,
                    second_factor: false,
                }
            } else {
                Decision::Rejected
            },
        })
    }
}

struct Fixture {
    repo: RealmRepository,
    second: RealmRepository,
    scope: RealmScope,
    old: Old,
}

impl Fixture {
    async fn new() -> Self {
        let options: sqlx::postgres::PgConnectOptions = std::env::var("AUTHIKA_TEST_DATABASE_URL")
            .unwrap()
            .parse()
            .unwrap();
        let repo = local_repo(options.clone()).await;
        let realm = Uuid::new_v4();
        let slug = RealmSlug::parse(&realm.to_string()).unwrap();
        repo.create(realm, &slug).await.unwrap();
        let fixture = Self {
            scope: repo.public_route(&slug).await.unwrap().unwrap(),
            second: local_repo(options.clone()).await,
            old: Old {
                calls: AtomicUsize::new(0),
                password: Mutex::new(PASSWORD),
                down: Mutex::new(false),
                meanwhile: Mutex::new(None),
                repo: local_repo(options).await,
                realm,
            },
            repo,
        };
        fixture.on().enable_source(ISSUER, CLIENT).await.unwrap();
        fixture
    }

    fn on(&self) -> SignIn<'_> {
        SignIn {
            repository: &self.repo,
            scope: self.scope,
        }
    }

    fn peer(&self) -> SignIn<'_> {
        SignIn {
            repository: &self.second,
            scope: self.scope,
        }
    }

    fn validator(&self) -> Validator<Box<Limiter>, &Old> {
        let only = Uuid::from_u128(1);
        let limits = Limits {
            window: Duration::from_secs(60),
            realm: 100,
            client: 100,
            elevated: 100,
        };
        let limiter = Limiter::new(self.scope.0, limits, &[only]).ok().unwrap();
        let endpoint = Endpoint::keycloak(self.scope.0, only, ISSUER).ok().unwrap();
        let wait = Duration::from_secs(5);
        Validator::new(endpoint, &self.old, Box::new(limiter), only, wait, 8)
            .ok()
            .unwrap()
    }

    async fn enter(
        &self,
        service: SignIn<'_>,
        login: &str,
        password: &str,
    ) -> Result<Entry, Failure> {
        let validator = self.validator();
        service
            .authenticate_or_move(login, password.into(), 15, clear, (&validator, CLIENT))
            .await
    }

    async fn signs_in(&self, login: &str, password: &str) -> bool {
        matches!(
            self.enter(self.on(), login, password).await,
            Ok(Entry::SignedIn(_))
        )
    }

    async fn refused(&self, login: &str, password: &str) -> Failure {
        self.enter(self.on(), login, password).await.err().unwrap()
    }

    async fn weak(&self, login: &str, password: &str) -> Vec<u8> {
        match self.enter(self.on(), login, password).await.unwrap() {
            Entry::ChooseNew(secret) => secret.into_bytes().to_vec(),
            Entry::SignedIn(_) => panic!("a weak password was kept"),
        }
    }

    fn calls(&self) -> usize {
        self.old.calls.load(SeqCst)
    }

    async fn sql(&self, statement: &'static str) {
        sqlx::query(statement)
            .bind(self.scope.0)
            .execute(&self.repo.pool)
            .await
            .unwrap();
    }

    /// Accounts, links and passwords of the realm.
    async fn rows(&self) -> (i64, i64, i64) {
        sqlx::query_as(
            "SELECT (SELECT count(*) FROM users WHERE realm_id=$1),
                    (SELECT count(*) FROM legacy_links WHERE realm_id=$1),
                    (SELECT count(*) FROM user_passwords WHERE realm_id=$1)",
        )
        .bind(self.scope.0)
        .fetch_one(&self.repo.pool)
        .await
        .unwrap()
    }
}

#[tokio::test]
#[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
async fn an_account_moves_once() {
    let _turn = TURN.lock().await;
    let f = Fixture::new().await;
    assert_eq!(f.refused("alice", OTHER).await, Failure::Denied);
    assert_eq!((f.calls(), f.rows().await), (1, (0, 0, 0)));
    assert!(f.signs_in("alice", PASSWORD).await);
    assert_eq!((f.calls(), f.rows().await), (2, (1, 1, 1)));
    // The old system is out of the picture now, also for its own password.
    assert!(f.signs_in("alice", PASSWORD).await);
    *f.old.password.lock().unwrap() = OTHER;
    assert_eq!(f.refused("alice", OTHER).await, Failure::Denied);
    assert_eq!(f.calls(), 2);
    // Only the two failures count.
    let spent: i64 =
        sqlx::query_scalar("SELECT sum(attempts)::bigint FROM sign_in_budgets WHERE realm_id=$1")
            .bind(f.scope.0)
            .fetch_one(&f.repo.pool)
            .await
            .unwrap();
    assert_eq!(spent, 2);
}

#[tokio::test]
#[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
async fn local_accounts_are_never_taken_over() {
    let _turn = TURN.lock().await;
    let f = Fixture::new().await;
    // Not linked, with and without a password.
    for login in ["bare", "alice"] {
        let user = f.scope.subject(Uuid::new_v4());
        f.repo.create_user(f.scope, user, login).await.unwrap();
        if login == "alice" {
            f.on()
                .set_password(user, 15, OTHER.into(), clear)
                .await
                .unwrap();
        }
        assert_eq!(f.refused(login, PASSWORD).await, Failure::Denied);
    }
    assert_eq!(f.calls(), 0);
    // The name is taken while the old system answers.
    *f.old.meanwhile.lock().unwrap() =
        Some("INSERT INTO users(realm_id,id,login) VALUES ($1,gen_random_uuid(),'bob')");
    assert_eq!(f.refused("bob", PASSWORD).await, Failure::Denied);
    assert_eq!((f.calls(), f.rows().await), (1, (3, 0, 1)));
    // Another realm is not involved.
    let west = Fixture::new().await;
    assert!(west.signs_in("alice", PASSWORD).await);
    assert_eq!(f.rows().await, (3, 0, 1));
}

#[tokio::test]
#[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
async fn parallel_first_sign_ins_create_one_account() {
    let _turn = TURN.lock().await;
    let f = Fixture::new().await;
    for login in ["anna", "bella", "chris", "dora"] {
        let (one, two, three) = tokio::join!(
            f.enter(f.on(), login, PASSWORD),
            f.enter(f.peer(), login, PASSWORD),
            f.enter(f.peer(), login, PASSWORD)
        );
        for result in [one, two, three] {
            assert!(
                matches!(result, Ok(Entry::SignedIn(_))),
                "{:?}",
                result.err()
            );
        }
    }
    assert_eq!(f.rows().await, (4, 4, 4));
}

#[tokio::test]
#[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
async fn a_weak_password_is_replaced() {
    let _turn = TURN.lock().await;
    let f = Fixture::new().await;
    *f.old.password.lock().unwrap() = "short";
    let first = f.weak("alice", "short").await;
    assert_eq!(f.rows().await, (1, 1, 0));
    // The person came back before choosing. Only the latest secret works.
    let second = f.weak("alice", "short").await;
    assert_eq!(f.rows().await, (1, 1, 0));
    assert!(f.on().reset_link(&first).await.is_err());
    let west = Fixture::new().await;
    assert!(west.on().reset_link(&second).await.is_err());
    let reset = |proof: Vec<u8>, password: &'static str| {
        let on = f.on();
        async move { on.reset_password(&proof, 15, password.into(), clear).await }
    };
    assert_eq!(reset(second.clone(), "short").await, Err(Failure::Denied));
    reset(second.clone(), OTHER).await.unwrap();
    assert_eq!(reset(second, PASSWORD).await, Err(Failure::Denied));
    let calls = f.calls();
    assert!(f.signs_in("alice", OTHER).await);
    assert_eq!(f.refused("alice", "short").await, Failure::Denied);
    assert_eq!(f.calls(), calls);
    // An old secret expires, and a password with the login name is weak too.
    *f.old.password.lock().unwrap() = "carol credential alpha";
    let proof = f.weak("carol", "carol credential alpha").await;
    f.sql(
        "UPDATE legacy_links SET proof_until=now() WHERE realm_id=$1 AND proof_until IS NOT NULL",
    )
    .await;
    assert!(f.on().reset_link(&proof).await.is_err());
}

#[tokio::test]
#[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
async fn switches_and_budgets_stop_it() {
    let _turn = TURN.lock().await;
    let f = Fixture::new().await;
    *f.old.down.lock().unwrap() = true;
    assert_eq!(f.refused("alice", PASSWORD).await, Failure::Unavailable);
    *f.old.down.lock().unwrap() = false;
    // Switched off while the old system answers, then before it is asked.
    for statement in [
        "UPDATE legacy_sources SET enabled=false WHERE realm_id=$1",
        "UPDATE realms SET state='disabled' WHERE id=$1",
    ] {
        *f.old.meanwhile.lock().unwrap() = Some(statement);
        assert_eq!(f.refused("alice", PASSWORD).await, Failure::Denied);
        f.sql("UPDATE realms SET state='active' WHERE id=$1").await;
        f.on().enable_source(ISSUER, CLIENT).await.unwrap();
    }
    f.sql("DELETE FROM sign_in_budgets WHERE realm_id=$1").await;
    let calls = f.calls();
    f.on().disable_source().await.unwrap();
    assert_eq!(f.refused("alice", PASSWORD).await, Failure::Denied);
    f.on().enable_source(ISSUER, "another").await.unwrap();
    assert_eq!(f.refused("alice", PASSWORD).await, Failure::Denied);
    assert_eq!((f.calls(), f.rows().await), (calls, (0, 0, 0)));
    f.on().enable_source(ISSUER, CLIENT).await.unwrap();
    // The budget protects the old system as well.
    f.sql("UPDATE sign_in_budgets SET attempts=10 WHERE realm_id=$1")
        .await;
    assert_eq!(f.refused("alice", PASSWORD).await, Failure::Denied);
    assert_eq!(f.calls(), calls);
    f.sql("DELETE FROM sign_in_budgets WHERE realm_id=$1").await;
    // An account that was disabled here stays disabled.
    *f.old.password.lock().unwrap() = "short";
    let proof = f.weak("alice", "short").await;
    f.sql("UPDATE users SET state='disabled' WHERE realm_id=$1")
        .await;
    assert_eq!(f.refused("alice", "short").await, Failure::Denied);
    assert!(f.on().reset_link(&proof).await.is_err());
    assert_eq!(f.calls(), calls + 1);
    assert_eq!(
        f.on()
            .enable_source("http://old.example.test", CLIENT)
            .await,
        Err(Failure::Denied)
    );
}
