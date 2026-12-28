use super::*;
use crate::{
    notifications::{Email, Lookup, Mailbox, Outcome, Provider, ResetPage},
    postgres::{tests::local_repo, RealmScope},
    realm::RealmState::Active,
};
use sqlx::postgres::PgConnectOptions;
use std::sync::Mutex;

/// A worker serves every realm, including those of other tests.
static WORKER: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const PASSWORD: &str = "synthetic credential alpha";
const OTHER: &str = "synthetic credential beta";

fn clear(_: &str) -> Screening {
    Screening::Clear
}

struct Fixture {
    repo: RealmRepository,
    second: RealmRepository,
    scope: RealmScope,
    slug: RealmSlug,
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
        let user = scope.subject(Uuid::new_v4());
        let fixture = Self {
            repo,
            second,
            scope,
            slug,
            user,
        };
        fixture.account(user, "alice").await;
        let on = fixture.on();
        on.enable_email("no-reply@example.test", "East")
            .await
            .unwrap();
        on.set_contact(user, "alice@example.test", Language::English)
            .await
            .unwrap();
        fixture
    }

    async fn account(&self, user: RealmUser, login: &str) {
        self.repo
            .create_user(self.scope, user, login)
            .await
            .unwrap();
        self.on()
            .set_password(user, 15, PASSWORD.into(), clear)
            .await
            .unwrap();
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

    fn outbox(&self) -> Outbox<'_> {
        Outbox {
            repository: &self.repo,
        }
    }

    async fn sql(&self, statement: &'static str) {
        sqlx::query(statement)
            .bind(self.scope.0)
            .execute(&self.repo.pool)
            .await
            .unwrap();
    }

    /// Template, state and attempts in the order of creation.
    async fn messages(&self) -> Vec<(String, String, i16)> {
        sqlx::query_as(
            "SELECT template,state,attempts FROM email_messages WHERE realm_id=$1
             ORDER BY created_at",
        )
        .bind(self.scope.0)
        .fetch_all(&self.repo.pool)
        .await
        .unwrap()
    }

    async fn contact(&self, user: RealmUser, address: &str) -> Result<(), Failure> {
        self.on().set_contact(user, address, Language::French).await
    }

    async fn job(&self) -> Box<Job> {
        loop {
            match self.outbox().claim().await.unwrap() {
                Claim::Send(job) if job.intent.key.realm == self.scope.0 => return job,
                Claim::Send(_) | Claim::Closed => {}
                Claim::Idle => panic!("nothing to send"),
            }
        }
    }

    async fn idle(&self) -> bool {
        matches!(self.outbox().claim().await, Ok(Claim::Idle))
    }

    /// Request and send one link. Returns its secret.
    async fn link(&self) -> Vec<u8> {
        self.sql("DELETE FROM email_budgets WHERE realm_id=$1")
            .await;
        self.on().request_reset("alice").await.unwrap();
        let job = self.job().await;
        assert_eq!(job.template(), "password_reset");
        let html = self.deliver(&job).await;
        let (_, rest) = html.split_once("reset?token=").unwrap();
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        URL_SAFE_NO_PAD.decode(&rest[..43]).unwrap()
    }

    async fn deliver(&self, job: &Job) -> String {
        struct Catcher(Mutex<String>);
        impl Provider for &Catcher {
            fn send(&self, email: Email) -> Outcome {
                *self.0.lock().unwrap() = email.html;
                Outcome::Accepted
            }
            fn lookup(&self, _: Key, _: Instant) -> Lookup {
                Lookup::Unknown
            }
        }
        let catcher = Catcher(Mutex::default());
        let page = ResetPage::new("https://id.example.test", &job.slug).unwrap();
        let mailbox = Mailbox::new(self.scope.0, &job.label, Duration::from_secs(5), &catcher);
        let status = mailbox
            .unwrap()
            .with_reset_page(page)
            .send(Active, job.intent);
        assert_eq!(
            self.outbox().finish(job, status.unwrap()).await,
            Ok("accepted")
        );
        let html = catcher.0.lock().unwrap().clone();
        html
    }

    async fn reset(&self, link: &[u8], password: &str) -> Result<(), Failure> {
        self.on()
            .reset_password(link, 15, password.into(), clear)
            .await
    }
}

#[tokio::test]
#[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
async fn requests_reveal_nothing_and_are_limited() {
    let _worker = WORKER.lock().await;
    let f = Fixture::new().await;
    let [bare, disabled, silent] = [(); 3].map(|()| f.scope.subject(Uuid::new_v4()));
    f.account(silent, "silent").await;
    f.account(disabled, "disabled").await;
    f.repo.create_user(f.scope, bare, "bare").await.unwrap();
    for user in [bare, disabled] {
        f.contact(user, "x@example.test").await.unwrap();
    }
    f.sql("UPDATE users SET state='disabled' WHERE realm_id=$1 AND login='disabled'")
        .await;
    for login in ["nobody", "", "Alice", "bare", "disabled", "silent"] {
        assert_eq!(f.on().request_reset(login).await, Ok(()), "{login}");
    }
    assert!(f.messages().await.is_empty());
    let charged: i64 =
        sqlx::query_scalar("SELECT sum(requests) FROM email_budgets WHERE realm_id=$1")
            .bind(f.scope.0)
            .fetch_one(&f.repo.pool)
            .await
            .unwrap();
    assert_eq!(charged, 6);
    f.sql("DELETE FROM email_budgets WHERE realm_id=$1").await;
    for _ in 0..5 {
        assert_eq!(f.on().request_reset("alice").await, Ok(()));
    }
    assert_eq!(f.messages().await.len(), 3);
    f.sql("UPDATE email_budgets SET opened_at=opened_at-interval '1 hour' WHERE realm_id=$1")
        .await;
    f.on().request_reset("alice").await.unwrap();
    assert_eq!(f.messages().await.len(), 4);
    // Turning email off cancels what is waiting and accepts nothing new.
    f.on().disable_email().await.unwrap();
    assert_eq!(f.on().email_enabled().await, Ok(false));
    f.sql("DELETE FROM email_budgets WHERE realm_id=$1").await;
    f.on().request_reset("alice").await.unwrap();
    while !f.idle().await {}
    let left = f.messages().await;
    assert!(left.len() == 4 && left.iter().all(|m| m.1 == "cancelled"));
}

#[tokio::test]
#[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
async fn a_link_changes_the_password_once() {
    let _worker = WORKER.lock().await;
    let (f, west) = (Fixture::new().await, Fixture::new().await);
    let (link, spare) = (f.link().await, f.link().await);
    let stored: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT proof_digest FROM email_messages WHERE realm_id=$1")
            .bind(f.scope.0)
            .fetch_all(&f.repo.pool)
            .await
            .unwrap();
    assert!(stored.len() == 2 && !stored.contains(&link));
    for _ in 0..2 {
        let (user, login) = f.on().reset_link(&link).await.unwrap();
        assert!(user == f.user && login == "alice");
    }
    for wrong in [&[][..], &[0; 32], &link[..31]] {
        assert!(f.on().reset_link(wrong).await.is_err());
        assert_eq!(f.reset(wrong, OTHER).await, Err(Failure::Denied));
    }
    assert_eq!(west.reset(&link, OTHER).await, Err(Failure::Denied));
    // The current password and a short one are refused. The link survives.
    for refused in [PASSWORD, "short"] {
        assert_eq!(f.reset(&link, refused).await, Err(Failure::Denied));
    }
    let proof = f.on().authenticate("alice", PASSWORD.into()).await.unwrap();
    let browser = f.on().open_browser(proof, None).await.unwrap().into_bytes();
    let (peer, on) = (f.peer(), f.on());
    let (a, b) = tokio::join!(
        on.reset_password(&link, 15, OTHER.into(), clear),
        peer.reset_password(&link, 15, OTHER.into(), clear)
    );
    assert!(a.is_ok() != b.is_ok(), "{a:?} {b:?}");
    assert_eq!(f.on().browser(&browser).await.unwrap(), None);
    assert!(f.on().authenticate("alice", PASSWORD.into()).await.is_err());
    assert!(f.on().authenticate("alice", OTHER.into()).await.is_ok());
    for used in [&link, &spare] {
        assert_eq!(
            f.reset(used, "synthetic credential gamma").await,
            Err(Failure::Denied)
        );
    }
    let notices: Vec<_> = f.messages().await.into_iter().map(|m| m.0).collect();
    assert_eq!(
        notices,
        [
            "password_reset",
            "password_reset",
            "sign_in",
            "password_changed"
        ]
    );
}

#[tokio::test]
#[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
async fn links_end_with_time_address_and_account() {
    let _worker = WORKER.lock().await;
    let f = Fixture::new().await;
    let link = f.link().await;
    f.sql("UPDATE email_messages SET proof_until=clock_timestamp() WHERE realm_id=$1")
        .await;
    assert_eq!(f.reset(&link, OTHER).await, Err(Failure::Denied));
    let link = f.link().await;
    let contact = |address| f.contact(f.user, address);
    // Confirming the same address again keeps the link.
    contact("alice@example.test").await.unwrap();
    assert!(f.on().reset_link(&link).await.is_ok());
    contact("new@example.test").await.unwrap();
    assert_eq!(f.reset(&link, OTHER).await, Err(Failure::Denied));
    contact("alice@example.test").await.unwrap();
    assert_eq!(f.reset(&link, OTHER).await, Err(Failure::Denied));
    for bad in [
        "",
        "a@b",
        "a@example.test\r\nBcc: b@example.test",
        "é@example.test",
    ] {
        assert_eq!(contact(bad).await, Err(Failure::Denied));
    }
    let link = f.link().await;
    f.on().disable_email().await.unwrap();
    assert!(f.on().reset_link(&link).await.is_err());
    f.on()
        .enable_email("a@example.test", "<b>")
        .await
        .unwrap_err();
    f.on().enable_email("a@example.test", "East").await.unwrap();
    assert!(f.on().reset_link(&link).await.is_ok());
    f.sql("UPDATE users SET state='disabled' WHERE realm_id=$1")
        .await;
    assert_eq!(f.reset(&link, OTHER).await, Err(Failure::Denied));
    assert_eq!(contact("alice@example.test").await, Err(Failure::Denied));
}

#[tokio::test]
#[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
async fn outbox_never_repeats_an_uncertain_message() {
    let _worker = WORKER.lock().await;
    let f = Fixture::new().await;
    while !f.idle().await {}
    for _ in 0..2 {
        f.on().request_reset("alice").await.unwrap();
    }
    let second = Outbox {
        repository: &f.second,
    };
    let outbox = f.outbox();
    let (a, b) = tokio::join!(outbox.claim(), second.claim());
    let (Ok(Claim::Send(a)), Ok(Claim::Send(b))) = (a, b) else {
        panic!("both messages are due");
    };
    assert!(a.intent.key != b.intent.key && a.slug.as_str() == f.slug.as_str());
    // Both are recorded as unknown before anything is sent. A crash changes nothing.
    assert!(f.messages().await.iter().all(|m| m.1 == "unknown"));
    f.sql("UPDATE email_messages SET due_at=due_at-interval '1 day' WHERE realm_id=$1")
        .await;
    assert!(f.idle().await);
    assert_eq!(outbox.finish(&b, Status::Unknown).await, Ok("unknown"));
    // A proven failure waits, gets a new secret and stops after three attempts.
    let mut job = a;
    for (attempt, expected) in [(1, "queued"), (2, "queued"), (3, "exhausted")] {
        assert_eq!(job.attempt, attempt);
        assert_eq!(outbox.finish(&job, Status::Ready).await, Ok(expected));
        assert!(f.idle().await, "no immediate retry");
        if attempt < 3 {
            f.sql("UPDATE email_messages SET due_at=clock_timestamp() WHERE realm_id=$1 AND state='queued'")
                .await;
            job = f.job().await;
        }
    }
    // A late answer to an old attempt changes nothing.
    outbox.finish(&job, Status::Accepted).await.unwrap();
    assert_eq!(f.messages().await[0].1, "exhausted");
    // Too old, and an address that changed after queueing.
    f.sql("DELETE FROM email_messages WHERE realm_id=$1").await;
    f.sql("DELETE FROM email_budgets WHERE realm_id=$1").await;
    f.sql(
        "INSERT INTO email_messages(realm_id,message_id,user_id,destination,template,created_at,expires_at)
         SELECT realm_id,gen_random_uuid(),user_id,destination,'password_changed',
                clock_timestamp()-interval '2 days',clock_timestamp()-interval '1 day'
         FROM user_contacts WHERE realm_id=$1",
    )
    .await;
    f.on().request_reset("alice").await.unwrap();
    f.contact(f.user, "new@example.test").await.unwrap();
    while !f.idle().await {}
    let states: Vec<_> = f.messages().await.into_iter().map(|m| m.1).collect();
    assert_eq!(states, ["expired", "cancelled"]);
    for statement in [
        "UPDATE email_messages SET state='queued' WHERE realm_id=$1",
        "UPDATE email_messages SET destination=gen_random_uuid() WHERE realm_id=$1",
    ] {
        let refused = sqlx::query(statement).bind(f.scope.0);
        assert!(refused.execute(&f.repo.pool).await.is_err());
    }
}

#[tokio::test]
#[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
async fn sign_in_notices_go_to_new_browsers_only() {
    let _worker = WORKER.lock().await;
    let f = Fixture::new().await;
    let mut known: Option<[u8; 32]> = None;
    for expected in [1, 1, 1] {
        let proof = f.on().authenticate("alice", PASSWORD.into()).await.unwrap();
        let opened = f
            .on()
            .open_browser(proof, known.as_ref().map(|t| &t[..]))
            .await;
        let token = opened.unwrap().into_bytes();
        assert_eq!(f.messages().await.len(), expected);
        // A browser that signed out is still familiar.
        f.on().sign_out(&token).await.unwrap();
        known = Some(token);
    }
    let html = f.deliver(&*f.job().await).await;
    assert!(html.contains("New sign-in") && html.contains("UTC · browser · location withheld"));
    let proof = f.on().authenticate("alice", PASSWORD.into()).await.unwrap();
    f.on().open_browser(proof, Some(&[1; 32])).await.unwrap();
    assert_eq!(f.messages().await.len(), 2);
}

#[tokio::test]
#[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
async fn a_password_change_cancels_waiting_links() {
    let _worker = WORKER.lock().await;
    let f = Fixture::new().await;
    let link = f.link().await;
    // One request waits in the queue, another returns there after a refusal.
    f.on().request_reset("alice").await.unwrap();
    let job = f.job().await;
    f.on().request_reset("alice").await.unwrap();
    f.reset(&link, OTHER).await.unwrap();
    let state = f.outbox().finish(&job, Status::Ready).await.unwrap();
    assert_eq!(state, "queued");
    f.sql("UPDATE email_messages SET due_at=now() WHERE realm_id=$1 AND state='queued'")
        .await;
    assert_eq!(f.job().await.template(), "password_changed");
    loop {
        match f.outbox().claim().await.unwrap() {
            Claim::Send(job) => panic!("sent {}", job.template()),
            Claim::Closed => {}
            Claim::Idle => break,
        }
    }
    let states: Vec<_> = f.messages().await.into_iter().map(|m| m.1).collect();
    assert_eq!(states[1..3], ["cancelled", "cancelled"]);
    // A request after the change works again.
    let link = f.link().await;
    assert!(f.on().reset_link(&link).await.is_ok());
}

#[tokio::test]
#[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
async fn turning_email_off_stops_a_reset_in_progress() {
    let _worker = WORKER.lock().await;
    let f = Fixture::new().await;
    let link = f.link().await;
    let mut tx = f.second.pool.begin().await.unwrap();
    sqlx::query("UPDATE email_settings SET enabled=false WHERE realm_id=$1")
        .bind(f.scope.0)
        .execute(&mut *tx)
        .await
        .unwrap();
    // The reset starts while email still looks enabled, then waits.
    let (reset, _) = tokio::join!(f.reset(&link, OTHER), async {
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        tx.commit().await.unwrap();
    });
    assert_eq!(reset, Err(Failure::Denied));
    assert!(f.on().authenticate("alice", PASSWORD.into()).await.is_ok());
}
