use super::*;
use crate::{
    legacy_password::{Endpoint, Evidence, FRESHNESS},
    postgres::tests::local_repo,
};
use sqlx::postgres::PgConnectOptions;
use std::time::Duration;

const ISSUER: &str = "https://legacy.example.test";
const URI: &str = "https://app.example.test/return";

fn options() -> PgConnectOptions {
    std::env::var("AUTHIKA_TEST_DATABASE_URL")
        .unwrap()
        .parse()
        .unwrap()
}

async fn repository() -> RealmRepository {
    let repo = local_repo(options()).await;
    let mut tx = repo.pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(195)")
        .execute(&mut *tx)
        .await
        .unwrap();
    let installed: bool =
        sqlx::query_scalar("SELECT to_regclass('demo_migration_jobs') IS NOT NULL")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    if !installed {
        // Drop the file's own transaction wrapper to install under the lock.
        let sql = include_str!("../../../../../examples/migration/jobs.sql")
            .replace("\nBEGIN;\n", "\n")
            .replace("\nCOMMIT;\n", "\n");
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
    repo
}

struct Team {
    scope: RealmScope,
    maker: RealmUser,
    reviewer: RealmUser,
    operator: RealmUser,
    auditor: RealmUser,
}

async fn team(repo: &RealmRepository) -> Team {
    let realm = Uuid::new_v4();
    repo.create(realm, &RealmSlug::parse(&realm.to_string()).unwrap())
        .await
        .unwrap();
    let scope = RealmScope::fixture(realm).unwrap();
    let jobs = Migrations {
        repository: repo,
        scope,
    };
    let mut people = Vec::new();
    for (name, duty) in [
        ("maker", Duty::Propose),
        ("reviewer", Duty::Review),
        ("operator", Duty::Operate),
        ("auditor", Duty::Audit),
    ] {
        let person = scope.subject(Uuid::new_v4());
        repo.create_user(scope, person, name).await.unwrap();
        jobs.assign(person, duty).await.unwrap();
        people.push(person);
    }
    Team {
        scope,
        maker: people[0],
        reviewer: people[1],
        operator: people[2],
        auditor: people[3],
    }
}

fn user(source: &str, target: Uuid, login: &str) -> Entry {
    Entry::User {
        source: source.into(),
        target,
        login: login.into(),
    }
}

fn client(source: &str, id: &str, redirect: &str) -> Entry {
    Entry::Client {
        source: source.into(),
        client_id: id.into(),
        redirect: redirect.into(),
    }
}

fn draft(target: Uuid) -> Draft {
    Draft {
        issuer: ISSUER.into(),
        entries: vec![user("u1", target, "aster"), client("c1", "portal", URI)],
    }
}

impl Team {
    fn on<'a>(&self, repository: &'a RealmRepository) -> Migrations<'a> {
        Migrations {
            repository,
            scope: self.scope,
        }
    }

    async fn applied(&self, repo: &RealmRepository, target: Uuid) -> (Uuid, PlanId) {
        let (jobs, job) = (self.on(repo), Uuid::new_v4());
        let plan = jobs.propose(self.maker, job, &draft(target)).await.unwrap();
        jobs.approve(self.reviewer, job, plan).await.unwrap();
        jobs.apply(self.operator, job, plan).await.unwrap();
        (job, plan)
    }

    /// Users, clients, redirects and links, excluding the four operators.
    async fn counts(&self, repo: &RealmRepository) -> (i64, i64, i64, i64) {
        sqlx::query_as(
            "SELECT (SELECT count(*)-4 FROM users WHERE realm_id=$1),
                    (SELECT count(*) FROM public_clients WHERE realm_id=$1),
                    (SELECT count(*) FROM client_redirects WHERE realm_id=$1),
                    (SELECT count(*) FROM demo_migration_links WHERE realm_id=$1)",
        )
        .bind(self.scope.0)
        .fetch_one(&repo.pool)
        .await
        .unwrap()
    }

    async fn execute(&self, repo: &RealmRepository, sql: &'static str) {
        let done = sqlx::query(sql)
            .bind(self.scope.0)
            .execute(&repo.pool)
            .await
            .unwrap();
        assert!(done.rows_affected() > 0, "{sql}");
    }

    async fn events(&self, repo: &RealmRepository) -> Vec<(String, String)> {
        self.on(repo)
            .history(self.auditor, 0, 100)
            .await
            .unwrap()
            .into_iter()
            .map(|e| (e.action, e.outcome))
            .collect()
    }
}

#[test]
fn drafts_are_validated_before_storage() {
    let realm = Uuid::new_v4();
    let id = Uuid::new_v4();
    let check = |issuer: &str, entries: Vec<Entry>| {
        validate(
            realm,
            &Draft {
                issuer: issuer.into(),
                entries,
            },
        )
        .is_ok()
    };
    assert!(check(ISSUER, draft(id).entries));
    // Source IDs are separate per kind.
    assert!(check(
        ISSUER,
        vec![user("a", id, "aster"), client("a", "aster", URI)]
    ));
    assert!(!check("https://legacy.example.com", draft(id).entries));
    assert!(!check(ISSUER, vec![]));
    let other = Uuid::new_v4();
    for entries in [
        vec![user("a", id, "aster"), user("a", other, "birch")],
        vec![user("a", id, "aster"), user("b", id, "birch")],
        vec![user("a", id, "aster"), user("b", other, "aster")],
        vec![client("a", "web", URI), client("a", "app", URI)],
        vec![client("a", "web", URI), client("b", "web", URI)],
        vec![user("a", Uuid::nil(), "aster")],
        vec![user("a", id, "Aster")],
        vec![user("", id, "aster")],
        vec![user("a b", id, "aster")],
        vec![client("a", "Web", URI)],
    ] {
        assert!(!check(ISSUER, entries));
    }
    for uri in [
        "http://app.example.test/",
        "https://app.example.com/",
        "https://app.example.test",
        "https://app.example.test/*",
        "https://app.example.test/a?b",
        "https://app.example.test/a#b",
        "https://app.example.test/a//b",
        "https://app.example.test/../a",
        "https://app.example.test:8443/a",
        "https://user@app.example.test/a",
    ] {
        assert!(!check(ISSUER, vec![client("a", "web", uri)]), "{uri}");
    }
    assert!(check(
        ISSUER,
        vec![client("a", "web", "https://app.example.test/")]
    ));
}

#[test]
fn plan_identity_covers_every_field() {
    let scope = RealmScope::fixture(Uuid::from_u128(1)).unwrap();
    let job = Uuid::from_u128(2);
    let row = |source: &str, target: &str| Row {
        kind: "client".into(),
        source: source.into(),
        target: target.into(),
        value: URI.into(),
    };
    let base = plan_id(scope, job, ISSUER, b"x", &[row("ab", "c")]);
    let foreign = RealmScope::fixture(Uuid::from_u128(3)).unwrap();
    for other in [
        plan_id(foreign, job, ISSUER, b"x", &[row("ab", "c")]),
        plan_id(scope, Uuid::from_u128(9), ISSUER, b"x", &[row("ab", "c")]),
        plan_id(
            scope,
            job,
            "https://other.example.test",
            b"x",
            &[row("ab", "c")],
        ),
        plan_id(scope, job, ISSUER, b"y", &[row("ab", "c")]),
        plan_id(scope, job, ISSUER, b"x", &[row("a", "bc")]),
    ] {
        assert!(base != other);
    }
    assert!(PlanId::parse(&base.hex()) == Ok(base));
    let upper = base.hex().to_uppercase();
    for bad in ["", "0", &"é".repeat(32), &upper, &"+f".repeat(32)] {
        assert!(PlanId::parse(bad).is_err());
    }
}

// Error comparisons on this private identity type need no Debug output.
impl std::fmt::Debug for PlanId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PlanId")
    }
}

#[tokio::test]
#[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
async fn approval_and_apply() {
    let (a, b) = (repository().await, repository().await);
    let t = team(&a).await;
    let west = team(&a).await;
    let (x, y) = (t.on(&a), t.on(&b));
    let (job, target) = (Uuid::new_v4(), Uuid::new_v4());
    let input = draft(target);

    // Only the right duty in the right realm reaches a plan.
    for actor in [
        t.reviewer,
        t.operator,
        t.auditor,
        west.maker,
        t.scope.subject(Uuid::new_v4()),
    ] {
        assert_eq!(x.propose(actor, job, &input).await, Err(Error::Denied));
    }
    let plan = x.propose(t.maker, job, &input).await.unwrap();
    assert_eq!(y.propose(t.maker, job, &input).await, Ok(plan));
    assert_eq!(
        x.propose(t.maker, job, &draft(Uuid::new_v4())).await,
        Err(Error::Conflict)
    );
    assert_eq!(t.counts(&a).await, (0, 0, 0, 0));

    let view = y.view(t.reviewer, job).await.unwrap();
    assert!(view.plan == plan && view.state == JobState::Proposed && !view.stale);
    assert!(view.items.iter().all(|item| !item.conflict));
    assert!(view.items.iter().map(|item| &item.entry).eq(&input.entries));
    assert_eq!(x.view(t.auditor, job).await.err(), Some(Error::Denied));
    assert_eq!(
        west.on(&a).view(west.reviewer, job).await.err(),
        Some(Error::Denied)
    );

    // Nobody can approve their own plan or apply without approval.
    assert_eq!(x.approve(t.maker, job, plan).await, Err(Error::Denied));
    assert_eq!(x.apply(t.operator, job, plan).await, Err(Error::Conflict));
    assert_eq!(
        x.approve(t.reviewer, job, PlanId([0; 32])).await,
        Err(Error::Stale)
    );
    let results = tokio::join!(
        x.approve(t.reviewer, job, plan),
        y.approve(t.reviewer, job, plan)
    );
    assert!(matches!(
        results,
        (Ok(Done::Committed), Ok(Done::Replayed)) | (Ok(Done::Replayed), Ok(Done::Committed))
    ));

    for actor in [t.maker, t.reviewer, t.auditor, west.operator] {
        assert_eq!(x.apply(actor, job, plan).await, Err(Error::Denied));
    }
    let results = tokio::join!(
        x.apply(t.operator, job, plan),
        y.apply(t.operator, job, plan)
    );
    assert!(matches!(
        results,
        (Ok(Done::Committed), Ok(Done::Replayed)) | (Ok(Done::Replayed), Ok(Done::Committed))
    ));
    assert_eq!(t.counts(&a).await, (1, 1, 1, 1));
    assert_eq!(west.counts(&a).await, (0, 0, 0, 0));
    // Imported identities stay unusable.
    assert_eq!(
        a.eligible(
            t.scope,
            t.scope.subject(target),
            t.scope.public("portal"),
            URI
        )
        .await,
        Ok(false)
    );
    assert_eq!(
        x.view(t.operator, job).await.unwrap().state,
        JobState::Applied
    );
}

#[tokio::test]
#[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
async fn stale_and_conflicting_plans() {
    let repo = repository().await;
    let t = team(&repo).await;
    let jobs = t.on(&repo);

    // Existing records are reported per row and block approval.
    let taken = t.scope.subject(Uuid::new_v4());
    repo.create_user(t.scope, taken, "aster").await.unwrap();
    let job = Uuid::new_v4();
    let input = Draft {
        issuer: ISSUER.into(),
        entries: vec![
            user("u1", Uuid::new_v4(), "aster"),
            user("u2", taken.user, "birch"),
            user("u3", Uuid::new_v4(), "cedar"),
        ],
    };
    let plan = jobs.propose(t.maker, job, &input).await.unwrap();
    let view = jobs.view(t.reviewer, job).await.unwrap();
    let conflicts: Vec<_> = view.items.iter().map(|item| item.conflict).collect();
    assert_eq!(conflicts, [true, true, false]);
    assert_eq!(
        jobs.approve(t.reviewer, job, plan).await,
        Err(Error::Conflict)
    );

    // A change before approval, then one between approval and apply.
    let job = Uuid::new_v4();
    let input = Draft {
        issuer: ISSUER.into(),
        entries: vec![user("u3", Uuid::new_v4(), "cedar")],
    };
    let plan = jobs.propose(t.maker, job, &input).await.unwrap();
    repo.register_client(t.scope, t.scope.public("late"), URI)
        .await
        .unwrap();
    assert!(jobs.view(t.reviewer, job).await.unwrap().stale);
    assert_eq!(jobs.approve(t.reviewer, job, plan).await, Err(Error::Stale));

    let job = Uuid::new_v4();
    let plan = jobs.propose(t.maker, job, &input).await.unwrap();
    jobs.approve(t.reviewer, job, plan).await.unwrap();
    repo.create_user(t.scope, t.scope.subject(Uuid::new_v4()), "late")
        .await
        .unwrap();
    assert_eq!(jobs.apply(t.operator, job, plan).await, Err(Error::Stale));

    // Editing the stored plan after approval cannot smuggle in another login.
    let job = Uuid::new_v4();
    let plan = jobs.propose(t.maker, job, &input).await.unwrap();
    jobs.approve(t.reviewer, job, plan).await.unwrap();
    t.execute(
        &repo,
        "UPDATE demo_migration_rows SET value='mallory' WHERE realm_id=$1 AND value='cedar'",
    )
    .await;
    assert_eq!(jobs.apply(t.operator, job, plan).await, Err(Error::Stale));
    t.execute(
        &repo,
        "UPDATE demo_migration_rows SET value='cedar' WHERE realm_id=$1 AND value='mallory'",
    )
    .await;

    // An approval lapses with its reviewer.
    t.execute(
        &repo,
        "UPDATE demo_migration_operators SET duty='audit' WHERE realm_id=$1 AND duty='review'",
    )
    .await;
    assert_eq!(jobs.apply(t.operator, job, plan).await, Err(Error::Denied));
    let logins: Vec<String> =
        sqlx::query_scalar("SELECT login FROM users WHERE realm_id=$1 AND login='cedar'")
            .bind(t.scope.0)
            .fetch_all(&repo.pool)
            .await
            .unwrap();
    assert!(logins.is_empty());

    repo.disable(t.scope, t.scope.0, 0).await.unwrap().unwrap();
    assert_eq!(jobs.apply(t.operator, job, plan).await, Err(Error::Denied));
}

#[tokio::test]
#[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
async fn rollback_only_unchanged_resources() {
    let (a, b) = (repository().await, repository().await);
    let t = team(&a).await;
    let (x, y) = (t.on(&a), t.on(&b));
    // Neighbours with equal names must survive.
    let west = team(&a).await;
    west.applied(&a, Uuid::new_v4()).await;
    let kept = t.scope.subject(Uuid::new_v4());
    a.create_user(t.scope, kept, "kept").await.unwrap();

    let (job, plan) = t.applied(&a, Uuid::new_v4()).await;
    for actor in [t.maker, t.reviewer, t.auditor, west.operator] {
        assert_eq!(x.rollback(actor, job, plan).await, Err(Error::Denied));
    }
    let results = tokio::join!(
        x.rollback(t.operator, job, plan),
        y.rollback(t.operator, job, plan)
    );
    assert!(matches!(
        results,
        (Ok(Done::Committed), Ok(Done::Replayed)) | (Ok(Done::Replayed), Ok(Done::Committed))
    ));
    assert_eq!(t.counts(&a).await, (1, 0, 0, 0));
    assert_eq!(west.counts(&a).await, (1, 1, 1, 1));
    assert_eq!(x.apply(t.operator, job, plan).await, Err(Error::Conflict));

    // Each later change or reference blocks everything, not just its own row.
    for (sql, expected) in [
        (
            "UPDATE users SET state='active' WHERE realm_id=$1 AND login='aster'",
            Error::Changed,
        ),
        (
            // The value is identical, but somebody wrote the row.
            "UPDATE users SET login=login WHERE realm_id=$1 AND login='aster'",
            Error::Changed,
        ),
        (
            "UPDATE public_clients SET state='active' WHERE realm_id=$1",
            Error::Changed,
        ),
        (
            "INSERT INTO client_redirects SELECT realm_id,client_id,'https://app.example.test/new'
             FROM public_clients WHERE realm_id=$1",
            Error::Referenced,
        ),
        (
            "INSERT INTO demo_migration_operators
             SELECT realm_id,id,'audit' FROM users WHERE realm_id=$1 AND login='aster'",
            Error::Referenced,
        ),
        (
            "INSERT INTO auth_sessions(realm_id,session_id,user_id,client_id,issued_at,
                last_activity,idle_seconds,expires_at)
             SELECT u.realm_id,gen_random_uuid(),u.id,c.client_id,now(),now(),60,now()+interval '1 hour'
             FROM users u JOIN public_clients c ON c.realm_id=u.realm_id
             WHERE u.realm_id=$1 AND u.login='aster'",
            Error::Referenced,
        ),
    ] {
        let t = team(&a).await;
        let (job, plan) = t.applied(&a, Uuid::new_v4()).await;
        t.execute(&a, sql).await;
        let before = t.counts(&a).await;
        assert_eq!(
            t.on(&a).rollback(t.operator, job, plan).await,
            Err(expected),
            "{sql}"
        );
        assert_eq!(t.counts(&a).await, before);
        assert_eq!(
            t.on(&a).view(t.operator, job).await.unwrap().state,
            JobState::Applied
        );
    }

    // A change that commits while the rollback waits is still noticed.
    let t = team(&a).await;
    let (job, plan) = t.applied(&a, Uuid::new_v4()).await;
    let mut held = b.pool.begin().await.unwrap();
    sqlx::query("UPDATE users SET state='active' WHERE realm_id=$1 AND login='aster'")
        .bind(t.scope.0)
        .execute(&mut *held)
        .await
        .unwrap();
    let jobs = t.on(&a);
    let (result, ()) = tokio::join!(jobs.rollback(t.operator, job, plan), async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        held.commit().await.unwrap();
    });
    assert_eq!(result, Err(Error::Changed));
    assert_eq!(t.counts(&a).await, (1, 1, 1, 1));
}

#[tokio::test]
#[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
async fn audit_trail() {
    let repo = repository().await;
    let t = team(&repo).await;
    let west = team(&repo).await;
    let jobs = t.on(&repo);
    let (job, plan) = t.applied(&repo, Uuid::new_v4()).await;
    assert_eq!(jobs.approve(t.maker, job, plan).await, Err(Error::Denied));
    assert_eq!(
        jobs.apply(west.operator, job, plan).await,
        Err(Error::Denied)
    );
    assert_eq!(
        jobs.propose(
            t.maker,
            Uuid::new_v4(),
            &Draft {
                issuer: "private".into(),
                entries: vec![]
            }
        )
        .await,
        Err(Error::Invalid)
    );
    jobs.rollback(t.operator, job, plan).await.unwrap();
    let words = |rows: &[(&str, &str)]| -> Vec<(String, String)> {
        rows.iter()
            .map(|(a, o)| ((*a).into(), (*o).into()))
            .collect()
    };
    assert_eq!(
        t.events(&repo).await,
        words(&[
            ("propose", "committed"),
            ("approve", "committed"),
            ("apply", "committed"),
            ("approve", "denied"),
            ("apply", "denied"),
            ("propose", "invalid"),
            ("rollback", "committed"),
        ])
    );
    assert!(west.events(&repo).await.is_empty());

    let page = jobs.history(t.auditor, 0, 2).await.unwrap();
    assert_eq!(page.len(), 2);
    assert_eq!((page[0].users, page[0].clients), (1, 1));
    assert_eq!(
        (page[1].actor, page[1].job),
        (Some(t.reviewer.user), Some(job))
    );
    assert!(page[0].unix_seconds > 1_700_000_000);
    let rest = jobs.history(t.auditor, page[1].id, 100).await.unwrap();
    assert_eq!(rest.len(), 5);
    // The foreign operator is not identified in this realm's trail.
    assert_eq!(rest[2].actor, None);
    let printed = format!("{page:?}{rest:?}");
    for private in ["aster", "portal", "u1", "example.test", &plan.hex()] {
        assert!(!printed.contains(private));
    }

    for actor in [t.maker, t.reviewer, t.operator, west.auditor] {
        assert_eq!(jobs.history(actor, 0, 1).await, Err(Error::Denied));
    }
    for (after, limit) in [(-1, 1), (0, 0), (0, 101)] {
        assert_eq!(
            jobs.history(t.auditor, after, limit).await,
            Err(Error::Invalid)
        );
    }
    for sql in [
        "UPDATE demo_migration_events SET outcome='denied'",
        "DELETE FROM demo_migration_events",
        "TRUNCATE demo_migration_events",
    ] {
        assert!(sqlx::query(sql).execute(&repo.pool).await.is_err());
    }
}

/// Runs alone because it hides a shared table for a moment.
#[tokio::test]
#[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
async fn outage_changes_nothing() {
    let repo = repository().await;
    let t = team(&repo).await;
    let jobs = t.on(&repo);
    let job = Uuid::new_v4();
    let plan = jobs
        .propose(t.maker, job, &draft(Uuid::new_v4()))
        .await
        .unwrap();
    jobs.approve(t.reviewer, job, plan).await.unwrap();
    sqlx::query("ALTER TABLE demo_migration_events RENAME TO hidden_events")
        .execute(&repo.pool)
        .await
        .unwrap();
    // Without an audit record neither a success nor a refusal is reported.
    let applied = jobs.apply(t.operator, job, plan).await;
    let denied = jobs.apply(t.maker, job, plan).await;
    sqlx::query("ALTER TABLE hidden_events RENAME TO demo_migration_events")
        .execute(&repo.pool)
        .await
        .unwrap();
    assert_eq!(applied, Err(Error::Unavailable));
    assert_eq!(denied, Err(Error::Unavailable));
    assert_eq!(t.counts(&repo).await, (0, 0, 0, 0));
    assert_eq!(jobs.apply(t.operator, job, plan).await, Ok(Done::Committed));
    repo.pool.close().await;
    assert_eq!(
        jobs.rollback(t.operator, job, plan).await,
        Err(Error::Unavailable)
    );
    let recovered = repository().await;
    assert_eq!(t.counts(&recovered).await, (1, 1, 1, 1));
    assert_eq!(
        t.on(&recovered).rollback(t.operator, job, plan).await,
        Ok(Done::Committed)
    );
}

#[tokio::test]
#[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
async fn first_login_races() {
    let (a, b) = (repository().await, repository().await);
    let t = team(&a).await;
    let west = team(&a).await;
    let (x, y) = (t.on(&a), t.on(&b));
    let endpoint =
        |scope: RealmScope, id| Endpoint::pinned(scope.0, id, ISSUER, "/v1/check").unwrap();
    let verifier = Uuid::new_v4();
    let here = endpoint(t.scope, verifier);
    let proof =
        |subject: &str, login: &str| Evidence::fixture(&here, subject, login, Duration::ZERO);

    // Off until a reviewer approves this verifier.
    assert_eq!(
        x.first_login(proof("s1", "aster")).await,
        Err(Error::Denied)
    );
    for actor in [t.maker, t.operator, west.reviewer] {
        assert_eq!(
            x.configure_first_login(actor, verifier, ISSUER, true).await,
            Err(Error::Denied)
        );
    }
    x.configure_first_login(t.reviewer, verifier, ISSUER, true)
        .await
        .unwrap();
    let other = endpoint(t.scope, Uuid::new_v4());
    assert_eq!(
        x.first_login(Evidence::fixture(&other, "s1", "aster", Duration::ZERO))
            .await,
        Err(Error::Denied)
    );
    assert_eq!(
        west.on(&a).first_login(proof("s1", "aster")).await,
        Err(Error::Denied)
    );
    assert_eq!(
        x.first_login(Evidence::fixture(&here, "s1", "aster", FRESHNESS))
            .await,
        Err(Error::Denied)
    );
    assert_eq!(t.counts(&a).await, (0, 0, 0, 0));

    // Hold the unique login while the evidence expires. Once the conflicting
    // insert rolls back, first_login must roll back its own account and link.
    let mut blocker = b.pool.begin().await.unwrap();
    sqlx::query("INSERT INTO users(realm_id,id,login) VALUES ($1,$2,'aster')")
        .bind(t.scope.0)
        .bind(Uuid::new_v4())
        .execute(&mut *blocker)
        .await
        .unwrap();
    let expiring = Evidence::fixture(&here, "s1", "aster", FRESHNESS - Duration::from_secs(1));
    let (result, ()) = tokio::join!(x.first_login(expiring), async {
        tokio::time::sleep(Duration::from_millis(1100)).await;
        blocker.rollback().await.unwrap();
    });
    assert_eq!(result, Err(Error::Denied));
    assert_eq!(t.counts(&a).await, (0, 0, 0, 0));

    // One subject arriving twice gets one account.
    let results = tokio::join!(
        x.first_login(proof("s1", "aster")),
        y.first_login(proof("s1", "aster"))
    );
    let account = match results {
        (Ok(Login::Created(one)), Ok(Login::Existing(two)))
        | (Ok(Login::Existing(one)), Ok(Login::Created(two))) => {
            assert_eq!(one, two);
            one
        }
        other => panic!("unexpected results: {other:?}"),
    };
    // A renamed source account keeps its subject and so its local account.
    assert_eq!(
        x.first_login(proof("s1", "renamed")).await,
        Ok(Login::Existing(account))
    );
    // Two subjects racing for one login. Neither may take over the other.
    let results = tokio::join!(
        x.first_login(proof("s2", "birch")),
        y.first_login(proof("s3", "birch"))
    );
    assert!(matches!(
        results,
        (Ok(Login::Created(_)), Err(Error::Conflict))
            | (Err(Error::Conflict), Ok(Login::Created(_)))
    ));
    assert_eq!(
        x.first_login(proof("s4", "maker")).await,
        Err(Error::Conflict)
    );
    assert_eq!(t.counts(&a).await, (2, 0, 0, 2));

    // Local disablement wins over a valid source password.
    a.disable_user(t.scope, account).await.unwrap();
    assert_eq!(
        x.first_login(proof("s1", "aster")).await,
        Err(Error::Denied)
    );
    // Bulk imports are inert until someone activates them.
    let target = Uuid::new_v4();
    let job = Uuid::new_v4();
    let input = Draft {
        issuer: ISSUER.into(),
        entries: vec![user("s5", target, "cedar")],
    };
    let plan = x.propose(t.maker, job, &input).await.unwrap();
    x.approve(t.reviewer, job, plan).await.unwrap();
    x.apply(t.operator, job, plan).await.unwrap();
    assert_eq!(
        x.first_login(proof("s5", "cedar")).await,
        Err(Error::Denied)
    );

    x.configure_first_login(t.reviewer, verifier, ISSUER, false)
        .await
        .unwrap();
    assert_eq!(
        x.first_login(proof("s6", "dahlia")).await,
        Err(Error::Denied)
    );
    x.configure_first_login(t.reviewer, verifier, ISSUER, true)
        .await
        .unwrap();
    a.disable(t.scope, t.scope.0, 0).await.unwrap().unwrap();
    assert_eq!(
        x.first_login(proof("s6", "dahlia")).await,
        Err(Error::Denied)
    );
    a.pool.close().await;
    assert_eq!(
        x.first_login(proof("s6", "dahlia")).await,
        Err(Error::Unavailable)
    );
    assert_eq!(t.counts(&b).await, (3, 0, 0, 3));
}
