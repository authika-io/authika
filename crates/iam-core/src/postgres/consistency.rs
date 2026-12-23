//! Two independent repository instances against one disposable primary.
use super::{tests::local_repo, *};

async fn active(repo: &RealmRepository, realm: Uuid, session: Uuid) -> bool {
    sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM active_sessions WHERE realm_id=$1 AND session_id=$2)",
    )
    .bind(realm)
    .bind(session)
    .fetch_one(&repo.pool)
    .await
    .unwrap()
}

async fn change(
    repo: &RealmRepository,
    realm: Uuid,
    session: Uuid,
    subject: Uuid,
    revoke: bool,
) -> bool {
    sqlx::query_scalar("SELECT change_session($1,$2,$3,'web',0::bigint,$4)")
        .bind(realm)
        .bind(session)
        .bind(subject)
        .bind(revoke)
        .fetch_one(&repo.pool)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
async fn committed_state_across_nodes() {
    let options: PgConnectOptions = std::env::var("AUTHIKA_TEST_DATABASE_URL")
        .unwrap()
        .parse()
        .unwrap();
    let a = local_repo(options.clone()).await;
    let b = local_repo(options.clone()).await;
    let east = Uuid::new_v4();
    let west = Uuid::new_v4();
    let user = Uuid::new_v4();
    let session = Uuid::new_v4();
    let scope = RealmScope::from_verified_realm(east).unwrap();
    for realm in [east, west] {
        let slug = RealmSlug::parse(&realm.to_string()).unwrap();
        let tenant = RealmScope::from_verified_realm(realm).unwrap();
        a.create(realm, &slug).await.unwrap();
        a.create_user(tenant, user, "synthetic").await.unwrap();
        a.register_public_client(tenant, "web", "https://web.example.test/cb")
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO auth_sessions
            (realm_id,session_id,user_id,client_id,issued_at,last_activity,idle_seconds,expires_at)
            VALUES ($1,$2,$3,'web',now(),now(),300,now()+interval '1 hour')",
        )
        .bind(realm)
        .bind(session)
        .bind(user)
        .execute(&a.pool)
        .await
        .unwrap();
        assert!(active(&b, realm, session).await);
    }
    assert!(a.disable(scope, west, 0).await.unwrap().is_none());
    let (left, right) = tokio::join!(a.disable(scope, east, 0), b.disable(scope, east, 0));
    assert_ne!(left.unwrap().is_some(), right.unwrap().is_some());
    for repo in [&a, &b] {
        let state = repo.read(scope, east).await.unwrap().unwrap();
        assert_eq!((state.state, state.version), (RealmState::Disabled, 1));
        assert!(!active(repo, east, session).await);
        assert!(active(repo, west, session).await);
    }
    assert!(!change(&b, east, session, user, false).await);
    assert!(a.reactivate(scope, east, 1).await.unwrap().is_some());
    assert_eq!(b.read(scope, east).await.unwrap().unwrap().version, 2);
    assert!(b.disable(scope, east, 0).await.unwrap().is_none());
    assert!(!change(&a, east, session, Uuid::new_v4(), true).await);
    assert!(active(&b, east, session).await);

    let (_, revoked) = tokio::join!(
        change(&a, east, session, user, false),
        change(&b, east, session, user, true)
    );
    assert!(revoked);
    a.pool.close().await;
    assert_eq!(
        a.read(scope, east).await.err(),
        Some(RepositoryError::Internal)
    );
    let recovered = local_repo(options).await;
    for repo in [&b, &recovered] {
        assert!(!active(repo, east, session).await);
        assert!(!change(repo, east, session, user, false).await);
        assert!(active(repo, west, session).await);
        assert_eq!(repo.read(scope, east).await.unwrap().unwrap().version, 2);
    }
}
