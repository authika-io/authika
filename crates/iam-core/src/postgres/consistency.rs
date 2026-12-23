//! Two independent repository instances against one disposable primary.
use super::{tests::local_repo, *};

use super::sessions::{Change, SessionTarget};

fn target(scope: RealmScope, session: Uuid, user: Uuid) -> SessionTarget<'static> {
    SessionTarget {
        realm: scope.0,
        session,
        subject: scope.subject(user),
        client: scope.public("web"),
    }
}

async fn active(repo: &RealmRepository, realm: Uuid, session: Uuid, user: Uuid) -> bool {
    let scope = RealmScope::fixture(realm).unwrap();
    repo.session_version(scope, target(scope, session, user))
        .await
        .unwrap()
        .is_some()
}

async fn change(
    repo: &RealmRepository,
    realm: Uuid,
    session: Uuid,
    subject: Uuid,
    revoke: bool,
) -> bool {
    let scope = RealmScope::fixture(realm).unwrap();
    let action = if revoke {
        Change::Revoke
    } else {
        Change::Refresh { expected: 0 }
    };
    repo.change_session(scope, target(scope, session, subject), action)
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
    let scope = RealmScope::fixture(east).unwrap();
    for realm in [east, west] {
        let slug = RealmSlug::parse(&realm.to_string()).unwrap();
        let tenant = RealmScope::fixture(realm).unwrap();
        a.create(realm, &slug).await.unwrap();
        a.create_user(tenant, tenant.subject(user), "synthetic")
            .await
            .unwrap();
        a.register_client(tenant, tenant.public("web"), "https://web.example.test/cb")
            .await
            .unwrap();
        a.issue_session(tenant, target(tenant, session, user))
            .await
            .unwrap();
        assert!(active(&b, realm, session, user).await);
    }
    assert!(a.disable(scope, west, 0).await.unwrap().is_none());
    let (left, right) = tokio::join!(a.disable(scope, east, 0), b.disable(scope, east, 0));
    assert_ne!(left.unwrap().is_some(), right.unwrap().is_some());
    for repo in [&a, &b] {
        let state = repo.read(scope, east).await.unwrap().unwrap();
        assert_eq!((state.state, state.version), (RealmState::Disabled, 1));
        assert!(!active(repo, east, session, user).await);
        assert!(active(repo, west, session, user).await);
    }
    assert!(!change(&b, east, session, user, false).await);
    assert!(a.reactivate(scope, east, 1).await.unwrap().is_some());
    assert_eq!(b.read(scope, east).await.unwrap().unwrap().version, 2);
    assert!(b.disable(scope, east, 0).await.unwrap().is_none());
    assert!(!change(&a, east, session, Uuid::new_v4(), true).await);
    assert!(active(&b, east, session, user).await);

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
        assert!(!active(repo, east, session, user).await);
        assert!(!change(repo, east, session, user, false).await);
        assert!(active(repo, west, session, user).await);
        assert_eq!(repo.read(scope, east).await.unwrap().unwrap().version, 2);
    }
}

#[test]
fn route_is_not_authority() {
    let a = Uuid::new_v4();
    assert!(matches!(
        RealmScope::for_route(a, Uuid::nil()),
        Err(RepositoryError::InvalidId)
    ));
    assert!(matches!(
        RealmScope::for_route(Uuid::nil(), a),
        Err(RepositoryError::InvalidId)
    ));
    assert!(matches!(
        RealmScope::for_route(a, Uuid::new_v4()),
        Err(RepositoryError::Unavailable)
    ));
}

#[tokio::test]
#[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
async fn mismatched_identity_matrix() {
    use super::users::{SearchError, UserFilter};
    use RepositoryError::{Internal, Unavailable};
    let options: PgConnectOptions = std::env::var("AUTHIKA_TEST_DATABASE_URL")
        .unwrap()
        .parse()
        .unwrap();
    let a = local_repo(options.clone()).await;
    let b = local_repo(options).await;
    let east = RealmScope::fixture(Uuid::new_v4()).unwrap();
    let west = RealmScope::fixture(Uuid::new_v4()).unwrap();
    let user = Uuid::new_v4();
    let session = Uuid::new_v4();
    const CALLBACK: &str = "https://app.example.test/callback";
    for scope in [east, west] {
        let slug = RealmSlug::parse(&scope.0.to_string()).unwrap();
        a.create(scope.0, &slug).await.unwrap();
        a.create_user(scope, scope.subject(user), "same")
            .await
            .unwrap();
        a.create_user(scope, scope.subject(Uuid::new_v4()), "same2")
            .await
            .unwrap();
        a.register_client(scope, scope.public("web"), CALLBACK)
            .await
            .unwrap();
        a.issue_session(scope, target(scope, session, user))
            .await
            .unwrap();
    }
    for (local, foreign) in [(east, west), (west, east)] {
        let subject = foreign.subject(user);
        let remote = target(foreign, session, user);
        let current = target(local, session, user);
        let slug = RealmSlug::parse(&foreign.0.to_string()).unwrap();
        assert_eq!(a.resolve_active(local, &slug).await.unwrap(), None);
        assert!(a.read(local, foreign.0).await.unwrap().is_none());
        assert!(a.disable(local, foreign.0, 0).await.unwrap().is_none());
        assert_eq!(
            a.create_user(local, foreign.subject(Uuid::new_v4()), "other")
                .await,
            Err(Unavailable)
        );
        assert_eq!(a.disable_user(local, subject).await, Err(Unavailable));
        assert_eq!(a.deletion_block(local, subject).await, Err(Unavailable));
        assert!(matches!(
            a.search_users(local, UserFilter::Id(subject), 1, None)
                .await,
            Err(SearchError::InvalidFilter)
        ));
        let filter = UserFilter::LoginPrefix("same");
        let page = a.search_users(foreign, filter, 1, None).await.unwrap();
        let cursor = page.next.unwrap();
        assert!(matches!(
            b.search_users(local, filter, 1, Some(&cursor)).await,
            Err(SearchError::InvalidCursor)
        ));
        assert_eq!(
            a.register_client(local, foreign.public("other"), CALLBACK)
                .await,
            Err(Unavailable)
        );
        assert_eq!(
            a.eligible(local, subject, current.client, CALLBACK).await,
            Err(Unavailable)
        );
        assert_eq!(
            a.eligible(local, current.subject, remote.client, CALLBACK)
                .await,
            Err(Unavailable)
        );
        for mixed in [
            remote,
            SessionTarget {
                realm: foreign.0,
                ..current
            },
            SessionTarget { subject, ..current },
            SessionTarget {
                client: remote.client,
                ..current
            },
        ] {
            assert_eq!(a.issue_session(local, mixed).await, Err(Unavailable));
            assert_eq!(b.session_version(local, mixed).await, Err(Unavailable));
            for action in [Change::Refresh { expected: 0 }, Change::Revoke] {
                assert_eq!(
                    a.change_session(local, mixed, action).await,
                    Err(Unavailable)
                );
            }
        }
        assert_eq!(b.session_version(local, current).await, Ok(Some(0)));
        assert_eq!(b.session_version(foreign, remote).await, Ok(Some(0)));
    }
    let first = target(east, session, user);
    let second = target(west, session, user);
    let (refresh, denied) = tokio::join!(
        a.change_session(east, first, Change::Refresh { expected: 0 }),
        b.change_session(west, first, Change::Revoke)
    );
    assert_eq!(refresh, Ok(true));
    assert_eq!(denied, Err(Unavailable));
    assert_eq!(b.session_version(east, first).await, Ok(Some(1)));
    assert_eq!(a.session_version(west, second).await, Ok(Some(0)));
    assert!(a.disable(east, east.0, 0).await.unwrap().is_some());
    assert!(b.reactivate(west, east.0, 1).await.unwrap().is_none());
    assert_eq!(
        b.issue_session(east, target(east, Uuid::new_v4(), user))
            .await,
        Err(Unavailable)
    );
    assert_eq!(a.session_version(east, first).await, Ok(None));
    a.pool.close().await;
    assert_eq!(a.session_version(west, second).await, Err(Internal));
    assert_eq!(
        a.change_session(west, second, Change::Revoke).await,
        Err(Internal)
    );
    assert_eq!(a.session_version(east, second).await, Err(Unavailable));
    assert_eq!(b.session_version(west, second).await, Ok(Some(0)));
}
