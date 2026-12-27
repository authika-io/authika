use super::*;
use crate::postgres::tests::local_repo;
use sqlx::postgres::PgConnectOptions;

const DAY: Duration = Duration::from_secs(86_400);

struct Fixture {
    a: RealmRepository,
    b: RealmRepository,
    east: RealmScope,
    west: RealmScope,
    admin: Uuid,
    user: Uuid,
    peer: Uuid,
}

fn slug(value: &str) -> RealmSlug {
    RealmSlug::parse(value).unwrap()
}

impl Fixture {
    /// Both realms reuse every user identifier on purpose.
    async fn new() -> Self {
        let options: PgConnectOptions = std::env::var("AUTHIKA_TEST_DATABASE_URL")
            .expect("disposable PostgreSQL URL required")
            .parse()
            .unwrap();
        let a = local_repo(options.clone()).await;
        let b = local_repo(options).await;
        let mut tx = a.pool.begin().await.unwrap();
        sqlx::query("SELECT pg_advisory_xact_lock(1743241884, 206)")
            .execute(&mut *tx)
            .await
            .unwrap();
        let ready: bool =
            sqlx::query_scalar("SELECT to_regclass('demo_organizations') IS NOT NULL")
                .fetch_one(&mut *tx)
                .await
                .unwrap();
        if !ready {
            let sql = include_str!("../../../../../examples/organizations/organizations.sql");
            let body = sql.replace("\nBEGIN;\n", "\n").replace("\nCOMMIT;\n", "\n");
            sqlx::raw_sql(sqlx::AssertSqlSafe(body))
                .execute(&mut *tx)
                .await
                .unwrap();
        }
        tx.commit().await.unwrap();
        let (admin, user, peer) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let mut scopes = Vec::new();
        for _ in 0..2 {
            let id = Uuid::new_v4();
            a.create(id, &slug(&id.to_string())).await.unwrap();
            let scope = RealmScope::fixture(id).unwrap();
            for (user, login) in [(admin, "admin"), (user, "user"), (peer, "peer")] {
                a.create_user(scope, scope.subject(user), login)
                    .await
                    .unwrap();
            }
            scopes.push(scope);
        }
        Self {
            a,
            b,
            east: scopes[0],
            west: scopes[1],
            admin,
            user,
            peer,
        }
    }

    async fn organization(&self, scope: RealmScope, name: &str) -> OrganizationKey {
        let key = key(scope, Uuid::new_v4());
        self.a
            .create_organization(scope, key, scope.subject(self.admin), &slug(name))
            .await
            .unwrap();
        key
    }

    async fn join(&self, scope: RealmScope, key: OrganizationKey, user: Uuid) {
        let proof = self
            .a
            .invite_member(
                scope,
                key,
                scope.subject(self.admin),
                scope.subject(user),
                DAY,
            )
            .await
            .unwrap()
            .into_bytes();
        self.a
            .accept_invitation(scope, key, scope.subject(user), &proof)
            .await
            .unwrap();
    }
}

fn key(scope: RealmScope, organization: Uuid) -> OrganizationKey {
    OrganizationKey {
        realm: scope.0,
        organization,
    }
}

fn denied<T>(result: Result<T, RepositoryError>) {
    assert_eq!(result.err(), Some(RepositoryError::Unavailable));
}

#[tokio::test]
#[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
async fn realm_owned_organizations() {
    let f = Fixture::new().await;
    let (east, west) = (f.east, f.west);
    let id = Uuid::new_v4();
    let blue = slug("blue");
    let admin = east.subject(f.admin);
    denied(
        f.a.create_organization(east, key(west, id), admin, &blue)
            .await,
    );
    denied(
        f.a.create_organization(east, key(east, id), west.subject(f.admin), &blue)
            .await,
    );
    assert_eq!(
        f.a.create_organization(east, key(east, Uuid::nil()), admin, &blue)
            .await,
        Err(RepositoryError::InvalidId)
    );
    denied(
        f.a.create_organization(east, key(east, id), east.subject(Uuid::new_v4()), &blue)
            .await,
    );
    // Concurrent provisioning with one name has one winner.
    let other = key(east, Uuid::new_v4());
    let pair = tokio::join!(
        f.a.create_organization(east, key(east, id), admin, &blue),
        f.b.create_organization(east, other, admin, &blue)
    );
    let owner = match pair {
        (Ok(()), Err(RepositoryError::Conflict)) => key(east, id),
        (Err(RepositoryError::Conflict), Ok(())) => other,
        other => panic!("unexpected provisioning results: {other:?}"),
    };
    // Neither the identifier nor the name collides with another realm.
    let twin = key(west, owner.organization);
    f.b.create_organization(west, twin, west.subject(f.admin), &blue)
        .await
        .unwrap();
    assert_eq!(
        f.a.create_organization(east, owner, admin, &slug("red"))
            .await,
        Err(RepositoryError::Conflict)
    );
    f.join(east, owner, f.user).await;
    assert_eq!(
        f.b.is_organization_member(west, twin, west.subject(f.user))
            .await,
        Ok(false)
    );
    denied(
        f.b.is_organization_member(west, owner, west.subject(f.user))
            .await,
    );
    // Disabling hides existing authority and requires the current version.
    let version = 2;
    assert_eq!(
        f.a.set_organization_state(east, owner, version - 1, RealmState::Disabled)
            .await,
        Ok(false)
    );
    denied(
        f.a.set_organization_state(west, owner, version, RealmState::Disabled)
            .await,
    );
    assert_eq!(
        f.a.set_organization_state(east, owner, version, RealmState::Disabled)
            .await,
        Ok(true)
    );
    let member = east.subject(f.user);
    assert_eq!(
        f.b.is_organization_member(east, owner, member).await,
        Ok(false)
    );
    denied(
        f.b.invite_member(east, owner, admin, east.subject(f.peer), DAY)
            .await,
    );
    assert_eq!(
        f.a.set_organization_state(east, owner, version + 1, RealmState::Active)
            .await,
        Ok(true)
    );
    assert_eq!(
        f.b.is_organization_member(east, owner, member).await,
        Ok(true)
    );
    f.a.disable(east, east.0, 0).await.unwrap().unwrap();
    assert_eq!(
        f.b.is_organization_member(east, owner, member).await,
        Ok(false)
    );
    denied(
        f.b.create_organization(east, key(east, Uuid::new_v4()), admin, &slug("late"))
            .await,
    );
    f.a.pool.close().await;
    assert_eq!(
        f.a.is_organization_member(east, owner, member).await,
        Err(RepositoryError::Internal)
    );
}

#[tokio::test]
#[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
async fn single_use_invitations() {
    let f = Fixture::new().await;
    let east = f.east;
    let blue = f.organization(east, "blue").await;
    let red = f.organization(east, "red").await;
    let (admin, user, peer) = (
        east.subject(f.admin),
        east.subject(f.user),
        east.subject(f.peer),
    );
    for lifetime in [
        Duration::ZERO,
        Duration::from_millis(1500),
        DAY * 7 + Duration::from_secs(1),
    ] {
        assert_eq!(
            f.a.invite_member(east, blue, admin, user, lifetime)
                .await
                .err(),
            Some(RepositoryError::InvalidRegistration)
        );
    }
    for (actor, target) in [
        (user, peer),
        (admin, admin),
        (f.west.subject(f.admin), user),
        (admin, f.west.subject(f.user)),
        (admin, east.subject(Uuid::new_v4())),
    ] {
        denied(f.a.invite_member(east, blue, actor, target, DAY).await);
    }
    // One of two competing invitations is issued.
    let pair = tokio::join!(
        f.a.invite_member(east, blue, admin, user, DAY),
        f.b.invite_member(east, blue, admin, user, DAY)
    );
    let proof = match pair {
        (Ok(d), Err(RepositoryError::Conflict)) | (Err(RepositoryError::Conflict), Ok(d)) => {
            d.into_bytes()
        }
        _ => panic!("expected one invitation"),
    };
    assert_eq!(
        f.a.is_organization_member(east, blue, user).await,
        Ok(false)
    );
    // Wrong recipient, organization, realm and material.
    denied(f.a.accept_invitation(east, blue, peer, &proof).await);
    denied(f.a.accept_invitation(east, red, user, &proof).await);
    denied(
        f.a.accept_invitation(f.west, blue, f.west.subject(f.user), &proof)
            .await,
    );
    denied(f.a.accept_invitation(east, blue, user, &[0; 32]).await);
    denied(f.a.accept_invitation(east, blue, user, &proof[..31]).await);
    // Concurrent redemption admits the recipient once.
    let pair = tokio::join!(
        f.a.accept_invitation(east, blue, user, &proof),
        f.b.accept_invitation(east, blue, user, &proof)
    );
    assert_ne!(pair.0.is_ok(), pair.1.is_ok());
    assert_eq!(f.b.is_organization_member(east, blue, user).await, Ok(true));
    assert_eq!(
        f.a.invite_member(east, blue, admin, user, DAY).await.err(),
        Some(RepositoryError::Conflict)
    );
    // Removal is final for the old proof, and cancellation for a pending one.
    assert_eq!(f.a.remove_member(east, blue, admin, user).await, Ok(true));
    denied(f.a.accept_invitation(east, blue, user, &proof).await);
    let second =
        f.a.invite_member(east, blue, admin, user, DAY)
            .await
            .unwrap()
            .into_bytes();
    denied(f.a.cancel_invitation(east, blue, user, user).await);
    assert_eq!(
        f.a.cancel_invitation(east, blue, admin, user).await,
        Ok(true)
    );
    assert_eq!(
        f.a.cancel_invitation(east, blue, admin, user).await,
        Ok(false)
    );
    denied(f.a.accept_invitation(east, blue, user, &second).await);
    // An expired invitation is unusable and can be replaced.
    let expired =
        f.a.invite_member(east, blue, admin, user, DAY)
            .await
            .unwrap()
            .into_bytes();
    sqlx::query(
        "UPDATE demo_organization_invitations SET issued_at=issued_at-interval '1 day',
         expires_at=expires_at-interval '1 day' WHERE realm_id=$1",
    )
    .bind(east.0)
    .execute(&f.a.pool)
    .await
    .unwrap();
    denied(f.a.accept_invitation(east, blue, user, &expired).await);
    let fresh =
        f.a.invite_member(east, blue, admin, user, DAY)
            .await
            .unwrap()
            .into_bytes();
    denied(f.a.accept_invitation(east, blue, user, &expired).await);
    // An account disabled after issuance cannot join.
    set_user_state(&f, f.user, "disabled").await;
    denied(f.a.accept_invitation(east, blue, user, &fresh).await);
    set_user_state(&f, f.user, "active").await;
    f.a.accept_invitation(east, blue, user, &fresh)
        .await
        .unwrap();
    let stored: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM demo_organization_events e WHERE realm_id=$1
         AND (e::text LIKE '%'||$2||'%')",
    )
    .bind(east.0)
    .bind(fresh.iter().map(|b| format!("{b:02x}")).collect::<String>())
    .fetch_one(&f.a.pool)
    .await
    .unwrap();
    assert_eq!(stored, 0);
}

async fn set_user_state(f: &Fixture, user: Uuid, state: &str) {
    sqlx::query("UPDATE users SET state=$3 WHERE realm_id=$1 AND id=$2")
        .bind(f.east.0)
        .bind(user)
        .bind(state)
        .execute(&f.a.pool)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
async fn concurrent_membership() {
    let f = Fixture::new().await;
    let east = f.east;
    let blue = f.organization(east, "blue").await;
    let (admin, user, peer) = (
        east.subject(f.admin),
        east.subject(f.user),
        east.subject(f.peer),
    );
    f.join(east, blue, f.user).await;
    denied(f.a.remove_member(east, blue, user, user).await);
    denied(f.a.remove_member(east, blue, admin, admin).await);
    // Two workers remove the same member. Only one changes state.
    let pair = tokio::join!(
        f.a.remove_member(east, blue, admin, user),
        f.b.remove_member(east, blue, admin, user)
    );
    assert_ne!(pair.0.unwrap(), pair.1.unwrap());
    // Cancellation races acceptance. The committed order decides, never both.
    let proof =
        f.a.invite_member(east, blue, admin, peer, DAY)
            .await
            .unwrap()
            .into_bytes();
    let (cancelled, accepted) = tokio::join!(
        f.a.cancel_invitation(east, blue, admin, peer),
        f.b.accept_invitation(east, blue, peer, &proof)
    );
    assert_ne!(cancelled.unwrap(), accepted.is_ok());
    assert_eq!(
        f.a.is_organization_member(east, blue, peer).await,
        Ok(accepted.is_ok())
    );
    // A rejected event write rolls back the membership change.
    f.join(east, blue, f.user).await;
    let version: i64 =
        sqlx::query_scalar("SELECT version FROM demo_organizations WHERE realm_id=$1 AND id=$2")
            .bind(east.0)
            .bind(blue.organization)
            .fetch_one(&f.a.pool)
            .await
            .unwrap();
    sqlx::query(
        "INSERT INTO demo_organization_events(realm_id,organization_id,version,operation,actor_id)
         VALUES ($1,$2,$3,'cancel',$4)",
    )
    .bind(east.0)
    .bind(blue.organization)
    .bind(version + 1)
    .bind(f.admin)
    .execute(&f.a.pool)
    .await
    .unwrap();
    assert_eq!(
        f.a.remove_member(east, blue, admin, user).await,
        Err(RepositoryError::Conflict)
    );
    assert_eq!(f.b.is_organization_member(east, blue, user).await, Ok(true));
    assert!(
        sqlx::query("DELETE FROM demo_organization_events WHERE realm_id=$1")
            .bind(east.0)
            .execute(&f.a.pool)
            .await
            .is_err()
    );
}

#[tokio::test]
#[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
async fn organization_roles() {
    let f = Fixture::new().await;
    let east = f.east;
    let blue = f.organization(east, "blue").await;
    let red = f.organization(east, "red").await;
    let twin = key(f.west, blue.organization);
    f.b.create_organization(f.west, twin, f.west.subject(f.admin), &slug("blue"))
        .await
        .unwrap();
    let (admin, user, peer) = (
        east.subject(f.admin),
        east.subject(f.user),
        east.subject(f.peer),
    );
    let role = Uuid::new_v4();
    // The same role identifier is independent in each organization.
    f.a.define_organization_role(east, blue, admin, role)
        .await
        .unwrap();
    f.a.define_organization_role(f.west, twin, f.west.subject(f.admin), role)
        .await
        .unwrap();
    assert_eq!(
        f.a.define_organization_role(east, blue, admin, role).await,
        Err(RepositoryError::Conflict)
    );
    denied(f.a.define_organization_role(east, red, user, role).await);
    // Membership comes first.
    denied(
        f.a.set_organization_role(east, blue, admin, role, user, true)
            .await,
    );
    f.join(east, blue, f.user).await;
    f.join(east, red, f.user).await;
    f.join(f.west, twin, f.user).await;
    // The role is not defined in red.
    denied(
        f.a.set_organization_role(east, red, admin, role, user, true)
            .await,
    );
    let pair = tokio::join!(
        f.a.set_organization_role(east, blue, admin, role, user, true),
        f.b.set_organization_role(east, blue, admin, role, user, true)
    );
    assert_ne!(pair.0.unwrap(), pair.1.unwrap());
    assert_eq!(
        f.b.holds_organization_role(east, blue, role, user).await,
        Ok(true)
    );
    f.a.define_organization_role(east, red, admin, role)
        .await
        .unwrap();
    assert_eq!(
        f.b.holds_organization_role(east, red, role, user).await,
        Ok(false)
    );
    assert_eq!(
        f.b.holds_organization_role(f.west, twin, role, f.west.subject(f.user))
            .await,
        Ok(false)
    );
    denied(
        f.b.holds_organization_role(f.west, blue, role, f.west.subject(f.user))
            .await,
    );
    // Holding a role grants no management authority.
    denied(
        f.a.set_organization_role(east, blue, user, role, peer, true)
            .await,
    );
    denied(
        f.a.set_organization_role(east, blue, user, role, user, true)
            .await,
    );
    // Rejoining after removal does not restore earlier grants.
    f.a.remove_member(east, blue, admin, user).await.unwrap();
    f.join(east, blue, f.user).await;
    assert_eq!(
        f.b.holds_organization_role(east, blue, role, user).await,
        Ok(false)
    );
    f.a.set_organization_role(east, blue, admin, role, user, true)
        .await
        .unwrap();
    set_user_state(&f, f.user, "disabled").await;
    assert_eq!(
        f.b.holds_organization_role(east, blue, role, user).await,
        Ok(false)
    );
    denied(
        f.a.set_organization_role(east, blue, admin, role, user, true)
            .await,
    );
    // Revocation still works for a disabled account.
    assert_eq!(
        f.a.set_organization_role(east, blue, admin, role, user, false)
            .await,
        Ok(true)
    );
    assert_eq!(
        f.a.set_organization_role(east, blue, admin, role, user, false)
            .await,
        Ok(false)
    );
}
