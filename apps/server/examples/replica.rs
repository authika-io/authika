//! Synthetic multi-node rehearsal server (#245, #249, #250, #280, #293).
//! Loopback only. It authenticates nobody: possession of the identifiers is
//! enough, so never connect it to real data. It exists to run the shared
//! session, cache and lifecycle code in separate processes.
#![forbid(unsafe_code)]
use axum::{
    extract::{Path, State},
    http::{HeaderValue, StatusCode},
    routing::{delete, get, put},
    Router,
};
use iam_core::{
    cache::{
        shared::{Settings, Shared},
        Cache, Key, Scope,
    },
    organization::RealmUser,
    postgres::{
        clients::PublicClient,
        pool::PoolLimits,
        session_gate::{Refusal, SessionGate},
        sessions::SessionTarget,
        RealmRepository, RealmScope, RepositoryError,
    },
    readiness::Readiness,
};
use std::{env, future::IntoFuture, net::SocketAddr, sync::Arc, time::Duration};
use uuid::Uuid;

#[path = "../src/lifecycle.rs"]
mod lifecycle;

const DEADLINE: Duration = Duration::from_millis(1500);

struct Node {
    name: String,
    repository: RealmRepository,
    cache: Arc<dyn Cache>,
    probe: Readiness,
    state: lifecycle::Lifecycle,
}

type App = State<Arc<Node>>;
type Answer = (StatusCode, String);

fn refused(refusal: Refusal) -> Answer {
    let status = match refusal {
        Refusal::Denied => StatusCode::UNAUTHORIZED,
        Refusal::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
    };
    (status, String::new())
}

fn failed(error: RepositoryError) -> Answer {
    let status = match error {
        RepositoryError::Conflict => StatusCode::CONFLICT,
        RepositoryError::InvalidId | RepositoryError::InvalidRegistration => {
            StatusCode::BAD_REQUEST
        }
        RepositoryError::Unavailable | RepositoryError::Internal => StatusCode::SERVICE_UNAVAILABLE,
    };
    (status, String::new())
}

fn answer<T: ToString>(result: Result<T, Answer>) -> Answer {
    result.map_or_else(|refusal| refusal, |v| (StatusCode::OK, v.to_string()))
}

/// Path segments. The locked uuid build has no serde support.
#[derive(Clone, Copy, serde::Deserialize)]
#[serde(try_from = "String")]
struct Id(Uuid);

impl TryFrom<String> for Id {
    type Error = uuid::Error;
    fn try_from(raw: String) -> Result<Self, Self::Error> {
        raw.parse().map(Self)
    }
}

type Ids = (Id, Id, Id);

fn binding(
    (Id(realm), Id(session), Id(user)): Ids,
) -> Result<(RealmScope, SessionTarget<'static>), Answer> {
    let invalid = |_| (StatusCode::BAD_REQUEST, String::new());
    let target = SessionTarget {
        realm,
        session,
        subject: RealmUser { realm, user },
        client: PublicClient::parse(realm, "public", "web")
            .map_err(|_| (StatusCode::BAD_REQUEST, String::new()))?,
    };
    Ok((
        RealmScope::for_route(realm, realm).map_err(invalid)?,
        target,
    ))
}

impl Node {
    fn gate(&self) -> SessionGate<'_> {
        SessionGate::new(&self.repository, DEADLINE).expect("the rehearsal deadline is valid")
    }
}

async fn ready(State(node): App) -> StatusCode {
    if node.state.accepting() && node.probe.ready().await {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}

async fn issue(State(node): App, Path(ids): Path<Ids>) -> Answer {
    let run = async {
        let (scope, target) = binding(ids)?;
        let issued = node.repository.issue_session(scope, target).await;
        issued.map(|()| 0).map_err(failed)
    };
    answer(run.await)
}

async fn authorize(State(node): App, Path(ids): Path<Ids>) -> Answer {
    let run = async {
        let (scope, target) = binding(ids)?;
        node.gate().authorize(scope, target).await.map_err(refused)
    };
    answer(run.await)
}

async fn refresh(State(node): App, Path((a, b, c, expected)): Path<(Id, Id, Id, i64)>) -> Answer {
    let run = async {
        let (scope, target) = binding((a, b, c))?;
        let done = node.gate().refresh(scope, target, expected).await;
        done.map(|()| expected + 1).map_err(refused)
    };
    answer(run.await)
}

async fn revoke(State(node): App, Path(ids): Path<Ids>) -> Answer {
    let run = async {
        let (scope, target) = binding(ids)?;
        let done = node.gate().revoke(scope, target).await;
        done.map(|()| 0).map_err(refused)
    };
    answer(run.await)
}

async fn revoke_user(State(node): App, Path((Id(realm), Id(user))): Path<(Id, Id)>) -> Answer {
    let run = async {
        let scope = RealmScope::for_route(realm, realm).map_err(failed)?;
        let done = node
            .gate()
            .revoke_user(scope, RealmUser { realm, user })
            .await;
        done.map_err(refused)
    };
    answer(run.await)
}

async fn policy(State(node): App, Path((Id(realm), Id(client))): Path<(Id, Id)>) -> Answer {
    let run = async {
        let scope = RealmScope::for_route(realm, realm).map_err(failed)?;
        let cache = node.cache.clone();
        let read = node
            .repository
            .cached_constraint(cache, scope, client)
            .await;
        let (key, rule) = read.map_err(failed)?;
        Ok(format!("{} {}", key.version, rule.minimum.unwrap_or(0)))
    };
    answer(run.await)
}

async fn publish(
    State(node): App,
    Path((Id(realm), Id(client), expected, minimum)): Path<(Id, Id, i64, u16)>,
) -> Answer {
    let run = async {
        let scope = RealmScope::for_route(realm, realm).map_err(failed)?;
        let expected = u64::try_from(expected).ok();
        let repository = &node.repository;
        let done = repository.publish_constraint(scope, client, expected, Some(minimum));
        let key = done
            .await
            .map_err(failed)?
            .ok_or(failed(RepositoryError::Conflict))?;
        if let (Some(version), Ok(target)) = (expected, Scope::new(realm, client)) {
            let previous = Key {
                scope: target,
                version,
            };
            // Losing this event is harmless, so its outcome is not reported.
            let cache = node.cache.clone();
            let _ = repository
                .announce_constraint(cache, scope, client, previous, key)
                .await;
        }
        Ok(key.version)
    };
    answer(run.await)
}

fn var(name: &str) -> Result<String, String> {
    env::var(name).map_err(|_| format!("{name} is required"))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bind: SocketAddr = var("REPLICA_BIND")?.parse()?;
    if !bind.ip().is_loopback() {
        return Err("REPLICA_BIND must be a loopback address".into());
    }
    let url = var("REPLICA_DATABASE_URL")?;
    let limits = PoolLimits::new(4, Duration::from_secs(2)).map_err(|_| "invalid limits")?;
    let options = url.parse().map_err(|_| "invalid database URL")?;
    let repository = RealmRepository::connect_with_limits(options, limits)
        .await
        .map_err(|_| "database unavailable at startup")?;
    let port = var("REPLICA_CACHE_PORT")?.parse()?;
    let authority = std::fs::read(var("REPLICA_CACHE_CA")?)?;
    let password = var("REPLICA_CACHE_PASSWORD")?;
    let settings = Settings::new(("localhost", port), &authority, ("blue", &password), "blue")
        .map_err(|_| "invalid cache settings")?;
    let state = lifecycle::Lifecycle::new(env::var_os("AUTHIKA_DRAIN_SECONDS"))?;
    let stop = state.listen()?;
    let node = Arc::new(Node {
        name: var("REPLICA_NAME")?,
        repository,
        cache: Arc::new(Shared::new(settings)),
        probe: Readiness::new(Some(&url))?,
        state,
    });
    let name = HeaderValue::from_str(&node.name)?;
    let routes = Router::new()
        .route("/health/live", get(|| async { "ok" }))
        .route("/health/ready", get(ready))
        .route(
            "/sessions/{realm}/{session}/{user}",
            get(authorize).post(issue).delete(revoke),
        )
        .route(
            "/sessions/{realm}/{session}/{user}/{expected}",
            put(refresh),
        )
        .route("/users/{realm}/{user}", delete(revoke_user))
        .route("/policies/{realm}/{client}", get(policy))
        .route(
            "/policies/{realm}/{client}/{expected}/{minimum}",
            put(publish),
        )
        .with_state(node)
        .layer(axum::middleware::map_response(
            move |mut response: axum::response::Response| {
                response.headers_mut().insert("x-replica", name.clone());
                std::future::ready(response)
            },
        ));
    let listener = tokio::net::TcpListener::bind(bind).await?;
    let server = axum::serve(listener, routes).with_graceful_shutdown(stop);
    server.into_future().await?;
    Ok(())
}
