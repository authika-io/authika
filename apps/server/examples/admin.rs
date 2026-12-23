//! Unix-only synthetic management fixture, isolated from the health server and OIDC issuer.
#![forbid(unsafe_code)]
use axum::{
    extract::{rejection::FormRejection, DefaultBodyLimit, Request, State},
    http::{HeaderMap, StatusCode as Status},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Form, Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use iam_core::{
    client_secrets::{Action, Credentials, Management, Scope},
    realm::{RealmSlug, RealmState},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    io::Write,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use uuid::Uuid;

const HOST: &str = "127.0.0.1:8082";
const PAGE: &str = include_str!("admin/index.html");

struct Principal {
    scope: Scope,
    verifier: Credentials,
    realm: Option<&'static str>,
    read_only: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Realm,
    User,
    Client,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Operation {
    Create,
    Read,
    Update,
    Disable,
    Enable,
    Delete,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Command {
    credential: String,
    realm: String,
    kind: Kind,
    id: String,
    operation: Operation,
    #[serde(default)]
    label: String,
    #[serde(default)]
    version: String,
}

#[derive(Clone, Serialize)]
struct Record {
    label: String,
    enabled: bool,
    version: String,
}

impl Record {
    fn new(label: String) -> Self {
        Self {
            label,
            enabled: true,
            version: Uuid::new_v4().to_string(),
        }
    }
}

type Key = (String, Kind, String);
#[derive(Default)]
struct Directory {
    principals: HashMap<&'static str, Principal>,
    // Tombstones prevent reassignment of a deleted realm to its old administrators.
    entries: HashMap<Key, Option<Record>>,
}

fn provision(mut file: impl Write) -> std::io::Result<Directory> {
    let mut directory = Directory::default();
    for realm in ["east", "west"] {
        directory.entries.insert(
            (realm.into(), Kind::Realm, realm.into()),
            Some(Record::new(realm.into())),
        );
    }
    for (name, realm, read_only) in [
        ("platform", None, false),
        ("east-admin", Some("east"), false),
        ("west-admin", Some("west"), false),
        ("east-view", Some("east"), true),
    ] {
        let scope = Scope::confidential(Uuid::new_v4(), Uuid::new_v4(), "confidential").unwrap();
        let now = Instant::now();
        let mut verifier = Credentials::new(scope, now);
        let actor = Management {
            scope,
            actor: Uuid::new_v4(),
            state: RealmState::Active,
            expected_revision: 0,
        };
        let issued = verifier
            .change(
                actor,
                Action::Rotate {
                    overlap: Duration::ZERO,
                },
                now,
                |_| Ok(()),
            )
            .ok()
            .flatten()
            .ok_or_else(|| std::io::Error::other("demo provisioning failed"))?;
        writeln!(file, "{name}:{}", B64.encode(issued.into_bytes()))?;
        directory.principals.insert(
            name,
            Principal {
                scope,
                verifier,
                realm,
                read_only,
            },
        );
    }
    Ok(directory)
}

impl Directory {
    fn execute(&mut self, q: Command) -> Result<Option<Record>, Status> {
        use Operation::*;
        let (name, secret) = q.credential.split_once(':').ok_or(Status::UNAUTHORIZED)?;
        let actor = self.principals.get_mut(name).ok_or(Status::UNAUTHORIZED)?;
        let value = B64.decode(secret).map_err(|_| Status::UNAUTHORIZED)?;
        actor
            .verifier
            .verify(actor.scope, RealmState::Active, Instant::now(), &value)
            .map_err(|_| Status::UNAUTHORIZED)?;
        // Authorization precedes lookup, including for missing and disabled realms.
        if actor.realm.is_some_and(|assigned| {
            assigned != q.realm || (q.kind == Kind::Realm && q.operation != Read)
        }) || (actor.read_only && q.operation != Read)
        {
            return Err(Status::FORBIDDEN);
        }
        if RealmSlug::parse(&q.realm).is_err()
            || RealmSlug::parse(&q.id).is_err()
            || (q.kind == Kind::Realm && q.realm != q.id)
        {
            return Err(Status::BAD_REQUEST);
        }
        if matches!(q.operation, Create | Update) && RealmSlug::parse(&q.label).is_err() {
            return Err(Status::BAD_REQUEST);
        }
        if q.kind != Kind::Realm {
            let parent = (q.realm.clone(), Kind::Realm, q.realm.clone());
            let realm = self
                .entries
                .get(&parent)
                .and_then(Option::as_ref)
                .ok_or(Status::NOT_FOUND)?;
            if !realm.enabled {
                return Err(Status::FORBIDDEN);
            }
        }
        let key = (q.realm, q.kind, q.id);
        if q.operation == Create {
            if !q.version.is_empty() || self.entries.contains_key(&key) {
                return Err(Status::CONFLICT);
            }
            if self.entries.len() >= 1024 {
                return Err(Status::SERVICE_UNAVAILABLE);
            }
            let record = Record::new(q.label);
            self.entries.insert(key, Some(record.clone()));
            return Ok(Some(record));
        }
        let mut record = self
            .entries
            .get(&key)
            .and_then(Option::as_ref)
            .cloned()
            .ok_or(Status::NOT_FOUND)?;
        if q.operation == Read {
            return Ok(Some(record));
        }
        if q.version != record.version {
            return Err(Status::CONFLICT);
        }
        match q.operation {
            Enable => record.enabled = true,
            Disable => record.enabled = false,
            Update => record.label = q.label,
            Delete => {
                if q.kind == Kind::Realm
                    && (record.enabled
                        || self.entries.iter().any(|((realm, kind, _), row)| {
                            realm == &key.0 && *kind != Kind::Realm && row.is_some()
                        }))
                {
                    return Err(Status::CONFLICT);
                }
                self.entries.insert(key, None);
                return Ok(None);
            }
            Read | Create => unreachable!(),
        }
        record.version = Uuid::new_v4().to_string();
        self.entries.insert(key, Some(record.clone()));
        Ok(Some(record))
    }
}

type Shared = Arc<Mutex<Directory>>;
type Input = Result<Form<Command>, FormRejection>;
fn run(directory: Shared, input: Input) -> Result<Option<Record>, Status> {
    let Form(command) = input.map_err(|_| Status::BAD_REQUEST)?;
    directory
        .lock()
        .map_err(|_| Status::SERVICE_UNAVAILABLE)?
        .execute(command)
}
async fn api(
    State(directory): State<Shared>,
    input: Input,
) -> Result<Json<Option<Record>>, Status> {
    run(directory, input).map(Json)
}

async fn manage(State(directory): State<Shared>, input: Input) -> (Status, Html<String>) {
    let (status, result) = match run(directory, input) {
        Ok(Some(row)) => (
            Status::OK,
            format!(
                "Label {}. Enabled {}. Version <code>{}</code>",
                row.label, row.enabled, row.version
            ),
        ),
        Ok(None) => (Status::OK, "Deleted.".into()),
        Err(status) => (
            status,
            match status {
                Status::UNAUTHORIZED => "Invalid demo credential.",
                Status::FORBIDDEN => "Permission denied or realm disabled.",
                Status::CONFLICT => {
                    "Check the version, duplicate ID or realm deletion requirements."
                }
                Status::NOT_FOUND => "Record not found.",
                Status::BAD_REQUEST => "Check all fields and use valid slugs.",
                _ => "Directory unavailable.",
            }
            .into(),
        ),
    };
    // Only canonical slugs, booleans, UUIDs and constant messages reach this template.
    (status, Html(PAGE.replace("<!-- result -->", &result)))
}

fn trusted(headers: &HeaderMap) -> bool {
    headers.get("host").is_some_and(|h| h == HOST)
        && headers
            .get("origin")
            .is_none_or(|o| o == "http://127.0.0.1:8082")
}

async fn protect(request: Request, next: Next) -> Response {
    if !trusted(request.headers()) {
        return Status::FORBIDDEN.into_response();
    }
    let mut response = next.run(request).await;
    for (name, value) in [
        ("cache-control", "no-store"),
        ("referrer-policy", "no-referrer"),
        (
            "content-security-policy",
            "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        ),
    ] {
        response.headers_mut().insert(name, value.parse().unwrap());
    }
    response
}

fn app(directory: Directory) -> Router {
    Router::new()
        .route("/", get(|| async { Html(PAGE) }).post(manage))
        .route("/api", post(api))
        .layer(DefaultBodyLimit::max(2048))
        .layer(middleware::from_fn(protect))
        .with_state(Arc::new(Mutex::new(directory)))
}

#[cfg(unix)]
#[tokio::main]
async fn main() -> std::io::Result<()> {
    use std::{fs::OpenOptions, os::unix::fs::OpenOptionsExt};
    let path = std::env::args_os()
        .nth(1)
        .expect("supply a new private file path");
    let listener = tokio::net::TcpListener::bind(HOST).await?;
    let file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    axum::serve(listener, app(provision(file)?)).await
}

#[cfg(not(unix))]
fn main() {
    panic!("Unix is required for private credential files");
}

#[cfg(test)]
#[path = "admin/tests.rs"]
mod tests;
