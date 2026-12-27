//! Unix-only loopback review page for synthetic imports into disposable PostgreSQL.
//! Isolated from the health server, the OIDC issuer and the in-memory admin example.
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
    organization::RealmUser,
    postgres::{
        migration::{Done, Draft, Duty, Entry, Error, JobState, Migrations, PlanId},
        RealmRepository, RealmScope,
    },
    realm::{RealmSlug, RealmState},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fmt::Write as _,
    io::Write,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use uuid::Uuid;

const HOST: &str = "127.0.0.1:8083";
const PAGE: &str = include_str!("migration/index.html");

struct Principal {
    scope: Scope,
    verifier: Credentials,
    user: RealmUser,
}

struct Service {
    repository: RealmRepository,
    realms: HashMap<&'static str, Uuid>,
    principals: Mutex<HashMap<String, Principal>>,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Operation {
    Propose,
    View,
    Approve,
    Apply,
    Rollback,
    History,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Command {
    credential: String,
    realm: String,
    operation: Operation,
    #[serde(default)]
    job: String,
    #[serde(default)]
    plan: String,
    #[serde(default)]
    document: String,
    #[serde(default)]
    after: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: u8,
    issuer: String,
    entries: Vec<Record>,
}

/// For users, target is the new account UUID and value the login. For clients,
/// target is the client ID and value the exact callback.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    kind: Kind,
    source: String,
    target: String,
    value: String,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Kind {
    User,
    Client,
}

#[derive(Serialize)]
struct PlanRow {
    #[serde(flatten)]
    record: Record,
    conflict: bool,
}

#[derive(Serialize)]
struct AuditRow {
    id: i64,
    time: i64,
    job: Option<String>,
    actor: Option<String>,
    action: String,
    outcome: String,
    users: i32,
    clients: i32,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Reply {
    Proposed {
        job: String,
        plan: String,
    },
    Plan {
        job: String,
        plan: String,
        issuer: String,
        state: &'static str,
        stale: bool,
        conflicts: usize,
        entries: Vec<PlanRow>,
    },
    Done {
        replayed: bool,
    },
    History {
        events: Vec<AuditRow>,
    },
}

/// Fixed codes only. The reason a credential failed is never distinguished.
#[derive(Debug, PartialEq, Eq)]
struct Failure(Status, &'static str);

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        match error {
            Error::Invalid => Self(Status::BAD_REQUEST, "invalid"),
            Error::Denied => Self(Status::FORBIDDEN, "denied"),
            Error::Stale => Self(Status::CONFLICT, "stale"),
            Error::Conflict => Self(Status::CONFLICT, "conflict"),
            Error::Changed => Self(Status::CONFLICT, "changed"),
            Error::Referenced => Self(Status::CONFLICT, "referenced"),
            Error::Unavailable => Self(Status::SERVICE_UNAVAILABLE, "unavailable"),
        }
    }
}

const INVALID: Failure = Failure(Status::BAD_REQUEST, "invalid");
const UNAUTHORIZED: Failure = Failure(Status::UNAUTHORIZED, "unauthorized");

fn draft(document: &str) -> Result<Draft, Failure> {
    let Json(document) = Json::<Document>::from_bytes(document.as_bytes()).map_err(|_| INVALID)?;
    if document.version != 1 {
        return Err(INVALID);
    }
    let entries = document
        .entries
        .into_iter()
        .map(|row| {
            Ok(match row.kind {
                Kind::User => Entry::User {
                    source: row.source,
                    target: identifier(&row.target)?,
                    login: row.value,
                },
                Kind::Client => Entry::Client {
                    source: row.source,
                    client_id: row.target,
                    redirect: row.value,
                },
            })
        })
        .collect::<Result<_, Failure>>()?;
    Ok(Draft {
        issuer: document.issuer,
        entries,
    })
}

/// Canonical spelling only, so one ID has one representation in every plan.
fn identifier(value: &str) -> Result<Uuid, Failure> {
    let id: Uuid = value.parse().map_err(|_| INVALID)?;
    (id.to_string() == value).then_some(id).ok_or(INVALID)
}

fn record(entry: Entry) -> Record {
    match entry {
        Entry::User {
            source,
            target,
            login,
        } => Record {
            kind: Kind::User,
            source,
            target: target.to_string(),
            value: login,
        },
        Entry::Client {
            source,
            client_id,
            redirect,
        } => Record {
            kind: Kind::Client,
            source,
            target: client_id,
            value: redirect,
        },
    }
}

impl Service {
    fn authenticate(&self, credential: &str) -> Result<RealmUser, Failure> {
        let (name, secret) = credential.split_once(':').ok_or(UNAUTHORIZED)?;
        let value = B64.decode(secret).map_err(|_| UNAUTHORIZED)?;
        let mut principals = self
            .principals
            .lock()
            .map_err(|_| Failure::from(Error::Unavailable))?;
        let principal = principals.get_mut(name).ok_or(UNAUTHORIZED)?;
        principal
            .verifier
            .verify(principal.scope, RealmState::Active, Instant::now(), &value)
            .map_err(|_| UNAUTHORIZED)?;
        Ok(principal.user)
    }

    async fn execute(&self, q: Command) -> Result<Reply, Failure> {
        let actor = self.authenticate(&q.credential)?;
        // The credential fixes the realm. The submitted name can only disagree.
        let routed = *self
            .realms
            .get(q.realm.as_str())
            .ok_or(Failure::from(Error::Denied))?;
        let scope = RealmScope::for_route(actor.realm, routed).map_err(|_| Error::Denied)?;
        let jobs = Migrations {
            repository: &self.repository,
            scope,
        };
        let job = || identifier(&q.job);
        let plan = || PlanId::parse(&q.plan).map_err(Failure::from);
        let done = |done| Reply::Done {
            replayed: done == Done::Replayed,
        };
        Ok(match q.operation {
            Operation::Propose => {
                let job = if q.job.is_empty() {
                    Uuid::new_v4()
                } else {
                    job()?
                };
                let plan = jobs.propose(actor, job, &draft(&q.document)?).await?.hex();
                Reply::Proposed {
                    job: job.to_string(),
                    plan,
                }
            }
            Operation::View => {
                let job = job()?;
                let view = jobs.view(actor, job).await?;
                Reply::Plan {
                    job: job.to_string(),
                    plan: view.plan.hex(),
                    issuer: view.issuer,
                    state: match view.state {
                        JobState::Proposed => "proposed",
                        JobState::Approved => "approved",
                        JobState::Applied => "applied",
                        JobState::RolledBack => "rolled back",
                    },
                    stale: view.stale,
                    conflicts: view.items.iter().filter(|item| item.conflict).count(),
                    entries: view
                        .items
                        .into_iter()
                        .map(|item| PlanRow {
                            record: record(item.entry),
                            conflict: item.conflict,
                        })
                        .collect(),
                }
            }
            Operation::Approve => done(jobs.approve(actor, job()?, plan()?).await?),
            Operation::Apply => done(jobs.apply(actor, job()?, plan()?).await?),
            Operation::Rollback => done(jobs.rollback(actor, job()?, plan()?).await?),
            Operation::History => {
                let after = if q.after.is_empty() {
                    0
                } else {
                    q.after.parse().map_err(|_| INVALID)?
                };
                let events = jobs.history(actor, after, 100).await?;
                Reply::History {
                    events: events
                        .into_iter()
                        .map(|e| AuditRow {
                            id: e.id,
                            time: e.unix_seconds,
                            job: e.job.map(|id| id.to_string()),
                            actor: e.actor.map(|id| id.to_string()),
                            action: e.action,
                            outcome: e.outcome,
                            users: e.users,
                            clients: e.clients,
                        })
                        .collect(),
                }
            }
        })
    }
}

type Input = Result<Form<Command>, FormRejection>;

async fn run(service: &Service, input: Input) -> Result<Reply, Failure> {
    let Form(command) = input.map_err(|_| INVALID)?;
    service.execute(command).await
}

#[derive(Serialize)]
struct Problem {
    error: &'static str,
}

async fn api(State(service): State<Arc<Service>>, input: Input) -> Response {
    match run(&service, input).await {
        Ok(reply) => Json(reply).into_response(),
        Err(Failure(status, error)) => (status, Json(Problem { error })).into_response(),
    }
}

fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn table(caption: &str, header: &[&str], rows: Vec<Vec<String>>) -> String {
    let mut html = format!("<table><caption>{}</caption><thead><tr>", escape(caption));
    for name in header {
        let _ = write!(html, "<th scope=\"col\">{}</th>", escape(name));
    }
    html.push_str("</tr></thead><tbody>");
    for row in rows {
        html.push_str("<tr>");
        for cell in row {
            let _ = write!(html, "<td>{}</td>", escape(&cell));
        }
        html.push_str("</tr>");
    }
    html.push_str("</tbody></table>");
    html
}

fn render(reply: Reply) -> (String, String) {
    match reply {
        Reply::Proposed { job, plan } => (
            "Plan stored for review.".into(),
            format!("<p>Job <code>{job}</code></p><p>Plan ID <code>{plan}</code></p>"),
        ),
        Reply::Plan {
            job,
            plan,
            issuer,
            state,
            stale,
            conflicts,
            entries,
        } => {
            let advice = if stale {
                " The realm changed since this proposal. Propose it again."
            } else if conflicts > 0 {
                " Remove the conflicting rows and propose again."
            } else {
                ""
            };
            let rows = entries
                .into_iter()
                .map(|row| {
                    let kind = match row.record.kind {
                        Kind::User => "user",
                        Kind::Client => "client",
                    };
                    let conflict = if row.conflict {
                        "already exists"
                    } else {
                        "none"
                    };
                    vec![
                        kind.into(),
                        row.record.source,
                        row.record.target,
                        row.record.value,
                        conflict.into(),
                    ]
                })
                .collect();
            (
                format!("State {state}. Conflicts {conflicts}.{advice}"),
                format!(
                    "<p>Job <code>{job}</code></p><p>Plan ID <code>{plan}</code></p>\
                     <p>Source <code>{}</code></p>{}",
                    escape(&issuer),
                    table(
                        "Accounts and clients to create, all disabled",
                        &[
                            "Type",
                            "Source ID",
                            "New ID",
                            "Login or callback",
                            "Conflict"
                        ],
                        rows
                    )
                ),
            )
        }
        Reply::Done { replayed: true } => (
            "Already done earlier. Nothing changed.".into(),
            String::new(),
        ),
        Reply::Done { replayed: false } => ("Done.".into(), String::new()),
        Reply::History { events } => {
            let text = |id: Option<String>| id.unwrap_or_else(|| "unknown".into());
            let rows = events
                .into_iter()
                .map(|e| {
                    vec![
                        e.id.to_string(),
                        e.time.to_string(),
                        e.action,
                        e.outcome,
                        text(e.actor),
                        text(e.job),
                        e.users.to_string(),
                        e.clients.to_string(),
                    ]
                })
                .collect::<Vec<_>>();
            (
                format!("{} events.", rows.len()),
                table(
                    "Audit events, oldest first",
                    &[
                        "Event",
                        "Unix time",
                        "Action",
                        "Outcome",
                        "Actor",
                        "Job",
                        "Users",
                        "Clients",
                    ],
                    rows,
                ),
            )
        }
    }
}

async fn manage(State(service): State<Arc<Service>>, input: Input) -> (Status, Html<String>) {
    let (status, message, details) = match run(&service, input).await {
        Ok(reply) => {
            let (message, details) = render(reply);
            (Status::OK, message, details)
        }
        Err(Failure(status, code)) => (
            status,
            match code {
                "unauthorized" => "Invalid demo credential.",
                "denied" => "Permission denied for this realm, job or operation.",
                "stale" => "The realm or plan changed after review. View it and propose again.",
                "conflict" => "The job is in another state, or a record already exists.",
                "changed" => "An imported record was changed later. Nothing was removed.",
                "referenced" => "Another record uses an imported one. Nothing was removed.",
                "invalid" => "Check all fields and the plan document.",
                _ => "Storage unavailable. Repeat the same request to learn its outcome.",
            }
            .into(),
            String::new(),
        ),
    };
    let page = PAGE
        .replace("<!-- message -->", &message)
        .replace("<!-- details -->", &details);
    (status, Html(page))
}

fn trusted(headers: &HeaderMap) -> bool {
    headers.get("host").is_some_and(|h| h == HOST)
        && headers
            .get("origin")
            .is_none_or(|o| o == "http://127.0.0.1:8083")
}

async fn protect(request: Request, next: Next) -> Response {
    if !trusted(request.headers()) {
        return Status::FORBIDDEN.into_response();
    }
    let mut response = next.run(request).await;
    for (name, value) in [
        ("cache-control", "no-store"),
        // With no-referrer, browsers submit this page's own form with a null origin.
        ("referrer-policy", "same-origin"),
        ("x-content-type-options", "nosniff"),
        (
            "content-security-policy",
            "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        ),
    ] {
        response.headers_mut().insert(name, value.parse().unwrap());
    }
    response
}

fn app(service: Arc<Service>) -> Router {
    Router::new()
        .route(
            "/",
            get(|| async { Html(PAGE.replace("<!-- message -->", "Ready.")) }).post(manage),
        )
        .route("/api", post(api))
        .layer(DefaultBodyLimit::max(65536))
        .layer(middleware::from_fn(protect))
        .with_state(service)
}

/// Create two fresh realms with one person per duty, and one secret per person.
async fn provision(
    repository: RealmRepository,
    mut file: impl Write,
) -> Result<Service, Box<dyn std::error::Error>> {
    let failed = || std::io::Error::other("demo provisioning failed");
    let mut realms = HashMap::new();
    let mut principals = HashMap::new();
    for realm in ["east", "west"] {
        let id = Uuid::new_v4();
        let slug = RealmSlug::parse(&format!("{realm}-{id}")).map_err(|_| failed())?;
        repository.create(id, &slug).await.map_err(|_| failed())?;
        realms.insert(realm, id);
        let scope = RealmScope::for_route(id, id).map_err(|_| failed())?;
        let jobs = Migrations {
            repository: &repository,
            scope,
        };
        for (name, duty) in [
            ("proposer", Duty::Propose),
            ("reviewer", Duty::Review),
            ("operator", Duty::Operate),
            ("auditor", Duty::Audit),
        ] {
            let user = RealmUser {
                realm: id,
                user: Uuid::new_v4(),
            };
            repository
                .create_user(scope, user, name)
                .await
                .map_err(|_| failed())?;
            jobs.assign(user, duty).await.map_err(|_| failed())?;
            let scope =
                Scope::confidential(id, Uuid::new_v4(), "confidential").map_err(|_| failed())?;
            let now = Instant::now();
            let mut verifier = Credentials::new(scope, now);
            let issued = verifier
                .change(
                    Management {
                        scope,
                        actor: Uuid::new_v4(),
                        state: RealmState::Active,
                        expected_revision: 0,
                    },
                    Action::Rotate {
                        overlap: Duration::ZERO,
                    },
                    now,
                    |_| Ok(()),
                )
                .ok()
                .flatten()
                .ok_or_else(failed)?;
            let name = format!("{realm}-{name}");
            writeln!(file, "{name}:{}", B64.encode(issued.into_bytes()))?;
            principals.insert(
                name,
                Principal {
                    scope,
                    verifier,
                    user,
                },
            );
        }
    }
    Ok(Service {
        repository,
        realms,
        principals: Mutex::new(principals),
    })
}

/// The adapter enforces certificate and host name verification.
async fn connect(url: &str) -> Result<RealmRepository, Box<dyn std::error::Error>> {
    let options = url.parse().map_err(|_| "invalid database URL")?;
    RealmRepository::connect(options)
        .await
        .map_err(|_| "database unavailable or its certificate is not trusted".into())
}

#[cfg(unix)]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::{fs::OpenOptions, os::unix::fs::OpenOptionsExt};
    let path = std::env::args_os()
        .nth(1)
        .ok_or("supply a new private file path")?;
    let url = std::env::var("AUTHIKA_DEMO_DATABASE_URL")
        .map_err(|_| "set AUTHIKA_DEMO_DATABASE_URL to a disposable database")?;
    let listener = tokio::net::TcpListener::bind(HOST).await?;
    let repository = connect(&url).await?;
    let file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    let service = provision(repository, file).await?;
    axum::serve(listener, app(Arc::new(service))).await?;
    Ok(())
}

#[cfg(not(unix))]
fn main() {
    panic!("Unix is required for private credential files");
}

#[cfg(test)]
#[path = "migration/tests.rs"]
mod tests;
