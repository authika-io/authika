//! Loopback security dashboard for two synthetic realms (#228).
//! Not connected to the health server, the OIDC example or any stored data.
#![forbid(unsafe_code)]
#[path = "support/mod.rs"]
mod support;

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode as Status},
    middleware,
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use iam_core::{
    analytics::{
        activity::{Activity, Administrative, Total},
        alerts::{self, Alert, Kind, Severity},
        dashboard::{Dashboard, Sources, Status as Tile},
        EventKind,
    },
    audit_events::{
        integrity::{verify, Chain},
        siem::Forwarder,
        Action, Details, EventV1, Outcome, Resource, Target,
    },
    organization::RealmUser,
};
use std::{
    io::Write,
    sync::{Arc, Mutex},
};
use support::{challenge, page, protect, style, Gate};
use uuid::Uuid;

const HOST: &str = "127.0.0.1:8085";
const DAY: u64 = 86_400;
/// A fixed synthetic date keeps the exercise reproducible.
const TODAY: u32 = 20_000;

struct Realm {
    slug: &'static str,
    gate: Gate,
    reader: RealmUser,
    logins: Activity<EventKind>,
    administration: Activity<Administrative>,
    alerts: alerts::Router,
    forwarder: Forwarder,
    chain_intact: Option<bool>,
}

type Failure = Box<dyn std::error::Error>;

fn failed<E: std::fmt::Debug>(error: E) -> Failure {
    format!("synthetic setup failed: {error:?}").into()
}

impl Realm {
    /// Without a feed, every activity source stays missing.
    fn new(slug: &'static str, file: &mut impl Write, feed: bool) -> Result<Self, Failure> {
        let realm = Uuid::new_v4();
        let user = || RealmUser {
            realm,
            user: Uuid::new_v4(),
        };
        let (writer, reader, worker, lead, target) = (user(), user(), user(), user(), user());
        let mut row = Self {
            slug,
            gate: Gate::provision(slug, file)?,
            reader,
            logins: Activity::new(writer, reader, TODAY).map_err(failed)?,
            administration: Activity::new(writer, reader, TODAY).map_err(failed)?,
            alerts: alerts::Router::new(realm, writer, worker, reader, lead).map_err(failed)?,
            forwarder: Forwarder::new(writer, worker, 1).map_err(failed)?,
            chain_intact: None,
        };
        if !feed {
            return Ok(row);
        }
        let mut chain = Chain::genesis(realm).map_err(failed)?;
        let start = chain.checkpoint();
        let mut stored = Vec::new();
        for n in 0..26 {
            let event = EventV1 {
                realm,
                id: Uuid::new_v4(),
                at: u64::from(TODAY - 1) * DAY + n,
                outcome: if n < 24 {
                    Outcome::Failure
                } else {
                    Outcome::Success
                },
                details: if n < 24 {
                    Details::Login { subject: None }
                } else {
                    Details::Administrator {
                        actor: lead,
                        target: Target {
                            realm,
                            kind: Resource::User,
                            id: target.user,
                        },
                        action: Action::Disable,
                    }
                },
            };
            chain
                .append(event, |record| {
                    stored.push(*record);
                    true
                })
                .map_err(failed)?;
            row.forwarder.enqueue(Some(writer), event).map_err(failed)?;
            if let Some(event) = event.projection() {
                row.logins
                    .record(Some(writer), TODAY, event)
                    .map_err(failed)?;
            }
            if let Some(event) = event.administrative_projection() {
                row.administration
                    .record(Some(writer), TODAY, event)
                    .map_err(failed)?;
            }
        }
        for day in TODAY - 7..TODAY {
            row.administration
                .confirm(Some(writer), TODAY, day)
                .map_err(failed)?;
        }
        row.chain_intact = Some(verify(&start, &stored, &chain.checkpoint()).is_ok());
        let alert = Alert {
            kind: Kind::SuspiciousLogin,
            severity: Severity::Warning,
            subject: Some(target),
        };
        row.alerts.raise(Some(writer), 1, alert).map_err(failed)?;
        row.alerts
            .dispatch(Some(worker), 1, |_| true)
            .map_err(failed)?;
        Ok(row)
    }

    fn dashboard(&mut self) -> Option<Dashboard> {
        let viewer = Some(self.reader);
        let (from, to) = (TODAY - 7, TODAY - 1);
        let sources = Sources {
            logins: self.logins.report(viewer, TODAY, from, to).ok(),
            administration: self.administration.report(viewer, TODAY, from, to).ok(),
            alerts: self.alerts.open(viewer).ok(),
            integrity: self.chain_intact.map(|intact| {
                intact
                    .then_some(())
                    .ok_or(iam_core::audit_events::integrity::Fault::Scope)
            }),
            forwarding_backlog: Some(self.forwarder.backlog()),
        };
        Dashboard::build(viewer, self.reader, sources).ok()
    }
}

fn render(slug: &str, dashboard: &Dashboard) -> Response {
    let mut rows = String::new();
    for tile in &dashboard.tiles {
        let value = match tile.value {
            Total::Missing => "No data".into(),
            Total::AtLeast(n) => format!("At least {n}"),
            Total::Exact(n) => n.to_string(),
        };
        let (class, status) = match tile.status {
            Tile::Normal => ("normal", "Normal"),
            Tile::Act => ("act", "Action needed"),
            Tile::Unknown => ("unknown", "Unknown"),
        };
        rows += &format!(
            "<tr><th scope=\"row\">{}</th><td>{value}</td><td class=\"{class}\">{status}</td>\
             <td>{}</td></tr>",
            tile.metric.label(),
            tile.metric.guidance(tile.status)
        );
    }
    page(
        &format!("Security in {slug}"),
        &format!(
            "<p>Synthetic data. Activity covers the last 7 full UTC days.</p>\
             <table><thead><tr><th scope=\"col\">Metric</th><th scope=\"col\">Value</th>\
             <th scope=\"col\">Status</th><th scope=\"col\">Next step</th></tr></thead>\
             <tbody>{rows}</tbody></table>"
        ),
    )
    .into_response()
}

type Shared = Arc<Mutex<Vec<Realm>>>;

async fn view(
    State(realms): State<Shared>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Ok(mut realms) = realms.lock() else {
        return Status::SERVICE_UNAVAILABLE.into_response();
    };
    // Authenticate first, so unknown and foreign realms look the same.
    let Some(realm) = realms.iter_mut().find(|r| r.gate.admits(&headers)) else {
        return challenge();
    };
    if realm.slug != slug {
        return Status::FORBIDDEN.into_response();
    }
    match realm.dashboard() {
        Some(dashboard) => render(realm.slug, &dashboard),
        None => Status::SERVICE_UNAVAILABLE.into_response(),
    }
}

fn provision(file: &mut impl Write) -> Result<Vec<Realm>, Failure> {
    Ok(vec![
        Realm::new("east", file, true)?,
        Realm::new("west", file, false)?,
    ])
}

fn app(realms: Shared) -> Router {
    Router::new()
        .route("/{realm}", get(view))
        .route("/style.css", get(style))
        .layer(middleware::from_fn(|request, next| {
            protect(HOST, request, next)
        }))
        .with_state(realms)
}

#[tokio::main]
async fn main() -> Result<(), Failure> {
    let listener = tokio::net::TcpListener::bind(HOST).await?;
    let realms = provision(&mut support::private_file()?)?;
    axum::serve(listener, app(Arc::new(Mutex::new(realms)))).await?;
    Ok(())
}

#[cfg(test)]
#[path = "dashboard/tests.rs"]
mod tests;
