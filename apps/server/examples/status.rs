//! Independent status pages for the health server (#239).
//!
//! Runs as its own process so that it keeps answering while the server is down.
//! The public and internal pages use separate listeners and routers.
#![forbid(unsafe_code)]
#[path = "support/mod.rs"]
mod support;

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode as Status},
    middleware,
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use serde::Serialize;
use std::{
    future::IntoFuture,
    net::SocketAddr,
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};
use support::{challenge, page, protect, style, Gate};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

const PUBLIC: &str = "127.0.0.1:8083";
const INTERNAL: &str = "127.0.0.1:8084";
/// Fixed target. Never accept an address from a request.
const TARGET: &str = "127.0.0.1:8080";
const PATHS: [&str; 2] = ["/health/live", "/health/ready"];
const INTERVAL: Duration = Duration::from_secs(15);
const DEADLINE: Duration = Duration::from_secs(2);
/// Older results say nothing about the present.
const STALE: Duration = Duration::from_secs(60);
const FAILURES: u32 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Failure {
    Unreachable,
    Timeout,
    /// Includes every redirect.
    UnexpectedStatus(u16),
    Malformed,
}

#[derive(Clone, Copy, Default)]
struct Check {
    last: Option<(Instant, Result<Duration, Failure>)>,
    failures: u32,
    /// Last settled answer. None until a success or three failures.
    up: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Public {
    Operational,
    Degraded,
    Outage,
    Unknown,
}

#[derive(Default)]
struct Monitor {
    checks: [Check; 2],
}

impl Monitor {
    fn record(&mut self, index: usize, now: Instant, result: Result<Duration, Failure>) {
        let check = &mut self.checks[index];
        if result.is_ok() {
            check.failures = 0;
            check.up = Some(true);
        } else {
            check.failures = check.failures.saturating_add(1);
            if check.failures >= FAILURES {
                check.up = Some(false);
            }
        }
        check.last = Some((now, result));
    }

    /// Three failures in a row mean down. The next success restores it.
    fn public(&self, now: Instant) -> Public {
        let [live, ready] = self.checks.map(|check| {
            let (at, _) = check.last?;
            check
                .up
                .filter(|_| now.saturating_duration_since(at) <= STALE)
        });
        match (live, ready) {
            (Some(false), _) => Public::Outage,
            (Some(true), Some(true)) => Public::Operational,
            (Some(true), Some(false)) => Public::Degraded,
            _ => Public::Unknown,
        }
    }
}

/// One bounded request. It resolves no names and follows no redirects.
async fn probe(target: SocketAddr, path: &str) -> Result<Duration, Failure> {
    let start = Instant::now();
    let exchange = async {
        let mut stream = TcpStream::connect(target)
            .await
            .map_err(|_| Failure::Unreachable)?;
        let request = format!("GET {path} HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n");
        stream
            .write_all(request.as_bytes())
            .await
            .map_err(|_| Failure::Unreachable)?;
        let mut reply = Vec::new();
        stream
            .take(1024)
            .read_to_end(&mut reply)
            .await
            .map_err(|_| Failure::Unreachable)?;
        let code = reply
            .strip_prefix(b"HTTP/1.1 ")
            .and_then(|rest| rest.get(..4))
            .filter(|code| code[3] == b' ')
            .and_then(|code| std::str::from_utf8(&code[..3]).ok())
            .and_then(|code| code.parse().ok())
            .ok_or(Failure::Malformed)?;
        if code == 200 {
            Ok(())
        } else {
            Err(Failure::UnexpectedStatus(code))
        }
    };
    tokio::time::timeout(DEADLINE, exchange)
        .await
        .unwrap_or(Err(Failure::Timeout))
        .map(|()| start.elapsed())
}

type Shared = Arc<RwLock<Monitor>>;

/// Probe outside the lock so that a slow target never blocks a page.
async fn poll(monitor: &Shared, target: SocketAddr) {
    for (index, path) in PATHS.iter().enumerate() {
        let result = probe(target, path).await;
        if let Ok(mut monitor) = monitor.write() {
            monitor.record(index, Instant::now(), result);
        }
    }
}

fn current(monitor: &Shared) -> Public {
    monitor
        .read()
        .map_or(Public::Unknown, |monitor| monitor.public(Instant::now()))
}

#[derive(Serialize)]
struct Summary {
    component: &'static str,
    status: Public,
}

async fn public_json(State(monitor): State<Shared>) -> Json<Summary> {
    Json(Summary {
        component: "identity",
        status: current(&monitor),
    })
}

async fn public_page(State(monitor): State<Shared>) -> impl IntoResponse {
    let (class, text) = match current(&monitor) {
        Public::Operational => ("normal", "Operational"),
        Public::Degraded => ("act", "Degraded. Some requests may fail."),
        Public::Outage => ("act", "Outage. Sign-in is unavailable."),
        Public::Unknown => ("unknown", "Unknown. No recent check is available."),
    };
    page(
        "Authika status",
        &format!(
            "<table><tbody><tr><th scope=\"row\">Identity service</th>\
             <td class=\"{class}\">{text}</td></tr></tbody></table>"
        ),
    )
}

fn public(monitor: Shared) -> Router {
    Router::new()
        .route("/", get(public_page))
        .route("/status.json", get(public_json))
        .route("/style.css", get(style))
        .layer(middleware::from_fn(|request, next| {
            protect(PUBLIC, request, next)
        }))
        .with_state(monitor)
}

#[derive(Serialize)]
struct Detail {
    target: &'static str,
    path: &'static str,
    checked_seconds_ago: Option<u64>,
    consecutive_failures: u32,
    latency_ms: Option<u128>,
    last_failure: Option<Failure>,
}

#[derive(Clone)]
struct Private {
    monitor: Shared,
    gate: Arc<Gate>,
}

async fn detail(State(state): State<Private>, headers: HeaderMap) -> Response {
    if !state.gate.admits(&headers) {
        return challenge();
    }
    let Ok(monitor) = state.monitor.read() else {
        return Status::SERVICE_UNAVAILABLE.into_response();
    };
    let checks = PATHS.iter().zip(&monitor.checks);
    let details: Vec<_> = checks
        .map(|(path, check)| Detail {
            target: TARGET,
            path,
            checked_seconds_ago: check.last.map(|(at, _)| at.elapsed().as_secs()),
            consecutive_failures: check.failures,
            latency_ms: check
                .last
                .and_then(|(_, result)| result.ok())
                .map(|latency| latency.as_millis()),
            last_failure: check.last.and_then(|(_, result)| result.err()),
        })
        .collect();
    Json(details).into_response()
}

fn internal(state: Private) -> Router {
    Router::new()
        .route("/", get(detail))
        .layer(middleware::from_fn(|request, next| {
            protect(INTERNAL, request, next)
        }))
        .with_state(state)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let target = TARGET.parse()?;
    let open = TcpListener::bind(PUBLIC).await?;
    let restricted = TcpListener::bind(INTERNAL).await?;
    let gate = Arc::new(Gate::provision("operator", &mut support::private_file()?)?);
    let monitor = Shared::default();
    let private = Private {
        monitor: monitor.clone(),
        gate,
    };
    let checks = async {
        loop {
            poll(&monitor, target).await;
            tokio::time::sleep(INTERVAL).await;
        }
    };
    tokio::select! {
        result = axum::serve(open, public(monitor.clone())).into_future() => result?,
        result = axum::serve(restricted, internal(private)).into_future() => result?,
        () = checks => (),
    }
    Ok(())
}

#[cfg(test)]
#[path = "status/tests.rs"]
mod tests;
