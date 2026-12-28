#![forbid(unsafe_code)]

mod admission;
mod config;
mod correlation;
mod email;
mod error;
mod legacy;
mod lifecycle;
mod listener;
mod metrics;
mod oidc;
mod provision;
mod retention;
mod settings;
mod trace;

use admission::Admission;
use axum::{middleware::from_fn_with_state, response::IntoResponse, routing::get, Router};
use iam_core::readiness::Readiness;
use lifecycle::Lifecycle;
use std::{env::var_os, time::Duration};
use trace::Tracer;

/// Applies after the listener closes. Keep the orchestrator's kill deadline
/// above the drain delay plus this value.
const FINISH: Duration = Duration::from_secs(10);

#[cfg(test)]
fn app(probe: Readiness) -> Router {
    service(
        probe,
        Lifecycle::default(),
        Admission::default(),
        Tracer::default(),
        Router::new(),
    )
}

fn service(
    probe: Readiness,
    state: Lifecycle,
    gate: Admission,
    tracer: Tracer,
    sign_in: Router,
) -> Router {
    Router::new()
        .route("/health/live", get(|| async { "ok" }))
        .route("/health/startup", get(|| async { "ok" }))
        .route(
            "/health/ready",
            get(move || async move {
                if state.accepting() && probe.ready().await {
                    "ok".into_response()
                } else {
                    error::unavailable()
                }
            }),
        )
        .fallback(error::fallback)
        .method_not_allowed_fallback(error::method_not_allowed)
        .merge(sign_in)
        .layer(from_fn_with_state(gate, admission::admit))
        .layer(from_fn_with_state(tracer, trace::observe))
        .layer(axum::middleware::from_fn(correlation::correlate))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let arguments: Option<Vec<String>> = std::env::args_os()
        .skip(1)
        .map(|argument| argument.into_string().ok())
        .collect();
    // Its settings differ, because it needs no signing keys.
    if arguments.as_deref() == Some(&["email".to_owned()]) {
        return Ok(email::run(config::EmailSettings::load()?).await?);
    }
    let settings = config::Config::load()?;
    match arguments.as_deref() {
        Some([]) => {}
        Some([name]) if name == "retention" => return Ok(retention::run(settings).await?),
        Some([name, rest @ ..]) if name == "provision" => {
            return Ok(provision::run(settings, rest).await?)
        }
        _ => return Err("Expected no argument, email, retention or provision".into()),
    }
    let state = Lifecycle::new(var_os("AUTHIKA_DRAIN_SECONDS"))?;
    let gate = Admission::new(var_os("AUTHIKA_MAX_IN_FLIGHT"))?;
    let tracing = trace::settings(
        var_os("AUTHIKA_OTLP_ENDPOINT"),
        var_os("AUTHIKA_TRACE_RATIO"),
    )?;
    let probe = Readiness::new(settings.database_url.as_deref())?;
    let sign_in = match settings.sign_in {
        Some(settings) => oidc::routes(settings)?,
        None => Router::new(),
    };
    // Install handlers before the listener so an early signal is not lost.
    let stop = state.listen()?;
    let listener = tokio::net::TcpListener::bind(settings.bind).await?;
    let internal = match metrics::address(var_os("AUTHIKA_METRICS_BIND"))? {
        Some(address) => Some(tokio::net::TcpListener::bind(address).await?),
        None => None,
    };
    let (tracer, exporter) = Tracer::start(tracing);
    let counts = metrics::Metrics::new(gate.clone(), tracer.clone());
    let mut routes = service(probe, state, gate, tracer, sign_in);
    if internal.is_some() {
        routes = routes.layer(from_fn_with_state(counts.clone(), metrics::observe));
    }
    // Metrics stay available while draining and end with the process.
    let scrape = async move {
        match internal {
            Some(listener) => axum::serve(listener, counts.listener()).await,
            None => std::future::pending().await,
        }
    };
    let (closing, closed) = tokio::sync::oneshot::channel::<()>();
    let public = listener::serve(listener, routes, listener::HEADERS, async move {
        stop.await;
        drop(closing);
    });
    let deadline = async move {
        let _ = closed.await;
        tokio::time::sleep(FINISH).await;
    };
    tokio::select! {
        () = public => {}
        result = scrape => result?,
        () = deadline => {}
    }
    exporter.finish().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;

    #[tokio::test]
    async fn liveness_is_ok() {
        let response = app(Readiness::new(None).unwrap())
            .oneshot(
                Request::builder()
                    .uri("/health/live")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 2).await.unwrap();
        assert_eq!(body.as_ref(), b"ok");
    }

    #[tokio::test]
    async fn draining_fails_readiness_only() {
        let state = Lifecycle::default();
        let routes = service(
            Readiness::new(None).unwrap(),
            state.clone(),
            Admission::default(),
            Tracer::default(),
            Router::new(),
        );
        for (draining, expected) in [(false, 200), (true, 503)] {
            if draining {
                state.drain();
            }
            for (path, status) in [("live", 200), ("startup", 200), ("ready", expected)] {
                let request = Request::get(format!("/health/{path}"));
                let request = request.body(Body::empty()).unwrap();
                let response = routes.clone().oneshot(request).await.unwrap();
                assert_eq!(response.status(), status, "{path}");
            }
        }
    }

    #[tokio::test]
    async fn unknown_route_is_not_found() {
        let response = app(Readiness::new(None).unwrap())
            .oneshot(
                Request::builder()
                    .uri("/unknown")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn failed_database_does_not_fail_liveness_or_startup() {
        let service = app(Readiness::new(Some("postgres://127.0.0.1:1/unreachable")).unwrap());
        for (path, status) in [("live", 200), ("startup", 200), ("ready", 503)] {
            let response = service
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("/health/{path}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), status);
            assert!(response.headers().contains_key("x-request-id"));
        }
    }
}
