#![forbid(unsafe_code)]

mod config;
mod correlation;
mod error;
mod metrics;

use axum::{response::IntoResponse, routing::get, Router};
use iam_core::readiness::Readiness;
use std::future::IntoFuture;

fn app(probe: Readiness) -> Router {
    Router::new()
        .route("/health/live", get(|| async { "ok" }))
        .route("/health/startup", get(|| async { "ok" }))
        .route(
            "/health/ready",
            get(move || async move {
                if probe.ready().await {
                    "ok".into_response()
                } else {
                    error::unavailable()
                }
            }),
        )
        .fallback(error::fallback)
        .method_not_allowed_fallback(error::method_not_allowed)
        .layer(axum::middleware::from_fn(correlation::correlate))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let settings = config::Config::load()?;
    let probe = Readiness::new(settings.database_url.as_deref())?;
    let listener = tokio::net::TcpListener::bind(settings.bind).await?;
    let address = metrics::address(std::env::var_os("AUTHIKA_METRICS_BIND"))?;
    if let Some(address) = address {
        let internal = tokio::net::TcpListener::bind(address).await?;
        let metrics = metrics::Metrics::default();
        let service = app(probe).layer(axum::middleware::from_fn_with_state(
            metrics.clone(),
            metrics::observe,
        ));
        tokio::select! {
            result = axum::serve(listener, service).into_future() => result?,
            result = axum::serve(internal, metrics.listener()).into_future() => result?,
        }
    } else {
        axum::serve(listener, app(probe)).await?;
    }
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
