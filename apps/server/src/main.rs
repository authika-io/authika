#![forbid(unsafe_code)]

mod config;
mod correlation;
mod error;

use axum::{response::IntoResponse, routing::get, Router};
use iam_core::readiness::Readiness;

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
    axum::serve(listener, app(probe)).await?;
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
