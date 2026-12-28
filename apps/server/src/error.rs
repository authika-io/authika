//! Public health API errors (#44). Use a closed set of codes so request data,
//! credentials and internal failure details cannot enter the response.
//! Verify with `cargo test --locked -p authika-server error::tests`.
use axum::{
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use std::collections::HashMap;

enum ApiError {
    NotFound,
    MethodNotAllowed,
    Unavailable,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code) = match self {
            Self::NotFound => (StatusCode::NOT_FOUND, "not_found"),
            Self::MethodNotAllowed => (StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed"),
            Self::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "service_unavailable"),
        };
        (
            status,
            [(header::CACHE_CONTROL, "no-store")],
            Json(HashMap::from([("error", code)])),
        )
            .into_response()
    }
}

pub async fn fallback() -> impl IntoResponse {
    ApiError::NotFound
}

pub async fn method_not_allowed() -> impl IntoResponse {
    // All health endpoints permit GET and its implicit HEAD.
    ([(header::ALLOW, "GET, HEAD")], ApiError::MethodNotAllowed)
}

pub fn not_found() -> Response {
    ApiError::NotFound.into_response()
}

pub fn unavailable() -> Response {
    ApiError::Unavailable.into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::{to_bytes, Body},
        http::Request,
    };
    use tower::ServiceExt;

    async fn assert_error(response: Response, expected: StatusCode, code: &str) {
        assert_eq!(response.status(), expected);
        assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let body = to_bytes(response.into_body(), 128).await.unwrap();
        assert_eq!(body.as_ref(), format!(r#"{{"error":"{code}"}}"#).as_bytes());
    }

    #[tokio::test]
    async fn route_errors_never_echo_request_details() {
        for (uri, status, code) in [
            (
                "/private-path?secret=fixture",
                StatusCode::NOT_FOUND,
                "not_found",
            ),
            (
                "/health/live?secret=fixture",
                StatusCode::METHOD_NOT_ALLOWED,
                "method_not_allowed",
            ),
        ] {
            let request = Request::post(uri)
                .header(header::AUTHORIZATION, "Bearer fixture-only")
                .body(Body::from("private-body"))
                .unwrap();
            let response = crate::app(iam_core::readiness::Readiness::new(None).unwrap())
                .oneshot(request)
                .await
                .unwrap();
            if status == StatusCode::METHOD_NOT_ALLOWED {
                assert_eq!(response.headers()[header::ALLOW], "GET, HEAD");
            }
            assert_error(response, status, code).await;
        }
    }

    #[tokio::test]
    async fn unavailable_has_only_a_public_code() {
        assert_error(
            unavailable(),
            StatusCode::SERVICE_UNAVAILABLE,
            "service_unavailable",
        )
        .await;
    }
}
