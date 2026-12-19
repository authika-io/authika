//! Correlation IDs are public diagnostics. Never use them for authorization,
//! deduplication, or proof that two requests came from the same caller.
use axum::{
    extract::Request,
    http::{HeaderMap, HeaderValue, Method, StatusCode},
    middleware::Next,
    response::Response,
};
use std::io::Write;
use uuid::Uuid;

const REQUEST_ID: &str = "x-request-id";

fn incoming_id(headers: &HeaderMap) -> Option<Uuid> {
    let mut values = headers.get_all(REQUEST_ID).iter();
    let value = values.next()?;
    if values.next().is_some() || value.as_bytes().len() != 36 {
        return None;
    }
    let raw = value.to_str().ok()?;
    let id = Uuid::parse_str(raw).ok()?;
    (id.get_version_num() == 4
        && id.get_variant() == uuid::Variant::RFC4122
        && id.to_string() == raw)
        .then_some(id)
}

/// Keep the entire log schema closed. Extension methods, request targets,
/// arbitrary headers and bodies must never be interpolated into this record.
struct RequestLog {
    id: Uuid,
    method: &'static str,
}

impl RequestLog {
    fn begin(req: &mut Request) -> Self {
        let id = incoming_id(req.headers()).unwrap_or_else(Uuid::new_v4);
        req.headers_mut().insert(REQUEST_ID, header(id));
        let method = match *req.method() {
            Method::GET => "GET",
            Method::POST => "POST",
            Method::PUT => "PUT",
            Method::DELETE => "DELETE",
            Method::HEAD => "HEAD",
            Method::OPTIONS => "OPTIONS",
            Method::PATCH => "PATCH",
            Method::CONNECT => "CONNECT",
            Method::TRACE => "TRACE",
            _ => "OTHER",
        };
        Self { id, method }
    }

    fn write(&self, mut out: impl Write, status: StatusCode) -> std::io::Result<()> {
        writeln!(
            out,
            r#"{{"event":"http_request","request_id":"{}","method":"{}","status":{}}}"#,
            self.id,
            self.method,
            status.as_u16()
        )
    }
}

fn header(id: Uuid) -> HeaderValue {
    HeaderValue::from_str(&id.to_string()).expect("canonical UUIDs are ASCII header values")
}

pub async fn correlate(mut req: Request, next: Next) -> Response {
    let log = RequestLog::begin(&mut req);
    let mut response = next.run(req).await;
    response.headers_mut().insert(REQUEST_ID, header(log.id));
    // A disconnected log sink must not turn a response into a panic.
    let _ = log.write(std::io::stderr().lock(), response.status());
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, middleware, routing::get, Router};
    use tower::ServiceExt;

    const VALID: &str = "48cf89ab-affa-4d02-881b-6433aa60fa97";

    #[tokio::test]
    async fn downstream_and_response_share_one_id_even_on_errors() {
        let app = Router::new()
            .route(
                "/",
                get(|headers: HeaderMap| async move {
                    assert_eq!(headers[REQUEST_ID], VALID);
                    (StatusCode::FORBIDDEN, [(REQUEST_ID, "handler-override")])
                }),
            )
            .layer(middleware::from_fn(correlate));
        let mut req = Request::new(Body::empty());
        req.headers_mut()
            .insert(REQUEST_ID, HeaderValue::from_static(VALID));
        let response = app.clone().oneshot(req).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(response.headers()[REQUEST_ID], VALID);

        let req = Request::builder()
            .uri("/unknown")
            .body(Body::empty())
            .unwrap();
        let response = app.oneshot(req).await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert!(incoming_id(response.headers()).is_some());
    }

    #[test]
    fn ambiguous_or_invalid_ids_are_replaced() {
        let mut previous = None;
        for values in [
            vec![],
            vec![VALID, VALID],
            vec!["secret"],
            vec!["00000000-0000-0000-0000-000000000000"],
            vec!["48cf89ab-affa-4d02-081b-6433aa60fa97"],
            vec!["48cf89ab-affa-4d02-881b-6433aa60fa97extra"],
        ] {
            let mut req = Request::new(Body::empty());
            for value in values {
                req.headers_mut()
                    .append(REQUEST_ID, HeaderValue::from_static(value));
            }
            assert_eq!(incoming_id(req.headers()), None);
            let log = RequestLog::begin(&mut req);
            assert_eq!(incoming_id(req.headers()), Some(log.id));
            assert_ne!(previous, Some(log.id));
            previous = Some(log.id);
        }
    }

    #[test]
    fn log_contains_only_allowlisted_fields() {
        let mut req = Request::builder()
            .method("CUSTOM-SECRET")
            .uri("/sensitive-user?code=query-secret")
            .header("authorization", "Bearer token-secret")
            .header("cookie", "session=cookie-secret")
            .header(REQUEST_ID, "untrusted-secret")
            .body(Body::from("body-secret"))
            .unwrap();
        let log = RequestLog::begin(&mut req);
        let mut bytes = Vec::new();
        log.write(&mut bytes, StatusCode::BAD_REQUEST).unwrap();
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            format!("{{\"event\":\"http_request\",\"request_id\":\"{}\",\"method\":\"OTHER\",\"status\":400}}\n", log.id)
        );
    }
}
