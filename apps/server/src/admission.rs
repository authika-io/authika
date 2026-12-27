//! Per-process concurrency ceiling. Excess requests fail fast instead of
//! queueing for a database slot. Liveness is exempt so that overload cannot
//! make an orchestrator restart healthy processes.
use crate::error;
use axum::{
    extract::{Request, State},
    http::{header, HeaderValue},
    middleware::Next,
    response::Response,
};
use std::{
    ffi::OsString,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};
use tokio::sync::Semaphore;

const DEFAULT: usize = 256;
const MAXIMUM: usize = 4096;

#[derive(Clone)]
pub struct Admission(Arc<Inner>);

struct Inner {
    slots: Semaphore,
    limit: usize,
    shed: AtomicU64,
}

impl Default for Admission {
    fn default() -> Self {
        Self::new(None).expect("the default limit is valid")
    }
}

impl Admission {
    pub fn new(raw: Option<OsString>) -> Result<Self, &'static str> {
        let limit = match raw {
            None => DEFAULT,
            Some(value) => value
                .to_str()
                .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|s| s.parse().ok())
                .filter(|n| (1..=MAXIMUM).contains(n))
                .ok_or("AUTHIKA_MAX_IN_FLIGHT must be a whole number from 1 to 4096")?,
        };
        Ok(Self(Arc::new(Inner {
            slots: Semaphore::new(limit),
            limit,
            shed: AtomicU64::new(0),
        })))
    }

    pub fn limit(&self) -> usize {
        self.0.limit
    }

    pub fn shed(&self) -> u64 {
        self.0.shed.load(Ordering::Relaxed)
    }
}

pub async fn admit(State(gate): State<Admission>, req: Request, next: Next) -> Response {
    if req.uri().path() == "/health/live" {
        return next.run(req).await;
    }
    let Ok(_slot) = gate.0.slots.try_acquire() else {
        gate.0.shed.fetch_add(1, Ordering::Relaxed);
        let mut response = error::unavailable();
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
        return response;
    };
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::Body, http::StatusCode, middleware::from_fn_with_state, routing::get, Router,
    };
    use tokio::sync::Notify;
    use tower::ServiceExt;

    #[test]
    fn limit_is_bounded() {
        assert_eq!(Admission::default().limit(), 256);
        assert_eq!(Admission::new(Some("4096".into())).unwrap().limit(), 4096);
        for raw in ["", "0", "4097", "+1", "-1", "private"] {
            let error = Admission::new(Some(raw.into())).err().unwrap();
            assert!(error.contains("AUTHIKA_MAX_IN_FLIGHT") && !error.contains("private"));
        }
    }

    #[tokio::test]
    async fn overload_is_shed_and_recovers_without_failing_liveness() {
        let gate = Admission::new(Some("1".into())).unwrap();
        let (entered, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        let (a, b) = (entered.clone(), release.clone());
        let app = Router::new()
            .route(
                "/slow",
                get(move || async move {
                    a.notify_one();
                    b.notified().await;
                }),
            )
            .route("/health/live", get(|| async {}))
            .route("/fast", get(|| async {}))
            .layer(from_fn_with_state(gate.clone(), admit));
        let call = |path: &str| {
            app.clone()
                .oneshot(Request::get(path).body(Body::empty()).unwrap())
        };
        let held = tokio::spawn(call("/slow"));
        entered.notified().await;
        let refused = call("/fast").await.unwrap();
        assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(refused.headers()[header::RETRY_AFTER], "1");
        assert_eq!(call("/health/live").await.unwrap().status(), StatusCode::OK);
        assert_eq!(gate.shed(), 1);
        release.notify_one();
        assert_eq!(held.await.unwrap().unwrap().status(), StatusCode::OK);
        assert_eq!(call("/fast").await.unwrap().status(), StatusCode::OK);
        // An abandoned request must return its slot.
        let abandoned = tokio::spawn(call("/slow"));
        entered.notified().await;
        abandoned.abort();
        assert!(abandoned.await.is_err());
        assert_eq!(call("/fast").await.unwrap().status(), StatusCode::OK);
        assert_eq!(gate.shed(), 1);
    }
}
