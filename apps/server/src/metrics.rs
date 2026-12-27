//! Optional process-wide metrics. No paths, headers, tenant IDs or account labels.
use crate::{admission::Admission, trace::Tracer};
use axum::{
    extract::{Request, State},
    middleware::Next,
    response::Response,
    routing::get,
    Router,
};
use std::{
    ffi::OsString,
    fmt::Write,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const BOUNDS: [u64; 7] = [1, 5, 10, 50, 100, 500, 2000];

pub fn address(raw: Option<OsString>) -> Result<Option<SocketAddr>, &'static str> {
    raw.map(|value| {
        value
            .to_str()
            .and_then(|s| s.parse::<SocketAddr>().ok())
            .filter(|a| a.ip().is_loopback() && a.port() != 0)
            .ok_or("AUTHIKA_METRICS_BIND requires a loopback address and nonzero port")
    })
    .transpose()
}

#[derive(Default)]
struct Counts {
    live: u64,
    peak: u64,
    completed: [u64; 2],
    buckets: [u64; BOUNDS.len()],
    duration: Duration,
}

#[derive(Default, Clone)]
pub struct Metrics {
    counts: Arc<Mutex<Counts>>,
    gate: Admission,
    tracer: Tracer,
}

struct RequestTimer {
    metrics: Metrics,
    start: Instant,
    success: bool,
}

impl Metrics {
    pub fn new(gate: Admission, tracer: Tracer) -> Self {
        Self {
            counts: Arc::default(),
            gate,
            tracer,
        }
    }

    fn start(self) -> RequestTimer {
        {
            let mut c = self.counts.lock().unwrap_or_else(|e| e.into_inner());
            c.live += 1;
            c.peak = c.peak.max(c.live);
        }
        RequestTimer {
            metrics: self,
            start: Instant::now(),
            success: false,
        }
    }

    fn render(&self) -> String {
        let c = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = String::from("# TYPE authika_http_requests_total counter\n");
        for (outcome, count) in ["success", "failure"].iter().zip(c.completed) {
            writeln!(
                out,
                "authika_http_requests_total{{outcome=\"{outcome}\"}} {count}"
            )
            .unwrap();
        }
        for (name, value) in [
            ("in_flight", c.live),
            ("peak_in_flight", c.peak),
            ("capacity", self.gate.limit() as u64),
        ] {
            writeln!(
                out,
                "# TYPE authika_http_{name} gauge\nauthika_http_{name} {value}"
            )
            .unwrap();
        }
        let shed = Some(("http_shed", self.gate.shed()));
        let dropped = self.tracer.dropped().map(|n| ("trace_dropped", n));
        for (name, value) in shed.into_iter().chain(dropped) {
            writeln!(
                out,
                "# TYPE authika_{name}_total counter\nauthika_{name}_total {value}"
            )
            .unwrap();
        }
        let name = "authika_http_duration_seconds";
        writeln!(out, "# TYPE {name} histogram").unwrap();
        for (ms, count) in BOUNDS.iter().zip(c.buckets) {
            writeln!(
                out,
                "{name}_bucket{{le=\"{}\"}} {count}",
                *ms as f64 / 1000.0
            )
            .unwrap();
        }
        let total = c.completed[0].saturating_add(c.completed[1]);
        writeln!(out, "{name}_bucket{{le=\"+Inf\"}} {total}").unwrap();
        writeln!(
            out,
            "{name}_sum {}\n{name}_count {total}",
            c.duration.as_secs_f64()
        )
        .unwrap();
        out
    }

    pub fn listener(self) -> Router {
        Router::new().route(
            "/metrics",
            get(move || async move {
                (
                    [
                        ("content-type", "text/plain; version=0.0.4; charset=utf-8"),
                        ("cache-control", "no-store"),
                    ],
                    self.render(),
                )
            }),
        )
    }
}

impl Drop for RequestTimer {
    fn drop(&mut self) {
        let elapsed = self.start.elapsed();
        let mut c = self
            .metrics
            .counts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        c.live -= 1;
        let count = &mut c.completed[usize::from(!self.success)];
        *count = count.saturating_add(1);
        c.duration = c.duration.saturating_add(elapsed);
        for (ms, bucket) in BOUNDS.iter().zip(&mut c.buckets) {
            if elapsed <= Duration::from_millis(*ms) {
                *bucket = bucket.saturating_add(1);
            }
        }
    }
}

pub async fn observe(State(metrics): State<Metrics>, req: Request, next: Next) -> Response {
    let mut timer = metrics.start();
    let response = next.run(req).await;
    timer.success = response.status().is_success() || response.status().is_redirection();
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::{to_bytes, Body},
        http::StatusCode,
        middleware::from_fn_with_state,
    };
    use tower::ServiceExt;

    #[test]
    fn loopback_only() {
        assert_eq!(address(None), Ok(None));
        for raw in [
            "0.0.0.0:9000",
            "[::]:9000",
            "127.0.0.1:0",
            "private",
            "192.0.2.1:80",
        ] {
            assert!(address(Some(raw.into())).is_err());
        }
        for raw in ["[::1]:9100", "127.0.0.1:9100"] {
            assert!(address(Some(raw.into())).unwrap().is_some());
        }
    }

    #[tokio::test]
    async fn private_and_bounded() {
        let m = Metrics::default();
        let public = crate::app(iam_core::readiness::Readiness::new(None).unwrap())
            .layer(from_fn_with_state(m.clone(), observe));
        let req = |path: &str| {
            Request::builder()
                .uri(path)
                .header("x-request-id", "private")
                .body(Body::empty())
                .unwrap()
        };
        for (path, status) in [
            ("/metrics", 404),
            ("/health/live", 200),
            ("/private?name=private", 404),
        ] {
            let result = public.clone().oneshot(req(path)).await.unwrap();
            assert_eq!(result.status().as_u16(), status);
        }
        let first = m.clone().start();
        let second = m.clone().start();
        assert!(m.render().contains("authika_http_in_flight 2\n"));
        drop((first, second));
        let result = m.clone().listener().oneshot(req("/metrics")).await.unwrap();
        assert_eq!(result.status(), StatusCode::OK);
        let text =
            String::from_utf8(to_bytes(result.into_body(), 4096).await.unwrap().to_vec()).unwrap();
        assert!(!text.contains("private"));
        assert!(text.contains("authika_http_in_flight 0\n"));
        assert!(text.contains("authika_http_peak_in_flight 2\n"));
        assert!(text.contains("authika_http_capacity 256\n"));
        assert!(text.contains("authika_http_shed_total 0\n"));
        assert!(!text.contains("authika_trace_dropped_total"));
        assert!(text.contains("outcome=\"failure\"} 4\n"));
        assert!(text.contains("outcome=\"success\"} 1\n"));
        assert!(text.contains("le=\"+Inf\"} 5\n"));
        assert!(text.contains("authika_http_duration_seconds_count 5\n"));
        assert_eq!(m.render(), text);
    }
}
