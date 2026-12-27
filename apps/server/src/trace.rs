//! Optional OpenTelemetry request spans. W3C trace context in, OTLP/HTTP JSON
//! out to a collector on loopback. The attribute set is closed: no targets,
//! query strings, header values, addresses, tenant or account identifiers.
//! Trace identifiers are caller-controlled diagnostics, never proof of identity.
use axum::{
    extract::{MatchedPath, Request, State},
    http::{HeaderMap, HeaderValue, Method},
    middleware::Next,
    response::Response,
};
use std::{
    ffi::OsString,
    fmt::Write as _,
    net::SocketAddr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::{mpsc, oneshot},
    task::JoinHandle,
};
use uuid::Uuid;

const TRACEPARENT: &str = "traceparent";
const TRACESTATE: &str = "tracestate";
const QUEUE: usize = 1024;
const BATCH: usize = 128;
const PER_SECOND: u32 = 200;
const INTERVAL: Duration = Duration::from_secs(1);
const DEADLINE: Duration = Duration::from_secs(2);
/// Consistent sampling compares the last 56 bits of a trace ID.
const RANDOM_BITS: u32 = 56;

struct Context {
    trace: [u8; 16],
    parent: Option<[u8; 8]>,
    span: [u8; 8],
}

impl Context {
    fn begin(headers: &HeaderMap) -> Self {
        let mut span = [0; 8];
        span.copy_from_slice(&Uuid::new_v4().as_bytes()[8..]);
        let (trace, parent) = match incoming(headers) {
            Some((trace, parent)) => (trace, Some(parent)),
            None => (Uuid::new_v4().into_bytes(), None),
        };
        Self {
            trace,
            parent,
            span,
        }
    }

    fn header(&self, sampled: bool) -> HeaderValue {
        let flag = u8::from(sampled);
        let value = format!("00-{}-{}-0{flag}", hex(&self.trace), hex(&self.span));
        HeaderValue::from_str(&value).expect("hexadecimal is a valid header value")
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        write!(out, "{byte:02x}").expect("writing to a string cannot fail");
        out
    })
}

fn is_hex(raw: &str) -> bool {
    raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn decode<const N: usize>(raw: &str) -> Option<[u8; N]> {
    if raw.len() != N * 2 || !is_hex(raw) {
        return None;
    }
    let mut out = [0; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&raw[i * 2..i * 2 + 2], 16).ok()?;
    }
    // All-zero identifiers are invalid in the W3C format.
    out.iter().any(|b| *b != 0).then_some(out)
}

/// Accept exactly one version 00 header. Anything else starts a new trace.
fn incoming(headers: &HeaderMap) -> Option<([u8; 16], [u8; 8])> {
    let mut values = headers.get_all(TRACEPARENT).iter();
    let raw = values.next()?.to_str().ok()?;
    let parts: Vec<_> = raw.splitn(5, '-').collect();
    let ["00", trace, parent, flags] = parts[..] else {
        return None;
    };
    if values.next().is_some() || flags.len() != 2 || !is_hex(flags) {
        return None;
    }
    Some((decode(trace)?, decode(parent)?))
}

struct Span {
    context: Context,
    method: &'static str,
    route: String,
    status: u16,
    start: SystemTime,
    elapsed: Duration,
}

impl Span {
    /// Every string is hexadecimal, a fixed method name or a route template
    /// checked by `route`, so none needs JSON escaping.
    fn json(&self) -> String {
        let start = self.start.duration_since(UNIX_EPOCH).unwrap_or_default();
        let end = start.saturating_add(self.elapsed);
        let parent = self
            .context
            .parent
            .map(|id| format!(r#""parentSpanId":"{}","#, hex(&id)))
            .unwrap_or_default();
        // The conventions mark server spans as errors for 5xx only.
        let status = if self.status >= 500 {
            r#"{"code":2}"#
        } else {
            "{}"
        };
        format!(
            concat!(
                r#"{{"traceId":"{trace}","spanId":"{span}",{parent}"name":"{method} {route}","kind":2,"#,
                r#""startTimeUnixNano":"{start}","endTimeUnixNano":"{end}","attributes":["#,
                r#"{{"key":"http.request.method","value":{{"stringValue":"{method}"}}}},"#,
                r#"{{"key":"http.route","value":{{"stringValue":"{route}"}}}},"#,
                r#"{{"key":"http.response.status_code","value":{{"intValue":"{code}"}}}}"#,
                r#"],"status":{status}}}"#
            ),
            trace = hex(&self.context.trace),
            span = hex(&self.context.span),
            parent = parent,
            method = self.method,
            route = self.route,
            start = start.as_nanos(),
            end = end.as_nanos(),
            code = self.status,
            status = status
        )
    }
}

fn body(spans: &[Span]) -> String {
    let spans: Vec<_> = spans.iter().map(Span::json).collect();
    format!(
        concat!(
            r#"{{"resourceSpans":[{{"resource":{{"attributes":["#,
            r#"{{"key":"service.name","value":{{"stringValue":"authika-server"}}}},"#,
            r#"{{"key":"service.version","value":{{"stringValue":"{}"}}}}]}},"#,
            r#""scopeSpans":[{{"scope":{{"name":"authika-server"}},"spans":[{}]}}]}}]}}"#
        ),
        env!("CARGO_PKG_VERSION"),
        spans.join(",")
    )
}

struct Budget {
    opened: Instant,
    used: u32,
}

struct Inner {
    threshold: u64,
    budget: Mutex<Budget>,
    queue: mpsc::Sender<Span>,
    dropped: Arc<AtomicU64>,
}

impl Inner {
    /// Decide locally. Honoring the caller's sampled flag, or a trace ID it
    /// chose, without the budget would let one client fill the pipeline.
    fn sample(&self, trace: &[u8; 16], now: Instant) -> bool {
        let mut raw = [0; 8];
        raw[1..].copy_from_slice(&trace[9..]);
        if u64::from_be_bytes(raw) < self.threshold {
            return false;
        }
        let Ok(mut budget) = self.budget.lock() else {
            return false;
        };
        if now.saturating_duration_since(budget.opened) >= Duration::from_secs(1) {
            *budget = Budget {
                opened: now,
                used: 0,
            };
        }
        let allowed = budget.used < PER_SECOND;
        budget.used += u32::from(allowed);
        allowed
    }
}

pub struct Settings {
    collector: SocketAddr,
    threshold: u64,
}

pub fn settings(
    endpoint: Option<OsString>,
    ratio: Option<OsString>,
) -> Result<Option<Settings>, &'static str> {
    let ratio = match ratio {
        None => 0.01,
        Some(raw) => raw
            .to_str()
            .filter(|s| s.len() <= 10 && s.bytes().all(|b| b.is_ascii_digit() || b == b'.'))
            .and_then(|s| s.parse::<f64>().ok())
            .filter(|r| (0.0..=1.0).contains(r))
            .ok_or("AUTHIKA_TRACE_RATIO must be a decimal from 0 to 1")?,
    };
    let Some(raw) = endpoint else {
        return Ok(None);
    };
    let collector = raw
        .to_str()
        .and_then(|s| s.parse::<SocketAddr>().ok())
        .filter(|a| a.ip().is_loopback() && a.port() != 0)
        .ok_or("AUTHIKA_OTLP_ENDPOINT requires a loopback address and nonzero port")?;
    let range = (1u64 << RANDOM_BITS) as f64;
    Ok(Some(Settings {
        collector,
        threshold: ((1.0 - ratio) * range) as u64,
    }))
}

/// Cheap to clone. The default is off and leaves requests untouched.
#[derive(Clone, Default)]
pub struct Tracer(Option<Arc<Inner>>);

#[derive(Default)]
pub struct Exporter(Option<(JoinHandle<()>, oneshot::Sender<()>)>);

impl Tracer {
    /// Call inside the runtime. The exporter owns its connection attempts, so
    /// a missing collector never delays or fails a request.
    pub fn start(settings: Option<Settings>) -> (Self, Exporter) {
        let Some(settings) = settings else {
            return Default::default();
        };
        let (queue, receiver) = mpsc::channel(QUEUE);
        let (stop, stopped) = oneshot::channel();
        let dropped = Arc::new(AtomicU64::new(0));
        let job = export(settings.collector, receiver, stopped, dropped.clone());
        let task = tokio::spawn(job);
        let inner = Inner {
            threshold: settings.threshold,
            budget: Mutex::new(Budget {
                opened: Instant::now(),
                used: 0,
            }),
            queue,
            dropped,
        };
        (Self(Some(Arc::new(inner))), Exporter(Some((task, stop))))
    }

    /// Sampled spans that never reached a collector. None when tracing is off.
    pub fn dropped(&self) -> Option<u64> {
        self.0.as_ref().map(|t| t.dropped.load(Ordering::Relaxed))
    }
}

impl Exporter {
    /// Send what is queued, within one deadline, then give up.
    pub async fn finish(self) {
        if let Some((task, stop)) = self.0 {
            let _ = stop.send(());
            let _ = tokio::time::timeout(DEADLINE, task).await;
        }
    }
}

async fn export(
    collector: SocketAddr,
    mut queue: mpsc::Receiver<Span>,
    mut stopped: oneshot::Receiver<()>,
    dropped: Arc<AtomicU64>,
) {
    let mut tick = tokio::time::interval(INTERVAL);
    let mut batch = Vec::with_capacity(BATCH);
    let mut open = true;
    while open {
        // The bounded queue absorbs spans between ticks. Dropping the sender
        // or finishing resolves `stopped` and flushes the remainder.
        tokio::select! {
            _ = tick.tick() => {}
            _ = &mut stopped => {
                queue.close();
                open = false;
            }
        }
        loop {
            while batch.len() < BATCH {
                let Ok(span) = queue.try_recv() else { break };
                batch.push(span);
            }
            if batch.is_empty() {
                break;
            }
            let sent = tokio::time::timeout(DEADLINE, send(collector, &body(&batch))).await;
            if !matches!(sent, Ok(Ok(true))) {
                dropped.fetch_add(batch.len() as u64, Ordering::Relaxed);
            }
            batch.clear();
        }
    }
}

async fn send(collector: SocketAddr, body: &str) -> std::io::Result<bool> {
    let mut stream = TcpStream::connect(collector).await?;
    let request = format!(
        "POST /v1/traces HTTP/1.1\r\nHost: {collector}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await?;
    // Only the status class matters. Never read or log collector text.
    let mut status = [0; 10];
    stream.read_exact(&mut status).await?;
    Ok(status.starts_with(b"HTTP/1.") && status[9] == b'2')
}

fn method(method: &Method) -> &'static str {
    match *method {
        Method::GET => "GET",
        Method::POST => "POST",
        Method::PUT => "PUT",
        Method::DELETE => "DELETE",
        Method::HEAD => "HEAD",
        Method::OPTIONS => "OPTIONS",
        Method::PATCH => "PATCH",
        Method::CONNECT => "CONNECT",
        Method::TRACE => "TRACE",
        // The name defined by the HTTP semantic conventions for this case.
        _ => "_OTHER",
    }
}

/// Registered templates only. A raw path could carry an identifier.
fn route(req: &Request) -> String {
    let safe = |b: u8| b.is_ascii_graphic() && b != b'"' && b != b'\\';
    req.extensions()
        .get::<MatchedPath>()
        .map(MatchedPath::as_str)
        .filter(|s| s.len() <= 128 && s.bytes().all(safe))
        .unwrap_or("unmatched")
        .to_owned()
}

/// Install with `Router::layer` so the matched route is already known.
pub async fn observe(State(tracer): State<Tracer>, mut req: Request, next: Next) -> Response {
    let Some(inner) = tracer.0 else {
        return next.run(req).await;
    };
    let context = Context::begin(req.headers());
    let sampled = inner.sample(&context.trace, Instant::now());
    let headers = req.headers_mut();
    // Vendor state is unbounded caller data. W3C permits dropping it.
    headers.remove(TRACESTATE);
    headers.insert(TRACEPARENT, context.header(sampled));
    if !sampled {
        return next.run(req).await;
    }
    let (method, route) = (method(req.method()), route(&req));
    let (start, clock) = (SystemTime::now(), Instant::now());
    let response = next.run(req).await;
    let span = Span {
        context,
        method,
        route,
        status: response.status().as_u16(),
        start,
        elapsed: clock.elapsed(),
    };
    if inner.queue.try_send(span).is_err() {
        inner.dropped.fetch_add(1, Ordering::Relaxed);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::StatusCode, middleware, routing::get, Router};
    use tokio::net::TcpListener;
    use tower::ServiceExt;

    const TRACE: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
    const PARENT: &str = "00f067aa0ba902b7";
    const VALID: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

    fn enabled(collector: SocketAddr, ratio: &str) -> (Tracer, Exporter) {
        let address = Some(collector.to_string().into());
        Tracer::start(settings(address, Some(ratio.into())).unwrap())
    }

    fn app(tracer: &Tracer) -> Router {
        Router::new()
            .route(
                "/items/{id}",
                get(|headers: HeaderMap| async move {
                    let header = headers.get(TRACEPARENT).map(|h| h.to_str().unwrap());
                    assert!(!headers.contains_key(TRACESTATE));
                    header.unwrap_or_default().to_owned()
                }),
            )
            .route("/fail", get(|| async { StatusCode::BAD_GATEWAY }))
            .layer(middleware::from_fn_with_state(tracer.clone(), observe))
    }

    async fn call(app: &Router, uri: &str, headers: &[(&str, &str)]) -> String {
        let mut req = Request::get(uri).header("authorization", "Bearer private-token");
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        let req = req.body(Body::empty()).unwrap();
        let response = app.clone().oneshot(req).await.unwrap();
        let bytes = axum::body::to_bytes(response.into_body(), 256).await;
        String::from_utf8(bytes.unwrap().to_vec()).unwrap()
    }

    /// Accept one export and return the request.
    async fn collect(listener: &TcpListener) -> String {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut raw = String::new();
        let mut chunk = [0; 4096];
        loop {
            let n = stream.read(&mut chunk).await.unwrap();
            raw.push_str(std::str::from_utf8(&chunk[..n]).unwrap());
            let Some((head, body)) = raw.split_once("\r\n\r\n") else {
                continue;
            };
            let mut lines = head.lines();
            let length = lines.find_map(|l| l.strip_prefix("Content-Length: "));
            if body.len() == length.unwrap().parse::<usize>().unwrap() {
                stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                return raw;
            }
        }
    }

    #[test]
    fn settings_are_bounded_and_redacted() {
        assert!(settings(None, None).unwrap().is_none());
        for raw in ["0.0.0.0:4318", "192.0.2.1:4318", "127.0.0.1:0", "private"] {
            let error = settings(Some(raw.into()), None).err().unwrap();
            assert!(!error.contains("private"));
        }
        for raw in ["", "1.1", "-0.1", "NaN", "inf", "1e-3", "0.0000000001"] {
            // A bad ratio is an error even while export is off.
            assert!(settings(None, Some(raw.into())).is_err());
        }
    }

    #[test]
    fn malformed_context_starts_a_new_trace() {
        let headers = |values: &[&str]| {
            let mut map = HeaderMap::new();
            for v in values {
                map.append(TRACEPARENT, HeaderValue::from_str(v).unwrap());
            }
            map
        };
        let (trace, parent) = incoming(&headers(&[VALID])).unwrap();
        assert_eq!(
            (hex(&trace).as_str(), hex(&parent).as_str()),
            (TRACE, PARENT)
        );
        let zeros = "0".repeat(32);
        for values in [
            vec![VALID.to_owned(); 2],
            vec![VALID.replacen("00-", "01-", 1)],
            vec![VALID.to_uppercase()],
            vec![VALID.replace(TRACE, &zeros)],
            vec![VALID.replace(PARENT, &zeros[..16])],
            vec![VALID.replace("-01", "-zz")],
            vec![format!("{VALID}-private")],
            vec!["private".to_owned()],
        ] {
            let raw: Vec<_> = values.iter().map(String::as_str).collect();
            assert!(incoming(&headers(&raw)).is_none(), "{raw:?}");
            assert_ne!(hex(&Context::begin(&headers(&raw)).trace), TRACE);
        }
    }

    #[tokio::test]
    async fn propagates_and_exports_only_the_closed_attribute_set() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (tracer, exporter) = enabled(listener.local_addr().unwrap(), "1");
        let app = app(&tracer);
        let headers = [(TRACEPARENT, VALID), (TRACESTATE, "vendor=private-state")];
        let seen = call(&app, "/items/private-id?code=private-code", &headers).await;
        assert!(seen.starts_with(&format!("00-{TRACE}-")) && seen.ends_with("-01"));
        assert!(!seen.contains(PARENT));
        call(&app, "/fail", &[]).await;
        call(&app, "/private-unmatched", &[]).await;
        let (sent, ()) = tokio::join!(collect(&listener), exporter.finish());
        assert!(!sent.contains("private"));
        assert_eq!(sent.matches("\"spanId\"").count(), 3);
        for expected in [
            r#""parentSpanId":"00f067aa0ba902b7""#,
            r#""name":"GET /items/{id}""#,
            r#""name":"GET unmatched""#,
            r#""intValue":"502"}}],"status":{"code":2}"#,
        ] {
            assert!(sent.contains(expected), "{expected}");
        }
        assert_eq!(tracer.dropped(), Some(0));
    }

    #[tokio::test]
    async fn sampling_is_local_and_budgeted() {
        let offline = "127.0.0.1:1".parse().unwrap();
        // The caller's sampled flag must not force an export.
        let (none, exporter) = enabled(offline, "0");
        let seen = call(&app(&none), "/items/1", &[(TRACEPARENT, VALID)]).await;
        assert!(seen.ends_with("-00"));
        exporter.finish().await;
        assert_eq!(none.dropped(), Some(0));

        let (half, _exporter) = enabled(offline, "0.5");
        let inner = half.0.as_ref().unwrap();
        let now = Instant::now();
        // Advance the clock so only the ratio limits this loop.
        let at = |i: u64| now + Duration::from_secs(i * 2);
        let kept = (0..2000).filter(|i| inner.sample(&Uuid::new_v4().into_bytes(), at(*i)));
        assert!((800..1200).contains(&kept.count()));

        let (all, _exporter) = enabled(offline, "1");
        let inner = all.0.as_ref().unwrap();
        let kept = (0..5000).filter(|_| inner.sample(&[7; 16], now)).count();
        assert_eq!(kept, PER_SECOND as usize);
        assert!(inner.sample(&[7; 16], at(1)));
    }

    #[tokio::test]
    async fn collector_outage_never_fails_requests_and_recovers() {
        // Reserve an address, then leave it unbound.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let (tracer, exporter) = enabled(address, "1");
        let app = app(&tracer);
        call(&app, "/items/1", &[]).await;
        let failed = async {
            while tracer.dropped() != Some(1) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        let limit = Duration::from_secs(5);
        tokio::time::timeout(limit, failed).await.unwrap();
        let listener = TcpListener::bind(address).await.unwrap();
        call(&app, "/items/2", &[]).await;
        let (sent, ()) = tokio::join!(collect(&listener), exporter.finish());
        assert_eq!(sent.matches("\"spanId\"").count(), 1);
        assert_eq!(tracer.dropped(), Some(1));
    }

    #[tokio::test]
    async fn disabled_tracing_leaves_requests_alone() {
        let (tracer, exporter) = Tracer::start(None);
        assert_eq!(call(&app(&tracer), "/items/1", &[]).await, "");
        assert_eq!(tracer.dropped(), None);
        exporter.finish().await;
    }
}
