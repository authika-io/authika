use super::*;
use axum::{body::Body, http::Request};
use base64::{engine::general_purpose::STANDARD, Engine};
use std::sync::atomic::{AtomicU16, Ordering};
use tower::ServiceExt;

const OK: Result<Duration, Failure> = Ok(Duration::from_millis(7));
const DOWN: Result<Duration, Failure> = Err(Failure::Unreachable);

fn private(monitor: &Shared) -> (Private, String) {
    let mut file = Vec::new();
    let gate = Arc::new(Gate::provision("operator", &mut file).unwrap());
    let state = Private {
        monitor: monitor.clone(),
        gate,
    };
    (state, String::from_utf8(file).unwrap().trim().to_owned())
}

async fn fetch(app: Router, host: &str, path: &str, credential: Option<&str>) -> (Status, String) {
    let mut request = Request::builder().uri(path).header("host", host);
    if let Some(credential) = credential {
        let value = format!("Basic {}", STANDARD.encode(credential));
        request = request.header("authorization", value);
    }
    let response = app
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 8192)
        .await
        .unwrap();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

#[test]
fn three_failures_mean_down_and_one_success_restores() {
    let now = Instant::now();
    let mut m = Monitor::default();
    assert_eq!(m.public(now), Public::Unknown);
    m.record(0, now, DOWN);
    assert_eq!(m.public(now), Public::Unknown);
    m.record(0, now, OK);
    m.record(1, now, OK);
    for expected in [Public::Operational, Public::Operational, Public::Outage] {
        m.record(0, now, DOWN);
        assert_eq!(m.public(now), expected);
    }
    m.record(0, now, OK);
    assert_eq!(m.public(now), Public::Operational);
    for _ in 0..FAILURES {
        m.record(1, now, Err(Failure::UnexpectedStatus(503)));
    }
    assert_eq!(m.public(now), Public::Degraded);
    // If the checks themselves stop, the last answer expires.
    let later = now + STALE;
    assert_eq!(m.public(later), Public::Degraded);
    assert_eq!(m.public(later + Duration::from_secs(1)), Public::Unknown);
}

#[tokio::test]
async fn public_pages_disclose_only_the_component_state() {
    let monitor = Shared::default();
    for _ in 0..FAILURES {
        for index in 0..2 {
            let failure = Err(Failure::UnexpectedStatus(503));
            monitor
                .write()
                .unwrap()
                .record(index, Instant::now(), failure);
        }
    }
    let (status, body) = fetch(public(monitor.clone()), PUBLIC, "/status.json", None).await;
    assert_eq!(status, Status::OK);
    assert_eq!(body, "{\"component\":\"identity\",\"status\":\"outage\"}");
    let (_, html) = fetch(public(monitor.clone()), PUBLIC, "/", None).await;
    assert!(html.contains("Outage. Sign-in is unavailable."));
    for hidden in ["503", "8080", "127.0.0.1", "health", "ready", "latency"] {
        assert!(!html.contains(hidden) && !body.contains(hidden), "{hidden}");
    }
    // A credential gains nothing on the public listener.
    let (_, credential) = private(&monitor);
    for path in ["/internal", "/detail", "/health/ready"] {
        let (status, _) = fetch(public(monitor.clone()), PUBLIC, path, Some(&credential)).await;
        assert_eq!(status, Status::NOT_FOUND);
    }
}

#[tokio::test]
async fn internal_detail_requires_the_operator_credential() {
    let monitor = Shared::default();
    monitor.write().unwrap().record(0, Instant::now(), OK);
    let failure = Err(Failure::UnexpectedStatus(503));
    monitor.write().unwrap().record(1, Instant::now(), failure);
    let (state, credential) = private(&monitor);
    for wrong in [None, Some("operator:"), Some("operator:AAAA"), Some("x")] {
        let (status, body) = fetch(internal(state.clone()), INTERNAL, "/", wrong).await;
        assert_eq!(status, Status::UNAUTHORIZED);
        assert!(!body.contains("health"));
    }
    let app = internal(state.clone());
    let (status, _) = fetch(app, PUBLIC, "/", Some(&credential)).await;
    assert_eq!(status, Status::FORBIDDEN);
    let (status, body) = fetch(internal(state), INTERNAL, "/", Some(&credential)).await;
    assert_eq!(status, Status::OK);
    for expected in [
        "\"path\":\"/health/ready\"",
        "\"consecutive_failures\":1",
        "\"last_failure\":{\"unexpected_status\":503}",
        "\"latency_ms\":7",
    ] {
        assert!(body.contains(expected), "{body}");
    }
}

/// A target whose status code can change while it runs.
async fn target(code: Arc<AtomicU16>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buffer = [0; 512];
            let _ = stream.read(&mut buffer).await;
            let reply = match code.load(Ordering::SeqCst) {
                0 => "not http".to_owned(),
                code => format!("HTTP/1.1 {code} X\r\nLocation: http://10.0.0.1/\r\n\r\n"),
            };
            let _ = stream.write_all(reply.as_bytes()).await;
        }
    });
    address
}

#[tokio::test]
async fn follows_a_real_outage_and_recovery() {
    let code = Arc::new(AtomicU16::new(200));
    let address = target(code.clone()).await;
    let monitor = Shared::default();
    poll(&monitor, address).await;
    assert_eq!(current(&monitor), Public::Operational);
    // Redirects, server errors and malformed replies all count as failures.
    for (value, failure) in [
        (307, Failure::UnexpectedStatus(307)),
        (500, Failure::UnexpectedStatus(500)),
        (0, Failure::Malformed),
    ] {
        code.store(value, Ordering::SeqCst);
        assert_eq!(probe(address, PATHS[0]).await, Err(failure));
        poll(&monitor, address).await;
    }
    assert_eq!(current(&monitor), Public::Outage);
    code.store(200, Ordering::SeqCst);
    poll(&monitor, address).await;
    assert_eq!(current(&monitor), Public::Operational);
}

#[tokio::test]
async fn a_hung_or_closed_target_never_blocks_the_pages() {
    let hung = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = hung.local_addr().unwrap();
    let monitor = Shared::default();
    let slow = {
        let monitor = monitor.clone();
        tokio::spawn(async move { poll(&monitor, address).await })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    let page = fetch(public(monitor.clone()), PUBLIC, "/status.json", None);
    let (status, body) = tokio::time::timeout(Duration::from_millis(500), page)
        .await
        .unwrap();
    assert!(status == Status::OK && body.contains("unknown"));
    slow.await.unwrap();
    let last = monitor.read().unwrap().checks[0].last.unwrap().1;
    assert_eq!(last, Err(Failure::Timeout));
    drop(hung);
    assert_eq!(probe(address, PATHS[0]).await, Err(Failure::Unreachable));
}
