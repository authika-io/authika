use super::*;
use axum::{body::Body, http::Request};
use base64::{engine::general_purpose::STANDARD, Engine};
use tower::ServiceExt;

fn setup() -> (Shared, Vec<String>) {
    let mut file = Vec::new();
    let realms = provision(&mut file).unwrap();
    let lines = String::from_utf8(file).unwrap();
    (
        Arc::new(Mutex::new(realms)),
        lines.lines().map(str::to_owned).collect(),
    )
}

async fn fetch(realms: &Shared, path: &str, credential: Option<&str>) -> (Status, String) {
    let mut request = Request::builder().uri(path).header("host", HOST);
    if let Some(credential) = credential {
        let value = format!("Basic {}", STANDARD.encode(credential));
        request = request.header("authorization", value);
    }
    let response = app(realms.clone())
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.headers()["cache-control"], "no-store");
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 16_384)
        .await
        .unwrap();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

#[tokio::test]
async fn shows_actions_partial_totals_and_missing_data() {
    let (realms, credentials) = setup();
    let (status, east) = fetch(&realms, "/east", Some(&credentials[0])).await;
    assert_eq!(status, Status::OK);
    for expected in [
        "Failed logins</th><td>At least 24</td><td class=\"act\">Action needed",
        "Failed admin changes</th><td>0</td><td class=\"normal\">Normal",
        "Audit integrity faults</th><td>0</td>",
        "Events waiting for SIEM</th><td>26</td>",
    ] {
        assert!(east.contains(expected), "{expected}");
    }
    let (_, west) = fetch(&realms, "/west", Some(&credentials[1])).await;
    assert!(west.contains("Failed logins</th><td>No data</td><td class=\"unknown\">Unknown"));
    assert!(west.contains("Open alerts</th><td>0</td>"));
    // Neither page contains an identifier or a credential.
    for realm in realms.lock().unwrap().iter() {
        for page in [&east, &west] {
            assert!(!page.contains(&realm.reader.realm.to_string()));
            assert!(!page.contains(&realm.reader.user.to_string()));
        }
    }
    assert!(!east.contains(credentials[0].split_once(':').unwrap().1));
}

#[tokio::test]
async fn denies_missing_wrong_and_foreign_credentials() {
    let (realms, credentials) = setup();
    let mixed = credentials[0].replace("east:", "west:");
    for credential in [None, Some("east:"), Some("malformed"), Some(mixed.as_str())] {
        let (status, body) = fetch(&realms, "/east", credential).await;
        assert_eq!(status, Status::UNAUTHORIZED);
        assert!(!body.contains("Failed logins"));
    }
    for path in ["/west", "/unknown"] {
        let (status, body) = fetch(&realms, path, Some(&credentials[0])).await;
        assert_eq!((status, body.as_str()), (Status::FORBIDDEN, ""));
    }
    let rebound = Request::builder()
        .uri("/east")
        .header("host", "attacker.example")
        .body(Body::empty())
        .unwrap();
    let response = app(realms).oneshot(rebound).await.unwrap();
    assert_eq!(response.status(), Status::FORBIDDEN);
}

#[tokio::test]
async fn failure_is_an_error_and_concurrent_views_agree() {
    let (realms, credentials) = setup();
    let (a, b) = tokio::join!(
        fetch(&realms, "/east", Some(&credentials[0])),
        fetch(&realms, "/east", Some(&credentials[0]))
    );
    assert_eq!(a, b);
    let poison = realms.clone();
    let _ = std::thread::spawn(move || {
        let _guard = poison.lock().unwrap();
        panic!("synthetic outage");
    })
    .join();
    let (status, body) = fetch(&realms, "/east", Some(&credentials[0])).await;
    assert_eq!((status, body.as_str()), (Status::SERVICE_UNAVAILABLE, ""));
}
