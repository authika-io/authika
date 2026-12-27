use super::*;
use axum::body::{to_bytes, Body};
use tower::ServiceExt;

const PEOPLE: [&str; 4] = ["proposer", "reviewer", "operator", "auditor"];

struct Client {
    router: Router,
    service: Arc<Service>,
    credentials: HashMap<String, String>,
}

/// Requires TLS, because the example has no plaintext database path.
async fn client() -> Client {
    let url = std::env::var("AUTHIKA_TEST_TLS_DATABASE_URL").unwrap();
    let mut buffer = Vec::new();
    let service = provision(connect(&url).await.unwrap(), &mut buffer)
        .await
        .unwrap();
    let service = Arc::new(service);
    let credentials = String::from_utf8(buffer)
        .unwrap()
        .lines()
        .map(|line| (line.split_once(':').unwrap().0.into(), line.into()))
        .collect();
    Client {
        router: app(service.clone()),
        service,
        credentials,
    }
}

impl Client {
    async fn raw(&self, path: &str, body: String) -> (Status, String) {
        let request = Request::post(path)
            .header("host", HOST)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap();
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        assert_eq!(response.headers()["cache-control"], "no-store");
        assert_eq!(response.headers()["referrer-policy"], "same-origin");
        let bytes = to_bytes(response.into_body(), 65536).await.unwrap();
        (status, String::from_utf8(bytes.to_vec()).unwrap())
    }

    async fn send(&self, path: &str, person: &str, body: &str) -> (Status, String) {
        let credential = &self.credentials[person];
        let (status, text) = self
            .raw(path, format!("credential={credential}&{body}"))
            .await;
        assert!(!text.contains(credential.split_once(':').unwrap().1));
        (status, text)
    }

    async fn api(&self, person: &str, body: &str) -> (Status, String) {
        self.send("/api", person, body).await
    }
}

/// Percent-encode everything outside the unreserved set.
fn encode(value: &str) -> String {
    value
        .bytes()
        .map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'.' | b'_' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn document(target: Uuid, login: &str) -> String {
    encode(&format!(
        r#"{{"version":1,"issuer":"https://legacy.example.test","entries":[
          {{"kind":"user","source":"u1","target":"{target}","value":"{login}"}},
          {{"kind":"client","source":"c1","target":"portal","value":"https://app.example.test/return"}}]}}"#
    ))
}

fn text<'a>(json: &'a str, key: &str) -> &'a str {
    json.split_once(&format!("\"{key}\":\""))
        .unwrap()
        .1
        .split('"')
        .next()
        .unwrap()
}

fn error(code: &str) -> String {
    format!("{{\"error\":\"{code}\"}}")
}

#[test]
fn documents_are_strict() {
    let id = Uuid::new_v4();
    let row = format!(r#"{{"kind":"user","source":"u","target":"{id}","value":"aster"}}"#);
    let wrap = |version: &str, rows: &str| {
        format!(r#"{{"version":{version},"issuer":"https://a.test","entries":[{rows}]}}"#)
    };
    assert!(draft(&wrap("1", &row)).is_ok());
    for bad in [
        String::new(),
        "private".into(),
        wrap("2", &row),
        wrap("true", &row),
        wrap(
            "1",
            &row.replace("aster\"", "aster\",\"password\":\"private\""),
        ),
        wrap("1", &row.replace("aster\"", "aster\",\"value\":\"birch\"")),
        wrap("1", &row.replace("user", "role")),
        wrap("1", &row.replace(&id.to_string(), "account1")),
        wrap("1", &row.replace(&id.to_string(), &id.simple().to_string())),
        wrap("1", &row).replace("\"entries\"", "\"apply\":true,\"entries\""),
    ] {
        assert_eq!(draft(&bad).err(), Some(INVALID), "{bad}");
    }
}

#[test]
fn only_the_loopback_origin_is_served() {
    let headers = |host: &str, origin: Option<&str>| {
        let mut map = HeaderMap::new();
        map.insert("host", host.parse().unwrap());
        if let Some(origin) = origin {
            map.insert("origin", origin.parse().unwrap());
        }
        map
    };
    assert!(trusted(&headers(HOST, None)));
    assert!(trusted(&headers(HOST, Some("http://127.0.0.1:8083"))));
    assert!(!trusted(&headers(HOST, Some("http://foreign.invalid"))));
    assert!(!trusted(&headers("foreign.invalid", None)));
    assert!(!trusted(&HeaderMap::new()));
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL with TLS and the migration fixture"]
async fn review_apply_and_rollback() {
    let c = client().await;
    let doc = document(Uuid::new_v4(), "aster");
    let propose = format!("realm=east&operation=propose&document={doc}");
    let (status, reply) = c.api("east-proposer", &propose).await;
    assert_eq!(status, Status::OK, "{reply}");
    let (job, plan) = (
        text(&reply, "job").to_owned(),
        text(&reply, "plan").to_owned(),
    );
    let on = |operation: &str| format!("realm=east&operation={operation}&job={job}&plan={plan}");

    let (status, view) = c.api("east-reviewer", &on("view")).await;
    assert_eq!(status, Status::OK);
    assert!(view.contains("\"conflicts\":0") && view.contains("\"stale\":false"));
    assert!(view.contains("\"value\":\"aster\"") && text(&view, "plan") == plan);

    // Every person, both realms, every changing operation.
    for (operation, allowed) in [
        ("approve", "reviewer"),
        ("apply", "operator"),
        ("rollback", "operator"),
    ] {
        for person in PEOPLE {
            for realm in ["east", "west"] {
                if realm == "west" || person != allowed {
                    let who = format!("{realm}-{person}");
                    assert_eq!(
                        c.api(&who, &on(operation)).await,
                        (Status::FORBIDDEN, error("denied")),
                        "{who} {operation}"
                    );
                }
            }
        }
        // A plan ID other than the reviewed one, then two equal requests at once.
        let who = format!("east-{allowed}");
        let other = on(operation).replace(&plan, &"0".repeat(64));
        assert_eq!(
            c.api(&who, &other).await,
            (Status::CONFLICT, error("stale"))
        );
        let body = on(operation);
        let (a, b) = tokio::join!(c.api(&who, &body), c.api(&who, &body));
        assert_eq!((a.0, b.0), (Status::OK, Status::OK));
        assert_ne!(a.1, b.1);
    }
    // West staff naming their own realm still cannot see the job.
    let (status, _) = c
        .api("west-reviewer", &on("view").replace("east", "west"))
        .await;
    assert_eq!(status, Status::FORBIDDEN);

    let (status, events) = c.api("east-auditor", "realm=east&operation=history").await;
    assert_eq!(status, Status::OK);
    assert!(events.contains("\"action\":\"rollback\",\"outcome\":\"committed\""));
    for private in ["aster", "portal", "example.test", &plan] {
        assert!(!events.contains(private));
    }
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL with TLS and the migration fixture"]
async fn stale_conflicting_and_malformed_requests() {
    let c = client().await;
    let doc = document(Uuid::new_v4(), "reviewer");
    let (_, reply) = c
        .api(
            "east-proposer",
            &format!("realm=east&operation=propose&document={doc}"),
        )
        .await;
    let on = |operation: &str| {
        format!(
            "realm=east&operation={operation}&job={}&plan={}",
            text(&reply, "job"),
            text(&reply, "plan")
        )
    };
    let (_, page) = c.send("/", "east-reviewer", &on("view")).await;
    assert!(page.contains("Conflicts 1.") && page.contains("already exists"));
    assert!(page.contains("role=\"status\"") && page.contains("<th scope=\"col\">"));
    assert_eq!(
        c.api("east-reviewer", &on("approve")).await,
        (Status::CONFLICT, error("conflict"))
    );
    let scope = RealmScope::for_route(c.service.realms["east"], c.service.realms["east"]).unwrap();
    let late = RealmUser {
        realm: c.service.realms["east"],
        user: Uuid::new_v4(),
    };
    c.service
        .repository
        .create_user(scope, late, "late")
        .await
        .unwrap();
    let (status, page) = c.send("/", "east-reviewer", &on("approve")).await;
    assert_eq!(status, Status::CONFLICT);
    assert!(page.contains("changed after review"));

    for body in [
        "realm=east&operation=view&job=1",
        "realm=east&operation=approve&job=&plan=",
        "realm=east&operation=remove",
        "realm=east&operation=view&duty=review",
        "realm=east&realm=west&operation=view",
        "realm=east&operation=propose&document=private",
    ] {
        let (status, reply) = c.api("east-proposer", body).await;
        assert_eq!(
            (status, reply),
            (Status::BAD_REQUEST, error("invalid")),
            "{body}"
        );
    }
    for credential in ["", "east-reviewer", "east-reviewer:AAAA", "nobody:AAAA"] {
        let body = format!("credential={credential}&{}", on("view"));
        assert_eq!(
            c.raw("/api", body).await,
            (Status::UNAUTHORIZED, error("unauthorized"))
        );
    }
    let (status, _) = c.api("east-proposer", &"x".repeat(70_000)).await;
    assert_eq!(status, Status::BAD_REQUEST);
}
