use super::*;
use axum::{
    body::{to_bytes, Body},
    http::HeaderMap,
};
use tower::ServiceExt;

const USER: &str = r#""schemas":["urn:ietf:params:scim:schemas:core:2.0:User"]"#;
const PATCH: &str = r#""schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"]"#;
const JSON: &str = "application/scim+json";

struct Reply {
    status: u16,
    headers: HeaderMap,
    body: String,
}
impl Reply {
    #[track_caller]
    fn is(self, status: u16, kind: &str) {
        assert_eq!(self.status, status, "{}", self.body);
        let kind = match kind {
            "" => String::new(),
            kind => format!(r#","scimType":"{kind}""#),
        };
        let want = format!(
            r#"{{"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"status":"{status}"{kind}}}"#
        );
        assert_eq!(self.body, want);
    }
    fn etag(&self) -> &str {
        self.headers["etag"].to_str().unwrap()
    }
}

struct Fixture {
    tenants: Shared,
    /// Base path and token of the two writers and the east reader.
    east: (String, String),
    west: (String, String),
    reader: String,
}

impl Fixture {
    fn new() -> Self {
        let mut file = Vec::new();
        let tenants = provision(&mut file).unwrap();
        let text = String::from_utf8(file).unwrap();
        let rows: Vec<Vec<&str>> = text.lines().map(|l| l.split(' ').collect()).collect();
        let pair = |n: usize| {
            let base = rows[n][1].strip_prefix(ORIGIN).unwrap();
            (base.to_owned(), rows[n][2].to_owned())
        };
        assert!(rows[1][0] == "east-read" && rows[2][0] == "west-write");
        Self {
            tenants: Arc::new(Mutex::new(tenants)),
            east: pair(0),
            reader: pair(1).1,
            west: pair(2),
        }
    }

    async fn raw(&self, request: Request) -> Reply {
        let response = app(self.tenants.clone()).oneshot(request).await.unwrap();
        let (parts, body) = response.into_parts();
        let body = to_bytes(body, 1 << 20).await.unwrap();
        assert_eq!(parts.headers["cache-control"], "no-store");
        if !body.is_empty() {
            assert_eq!(parts.headers["content-type"], JSON);
        }
        Reply {
            status: parts.status.as_u16(),
            headers: parts.headers,
            body: String::from_utf8(body.to_vec()).unwrap(),
        }
    }

    async fn send(&self, method: &str, path: &str, body: &str, extra: &[(&str, &str)]) -> Reply {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("{}{path}", self.east.0))
            .header("host", HOST);
        let bearer = format!("Bearer {}", self.east.1);
        let mut headers = vec![("authorization", bearer.as_str()), ("content-type", JSON)];
        headers.retain(|(name, _)| !extra.iter().any(|(n, _)| n == name));
        for (name, value) in headers.iter().chain(extra) {
            request = request.header(*name, *value);
        }
        self.raw(request.body(Body::from(body.to_owned())).unwrap())
            .await
    }

    async fn create(&self, fields: &str) -> Reply {
        let body = format!("{{{USER},{fields}}}");
        self.send("POST", "/Users", &body, &[]).await
    }

    async fn patch(&self, path: &str, operations: &str, extra: &[(&str, &str)]) -> Reply {
        let body = format!(r#"{{{PATCH},"Operations":[{operations}]}}"#);
        self.send("PATCH", path, &body, extra).await
    }

    /// Create a user and return its path below the connection.
    async fn user(&self, name: &str) -> String {
        let made = self.create(&format!(r#""userName":"{name}""#)).await;
        assert_eq!(made.status, 201, "{}", made.body);
        let location = made.headers["location"].to_str().unwrap();
        let base = format!("{ORIGIN}{}", self.east.0);
        location.strip_prefix(&base).unwrap().to_owned()
    }

    fn directory<T>(&self, edit: impl FnOnce(&mut Accounts) -> T) -> T {
        edit(&mut self.tenants.lock().unwrap()[0].accounts)
    }
}

#[tokio::test]
async fn create_read_and_delete_use_standard_representations() {
    let f = Fixture::new();
    let made = f
        .create(
            r#""id":"ignored","meta":{"version":"x"},"userName":"Alice","externalId":"hr-1",
            "displayName":"A \"quoted\" name","emails":[{"value":"a@example.invalid","type":"work","primary":true}]"#,
        )
        .await;
    assert_eq!(made.status, 201);
    assert_eq!(made.etag(), "W/\"1\"");
    let location = made.headers["location"].to_str().unwrap();
    let id = location.rsplit('/').next().unwrap();
    assert_eq!(
        made.body,
        format!(
            r#"{{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"id":"{id}","externalId":"hr-1","userName":"Alice","displayName":"A \"quoted\" name","emails":[{{"value":"a@example.invalid","type":"work"}}],"active":true,"meta":{{"resourceType":"User","location":"{location}","version":"W/\"1\""}}}}"#
        )
    );
    let path = format!("/Users/{id}");
    let read = f.send("GET", &path, "", &[]).await;
    assert!(read.status == 200 && read.body == made.body && read.etag() == made.etag());

    let gone = f.send("DELETE", &path, "", &[]).await;
    assert!(gone.status == 204 && gone.body.is_empty());
    assert_eq!(f.directory(|d| d.ended), 1);
    f.send("GET", &path, "", &[]).await.is(404, "");
    f.send("DELETE", &path, "", &[]).await.is(404, "");
    // The directory keeps the login of a closed account reserved.
    f.create(r#""userName":"alice""#)
        .await
        .is(409, "uniqueness");
}

#[tokio::test]
async fn malformed_json_and_resources_are_rejected_without_echo() {
    let f = Fixture::new();
    for body in [
        "",
        "{",
        "{} {}",
        r#"{"userName":"a","userName":"b"}"#,
        r#"{"userName":"a","USERNAME":"b"}"#,
        &"[".repeat(5000),
    ] {
        let reply = f.send("POST", "/Users", body, &[]).await;
        reply.is(400, "invalidSyntax");
    }
    let bare = r#"{"userName":"a"}"#;
    let wrong = r#"{"schemas":["urn:example"],"userName":"a"}"#;
    for body in ["null", "[]", "1", "{}", bare, wrong] {
        let reply = f.send("POST", "/Users", body, &[]).await;
        reply.is(400, "invalidValue");
    }
    for fields in [
        r#""userName":7"#,
        r#""userName":["a"]"#,
        r#""userName":"a","password":"sensitive""#,
        r#""userName":"a","name":{"givenName":"sensitive"}"#,
        r#""userName":"a","groups":[]"#,
        r#""userName":"a","active":"False""#,
        r#""userName":"a","emails":"a@example.invalid""#,
        r#""userName":"a","emails":[{"type":"work"}]"#,
        r#""userName":"a","emails":[{"value":"a@example.invalid","type":"home"}]"#,
        r#""userName":"a","emails":[{"value":"a@example.invalid","other":1}]"#,
        r#""userName":"a","emails":[{"value":"a@example.invalid"},{"value":"b@example.invalid"}]"#,
    ] {
        f.create(fields).await.is(400, "invalidValue");
    }
    assert_eq!(f.directory(|d| d.logins.len()), 1);
    f.create(r#""userName":"a","emails":[],"externalId":null"#)
        .await;
    assert_eq!(f.directory(|d| d.logins.len()), 2);
}

#[tokio::test]
async fn media_type_size_and_method_are_checked() {
    let f = Fixture::new();
    let body = format!(r#"{{{USER},"userName":"a"}}"#);
    let text = [("content-type", "text/plain")];
    f.send("POST", "/Users", &body, &text).await.is(415, "");
    let large = format!("{body}{}", " ".repeat(MAX_BODY));
    f.send("POST", "/Users", &large, &[]).await.is(413, "");
    let plain = [("content-type", "application/json")];
    assert_eq!(f.send("POST", "/Users", &body, &plain).await.status, 201);
    for (method, path) in [("PUT", "/Users"), ("POST", "/Users/x"), ("GET", "/Bulk")] {
        let reply = f.send(method, path, "", &[]).await;
        reply.is(if path == "/Bulk" { 404 } else { 405 }, "");
    }
    let other = [("host", "attacker.invalid")];
    let mut request = Request::get(format!("{}/Users", f.east.0));
    for (name, value) in other {
        request = request.header(name, value);
    }
    let reply = f.raw(request.body(Body::empty()).unwrap()).await;
    assert_eq!(reply.status, 403);
}

#[tokio::test]
async fn credentials_are_checked_before_the_body_and_look_the_same() {
    let f = Fixture::new();
    let path = f.user("alice").await;
    let reader = format!("Bearer {}", f.reader);
    let short = format!("Bearer {}", &f.east.1[1..]);
    let foreign = format!("Bearer {}", f.west.1);
    let basic = format!("Basic {}", f.east.1);
    for value in [
        "", "Bearer", "Bearer ", "Bearer !", &short, &foreign, &basic,
    ] {
        // The malformed body would give 400 if it were read.
        let auth = [("authorization", value)];
        for (method, path) in [("POST", "/Users"), ("GET", "/Users"), ("DELETE", &path)] {
            let reply = f.send(method, path, "{", &auth).await;
            assert_eq!(reply.headers["www-authenticate"], "Bearer");
            reply.is(401, "");
        }
    }
    let twice = [("authorization", &*reader), ("authorization", &*reader)];
    f.send("GET", "/Users", "", &twice).await.is(401, "");

    let auth = [("authorization", &*reader)];
    assert_eq!(f.send("GET", &path, "", &auth).await.status, 200);
    for (method, path) in [
        ("POST", "/Users"),
        ("PUT", &path),
        ("PATCH", &path),
        ("DELETE", &path),
    ] {
        f.send(method, path, "{", &auth).await.is(403, "");
    }
}

#[tokio::test]
async fn realms_and_connections_are_isolated() {
    let f = Fixture::new();
    let path = f.user("alice").await;
    let (west, token) = &f.west;
    let call = |uri: String, token: &str| {
        Request::get(uri)
            .header("host", HOST)
            .header("authorization", format!("bearer {token}"))
            .body(Body::empty())
            .unwrap()
    };
    f.raw(call(format!("{west}{path}"), token))
        .await
        .is(404, "");
    let list = f.raw(call(format!("{west}/Users"), token)).await;
    assert!(list.body.contains(r#""totalResults":0"#));
    // A valid token never works on another, mixed or unknown route.
    let connection = west.rsplit('/').next().unwrap();
    for base in [
        f.east.0.clone(),
        format!("/scim/v2/east/{connection}"),
        format!("/scim/v2/north/{connection}"),
        format!("/scim/v2/west/{}", Uuid::new_v4()),
        "/scim/v2/west/invalid".into(),
    ] {
        f.raw(call(format!("{base}/Users"), token))
            .await
            .is(401, "");
    }
    f.tenants.lock().unwrap()[0].state = RealmState::Disabled;
    f.send("GET", &path, "", &[]).await.is(401, "");
}

#[tokio::test]
async fn patch_accepts_paths_and_partial_objects() {
    let f = Fixture::new();
    let path = f.user("alice").await;
    let changed = f
        .patch(
            &path,
            r#"{"op":"Replace","value":{"displayName":"New","active":false}},
               {"op":"add","path":"emails","value":[{"value":"a@example.invalid"}]},
               {"op":"replace","path":"externalId","value":"x"}"#,
            &[],
        )
        .await;
    assert_eq!(changed.status, 200, "{}", changed.body);
    assert_eq!(changed.etag(), "W/\"2\"");
    for part in [
        r#""displayName":"New""#,
        r#""active":false"#,
        r#""externalId":"x""#,
        "a@example.invalid",
    ] {
        assert!(changed.body.contains(part), "{part}");
    }
    assert_eq!(f.directory(|d| d.ended), 1);
    let work =
        r#"{"op":"replace","path":"emails[type eq \"work\"].value","value":"b@example.invalid"}"#;
    assert!(f.patch(&path, work, &[]).await.body.contains("b@example"));
    let clear = r#"{"op":"remove","path":"emails"},{"op":"remove","path":"externalId"}"#;
    let cleared = f.patch(&path, clear, &[]).await;
    assert!(!cleared.body.contains("emails") && !cleared.body.contains("externalId"));

    for (operation, kind) in [
        (r#"{"op":"remove"}"#, "noTarget"),
        (
            r#"{"op":"move","path":"active","value":true}"#,
            "invalidSyntax",
        ),
        (r#"{"path":"active","value":true}"#, "invalidSyntax"),
        (
            r#"{"op":"add","path":"active","value":true,"x":1}"#,
            "invalidSyntax",
        ),
        (r#"{"op":"add","path":7,"value":true}"#, "invalidSyntax"),
        ("7", "invalidSyntax"),
        (r#"{"op":"add","value":true}"#, "invalidValue"),
        (r#"{"op":"add","path":"active"}"#, "invalidValue"),
        (r#"{"op":"add","path":"active","value":{}}"#, "invalidValue"),
        (
            r#"{"op":"add","path":"roles","value":"admin"}"#,
            "invalidPath",
        ),
        (r#"{"op":"add","path":"id","value":"x"}"#, "mutability"),
        (r#"{"op":"remove","path":"userName"}"#, "mutability"),
        ("", "invalidValue"),
    ] {
        f.patch(&path, operation, &[]).await.is(400, kind);
    }
    let wrong = format!(r#"{{{USER},"Operations":[{{"op":"remove","path":"emails"}}]}}"#);
    f.send("PATCH", &path, &wrong, &[])
        .await
        .is(400, "invalidValue");
}

#[tokio::test]
async fn conflicts_and_stale_versions_change_nothing() {
    let f = Fixture::new();
    let alice = f.user("alice").await;
    let bob = f.user("bob").await;
    f.create(r#""userName":"ALICE""#)
        .await
        .is(409, "uniqueness");
    f.create(r#""userName":"local-admin""#)
        .await
        .is(409, "uniqueness");
    let rename = r#"{"op":"replace","path":"displayName","value":"x"},
                    {"op":"replace","path":"userName","value":"alice"}"#;
    f.patch(&bob, rename, &[]).await.is(409, "uniqueness");
    assert_eq!(f.send("GET", &bob, "", &[]).await.etag(), "W/\"1\"");

    let edit = r#"{"op":"replace","path":"displayName","value":"x"}"#;
    let current = [("if-match", "W/\"1\"")];
    assert_eq!(f.patch(&alice, edit, &current).await.status, 200);
    let put = format!(r#"{{{USER},"userName":"alice"}}"#);
    for tag in ["W/\"1\"", "1", "\"x\"", "W/\"2\", W/\"3\"", ""] {
        let stale = [("if-match", tag)];
        f.patch(&alice, edit, &stale).await.is(412, "");
        f.send("PUT", &alice, &put, &stale).await.is(412, "");
        f.send("DELETE", &alice, "", &stale).await.is(412, "");
    }
    let replaced = f.send("PUT", &alice, &put, &[("if-match", "*")]).await;
    assert_eq!(replaced.etag(), "W/\"3\"");
    assert!(!replaced.body.contains("displayName"));
}

#[tokio::test]
async fn lists_filter_and_page_with_strict_parameters() {
    let f = Fixture::new();
    for name in ["alice", "bob", "carol"] {
        f.user(name).await;
    }
    let list = |query: &'static str| {
        let f = &f;
        async move { f.send("GET", &format!("/Users{query}"), "", &[]).await }
    };
    let found = list("?filter=userName%20eq%20%22BOB%22").await;
    assert!(found.body.starts_with(
        r#"{"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],"totalResults":1,"startIndex":1,"itemsPerPage":1,"Resources":[{"#
    ));
    assert!(found.body.contains(r#""userName":"bob""#));
    for (query, counts) in [
        ("", r#""totalResults":3,"startIndex":1,"itemsPerPage":3"#),
        (
            "?startIndex=3&count=5",
            r#""totalResults":3,"startIndex":3,"itemsPerPage":1"#,
        ),
        (
            "?startIndex=-4&count=-1",
            r#""totalResults":3,"startIndex":1,"itemsPerPage":0"#,
        ),
    ] {
        assert!(list(query).await.body.contains(counts), "{query}");
    }
    list("?filter=userName%20gt%20%22a%22")
        .await
        .is(400, "invalidFilter");
    for query in [
        "?count=x",
        "?count=1&count=2",
        "?sortBy=userName",
        "?attributes=userName",
    ] {
        list(query).await.is(400, "invalidValue");
    }
}

#[tokio::test]
async fn configuration_states_only_supported_features() {
    let f = Fixture::new();
    let reply = f.send("GET", "/ServiceProviderConfig", "", &[]).await;
    assert_eq!(reply.status, 200);
    for part in [
        r#""patch":{"supported":true}"#,
        r#""bulk":{"supported":false,"maxOperations":0,"maxPayloadSize":0}"#,
        r#""filter":{"supported":true,"maxResults":100}"#,
        r#""changePassword":{"supported":false}"#,
        r#""sort":{"supported":false}"#,
        r#""etag":{"supported":true}"#,
        r#""type":"oauthbearertoken""#,
    ] {
        assert!(reply.body.contains(part), "{part}");
    }
    let none = [("authorization", "")];
    let reply = f.send("GET", "/ServiceProviderConfig", "", &none).await;
    reply.is(401, "");
}

#[tokio::test]
async fn outage_is_retryable_and_leaves_no_trace() {
    let f = Fixture::new();
    let path = f.user("alice").await;
    f.directory(|d| d.down = true);
    f.create(r#""userName":"bob""#).await.is(503, "");
    f.send("DELETE", &path, "", &[]).await.is(503, "");
    f.directory(|d| d.down = false);
    assert_eq!(f.send("GET", &path, "", &[]).await.etag(), "W/\"1\"");
    f.user("bob").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn competing_requests_have_one_winner() {
    let f = Arc::new(Fixture::new());
    let race = |make: fn(Arc<Fixture>, String) -> tokio::task::JoinHandle<u16>, path: String| {
        let tasks = [make(f.clone(), path.clone()), make(f.clone(), path)];
        async move {
            let mut statuses = vec![];
            for task in tasks {
                statuses.push(task.await.unwrap());
            }
            statuses.sort();
            statuses
        }
    };
    let create = |f: Arc<Fixture>, _| {
        tokio::spawn(async move { f.create(r#""userName":"alice""#).await.status })
    };
    assert_eq!(race(create, String::new()).await, [201, 409]);
    let path = f.user("bob").await;
    let edit = |f: Arc<Fixture>, path: String| {
        tokio::spawn(async move {
            let off = r#"{"op":"replace","path":"active","value":false}"#;
            let current = [("if-match", "W/\"1\"")];
            f.patch(&path, off, &current).await.status
        })
    };
    assert_eq!(race(edit, path).await, [200, 412]);
}
