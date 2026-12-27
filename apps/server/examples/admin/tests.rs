use super::*;
use axum::body::{to_bytes, Body};
use tower::ServiceExt;

fn fixture() -> (Router, Vec<String>) {
    let mut buffer = Vec::new();
    let directory = provision(&mut buffer).unwrap();
    let credentials = String::from_utf8(buffer)
        .unwrap()
        .lines()
        .map(String::from)
        .collect();
    (app(directory), credentials)
}

async fn send(router: &Router, path: &str, cred: &str, body: &str) -> (Status, String) {
    let request = Request::post(path)
        .header("host", HOST)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(format!("credential={cred}&{body}")))
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    assert_eq!(response.headers()["cache-control"], "no-store");
    let text =
        String::from_utf8(to_bytes(response.into_body(), 8192).await.unwrap().to_vec()).unwrap();
    assert!(!text.contains(cred));
    (status, text)
}

async fn check(router: &Router, cred: &str, body: &str, status: Status) -> String {
    let (actual, text) = send(router, "/api", cred, body).await;
    assert_eq!(actual, status);
    if actual == Status::OK && text != "null" {
        return text
            .split_once("\"version\":\"")
            .unwrap()
            .1
            .split('"')
            .next()
            .unwrap()
            .into();
    }
    text
}

#[tokio::test]
async fn tenant_and_permission_matrix() {
    let (router, c) = fixture();
    for kind in ["realm", "client", "user"] {
        let target = format!("realm=east&kind={kind}&id=east");
        if kind != "realm" {
            check(
                &router,
                &c[1],
                &format!("{target}&operation=create&label=first"),
                Status::OK,
            )
            .await;
        }
        let version = check(
            &router,
            &c[3],
            &format!("{target}&operation=read"),
            Status::OK,
        )
        .await;
        for op in ["create", "read", "update", "enable", "disable", "delete"] {
            let input = format!("{target}&operation={op}&label=test&version={version}");
            check(&router, &c[2], &input, Status::FORBIDDEN).await;
            check(&router, "invalid", &input, Status::UNAUTHORIZED).await;
            if op != "read" {
                check(&router, &c[3], &input, Status::FORBIDDEN).await;
                if kind == "realm" {
                    check(&router, &c[1], &input, Status::FORBIDDEN).await;
                }
            }
        }
        if kind == "realm" {
            continue;
        }
        let update = format!("{target}&operation=update&label=second&version={version}");
        let ((a, _), (b, _)) = tokio::join!(
            send(&router, "/api", &c[1], &update),
            send(&router, "/api", &c[1], &update)
        );
        assert!(matches!(
            (a, b),
            (Status::OK, Status::CONFLICT) | (Status::CONFLICT, Status::OK)
        ));
        let v = check(
            &router,
            &c[1],
            &format!("{target}&operation=read"),
            Status::OK,
        )
        .await;
        check(
            &router,
            &c[1],
            &format!("{target}&operation=delete&version={v}"),
            Status::OK,
        )
        .await;
        check(
            &router,
            &c[1],
            &format!("{target}&operation=read"),
            Status::NOT_FOUND,
        )
        .await;
    }
}

#[tokio::test]
async fn lifecycle_and_conflicts() {
    let (router, c) = fixture();
    let realm = "kind=realm&realm=new&id=new";
    let create = format!("{realm}&operation=create&label=test");
    let mut v = check(&router, &c[0], &create, Status::OK).await;
    check(&router, &c[0], &create, Status::CONFLICT).await;
    check(
        &router,
        &c[0],
        &format!("{realm}&operation=delete&version={v}"),
        Status::CONFLICT,
    )
    .await;
    for op in ["update", "disable", "enable", "disable"] {
        v = check(
            &router,
            &c[0],
            &format!("{realm}&operation={op}&label=updated&version={v}"),
            Status::OK,
        )
        .await;
    }
    check(
        &router,
        &c[0],
        "kind=user&realm=new&id=test&operation=read",
        Status::FORBIDDEN,
    )
    .await;
    check(
        &router,
        &c[0],
        &format!("{realm}&operation=delete&version={v}"),
        Status::OK,
    )
    .await;
    check(&router, &c[0], &create, Status::CONFLICT).await;
    check(
        &router,
        &c[0],
        &format!("{realm}&operation=read"),
        Status::NOT_FOUND,
    )
    .await;
}

#[tokio::test]
async fn form_access_and_errors() {
    let (router, c) = fixture();
    let body = "kind=realm&realm=east&id=east&operation=read";
    let (status, page) = send(&router, "/", &c[1], body).await;
    assert_eq!(status, Status::OK);
    assert!(
        page.contains("Label east") && page.contains("<label>") && page.contains("role=\"status\"")
    );
    let (status, page) = send(&router, "/", &c[2], body).await;
    assert_eq!(status, Status::FORBIDDEN);
    assert!(page.contains("Permission denied"));
    for input in ["&role=platform", "&realm=west", "&credential=bad"] {
        check(
            &router,
            &c[1],
            &format!("{body}{input}"),
            Status::BAD_REQUEST,
        )
        .await;
    }
    let mut h = HeaderMap::new();
    h.insert("host", HOST.parse().unwrap());
    h.insert("origin", "http://foreign.invalid".parse().unwrap());
    assert!(!trusted(&h));
}

#[tokio::test]
async fn listing_is_paginated_and_realm_scoped() {
    let (router, c) = fixture();
    let mut deleted = String::new();
    for (cred, realm, id) in [
        (1, "east", "carol"),
        (1, "east", "alice"),
        (1, "east", "gone"),
        (1, "east", "bob"),
        (2, "west", "mallory"),
    ] {
        let body = format!("realm={realm}&kind=user&id={id}&operation=create&label={id}");
        let version = check(&router, &c[cred], &body, Status::OK).await;
        if id == "gone" {
            deleted = version;
        }
    }
    let body = format!("realm=east&kind=user&id=gone&operation=delete&version={deleted}");
    check(&router, &c[1], &body, Status::OK).await;

    let list = "realm=east&operation=list&kind=user";
    // The read-only viewer can list. Tombstones and the other realm stay hidden.
    let (status, page) = send(&router, "/api", &c[3], &format!("{list}&limit=2")).await;
    assert_eq!(status, Status::OK);
    assert!(page.contains(r#""id":"alice""#) && page.contains(r#""id":"bob""#));
    assert!(page.ends_with(r#""next":"bob"}"#) && !page.contains("carol"));
    let (_, page) = send(&router, "/api", &c[3], &format!("{list}&cursor=bob")).await;
    assert!(page.contains(r#""id":"carol""#) && page.ends_with(r#""next":null}"#));
    assert!(!page.contains("gone") && !page.contains("mallory") && !page.contains("alice"));
    let (_, page) = send(&router, "/api", &c[3], &format!("{list}&limit=3")).await;
    assert!(page.contains("carol") && page.ends_with(r#""next":null}"#));
    let (_, page) = send(&router, "/api", &c[3], &list.replace("user", "client")).await;
    assert_eq!(page, r#"{"items":[],"next":null}"#);

    check(&router, &c[2], list, Status::FORBIDDEN).await;
    check(&router, "invalid", list, Status::UNAUTHORIZED).await;
    let realms = list.replace("user", "realm");
    check(&router, &c[1], &realms, Status::FORBIDDEN).await;
    check(&router, &c[0], &realms, Status::BAD_REQUEST).await;
    let read = "realm=east&kind=user&operation=read";
    for invalid in [
        format!("{list}&limit=0"),
        format!("{list}&limit=101"),
        format!("{list}&limit=x"),
        format!("{list}&cursor=Not_A_Slug"),
        format!("{list}&id=alice"),
        format!("{list}&label=alice"),
        format!("{list}&version=1"),
        read.into(),
        format!("{read}&id=alice&limit=2"),
        format!("{read}&id=alice&cursor=a"),
    ] {
        check(&router, &c[1], &invalid, Status::BAD_REQUEST).await;
    }
    let (status, page) = send(&router, "/", &c[3], list).await;
    assert_eq!(status, Status::OK);
    assert!(page.contains("Records: alice, bob, carol."));
}
