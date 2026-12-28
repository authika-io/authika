//! Server-rendered pages without scripts or external assets.
use super::Realm;
use axum::{
    http::{header, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Response},
};

const STYLE: &str = "body{font-family:system-ui,sans-serif;color:#1a1a1a;background:#f4f5f7;margin:0;\
display:grid;place-items:center;min-height:100vh}main{background:#fff;padding:2rem;border-radius:.75rem;\
width:min(22rem,calc(100vw - 6rem));box-shadow:0 1px 4px #0003}h1{font-size:1.4rem;margin:0 0 .5rem}\
label{display:block;margin:1rem 0 .3rem;font-weight:600}input{box-sizing:border-box;width:100%;\
padding:.6rem;font:inherit;border:1px solid #6b7280;border-radius:.4rem}button{margin-top:1.5rem;\
width:100%;padding:.7rem;font:inherit;font-weight:600;color:#fff;background:#1d4ed8;border:0;\
border-radius:.4rem;cursor:pointer}:focus-visible{outline:3px solid #93c5fd;outline-offset:1px}\
.alert{color:#991b1b;background:#fef2f2;padding:.6rem;border-radius:.4rem}";

fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// `target` is the origin that a submitted form may redirect to. Browsers
/// apply the form rule to the whole redirect chain.
fn document(status: StatusCode, title: &str, body: &str, target: Option<&str>) -> Response {
    let html = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>{title}</title><style>{STYLE}</style></head><body><main><h1>{title}</h1>{body}</main></body></html>"
    );
    let policy = format!(
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'{}{}; \
         frame-ancestors 'none'; base-uri 'none'",
        if target.is_some() { " " } else { "" },
        target.unwrap_or_default()
    );
    let mut response = (status, Html(html)).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_str(&policy).expect("registered origins are ASCII"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    // A stricter policy would make browsers send "Origin: null" with the form.
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    response
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Notice {
    None,
    Refused,
    Stale,
}

pub fn sign_in(
    realm: &Realm,
    client: &str,
    query: &str,
    proof: &str,
    target: &str,
    notice: Notice,
) -> Response {
    let (status, alert) = match notice {
        Notice::None => (StatusCode::OK, ""),
        Notice::Refused => (
            StatusCode::BAD_REQUEST,
            "<p class=\"alert\" role=\"alert\">That did not work. Check your username and password. \
             After several attempts, wait five minutes.</p>",
        ),
        Notice::Stale => (
            StatusCode::FORBIDDEN,
            "<p class=\"alert\" role=\"alert\">This page was out of date. Please try again.</p>",
        ),
    };
    let body = format!(
        "<p>to continue to <strong>{}</strong></p>{alert}\
         <form method=\"post\" action=\"{}/sign-in?{}\">\
         <input type=\"hidden\" name=\"proof\" value=\"{}\">\
         <label for=\"login\">Username</label>\
         <input id=\"login\" name=\"login\" autocomplete=\"username\" autocapitalize=\"none\" \
         spellcheck=\"false\" maxlength=\"63\" required autofocus>\
         <label for=\"password\">Password</label>\
         <input id=\"password\" name=\"password\" type=\"password\" autocomplete=\"current-password\" required>\
         <button>Sign in</button></form>",
        escape(client),
        realm.path(),
        escape(query),
        escape(proof),
    );
    document(status, "Sign in", &body, Some(target))
}

pub fn confirm_sign_out(
    realm: &Realm,
    query: &str,
    proof: &str,
    target: Option<&str>,
    notice: Notice,
) -> Response {
    let status = if notice == Notice::None {
        StatusCode::OK
    } else {
        StatusCode::FORBIDDEN
    };
    let body = format!(
        "<p>This ends your session here and in every application you opened from this browser.</p>\
         <form method=\"post\" action=\"{}/logout?{}\">\
         <input type=\"hidden\" name=\"proof\" value=\"{}\"><button>Sign out</button></form>",
        realm.path(),
        escape(query),
        escape(proof),
    );
    document(status, "Sign out", &body, target)
}

pub fn signed_out() -> Response {
    document(
        StatusCode::OK,
        "Signed out",
        "<p>You can close this window.</p>",
        None,
    )
}

/// For requests that must not be answered with a redirect.
pub fn invalid_request() -> Response {
    document(
        StatusCode::BAD_REQUEST,
        "Sign-in is not possible",
        "<p>The application sent a request that this service does not accept. \
         Return to the application and try again.</p>",
        None,
    )
}

pub fn plain(status: StatusCode) -> Response {
    document(
        status,
        "Request not accepted",
        "<p>Return to the application and try again.</p>",
        None,
    )
}
