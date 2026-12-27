//! Shared by the loopback operator pages: per-run credentials and safe headers.
use axum::{
    extract::Request,
    http::{header, HeaderMap, StatusCode as Status},
    middleware::Next,
    response::{IntoResponse, Response},
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use iam_core::{
    client_secrets::{Action, Credentials, Management, Scope},
    realm::RealmState,
};
use std::{
    io::{Error, Write},
    sync::Mutex,
    time::{Duration, Instant},
};
use uuid::Uuid;

/// One random HTTP Basic credential, stored only as a verifier.
pub struct Gate {
    name: &'static str,
    scope: Scope,
    verifier: Mutex<Credentials>,
}

impl Gate {
    /// Write `name:password` once to the operator's private file.
    pub fn provision(name: &'static str, file: &mut impl Write) -> std::io::Result<Self> {
        let failed = || Error::other("credential provisioning failed");
        let scope = Scope::confidential(Uuid::new_v4(), Uuid::new_v4(), "confidential")
            .map_err(|_| failed())?;
        let now = Instant::now();
        let mut verifier = Credentials::new(scope, now);
        let actor = Management {
            scope,
            actor: Uuid::new_v4(),
            state: RealmState::Active,
            expected_revision: 0,
        };
        let rotate = Action::Rotate {
            overlap: Duration::ZERO,
        };
        let issued = verifier
            .change(actor, rotate, now, |_| Ok(()))
            .ok()
            .flatten()
            .ok_or_else(failed)?;
        writeln!(
            file,
            "{name}:{}",
            URL_SAFE_NO_PAD.encode(issued.into_bytes())
        )?;
        Ok(Self {
            name,
            scope,
            verifier: Mutex::new(verifier),
        })
    }

    /// Any malformed, missing or unverifiable credential is refused.
    pub fn admits(&self, headers: &HeaderMap) -> bool {
        let supplied = || {
            let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
            let pair = STANDARD.decode(value.strip_prefix("Basic ")?).ok()?;
            let pair = String::from_utf8(pair).ok()?;
            let (name, secret) = pair.split_once(':')?;
            let secret = URL_SAFE_NO_PAD.decode(secret).ok()?;
            (name == self.name).then_some(secret)
        };
        supplied().is_some_and(|secret| {
            self.verifier.lock().is_ok_and(|mut verifier| {
                verifier
                    .verify(self.scope, RealmState::Active, Instant::now(), &secret)
                    .is_ok()
            })
        })
    }
}

pub fn challenge() -> Response {
    let ask = [(
        header::WWW_AUTHENTICATE,
        "Basic realm=\"authika-demo\", charset=\"UTF-8\"",
    )];
    (Status::UNAUTHORIZED, ask, "Sign in required.\n").into_response()
}

/// Refuse other host names, which blocks DNS rebinding, and add safe headers.
pub async fn protect(host: &'static str, request: Request, next: Next) -> Response {
    let mut response = if request
        .headers()
        .get(header::HOST)
        .is_some_and(|value| value == host)
    {
        next.run(request).await
    } else {
        Status::FORBIDDEN.into_response()
    };
    for (name, value) in [
        ("cache-control", "no-store"),
        ("referrer-policy", "no-referrer"),
        ("x-content-type-options", "nosniff"),
        (
            "content-security-policy",
            "default-src 'none'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'",
        ),
    ] {
        response
            .headers_mut()
            .insert(name, header::HeaderValue::from_static(value));
    }
    response
}

pub async fn style() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        include_str!("style.css"),
    )
}

/// Title and body must contain only fixed words, numbers and slugs.
pub fn page(title: &str, body: &str) -> axum::response::Html<String> {
    axum::response::Html(format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <title>{title}</title><link rel=\"stylesheet\" href=\"/style.css\"></head>\
         <body><main><h1>{title}</h1>{body}</main></body></html>\n"
    ))
}

/// Create the credential file, which must not exist yet.
#[cfg(unix)]
pub fn private_file() -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let path = std::env::args_os()
        .nth(1)
        .ok_or_else(|| Error::other("supply a new private file path"))?;
    std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
pub fn private_file() -> std::io::Result<std::fs::File> {
    Err(Error::other(
        "Unix is required for private credential files",
    ))
}
