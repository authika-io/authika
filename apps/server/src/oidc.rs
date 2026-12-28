//! OpenID Connect endpoints for real accounts. Off unless configured.
//! docs/sign-in-service.md describes the flow and its limits.
mod authorize;
mod form;
mod logout;
mod page;
mod recovery;
mod token;

use crate::{
    config::SignInSettings,
    legacy::{self, Source},
};
use axum::{
    extract::{Path, Request, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    middleware::{from_fn, from_fn_with_state, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use iam_core::{
    postgres::{
        sign_in::{Failure, SignIn},
        RealmRepository, RealmScope,
    },
    realm::RealmSlug,
    signing::KeyRing,
};
use serde_json::json;
use std::{collections::HashMap, sync::Arc, time::Duration};

/// Covers reading the body, the password check and every database call. Keep
/// it below the time that shutdown grants to open requests.
const DEADLINE: Duration = Duration::from_secs(9);

pub struct Issuer {
    repository: RealmRepository,
    /// Scheme, host and port. Never derived from a request.
    origin: String,
    secure: bool,
    keys: HashMap<String, KeyRing>,
    sources: HashMap<String, Source>,
}

type Service = Arc<Issuer>;

/// One request's realm. Present only while the realm is active and has keys.
#[derive(Clone)]
struct Realm {
    service: Service,
    slug: Arc<str>,
    scope: RealmScope,
}

impl Realm {
    fn sign_in(&self) -> SignIn<'_> {
        SignIn {
            repository: &self.service.repository,
            scope: self.scope,
        }
    }

    fn path(&self) -> String {
        format!("/realms/{}", self.slug)
    }

    fn issuer(&self) -> String {
        format!("{}{}", self.service.origin, self.path())
    }

    fn source(&self) -> Option<&Source> {
        self.service.sources.get(&*self.slug)
    }

    fn keys(&self) -> Option<&KeyRing> {
        self.service.keys.get(&*self.slug)
    }

    /// Cookies are per realm. The prefix stops other hosts from planting one.
    fn cookie(&self, kind: &str) -> String {
        let prefix = if self.service.secure { "__Host-" } else { "" };
        format!("{prefix}authika-{kind}-{}", self.slug)
    }

    /// None clears the cookie. It ends with the browser in any case.
    fn set_cookie(&self, kind: &str, value: Option<&str>) -> HeaderValue {
        let name = self.cookie(kind);
        let secure = if self.service.secure { "; Secure" } else { "" };
        let end = if value.is_none() { "; Max-Age=0" } else { "" };
        let value = value.unwrap_or_default();
        HeaderValue::from_str(&format!(
            "{name}={value}; Path=/; HttpOnly; SameSite=Lax{secure}{end}"
        ))
        .expect("cookie parts are ASCII")
    }

    /// Two cookies with one name mean that something planted the second.
    fn read_cookie(&self, headers: &HeaderMap, kind: &str) -> Option<String> {
        let name = self.cookie(kind);
        let mut found = headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|line| line.to_str().ok())
            .flat_map(|line| line.split(';'))
            .filter_map(|pair| pair.trim().split_once('='))
            .filter(|(key, _)| *key == name);
        let value = found.next()?.1.to_owned();
        found.next().is_none().then_some(value)
    }

    fn browser(&self, headers: &HeaderMap) -> Option<Vec<u8>> {
        decode(&self.read_cookie(headers, "session")?)
    }
}

fn encode(secret: [u8; 32]) -> String {
    URL_SAFE_NO_PAD.encode(secret)
}

/// Every code, token and cookie is 32 random bytes.
fn decode(value: &str) -> Option<Vec<u8>> {
    let bytes = URL_SAFE_NO_PAD.decode(value).ok()?;
    (bytes.len() == 32).then_some(bytes)
}

fn unavailable() -> Response {
    let mut response = crate::error::unavailable();
    let headers = response.headers_mut();
    headers.insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
    response
}

/// Resolve the realm for every request, so that disabling it applies at once.
async fn resolve(
    State(service): State<Service>,
    Path(slug): Path<String>,
    mut request: Request,
    next: Next,
) -> Response {
    let Ok(name) = RealmSlug::parse(&slug) else {
        return crate::error::not_found();
    };
    if !service.keys.contains_key(name.as_str()) {
        return crate::error::not_found();
    }
    let work = async {
        match service.repository.public_route(&name).await {
            Ok(Some(scope)) => {
                request.extensions_mut().insert(Realm {
                    service: service.clone(),
                    slug: name.as_str().into(),
                    scope,
                });
                next.run(request).await
            }
            Ok(None) => crate::error::not_found(),
            Err(_) => unavailable(),
        }
    };
    tokio::time::timeout(DEADLINE, work)
        .await
        .unwrap_or_else(|_| unavailable())
}

/// Pages carry personal state and tokens. Nothing is cached by default.
async fn no_store(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    response
}

/// Browser applications on other origins call these endpoints. None of them
/// reads a cookie, so any origin may ask.
async fn cross_origin(request: Request, next: Next) -> Response {
    let mut response = if request.method() == Method::OPTIONS {
        (
            StatusCode::NO_CONTENT,
            [
                (header::ACCESS_CONTROL_ALLOW_METHODS, "GET, POST"),
                (
                    header::ACCESS_CONTROL_ALLOW_HEADERS,
                    "authorization, content-type",
                ),
                (header::ACCESS_CONTROL_MAX_AGE, "600"),
            ],
        )
            .into_response()
    } else {
        next.run(request).await
    };
    response.headers_mut().insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    response
}

const CACHED: [(header::HeaderName, &str); 1] = [(header::CACHE_CONTROL, "public, max-age=300")];

/// Applications with a secret use one of the first two.
const METHODS: [&str; 3] = ["client_secret_basic", "client_secret_post", "none"];

async fn discover(Extension(realm): Extension<Realm>) -> Response {
    let issuer = realm.issuer();
    let document = json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "revocation_endpoint": format!("{issuer}/revoke"),
        "userinfo_endpoint": format!("{issuer}/userinfo"),
        "jwks_uri": format!("{issuer}/keys"),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "end_session_endpoint": format!("{issuer}/logout"),
        "token_endpoint_auth_methods_supported": METHODS,
        "revocation_endpoint_auth_methods_supported": METHODS,
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": ["openid", "profile"],
        "claims_supported": ["iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "preferred_username"],
        "prompt_values_supported": ["none", "login", "consent", "select_account"],
        "authorization_response_iss_parameter_supported": true,
        "claims_parameter_supported": false,
        "request_parameter_supported": false,
        "request_uri_parameter_supported": false,
    });
    (CACHED, Json(document)).into_response()
}

async fn keys(Extension(realm): Extension<Realm>) -> Response {
    match realm.keys() {
        Some(ring) => (CACHED, Json(ring.published().clone())).into_response(),
        None => unavailable(),
    }
}

pub fn routes(settings: SignInSettings) -> Result<Router, String> {
    let options = settings
        .database_url
        .parse()
        .map_err(|_| "AUTHIKA_DATABASE_URL is not usable")?;
    let rings = load_keys(&settings.keys)?;
    let sources = match &settings.sources {
        Some(file) => legacy::load(file, |realm| rings.contains_key(realm))?,
        None => HashMap::new(),
    };
    let service = Arc::new(Issuer {
        repository: RealmRepository::connect_lazy(options),
        secure: settings.origin.starts_with("https://"),
        origin: settings.origin,
        keys: rings,
        sources,
    });
    let open = Router::new()
        .route("/.well-known/openid-configuration", get(discover))
        .route("/keys", get(keys))
        .route("/token", post(token::exchange))
        .route("/revoke", post(token::revoke))
        .route("/userinfo", get(token::userinfo).post(token::userinfo))
        .layer(from_fn(cross_origin));
    let pages = Router::new()
        .route("/authorize", get(authorize::get).post(authorize::post))
        .route("/sign-in", post(authorize::sign_in))
        .route("/logout", get(logout::get).post(logout::post))
        .route("/forgot", get(recovery::ask).post(recovery::request))
        .route("/reset", get(recovery::open).post(recovery::change));
    let realm = open
        .merge(pages)
        .route_layer(from_fn_with_state(service, resolve))
        .layer(from_fn(no_store));
    Ok(Router::new().nest("/realms/{realm}", realm))
}

/// One directory per realm, named after its slug.
fn load_keys(directory: &std::path::Path) -> Result<HashMap<String, KeyRing>, &'static str> {
    const UNREADABLE: &str = "AUTHIKA_SIGNING_KEYS must name a readable directory";
    let mut keys: HashMap<String, KeyRing> = HashMap::new();
    for entry in std::fs::read_dir(directory).map_err(|_| UNREADABLE)? {
        let entry = entry.map_err(|_| UNREADABLE)?;
        let name = entry.file_name();
        // Mounted volumes add entries such as lost+found and ..data.
        let Some(slug) = name.to_str().and_then(|s| RealmSlug::parse(s).ok()) else {
            continue;
        };
        if !entry.path().is_dir() {
            continue;
        }
        let ring = KeyRing::load(&entry.path())
            .map_err(|_| "AUTHIKA_SIGNING_KEYS contains an unusable realm key")?;
        if keys.values().any(|other| other.overlaps(&ring)) {
            return Err("AUTHIKA_SIGNING_KEYS gives two realms the same key");
        }
        keys.insert(slug.as_str().to_owned(), ring);
    }
    if keys.is_empty() {
        return Err("AUTHIKA_SIGNING_KEYS contains no realm keys");
    }
    Ok(keys)
}

/// Shared by the handlers: a refusal is a protocol answer, an outage is not.
fn split<T>(result: Result<T, Failure>) -> Result<Option<T>, Response> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(Failure::Denied) => Ok(None),
        Err(Failure::Unavailable) => Err(unavailable()),
    }
}
