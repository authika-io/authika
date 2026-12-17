//! Local synthetic users only. No credential collection.
#![forbid(unsafe_code)]
use axum::{
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::{Redirect, Response},
    routing::{get, post},
    Form, Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use jsonwebtoken::{
    encode,
    jwk::{Jwk, JwkSet},
    Algorithm, EncodingKey, Header,
};
use oxide_auth::code_grant::extensions::Pkce;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    process::Command,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use url::Url;

const HOST: &str = "127.0.0.1:8081";
const CALLBACK: &str = "http://127.0.0.1:9000/callback";
type Tenant = Arc<Realm>;
type Error = (StatusCode, Json<HashMap<&'static str, &'static str>>);
fn error(name: &'static str) -> Error {
    (
        StatusCode::BAD_REQUEST,
        Json(HashMap::from([("error", name)])),
    )
}
fn random() -> String {
    B64.encode(rand::random::<[u8; 32]>())
}
struct Realm {
    issuer: String,
    client: String,
    user: String,
    key: EncodingKey,
    store: Mutex<Store>,
}
#[derive(Default)]
struct Store {
    codes: HashMap<String, Code>,
    sessions: Vec<Session>,
}
struct Code {
    challenge: String,
    nonce: String,
    until: Instant,
}
struct Session {
    access: String,
    refresh: String,
    used: HashSet<String>,
    until: Instant,
    idle: Instant,
    access_exp: Instant,
}
impl Store {
    fn prune(&mut self, now: Instant) {
        self.codes.retain(|_, c| c.until > now);
        self.sessions.retain(|s| s.until > now && s.idle > now);
    }
}
#[derive(Serialize)]
struct Metadata {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    userinfo_endpoint: String,
    response_types_supported: [&'static str; 1],
    subject_types_supported: [&'static str; 1],
    id_token_signing_alg_values_supported: [&'static str; 1],
    code_challenge_methods_supported: [&'static str; 1],
    token_endpoint_auth_methods_supported: [&'static str; 1],
    grant_types_supported: [&'static str; 2],
}
async fn discover(State(r): State<Tenant>) -> Json<Metadata> {
    let issuer = r.issuer.clone();
    Json(Metadata {
        authorization_endpoint: format!("{issuer}/authorize"),
        token_endpoint: format!("{issuer}/token"),
        jwks_uri: format!("{issuer}/keys"),
        userinfo_endpoint: format!("{issuer}/userinfo"),
        issuer,
        response_types_supported: ["code"],
        subject_types_supported: ["public"],
        id_token_signing_alg_values_supported: ["RS256"],
        code_challenge_methods_supported: ["S256"],
        token_endpoint_auth_methods_supported: ["none"],
        grant_types_supported: ["authorization_code", "refresh_token"],
    })
}
async fn keys(State(r): State<Tenant>) -> Json<JwkSet> {
    let mut jwk = Jwk::from_encoding_key(&r.key, Algorithm::RS256).unwrap();
    jwk.common.key_id = Some(r.client.clone());
    Json(JwkSet { keys: vec![jwk] })
}
#[derive(Deserialize)]
struct Request {
    client_id: String,
    redirect_uri: String,
    response_type: String,
    scope: String,
    state: String,
    nonce: String,
    code_challenge_method: String,
    code_challenge: String,
}
async fn authorize(State(r): State<Tenant>, Query(q): Query<Request>) -> Result<Redirect, Error> {
    if q.client_id != r.client
        || q.redirect_uri != CALLBACK
        || q.response_type != "code"
        || q.scope != "openid"
        || q.state.is_empty()
        || q.nonce.is_empty()
        || q.nonce.len() > 256
        || q.code_challenge_method != "S256"
        || !matches!(B64.decode(&q.code_challenge),Ok(v) if v.len()==32)
    {
        return Err(error("invalid_request"));
    }
    let mut store = r.store.lock().unwrap();
    let now = Instant::now();
    store.prune(now);
    if store.codes.len() >= 256 {
        return Err(error("temporarily_unavailable"));
    }
    let code = random();
    store.codes.insert(
        code.clone(),
        Code {
            challenge: q.code_challenge,
            nonce: q.nonce,
            until: now + Duration::from_secs(60),
        },
    );
    let mut url = Url::parse(CALLBACK).unwrap();
    url.query_pairs_mut()
        .append_pair("code", &code)
        .append_pair("state", &q.state)
        .append_pair("iss", &r.issuer);
    Ok(Redirect::to(url.as_str()))
}
#[derive(Deserialize)]
struct Exchange {
    client_id: String,
    grant_type: String,
    code: Option<String>,
    redirect_uri: Option<String>,
    code_verifier: Option<String>,
    refresh_token: Option<String>,
}
#[derive(Serialize)]
struct Claims<'a> {
    iss: &'a str,
    sub: &'a str,
    aud: &'a str,
    nonce: String,
    iat: u64,
    exp: u64,
}
#[derive(Serialize)]
struct Tokens {
    access_token: String,
    refresh_token: String,
    token_type: &'static str,
    expires_in: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    id_token: Option<String>,
}
async fn token(State(r): State<Tenant>, Form(q): Form<Exchange>) -> Result<Json<Tokens>, Error> {
    if r.client != q.client_id {
        return Err(error("invalid_client"));
    }
    let mut store = r.store.lock().unwrap();
    let now = Instant::now();
    store.prune(now);
    let invalid = || error("invalid_grant");
    let mut tokens = Tokens {
        access_token: random(),
        refresh_token: random(),
        token_type: "Bearer",
        expires_in: 120,
        id_token: None,
    };
    match q.grant_type.as_str() {
        "authorization_code" => {
            let code = store
                .codes
                .remove(&q.code.ok_or_else(invalid)?)
                .ok_or_else(invalid)?;
            let v = q.code_verifier.ok_or_else(invalid)?;
            if q.redirect_uri.as_deref() != Some(CALLBACK)
                || !(43..=128).contains(&v.len())
                || !v
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
            {
                return Err(invalid());
            }
            let pkce = Pkce::required();
            let challenge = pkce
                .challenge(Some("S256".into()), Some(code.challenge.into()))
                .map_err(|_| invalid())?;
            pkce.verify(challenge, Some(v.into()))
                .map_err(|_| invalid())?;
            if store.sessions.len() >= 256 {
                return Err(error("temporarily_unavailable"));
            }
            let mut header = Header::new(Algorithm::RS256);
            header.kid = Some(r.client.clone());
            let iat = jsonwebtoken::get_current_timestamp();
            tokens.id_token = Some(
                encode(
                    &header,
                    &Claims {
                        iss: &r.issuer,
                        sub: &r.user,
                        aud: &r.client,
                        nonce: code.nonce,
                        iat,
                        exp: iat + 120,
                    },
                    &r.key,
                )
                .map_err(|_| error("server_error"))?,
            );
            store.sessions.push(Session {
                access: tokens.access_token.clone(),
                refresh: tokens.refresh_token.clone(),
                used: HashSet::new(),
                until: now + Duration::from_secs(1800),
                idle: now + Duration::from_secs(600),
                access_exp: now + Duration::from_secs(120),
            });
        }
        "refresh_token" => {
            let old = q.refresh_token.ok_or_else(invalid)?;
            if let Some(i) = store.sessions.iter().position(|s| s.used.contains(&old)) {
                store.sessions.swap_remove(i);
                return Err(invalid());
            }
            let s = store
                .sessions
                .iter_mut()
                .find(|s| s.refresh == old)
                .ok_or_else(invalid)?;
            if s.used.len() >= 100 || s.until.duration_since(now).as_secs() < 120 {
                return Err(invalid());
            }
            s.used.insert(old);
            s.refresh = tokens.refresh_token.clone();
            s.access = tokens.access_token.clone();
            s.idle = now + Duration::from_secs(600);
            s.access_exp = now + Duration::from_secs(120);
        }
        _ => return Err(error("unsupported_grant_type")),
    }
    Ok(Json(tokens))
}
fn access(r: &Realm, h: HeaderMap, logout: bool) -> Result<(), StatusCode> {
    let value = h
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let mut store = r.store.lock().unwrap();
    let now = Instant::now();
    store.prune(now);
    let i = store
        .sessions
        .iter()
        .position(|s| s.access == value && s.access_exp > now)
        .ok_or(StatusCode::UNAUTHORIZED)?;
    if logout {
        store.sessions.swap_remove(i);
    }
    Ok(())
}
async fn userinfo(
    State(r): State<Tenant>,
    h: HeaderMap,
) -> Result<Json<HashMap<&'static str, String>>, StatusCode> {
    access(&r, h, false)?;
    Ok(Json(HashMap::from([("sub", r.user.clone())])))
}
async fn logout(State(r): State<Tenant>, h: HeaderMap) -> Result<StatusCode, StatusCode> {
    access(&r, h, true)?;
    Ok(StatusCode::NO_CONTENT)
}
fn fixture(name: &str) -> Router {
    let output = Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
        ])
        .output()
        .expect("OpenSSL required");
    assert!(output.status.success());
    let key = EncodingKey::from_rsa_pem(&output.stdout).unwrap();
    let realm = Realm {
        issuer: format!("http://{HOST}/{name}"),
        client: format!("{name}-web"),
        user: format!("{name}-alice"),
        key,
        store: Mutex::default(),
    };
    Router::new()
        .route("/.well-known/openid-configuration", get(discover))
        .route("/keys", get(keys))
        .route("/authorize", get(authorize))
        .route("/token", post(token))
        .route("/userinfo", get(userinfo))
        .route("/logout", post(logout))
        .with_state(Arc::new(realm))
}
#[tokio::main]
async fn main() {
    let app = Router::new()
        .nest("/east", fixture("east"))
        .nest("/west", fixture("west"))
        .layer(axum::middleware::map_response(
            |mut res: Response| async move {
                res.headers_mut()
                    .insert("cache-control", "no-store".parse().unwrap());
                res
            },
        ));
    axum::serve(tokio::net::TcpListener::bind(HOST).await.unwrap(), app)
        .await
        .unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_deadlines_invalidate_codes_and_sessions() {
        let now = Instant::now();
        let later = now + Duration::from_secs(10);
        let mut store = Store::default();
        for (id, until) in [("expired", now), ("valid", later)] {
            store.codes.insert(
                id.into(),
                Code {
                    challenge: random(),
                    nonce: random(),
                    until,
                },
            );
        }
        for (until, idle) in [(now, later), (later, now), (later, later)] {
            store.sessions.push(Session {
                access: random(),
                refresh: random(),
                used: HashSet::new(),
                until,
                idle,
                access_exp: later,
            });
        }
        store.prune(now);
        assert_eq!(store.codes.len(), 1);
        assert!(store.codes.contains_key("valid"));
        assert_eq!(store.sessions.len(), 1);
        assert_eq!(store.sessions[0].idle, later);
        assert_eq!(store.sessions[0].until, later);
        store.prune(later);
        assert!(store.codes.is_empty() && store.sessions.is_empty());
    }
}
