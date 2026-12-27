//! Local synthetic users only. No credential collection.
#![forbid(unsafe_code)]
use axum::{
    extract::{
        rejection::{FormRejection, QueryRejection},
        Query, State,
    },
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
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

#[path = "oidc/limits.rs"]
mod limits;
#[path = "oidc/services.rs"]
mod services;
#[path = "oidc/signing.rs"]
mod signing;

const DEFAULT_PORT: u16 = 8081;
const CALLBACK: &str = "http://127.0.0.1:9000/callback";
// RFC 8252 section 7.1 private-use scheme for the synthetic mobile clients.
const NATIVE_CALLBACK: &str = "io.authika.demo:/callback";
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
    limits: limits::Budgets,
    issuer: String,
    client: String,
    native: String,
    user: String,
    accounts: Option<services::Accounts>,
    signing: Mutex<signing::Keys>,
    store: Mutex<Store>,
}
impl Realm {
    // Each public client has exactly one registered callback.
    fn callback(&self, client: &str) -> Option<&'static str> {
        if client == self.client {
            Some(CALLBACK)
        } else if client == self.native {
            Some(NATIVE_CALLBACK)
        } else {
            None
        }
    }

    fn principal(&self, client: &str) -> Principal {
        if client == self.native {
            Principal::Native
        } else {
            Principal::Client
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Principal {
    Realm,
    User,
    Client,
    Native,
}

#[derive(Default)]
struct Store {
    disabled: HashSet<Principal>,
    codes: HashMap<String, Code>,
    sessions: Vec<Session>,
    service_tokens: HashMap<String, Instant>,
}
struct Code {
    subject: String,
    client: String,
    redirect: String,
    challenge: String,
    nonce: String,
    until: Instant,
}
struct Session {
    subject: String,
    client: String,
    scope: String,
    issued_from: String,
    access: String,
    refresh: String,
    used: HashSet<String>,
    until: Instant,
    idle: Instant,
    access_exp: Instant,
}
impl Session {
    fn accepts(&self, realm: &Realm, bearer: &str, now: Instant) -> bool {
        self.access_exp > now
            && self.access == bearer
            && self.scope == "openid"
            && self.subject == realm.user
    }
}
impl Store {
    fn blocks(&self, client: Principal) -> bool {
        [Principal::Realm, Principal::User, client]
            .iter()
            .any(|principal| self.disabled.contains(principal))
    }

    // Each demo realm has one user, one web client and one native client.
    // A grant depends on the user and its own client. Serialize changes with
    // issuance and refresh.
    fn set_enabled(&mut self, realm: &Realm, principal: Principal, enabled: bool) {
        if enabled {
            self.disabled.remove(&principal);
        } else {
            self.disabled.insert(principal);
            if principal == Principal::Realm {
                self.service_tokens.clear();
            }
            let ends = |client: &str| match principal {
                Principal::Realm | Principal::User => true,
                Principal::Client | Principal::Native => realm.principal(client) == principal,
            };
            self.codes.retain(|_, code| !ends(&code.client));
            self.sessions.retain(|session| !ends(&session.client));
        }
    }

    fn consume_code(&mut self, id: &str) -> Option<Code> {
        if let Some(code) = self.codes.remove(id) {
            return Some(code);
        }
        // RFC 6749 section 4.1.2: revoke the grant on code reuse.
        self.sessions.retain(|session| session.issued_from != id);
        None
    }

    fn prune(&mut self, now: Instant) {
        self.service_tokens.retain(|_, expiry| *expiry > now);
        self.codes.retain(|_, c| c.until > now);
        self.sessions.retain(|s| s.until > now && s.idle > now);
    }
}
#[derive(Serialize)]
struct Metadata {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    revocation_endpoint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    introspection_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    introspection_endpoint_auth_methods_supported: Option<[&'static str; 1]>,
    revocation_endpoint_auth_methods_supported: Vec<&'static str>,
    jwks_uri: String,
    userinfo_endpoint: String,
    response_types_supported: [&'static str; 1],
    subject_types_supported: [&'static str; 1],
    id_token_signing_alg_values_supported: [&'static str; 1],
    code_challenge_methods_supported: [&'static str; 1],
    token_endpoint_auth_methods_supported: Vec<&'static str>,
    grant_types_supported: Vec<&'static str>,
    scopes_supported: Vec<&'static str>,
}
async fn discover(State(r): State<Tenant>) -> Json<Metadata> {
    let issuer = r.issuer.clone();
    let mut metadata = Metadata {
        introspection_endpoint: None,
        introspection_endpoint_auth_methods_supported: None,
        authorization_endpoint: format!("{issuer}/authorize"),
        token_endpoint: format!("{issuer}/token"),
        revocation_endpoint: format!("{issuer}/revoke"),
        revocation_endpoint_auth_methods_supported: vec!["none"],
        jwks_uri: format!("{issuer}/keys"),
        userinfo_endpoint: format!("{issuer}/userinfo"),
        issuer,
        response_types_supported: ["code"],
        subject_types_supported: ["public"],
        id_token_signing_alg_values_supported: ["RS256"],
        code_challenge_methods_supported: ["S256"],
        token_endpoint_auth_methods_supported: vec!["none"],
        grant_types_supported: vec!["authorization_code", "refresh_token"],
        scopes_supported: vec!["openid"],
    };
    if r.accounts.is_some() {
        metadata.introspection_endpoint = Some(format!("{}/introspect", r.issuer));
        metadata.introspection_endpoint_auth_methods_supported = Some(["client_secret_basic"]);
        metadata
            .token_endpoint_auth_methods_supported
            .push("client_secret_basic");
        metadata
            .revocation_endpoint_auth_methods_supported
            .push("client_secret_basic");
        metadata.grant_types_supported.push("client_credentials");
        metadata.scopes_supported.push(services::READ);
    }
    Json(metadata)
}
async fn keys(State(r): State<Tenant>) -> Json<JwkSet> {
    Json(r.signing.lock().unwrap().public(Instant::now()))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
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
async fn authorize(
    State(r): State<Tenant>,
    query: Result<Query<Request>, QueryRejection>,
) -> Result<Redirect, Error> {
    // Missing or duplicate fields must never trigger a redirect or expose parser diagnostics.
    let Query(q) = query.map_err(|_| error("invalid_request"))?;
    let callback = r
        .callback(&q.client_id)
        .ok_or_else(|| error("invalid_request"))?;
    if q.redirect_uri != callback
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
    if store.blocks(r.principal(&q.client_id)) {
        return Err(error("access_denied"));
    }
    let now = Instant::now();
    store.prune(now);
    if store.codes.len() >= 256 {
        return Err(error("temporarily_unavailable"));
    }
    if r.signing.lock().unwrap().active.is_none() {
        return Err(error("temporarily_unavailable"));
    }
    let code = random();
    store.codes.insert(
        code.clone(),
        Code {
            subject: r.user.clone(),
            client: q.client_id,
            redirect: q.redirect_uri,
            challenge: q.code_challenge,
            nonce: q.nonce,
            until: now + Duration::from_secs(60),
        },
    );
    let mut url = Url::parse(callback).unwrap();
    url.query_pairs_mut()
        .append_pair("code", &code)
        .append_pair("state", &q.state)
        .append_pair("iss", &r.issuer);
    Ok(Redirect::to(url.as_str()))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Exchange {
    client_id: Option<String>,
    scope: Option<String>,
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
async fn token(
    State(r): State<Tenant>,
    form: Result<Form<Exchange>, FormRejection>,
) -> Result<Json<Tokens>, Error> {
    let Form(q) = form.map_err(|_| error("invalid_request"))?;
    let client = q
        .client_id
        .filter(|id| r.callback(id).is_some())
        .ok_or_else(|| error("invalid_client"))?;
    match q.grant_type.as_str() {
        "authorization_code" if q.refresh_token.is_some() => return Err(error("invalid_request")),
        "refresh_token"
            if q.code.is_some() || q.code_verifier.is_some() || q.redirect_uri.is_some() =>
        {
            return Err(error("invalid_request"))
        }
        _ => {}
    }
    if q.scope.as_deref().is_some_and(|s| s != "openid") {
        return Err(error("invalid_scope"));
    }
    let mut store = r.store.lock().unwrap();
    let now = Instant::now();
    store.prune(now);
    let invalid = || error("invalid_grant");
    if store.blocks(r.principal(&client)) {
        return Err(invalid());
    }
    let mut tokens = Tokens {
        access_token: random(),
        refresh_token: random(),
        token_type: "Bearer",
        expires_in: 120,
        id_token: None,
    };
    match q.grant_type.as_str() {
        "authorization_code" => {
            let id = q.code.ok_or_else(invalid)?;
            let code = store.consume_code(&id).ok_or_else(invalid)?;
            let v = q.code_verifier.ok_or_else(invalid)?;
            if code.subject != r.user
                || code.client != client
                || q.redirect_uri.as_deref() != Some(code.redirect.as_str())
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
            let keys = r.signing.lock().unwrap();
            let signer = keys
                .active
                .as_ref()
                .ok_or_else(|| error("temporarily_unavailable"))?;
            header.kid = Some(signer.kid.clone());
            let iat = jsonwebtoken::get_current_timestamp();
            tokens.id_token = Some(
                encode(
                    &header,
                    &Claims {
                        iss: &r.issuer,
                        sub: &r.user,
                        aud: &client,
                        nonce: code.nonce,
                        iat,
                        exp: iat + 120,
                    },
                    &signer.key,
                )
                .map_err(|_| error("server_error"))?,
            );
            store.sessions.push(Session {
                subject: r.user.clone(),
                client,
                scope: "openid".into(),
                issued_from: id,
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
            if let Some(i) = store
                .sessions
                .iter()
                .position(|s| s.client == client && s.used.contains(&old))
            {
                store.sessions.swap_remove(i);
                return Err(invalid());
            }
            let s = store
                .sessions
                .iter_mut()
                .find(|s| s.client == client && s.refresh == old)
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
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Revocation {
    client_id: Option<String>,
    token: String,
    client_secret: Option<String>,
    #[serde(rename = "token_type_hint")]
    _hint: Option<String>,
}

// RFC 7009 subset for the registered public clients in each realm.
async fn revoke(
    State(r): State<Tenant>,
    headers: HeaderMap,
    form: Result<Form<Revocation>, axum::extract::rejection::FormRejection>,
) -> Result<StatusCode, Error> {
    let Form(q) = form.map_err(|_| error("invalid_request"))?;
    if q.token.trim().is_empty() {
        return Err(error("invalid_request"));
    }
    let mut store = r.store.lock().unwrap();
    let client = q
        .client_id
        .filter(|id| r.callback(id).is_some())
        .ok_or_else(|| error("invalid_client"))?;
    if headers.contains_key("authorization")
        || q.client_secret.is_some()
        || store.disabled.contains(&Principal::Realm)
        || store.disabled.contains(&r.principal(&client))
    {
        return Err(error("invalid_client"));
    }
    let now = Instant::now();
    store.prune(now);
    // Ignore hints. Include spent refresh tokens so that rotation racing
    // revocation cannot leave a surviving successor to a revoked grant.
    store.sessions.retain(|s| {
        s.client != client
            || !(s.refresh == q.token
                || s.used.contains(&q.token)
                || (s.access_exp > now && s.access == q.token))
    });
    Ok(StatusCode::OK)
}

fn access(
    r: &Realm,
    h: HeaderMap,
    logout: bool,
    client: Option<&str>,
) -> Result<String, StatusCode> {
    if h.get_all("authorization").iter().count() != 1 {
        return Err(StatusCode::UNAUTHORIZED);
    }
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
        .position(|s| s.accepts(r, value, now) && client.is_none_or(|id| s.client == id))
        .ok_or(StatusCode::UNAUTHORIZED)?;
    if store.blocks(r.principal(&store.sessions[i].client)) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let subject = store.sessions[i].subject.clone();
    if logout {
        store.sessions.swap_remove(i);
    }
    Ok(subject)
}
async fn userinfo(
    State(r): State<Tenant>,
    h: HeaderMap,
) -> Result<Json<HashMap<&'static str, String>>, Challenge> {
    let subject = access(&r, h, false, None).map_err(Challenge)?;
    Ok(Json(HashMap::from([("sub", subject)])))
}

// RFC 6750 section 3 requires a challenge. Never say why a token failed.
#[derive(Debug)]
struct Challenge(StatusCode);
impl IntoResponse for Challenge {
    fn into_response(self) -> Response {
        (self.0, [("www-authenticate", "Bearer")]).into_response()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Logout {
    post_logout_redirect_uri: Option<String>,
    client_id: Option<String>,
}

// Demo-only bearer logout. Validate the entire target before consuming the session.
async fn logout(
    State(r): State<Tenant>,
    h: HeaderMap,
    uri: axum::http::Uri,
    body: axum::body::Bytes,
) -> Result<Response, StatusCode> {
    use axum::extract::FromRequest;
    let q = if body.is_empty() {
        Logout {
            client_id: None,
            post_logout_redirect_uri: None,
        }
    } else {
        let mut req = axum::extract::Request::new(axum::body::Body::from(body));
        *req.method_mut() = axum::http::Method::POST;
        *req.headers_mut() = h.clone();
        Form::<Logout>::from_request(req, &())
            .await
            .map_err(|_| StatusCode::BAD_REQUEST)?
            .0
    };
    if uri.query().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let response = match (q.client_id.as_deref(), q.post_logout_redirect_uri) {
        (None, None) => StatusCode::NO_CONTENT.into_response(),
        (Some(client), Some(target)) if client == r.client && target == CALLBACK => {
            Redirect::to(CALLBACK).into_response()
        }
        _ => return Err(StatusCode::BAD_REQUEST),
    };
    access(&r, h, true, q.client_id.as_deref())?;
    Ok(response)
}
#[cfg(test)]
fn fixture(name: &str) -> Tenant {
    fixture_at(name, DEFAULT_PORT)
}

fn fixture_at(name: &str, port: u16) -> Tenant {
    let mut signing = signing::Keys::default();
    signing
        .install(
            signing::Signer::generate().expect("OpenSSL required"),
            Instant::now(),
        )
        .unwrap();
    Arc::new(Realm {
        limits: limits::Budgets::new(),
        issuer: format!("http://127.0.0.1:{port}/{name}"),
        client: format!("{name}-web"),
        native: format!("{name}-native"),
        user: format!("{name}-alice"),
        accounts: None,
        signing: Mutex::new(signing),
        store: Mutex::default(),
    })
}

async fn require_realm(
    State(realm): State<Tenant>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Result<Response, StatusCode> {
    {
        let store = realm
            .store
            .lock()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if store.disabled.contains(&Principal::Realm) {
            return Err(StatusCode::NOT_FOUND);
        }
    }
    realm.limits.run(request, next).await
}

fn routes(realm: Tenant) -> Router {
    Router::new()
        .route("/.well-known/openid-configuration", get(discover))
        .route("/keys", get(keys))
        .route("/authorize", get(authorize))
        .route("/token", post(services::exchange))
        .route("/revoke", post(services::revocation))
        .route("/introspect", post(services::inspect))
        .route("/userinfo", get(userinfo).post(userinfo))
        .route("/logout", post(logout))
        .route_layer(axum::middleware::from_fn_with_state(
            realm.clone(),
            require_realm,
        ))
        .with_state(realm)
}
// Optional local control plane. No HTTP request can change fixture state.
fn operate(line: &str, east: &Realm, west: &Realm) -> Result<(), ()> {
    let mut args = line.split_whitespace();
    let command = args.next().ok_or(())?;
    let realm = match args.next() {
        Some("east") => east,
        Some("west") => west,
        _ => return Err(()),
    };
    let enabled = match command {
        "enable" => true,
        "disable" => false,
        "rotate" | "revoke" if args.next() == Some("keys") && args.next().is_none() => {
            return signing::administer(realm, command)
        }
        _ => return Err(()),
    };
    let principal = match args.next() {
        Some("realm") => Principal::Realm,
        Some(id) if id == realm.user => Principal::User,
        Some(id) if id == realm.client => Principal::Client,
        Some(id) if id == realm.native => Principal::Native,
        _ => return Err(()),
    };
    if args.next().is_some() {
        return Err(());
    }
    realm
        .store
        .lock()
        .unwrap()
        .set_enabled(realm, principal, enabled);
    Ok(())
}

#[tokio::main]
async fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let (requested, mode) = match args.as_slice() {
        [flag, port, rest @ ..] if flag == "--port" => (
            Some(port.parse::<u16>().expect("invalid loopback port")),
            rest,
        ),
        rest => (None, rest),
    };
    let listener = tokio::net::TcpListener::bind((
        std::net::Ipv4Addr::LOCALHOST,
        requested.unwrap_or(DEFAULT_PORT),
    ))
    .await
    .unwrap();
    // Discovery, authorization responses and tokens share the bound address.
    // Never derive the issuer from Host or forwarding headers.
    let port = listener.local_addr().unwrap().port();
    assert_ne!(port, 9000, "port reserved for the demo callback");
    let mut east = fixture_at("east", port);
    let mut west = fixture_at("west", port);
    let console = match mode {
        [] => false,
        [flag] if flag == "--console" => true,
        #[cfg(unix)]
        [flag, file] if flag == "--service-file" => {
            services::provision(file, &mut east, &mut west)
                .expect("cannot create private demo file");
            false
        }
        _ => {
            panic!("expected [--port PORT] followed by --console or --service-file NEW_PATH (Unix)")
        }
    };
    let app = Router::new()
        .nest("/east", routes(east.clone()))
        .nest("/west", routes(west.clone()))
        .layer(axum::middleware::map_response(
            |mut res: Response| async move {
                res.headers_mut()
                    .insert("cache-control", "no-store".parse().unwrap());
                res
            },
        ));
    if requested.is_some() {
        eprintln!("Listening on http://127.0.0.1:{port}");
    }
    if console {
        std::thread::spawn(move || {
            for line in std::io::stdin().lines().map_while(Result::ok) {
                match operate(&line, &east, &west) {
                    Ok(()) => eprintln!("Applied"),
                    Err(()) => eprintln!("Rejected control command"),
                }
            }
        });
    }
    axum::serve(listener, app).await.unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn start(tenant: &Tenant) -> Result<String, Error> {
        // RFC 7636 Appendix B vector
        let request = Request {
            client_id: tenant.client.clone(),
            redirect_uri: CALLBACK.into(),
            response_type: "code".into(),
            scope: "openid".into(),
            state: random(),
            nonce: random(),
            code_challenge_method: "S256".into(),
            code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into(),
        };
        let _redirect = authorize(State(tenant.clone()), Ok(Query(request))).await?;
        let store = tenant.store.lock().unwrap();
        assert_eq!(store.codes.len(), 1);
        Ok(store.codes.keys().next().unwrap().clone())
    }

    fn exchange(tenant: &Tenant, code: String) -> Result<Form<Exchange>, FormRejection> {
        Ok(Form(Exchange {
            client_id: Some(tenant.client.clone()),
            scope: None,
            grant_type: "authorization_code".into(),
            code: Some(code),
            redirect_uri: Some(CALLBACK.into()),
            code_verifier: Some("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".into()),
            refresh_token: None,
        }))
    }

    #[tokio::test]
    async fn disabling_either_principal_revokes_only_that_realms_grants() {
        let east = fixture("east");
        let west = fixture("west");
        let pending_west = start(&west).await.unwrap();
        assert!(operate("disable east west-alice", &east, &west).is_err());
        assert!(operate("disable west east-web", &east, &west).is_err());
        for id in ["east-alice", "east-web", "realm"] {
            let state = State(east.clone());
            let code = start(&east).await.unwrap();
            let Json(tokens) = token(state.clone(), exchange(&east, code)).await.unwrap();
            let mut headers = HeaderMap::new();
            headers.insert(
                "authorization",
                format!("Bearer {}", tokens.access_token).parse().unwrap(),
            );
            assert!(access(&east, headers.clone(), false, None).is_ok());
            let mut duplicate = headers.clone();
            duplicate.append("authorization", "Bearer other".parse().unwrap());
            assert_eq!(
                access(&east, duplicate, false, None),
                Err(StatusCode::UNAUTHORIZED)
            );
            let pending = start(&east).await.unwrap();
            operate(&format!("disable east {id}"), &east, &west).unwrap();
            assert!(start(&east).await.is_err());
            assert!(access(&east, headers.clone(), false, None).is_err());
            operate(&format!("enable east {id}"), &east, &west).unwrap();
            assert!(access(&east, headers, false, None).is_err());
            assert!(token(state.clone(), exchange(&east, pending))
                .await
                .is_err());
            let refresh = Form(Exchange {
                client_id: Some(east.client.clone()),
                scope: None,
                grant_type: "refresh_token".into(),
                code: None,
                redirect_uri: None,
                code_verifier: None,
                refresh_token: Some(tokens.refresh_token),
            });
            assert!(token(state, Ok(refresh)).await.is_err());
        }
        operate("disable east east-web", &east, &west).unwrap();
        operate("disable east east-alice", &east, &west).unwrap();
        operate("enable east east-web", &east, &west).unwrap();
        assert!(start(&east).await.is_err());
        assert!(token(State(west.clone()), exchange(&west, pending_west))
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn discovery_tracks_realm_availability_and_ignores_forwarded_hosts() {
        use tower::ServiceExt;
        async fn get_path(router: &Router, path: &str) -> Response {
            let req = axum::http::Request::builder()
                .uri(path)
                .header("host", "untrusted.example")
                .header("x-forwarded-host", "untrusted.example")
                .body(axum::body::Body::empty())
                .unwrap();
            router.clone().oneshot(req).await.unwrap()
        }
        let east = fixture("east");
        let west = fixture("west");
        let app = Router::new()
            .nest("/east", routes(east.clone()))
            .nest("/west", routes(west.clone()));
        let path = "/east/.well-known/openid-configuration";
        let foreign = "/west/.well-known/openid-configuration";
        for bad in [
            "/missing/.well-known/openid-configuration",
            "/East/.well-known/openid-configuration",
            "/east//.well-known/openid-configuration",
        ] {
            assert_eq!(get_path(&app, bad).await.status(), StatusCode::NOT_FOUND);
        }
        operate("disable east realm", &east, &west).unwrap();
        let (disabled, available) = tokio::join!(get_path(&app, path), get_path(&app, foreign));
        assert_eq!(disabled.status(), StatusCode::NOT_FOUND);
        assert!(axum::body::to_bytes(disabled.into_body(), 1024)
            .await
            .unwrap()
            .is_empty());
        assert_eq!(available.status(), StatusCode::OK);
        assert_eq!(
            get_path(&app, "/east/keys").await.status(),
            StatusCode::NOT_FOUND
        );
        operate("enable east realm", &east, &west).unwrap();
        let response = get_path(&app, path).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let text = std::str::from_utf8(&body).unwrap();
        assert!(text.contains(&format!(r#""issuer":"{}""#, east.issuer)));
        assert!(!text.contains("untrusted") && !text.contains(&west.issuer));
    }

    #[tokio::test]
    async fn exchanged_codes_require_the_original_authorization_context() {
        let realm = fixture("east");
        for mismatch in ["subject", "client", "redirect", "expiry"] {
            let code = start(&realm).await.unwrap();
            {
                let mut store = realm.store.lock().unwrap();
                let pending = store.codes.get_mut(&code).unwrap();
                match mismatch {
                    "subject" => pending.subject = "west-alice".into(),
                    "client" => pending.client = "west-web".into(),
                    "redirect" => pending.redirect = "https://invalid.example".into(),
                    _ => pending.until = Instant::now(),
                }
            }
            assert!(token(State(realm.clone()), exchange(&realm, code.clone()))
                .await
                .is_err());
            assert!(token(State(realm.clone()), exchange(&realm, code))
                .await
                .is_err());
            assert!(realm.store.lock().unwrap().sessions.is_empty());
        }
    }

    #[tokio::test]
    async fn userinfo_and_logout_reject_invalid_session_bindings() {
        let realm = fixture("east");
        let code = start(&realm).await.unwrap();
        let Json(tokens) = token(State(realm.clone()), exchange(&realm, code))
            .await
            .unwrap();
        let mut h = HeaderMap::new();
        h.insert(
            "authorization",
            format!("Bearer {}", tokens.access_token).parse().unwrap(),
        );
        for (subject, scope) in [("west-alice", "openid"), ("east-alice", "demo.read")] {
            {
                let mut store = realm.store.lock().unwrap();
                store.sessions[0].subject = subject.into();
                store.sessions[0].scope = scope.into();
            }
            for logout in [false, true] {
                assert_eq!(
                    access(&realm, h.clone(), logout, None),
                    Err(StatusCode::UNAUTHORIZED)
                );
            }
        }
        let mut store = realm.store.lock().unwrap();
        let session = &mut store.sessions[0];
        session.scope = "openid".into();
        session.access_exp = Instant::now();
        drop(store);
        assert_eq!(
            access(&realm, h, false, None),
            Err(StatusCode::UNAUTHORIZED)
        );
    }

    #[tokio::test]
    async fn native_clients_keep_their_own_callback_grants_and_lifecycle() {
        use tower::ServiceExt;
        let east = fixture("east");
        let west = fixture("west");
        // The registered pair is the only accepted combination.
        for (client, redirect, accepted) in [
            ("east-native", NATIVE_CALLBACK, true),
            ("east-native", CALLBACK, false),
            ("east-web", NATIVE_CALLBACK, false),
            ("west-native", NATIVE_CALLBACK, false),
            ("east-native", "io.authika.demo://callback", false),
            ("east-native", "io.authika.demo:/callback/", false),
        ] {
            let query = Request {
                client_id: client.into(),
                redirect_uri: redirect.into(),
                response_type: "code".into(),
                scope: "openid".into(),
                state: random(),
                nonce: random(),
                code_challenge_method: "S256".into(),
                code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into(),
            };
            let result = authorize(State(east.clone()), Ok(Query(query))).await;
            assert_eq!(result.is_ok(), accepted, "{client} {redirect}");
            if let Ok(redirect) = result {
                let location = redirect.into_response().headers()["location"].clone();
                assert!(location
                    .to_str()
                    .unwrap()
                    .starts_with("io.authika.demo:/callback?code="));
            }
        }
        let native = |code: &str, client: &str| {
            Ok(Form(Exchange {
                client_id: Some(client.into()),
                scope: None,
                grant_type: "authorization_code".into(),
                code: Some(code.into()),
                redirect_uri: Some(NATIVE_CALLBACK.into()),
                code_verifier: Some("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".into()),
                refresh_token: None,
            }))
        };
        let refresh = |token: &str, client: &str| {
            Ok(Form(Exchange {
                client_id: Some(client.into()),
                scope: None,
                grant_type: "refresh_token".into(),
                code: None,
                redirect_uri: None,
                code_verifier: None,
                refresh_token: Some(token.into()),
            }))
        };
        let state = State(east.clone());
        let code = east
            .store
            .lock()
            .unwrap()
            .codes
            .keys()
            .next()
            .unwrap()
            .clone();
        let Json(mobile) = token(state.clone(), native(&code, "east-native"))
            .await
            .unwrap();
        let web_code = start(&east).await.unwrap();
        let Json(web) = token(state.clone(), exchange(&east, web_code))
            .await
            .unwrap();
        // Another client can neither refresh nor revoke the grant.
        assert!(
            token(state.clone(), refresh(&mobile.refresh_token, "east-web"))
                .await
                .is_err()
        );
        let revocation = |token: &str, client: &str| {
            Ok(Form(Revocation {
                client_id: Some(client.into()),
                token: token.into(),
                client_secret: None,
                _hint: None,
            }))
        };
        let foreign = revocation(&mobile.refresh_token, "east-web");
        assert!(revoke(state.clone(), HeaderMap::new(), foreign)
            .await
            .is_ok());
        assert_eq!(east.store.lock().unwrap().sessions.len(), 2);
        let Json(mobile) = token(state.clone(), refresh(&mobile.refresh_token, "east-native"))
            .await
            .unwrap();
        // A web logout redirect cannot end a native session.
        let logout = |client: &str, bearer: &str| {
            axum::http::Request::post("/logout")
                .header("authorization", format!("Bearer {bearer}"))
                .header("content-type", "application/x-www-form-urlencoded")
                .body(axum::body::Body::from(format!(
                    "client_id={client}&post_logout_redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcallback"
                )))
                .unwrap()
        };
        for (client, status) in [
            ("east-web", StatusCode::UNAUTHORIZED),
            ("east-native", StatusCode::BAD_REQUEST),
        ] {
            let response = routes(east.clone())
                .oneshot(logout(client, &mobile.access_token))
                .await
                .unwrap();
            assert_eq!(response.status(), status);
        }
        // Disabling one client ends only its own grants.
        operate("disable east east-native", &east, &west).unwrap();
        assert!(
            token(state.clone(), refresh(&mobile.refresh_token, "east-native"))
                .await
                .is_err()
        );
        let Json(web) = token(state.clone(), refresh(&web.refresh_token, "east-web"))
            .await
            .unwrap();
        operate("enable east east-native", &east, &west).unwrap();
        assert!(
            token(state.clone(), refresh(&mobile.refresh_token, "east-native"))
                .await
                .is_err()
        );
        let own = revocation(&web.refresh_token, "east-web");
        assert!(revoke(state, HeaderMap::new(), own).await.is_ok());
        assert!(east.store.lock().unwrap().sessions.is_empty());
    }

    #[test]
    fn exact_deadlines_invalidate_codes_and_sessions() {
        let now = Instant::now();
        let later = now + Duration::from_secs(10);
        let mut store = Store::default();
        for (id, until) in [("expired", now), ("valid", later)] {
            store.codes.insert(
                id.into(),
                Code {
                    subject: "east-alice".into(),
                    client: "east-web".into(),
                    redirect: CALLBACK.into(),
                    challenge: random(),
                    nonce: random(),
                    until,
                },
            );
        }
        for (until, idle) in [(now, later), (later, now), (later, later)] {
            store.sessions.push(Session {
                subject: "east-alice".into(),
                client: "east-web".into(),
                scope: "openid".into(),
                issued_from: random(),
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
