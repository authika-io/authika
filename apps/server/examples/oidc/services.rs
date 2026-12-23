//! Optional machine clients for the synthetic loopback issuer.
use super::*;
use axum::response::IntoResponse;
use base64::engine::general_purpose::STANDARD;
use iam_core::{
    client_secrets::{Credentials, Scope},
    realm::RealmState,
};

pub(super) const READ: &str = "demo.read";
const TTL: Duration = Duration::from_secs(120);

pub(super) struct Accounts {
    service: Account,
    inspector: Account,
}

struct Account {
    id: String,
    scope: Scope,
    credentials: Mutex<Credentials>,
}

#[cfg(unix)]
pub(super) fn provision(path: &str, east: &mut Tenant, west: &mut Tenant) -> std::io::Result<()> {
    use iam_core::client_secrets::{Action, Management};
    use std::{fs::OpenOptions, io::Write, os::unix::fs::OpenOptionsExt};
    use uuid::Uuid;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    for (name, tenant) in [("east", east), ("west", west)] {
        let realm = Uuid::new_v4();
        let mut create = |role: &str| -> std::io::Result<Account> {
            let id = format!("{name}-{role}");
            let scope = Scope::confidential(realm, Uuid::new_v4(), "confidential").unwrap();
            let now = Instant::now();
            let mut credentials = Credentials::new(scope, now);
            let admin = Management {
                scope,
                actor: Uuid::new_v4(),
                state: RealmState::Active,
                expected_revision: 0,
            };
            // Startup-only synthetic fixture. No persistent administration or audit.
            let issued = credentials
                .change(
                    admin,
                    Action::Rotate {
                        overlap: Duration::ZERO,
                    },
                    now,
                    |_| Ok(()),
                )
                .ok()
                .flatten()
                .ok_or_else(|| std::io::Error::other("credential initialization failed"))?;
            writeln!(file, "{id}:{}", B64.encode(issued.into_bytes()))?;
            Ok(Account {
                id,
                scope,
                credentials: Mutex::new(credentials),
            })
        };
        Arc::get_mut(tenant).unwrap().accounts = Some(Accounts {
            service: create("service")?,
            inspector: create("inspector")?,
        });
    }
    file.sync_all()
}

impl Account {
    fn authenticate(&self, headers: &HeaderMap) -> Option<()> {
        let mut values = headers.get_all("authorization").iter();
        let (scheme, encoded) = values.next()?.to_str().ok()?.split_once(' ')?;
        if values.next().is_some() || !scheme.eq_ignore_ascii_case("basic") {
            return None;
        }
        let decoded = STANDARD.decode(encoded).ok()?;
        let (id, password) = std::str::from_utf8(&decoded).ok()?.split_once(':')?;
        if id != self.id {
            return None;
        }
        let secret = B64.decode(password).ok()?;
        let mut credentials = self.credentials.lock().ok()?;
        credentials
            .verify(self.scope, RealmState::Active, Instant::now(), &secret)
            .ok()
    }
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [("www-authenticate", "Basic realm=\"demo\"")],
        error("invalid_client").1,
    )
        .into_response()
}

#[derive(Serialize)]
struct Grant {
    access_token: String,
    token_type: &'static str,
    scope: &'static str,
    expires_in: u64,
}

pub(super) async fn exchange(
    State(r): State<Tenant>,
    headers: HeaderMap,
    form: Result<Form<Exchange>, FormRejection>,
) -> Response {
    let Ok(Form(q)) = form else {
        return error("invalid_request").into_response();
    };
    if q.grant_type != "client_credentials" {
        if headers.contains_key("authorization") {
            return unauthorized();
        }
        return token(State(r), Ok(Form(q))).await.into_response();
    }
    if r.accounts
        .as_ref()
        .and_then(|a| a.service.authenticate(&headers))
        .is_none()
    {
        return unauthorized();
    }
    if q.client_id.is_some()
        || q.code.is_some()
        || q.redirect_uri.is_some()
        || q.code_verifier.is_some()
        || q.refresh_token.is_some()
    {
        return error("invalid_request").into_response();
    }
    if q.scope.as_deref() != Some(READ) {
        return error("invalid_scope").into_response();
    }
    let mut store = r.store.lock().unwrap();
    let now = Instant::now();
    store.prune(now);
    if store.disabled.contains(&Principal::Realm) || store.service_tokens.len() >= 128 {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let access_token = random();
    store.service_tokens.insert(access_token.clone(), now + TTL);
    Json(Grant {
        access_token,
        token_type: "Bearer",
        scope: READ,
        expires_in: TTL.as_secs(),
    })
    .into_response()
}

pub(super) async fn revocation(
    State(r): State<Tenant>,
    headers: HeaderMap,
    form: Result<Form<Revocation>, FormRejection>,
) -> Response {
    if r.accounts.is_none() || !headers.contains_key("authorization") {
        return revoke(State(r), headers, form).await.into_response();
    }
    if r.accounts
        .as_ref()
        .and_then(|a| a.service.authenticate(&headers))
        .is_none()
    {
        return unauthorized();
    }
    let Ok(Form(q)) = form else {
        return error("invalid_request").into_response();
    };
    if q.client_id.is_some() || q.client_secret.is_some() || q.token.trim().is_empty() {
        return error("invalid_request").into_response();
    }
    r.store.lock().unwrap().service_tokens.remove(&q.token);
    StatusCode::OK.into_response()
}

#[derive(Serialize)]
struct Report<'a> {
    active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<&'static str>,
}

pub(super) async fn inspect(
    State(r): State<Tenant>,
    headers: HeaderMap,
    form: Result<Form<Revocation>, FormRejection>,
) -> Response {
    let Some(accounts) = &r.accounts else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if accounts.inspector.authenticate(&headers).is_none() {
        return unauthorized();
    }
    let Ok(Form(q)) = form else {
        return error("invalid_request").into_response();
    };
    if q.client_id.is_some() || q.client_secret.is_some() || q.token.trim().is_empty() {
        return error("invalid_request").into_response();
    }
    let mut store = r.store.lock().unwrap();
    let now = Instant::now();
    store.prune(now);
    let identity = if store.service_tokens.contains_key(&q.token) {
        Some((accounts.service.id.as_str(), READ))
    } else if store
        .sessions
        .iter()
        .any(|s| s.access_exp > now && s.access == q.token)
    {
        Some((r.client.as_str(), "openid"))
    } else {
        None
    };
    let (client_id, scope) = identity.unzip();
    Json(Report {
        active: identity.is_some(),
        client_id,
        scope,
    })
    .into_response()
}

#[test]
fn expiry_and_realm_disable_invalidate_machine_grants() {
    let mut store = Store::default();
    let now = Instant::now();
    store.service_tokens.insert(random(), now);
    store.service_tokens.insert(random(), now + TTL);
    store.prune(now);
    assert_eq!(store.service_tokens.len(), 1);
    store.set_enabled(Principal::Realm, false);
    store.set_enabled(Principal::Realm, true);
    assert!(store.service_tokens.is_empty());
}
