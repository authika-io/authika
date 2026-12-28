//! Token, revocation and UserInfo endpoints.
use super::{
    decode, encode,
    form::{self, Fields},
    split, unavailable, Realm,
};
use axum::{
    extract::Request,
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Extension, Json,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use iam_core::postgres::{
    clients::PublicClient,
    sign_in::{Scope, Tokens, ACCESS_SECONDS},
};
use serde_json::json;
use std::time::{SystemTime, UNIX_EPOCH};

fn error(code: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": code }))).into_response()
}

/// The challenge is required when the caller tried the Authorization header.
fn invalid_client() -> Response {
    let status = StatusCode::UNAUTHORIZED;
    let challenge = [(header::WWW_AUTHENTICATE, "Basic realm=\"client\"")];
    let body = Json(json!({ "error": "invalid_client" }));
    (status, challenge, body).into_response()
}

/// Both parts are form-encoded before they are joined (RFC 6749 section 2.3.1).
fn basic(headers: &HeaderMap) -> Option<(String, String)> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let value = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        return None;
    }
    let (scheme, value) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let pair = String::from_utf8(STANDARD.decode(value).ok()?).ok()?;
    let (id, secret) = pair.split_once(':')?;
    let plain = |part: &str| {
        let fields = Fields::parse(format!("v={part}").as_bytes());
        fields.one("v").ok().flatten().map(str::to_owned)
    };
    Some((plain(id)?, plain(secret)?))
}

/// The authenticated client ID. A client with a secret must present it in the
/// header or in the body, and a client without one must not present any.
async fn client(realm: &Realm, headers: &HeaderMap, fields: &Fields) -> Result<String, Response> {
    let one = |name| fields.one(name).map_err(|_| error("invalid_request"));
    let (named, posted) = (one("client_id")?, one("client_secret")?);
    if one("client_assertion")?.is_some() {
        return Err(invalid_client());
    }
    let (id, secret) = if headers.contains_key(header::AUTHORIZATION) {
        // Only one method per request (RFC 6749 section 2.3).
        if posted.is_some() {
            return Err(error("invalid_request"));
        }
        let (id, secret) = basic(headers).ok_or_else(invalid_client)?;
        if named.is_some_and(|named| named != id) {
            return Err(invalid_client());
        }
        (id, Some(secret))
    } else {
        let id = named.ok_or_else(invalid_client)?;
        (id.to_owned(), posted.map(str::to_owned))
    };
    let service = realm.sign_in();
    let known = registered(realm, &id)?;
    // A malformed secret is a wrong secret, never a missing one.
    let secret = secret.map(|value| decode(&value).unwrap_or_default());
    split(service.identify(known, secret.as_deref()).await)?.ok_or_else(invalid_client)?;
    Ok(id)
}

fn registered<'a>(realm: &Realm, id: &'a str) -> Result<PublicClient<'a>, Response> {
    PublicClient::parse(realm.sign_in().realm(), "public", id).map_err(|_| invalid_client())
}

fn answer(realm: &Realm, client: &str, tokens: Tokens, identify: bool) -> Option<Response> {
    let scope = match tokens.scope {
        Scope::OpenId => "openid",
        Scope::Profile => "openid profile",
    };
    let mut body = json!({
        "access_token": encode(tokens.access.into_bytes()),
        "refresh_token": encode(tokens.refresh.into_bytes()),
        "token_type": "Bearer",
        "expires_in": ACCESS_SECONDS,
        "scope": scope,
    });
    if identify {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
        let mut claims = json!({
            "iss": realm.issuer(),
            "sub": tokens.user,
            "aud": client,
            "iat": now,
            "exp": now + ACCESS_SECONDS as u64,
            "auth_time": tokens.auth_time,
        });
        if let Some(nonce) = tokens.nonce {
            claims["nonce"] = nonce.into();
        }
        body["id_token"] = realm.keys()?.sign(&claims)?.into();
    }
    Some(Json(body).into_response())
}

/// Unlike at sign-in, a scope that was never granted is an error here.
fn narrowed(value: &str) -> Option<Scope> {
    let scopes: Vec<_> = value.split(' ').collect();
    let known = scopes.iter().all(|s| matches!(*s, "openid" | "profile"));
    (known && scopes.contains(&"openid")).then(|| {
        if scopes.contains(&"profile") {
            Scope::Profile
        } else {
            Scope::OpenId
        }
    })
}

async fn grant(realm: Realm, request: Request) -> Result<Response, Response> {
    let (headers, fields) = form::read(request).await?;
    let one = |name| fields.one(name).map_err(|_| error("invalid_request"));
    let id = client(&realm, &headers, &fields).await?;
    let public = registered(&realm, &id)?;
    let required = |name| one(name)?.ok_or_else(|| error("invalid_request"));
    let refused = || error("invalid_grant");
    let service = realm.sign_in();
    let (tokens, identify) = match required("grant_type")? {
        "authorization_code" => {
            let (code, redirect) = (required("code")?, required("redirect_uri")?);
            let code = decode(code).ok_or_else(refused)?;
            // A missing verifier still consumes the code.
            let verifier = one("code_verifier")?.unwrap_or_default();
            let redirect = if redirect.contains('\0') {
                ""
            } else {
                redirect
            };
            (
                service.redeem(public, &code, redirect, verifier).await,
                true,
            )
        }
        "refresh_token" => {
            let token = decode(required("refresh_token")?).ok_or_else(refused)?;
            let wrong = || error("invalid_scope");
            let scope = one("scope")?.map(|s| narrowed(s).ok_or_else(wrong));
            let tokens = service.refresh(public, &token, scope.transpose()?).await;
            let tokens = match tokens {
                Ok(None) => return Err(wrong()),
                Ok(Some(tokens)) => Ok(tokens),
                Err(failure) => Err(failure),
            };
            (tokens, false)
        }
        _ => return Err(error("unsupported_grant_type")),
    };
    let tokens = split(tokens)?.ok_or_else(refused)?;
    answer(&realm, &id, tokens, identify).ok_or_else(unavailable)
}

pub async fn exchange(Extension(realm): Extension<Realm>, request: Request) -> Response {
    grant(realm, request)
        .await
        .unwrap_or_else(|response| response)
}

async fn withdraw(realm: Realm, request: Request) -> Result<Response, Response> {
    let (headers, fields) = form::read(request).await?;
    let id = client(&realm, &headers, &fields).await?;
    let public = registered(&realm, &id)?;
    let token = fields.one("token").ok().flatten();
    let token = token.ok_or_else(|| error("invalid_request"))?;
    // Unknown tokens succeed (RFC 7009 section 2.2).
    if let Some(token) = decode(token) {
        split(realm.sign_in().revoke(public, &token).await)?;
    }
    Ok(StatusCode::OK.into_response())
}

pub async fn revoke(Extension(realm): Extension<Realm>, request: Request) -> Response {
    withdraw(realm, request)
        .await
        .unwrap_or_else(|response| response)
}

fn bearer(headers: &HeaderMap) -> Option<Vec<u8>> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let value = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        return None;
    }
    let (scheme, token) = value.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then(|| decode(token))?
}

pub async fn userinfo(Extension(realm): Extension<Realm>, headers: HeaderMap) -> Response {
    // RFC 6750 section 3.1 names the error only when a token was sent.
    let challenge = |detail: &'static str| {
        let status = StatusCode::UNAUTHORIZED;
        (status, [(header::WWW_AUTHENTICATE, detail)]).into_response()
    };
    if !headers.contains_key(header::AUTHORIZATION) {
        return challenge("Bearer");
    }
    let refused = || challenge("Bearer error=\"invalid_token\"");
    let Some(token) = bearer(&headers) else {
        return refused();
    };
    match split(realm.sign_in().subject(&token).await) {
        Err(outage) => outage,
        Ok(None) => refused(),
        Ok(Some(subject)) => {
            let mut claims = json!({ "sub": subject.user });
            if let Some(login) = subject.login {
                claims["preferred_username"] = login.into();
            }
            Json(claims).into_response()
        }
    }
}
