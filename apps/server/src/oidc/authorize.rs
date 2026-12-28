//! The authorization endpoint and the sign-in form.
use super::{
    encode,
    form::{self, outage, Fields},
    page::{self, Notice, Reset},
    split, unavailable, Realm,
};
use crate::provision::{screen, MINIMUM};
use axum::{
    extract::Request,
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Extension,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use iam_core::{
    form_binding,
    postgres::{
        clients::PublicClient,
        first_login::Entry,
        grants::S256,
        sign_in::{CodeRequest, Scope},
    },
};

const LONGEST_NONCE: usize = 512;
const LONGEST_STATE: usize = 2048;

struct Prompt {
    /// Answer without showing a page.
    silent: bool,
    /// Ask for the password even when the browser is signed in.
    fresh: bool,
}

/// A request whose client and callback are registered. Later errors go back to
/// the application.
struct Accepted<'a> {
    client: &'a str,
    redirect: &'a str,
    state: Option<&'a str>,
}

struct Valid<'a> {
    scope: Scope,
    nonce: Option<&'a str>,
    challenge: [u8; 32],
    prompt: Prompt,
    max_age: Option<i64>,
}

impl Accepted<'_> {
    fn answer(&self, realm: &Realm, parameters: &[(&str, &str)]) -> Response {
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        query.extend_pairs(parameters);
        if let Some(state) = self.state {
            query.append_pair("state", state);
        }
        // RFC 9207 lets the application detect a mixed-up issuer.
        query.append_pair("iss", &realm.issuer());
        // Registered callbacks never contain a query.
        let target = format!("{}?{}", self.redirect, query.finish());
        match HeaderValue::from_str(&target) {
            Ok(target) => (StatusCode::SEE_OTHER, [(header::LOCATION, target)]).into_response(),
            Err(_) => page::invalid_request(),
        }
    }

    fn error(&self, realm: &Realm, code: &str) -> Response {
        self.answer(realm, &[("error", code)])
    }
}

/// Scheme, host and port of a registered address for the form rule.
pub fn origin(redirect: &str) -> &str {
    let start = redirect.find("://").map_or(0, |at| at + 3);
    let end = redirect[start..]
        .find('/')
        .map_or(redirect.len(), |at| start + at);
    &redirect[..end]
}

/// Nothing here may redirect, because the callback is not trusted yet.
async fn accept<'a>(realm: &Realm, fields: &'a Fields) -> Result<Accepted<'a>, Response> {
    let refuse = page::invalid_request;
    let (Ok(Some(client)), Ok(Some(redirect))) =
        (fields.one("client_id"), fields.one("redirect_uri"))
    else {
        return Err(refuse());
    };
    let registered =
        PublicClient::parse(realm.sign_in().realm(), "public", client).map_err(|_| refuse())?;
    if !redirect.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(refuse());
    }
    let known = realm
        .sign_in()
        .registered(registered, redirect)
        .await
        .map_err(outage)?;
    if !known {
        return Err(refuse());
    }
    Ok(Accepted {
        client,
        redirect,
        state: fields
            .one("state")
            .ok()
            .flatten()
            .filter(|state| state.len() <= LONGEST_STATE),
    })
}

/// The error code for the application, or a request that can be served.
fn validate(fields: &Fields) -> Result<Valid<'_>, &'static str> {
    const INVALID: &str = "invalid_request";
    let one = |name| fields.one(name).map_err(|_| INVALID);
    for (name, code) in [
        ("request", "request_not_supported"),
        ("request_uri", "request_uri_not_supported"),
        ("registration", "registration_not_supported"),
    ] {
        if one(name)?.is_some() {
            return Err(code);
        }
    }
    if one("state")?.is_some_and(|state| state.len() > LONGEST_STATE) {
        return Err(INVALID);
    }
    match one("response_type")? {
        Some("code") => {}
        Some(_) => return Err("unsupported_response_type"),
        None => return Err(INVALID),
    }
    if one("response_mode")?.is_some_and(|mode| mode != "query") {
        return Err(INVALID);
    }
    // Unknown scopes are ignored, as OpenID Connect Core 3.1.2.1 asks.
    let scopes: Vec<_> = one("scope")?.unwrap_or_default().split(' ').collect();
    if !scopes.contains(&"openid") {
        return Err("invalid_scope");
    }
    let scope = if scopes.contains(&"profile") {
        Scope::Profile
    } else {
        Scope::OpenId
    };
    let nonce = one("nonce")?;
    if nonce.is_some_and(|n| n.len() > LONGEST_NONCE || n.contains(char::is_control)) {
        return Err(INVALID);
    }
    if one("code_challenge_method")? != Some("S256") {
        return Err(INVALID);
    }
    let challenge = one("code_challenge")?
        .and_then(|value| URL_SAFE_NO_PAD.decode(value).ok())
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(INVALID)?;
    let prompts: Vec<_> = one("prompt")?
        .unwrap_or_default()
        .split(' ')
        .filter(|value| !value.is_empty())
        .collect();
    let silent = prompts.contains(&"none");
    if silent && prompts.len() > 1 {
        return Err(INVALID);
    }
    // There is no consent page yet, so every explicit prompt asks for the
    // password. That is stricter than what was requested.
    let fresh = !silent && !prompts.is_empty();
    let max_age = one("max_age")?
        .map(|value| {
            if value.bytes().all(|b| b.is_ascii_digit()) {
                // A number too large to parse never expires in practice.
                Ok(value.parse().unwrap_or(i64::MAX))
            } else {
                Err(INVALID)
            }
        })
        .transpose()?;
    Ok(Valid {
        scope,
        nonce,
        challenge,
        prompt: Prompt { silent, fresh },
        max_age,
    })
}

/// Show the form. Its cookie is created once per browser, so several open tabs
/// keep working.
fn prompt(
    realm: &Realm,
    headers: &HeaderMap,
    accepted: &Accepted<'_>,
    fields: &Fields,
    recovery: bool,
    notice: Notice,
) -> Response {
    bound(realm, headers, |proof| {
        page::sign_in(
            realm,
            accepted.client,
            &fields.query(),
            proof,
            origin(accepted.redirect),
            recovery,
            notice,
        )
    })
}

pub fn bound(
    realm: &Realm,
    headers: &HeaderMap,
    render: impl FnOnce(&str) -> Response,
) -> Response {
    let known = realm
        .read_cookie(headers, "form")
        .and_then(|cookie| form_binding::proof(&cookie));
    if let Some(proof) = known {
        return render(&proof);
    }
    let Some(cookie) = form_binding::issue() else {
        return unavailable();
    };
    let Some(proof) = form_binding::proof(&cookie) else {
        return unavailable();
    };
    let mut response = render(&proof);
    response
        .headers_mut()
        .append(header::SET_COOKIE, realm.set_cookie("form", Some(&cookie)));
    response
}

/// Whether this browser loaded the form from this service.
pub fn genuine(realm: &Realm, headers: &HeaderMap, fields: &Fields) -> bool {
    let origin = headers.get(header::ORIGIN);
    if origin.is_some_and(|value| value.as_bytes() != realm.service.origin.as_bytes()) {
        return false;
    }
    match (realm.read_cookie(headers, "form"), fields.one("proof")) {
        (Some(cookie), Ok(Some(proof))) => form_binding::matches(&cookie, proof),
        _ => false,
    }
}

async fn issue(
    realm: &Realm,
    browser: &[u8],
    accepted: &Accepted<'_>,
    valid: &Valid<'_>,
) -> Result<Option<Response>, Response> {
    let client =
        PublicClient::parse(realm.sign_in().realm(), "public", accepted.client).map_err(outage)?;
    let request = CodeRequest {
        client,
        redirect: accepted.redirect,
        scope: valid.scope,
        nonce: valid.nonce,
        challenge: S256::parse("S256", &valid.challenge).map_err(outage)?,
    };
    let code = split(realm.sign_in().authorize(browser, request).await)?;
    Ok(code.map(|code| accepted.answer(realm, &[("code", &encode(code.into_bytes()))])))
}

async fn start(realm: Realm, headers: HeaderMap, fields: Fields) -> Result<Response, Response> {
    let accepted = accept(&realm, &fields).await?;
    let valid = match validate(&fields) {
        Ok(valid) => valid,
        Err(code) => return Ok(accepted.error(&realm, code)),
    };
    if let (false, Some(browser)) = (valid.prompt.fresh, realm.browser(&headers)) {
        let known = realm.sign_in().browser(&browser).await.map_err(outage)?;
        // Zero always asks again, even within the second of the last sign-in.
        let recent = known.is_some_and(|b| {
            valid
                .max_age
                .is_none_or(|limit| limit > 0 && b.age <= limit)
        });
        if recent {
            if let Some(response) = issue(&realm, &browser, &accepted, &valid).await? {
                return Ok(response);
            }
        }
    }
    if valid.prompt.silent {
        return Ok(accepted.error(&realm, "login_required"));
    }
    let recovery = realm.sign_in().email_enabled().await.map_err(outage)?;
    let notice = Notice::None;
    Ok(prompt(
        &realm, &headers, &accepted, &fields, recovery, notice,
    ))
}

pub fn either(result: Result<Response, Response>) -> Response {
    result.unwrap_or_else(|response| response)
}

pub async fn get(Extension(realm): Extension<Realm>, request: Request) -> Response {
    let fields = Fields::parse(request.uri().query().unwrap_or_default().as_bytes());
    either(start(realm, request.headers().clone(), fields).await)
}

/// OpenID Connect Core 3.1.2.1 requires POST as well. Browsers send no cookie
/// with a form from another site, so continue with GET, where they do.
pub async fn post(Extension(realm): Extension<Realm>, request: Request) -> Response {
    either(form::read(request).await.map(|(_, fields)| {
        let target = format!("{}/authorize?{}", realm.path(), fields.query());
        (StatusCode::SEE_OTHER, [(header::LOCATION, target)]).into_response()
    }))
}

async fn submit(realm: Realm, request: Request) -> Result<Response, Response> {
    let fields = Fields::parse(request.uri().query().unwrap_or_default().as_bytes());
    let (headers, form) = form::read(request).await?;
    let accepted = accept(&realm, &fields).await?;
    let valid = match validate(&fields) {
        Ok(valid) => valid,
        Err(code) => return Ok(accepted.error(&realm, code)),
    };
    let recovery = realm.sign_in().email_enabled().await.map_err(outage)?;
    let again = |notice| prompt(&realm, &headers, &accepted, &fields, recovery, notice);
    if !genuine(&realm, &headers, &form) {
        return Ok(again(Notice::Stale));
    }
    let (Ok(login), Ok(password)) = (form.one("login"), form.one("password")) else {
        return Ok(again(Notice::Refused));
    };
    // A name that cannot exist takes the same path as an unknown one.
    let login = login.unwrap_or_default();
    let login = if login.contains('\0') { "" } else { login };
    let password = password.unwrap_or_default().to_owned();
    let service = realm.sign_in();
    let entered = match realm.source() {
        None => service
            .authenticate(login, password)
            .await
            .map(Entry::SignedIn),
        Some(source) => {
            let check = source.check(service.realm()).ok_or_else(unavailable)?;
            let source = (check, source.client());
            service
                .authenticate_or_move(login, password, MINIMUM, screen, source)
                .await
        }
    };
    let proof = match split(entered)? {
        Some(Entry::SignedIn(proof)) => proof,
        // Only someone who just proved the old password gets here.
        Some(Entry::ChooseNew(secret)) => {
            let secret = encode(secret.into_bytes());
            return Ok(bound(&realm, &headers, |proof| {
                page::reset(&realm, &secret, proof, Reset::Weak)
            }));
        }
        None => return Ok(again(Notice::Refused)),
    };
    let previous = realm.browser(&headers);
    let Some(browser) = split(service.open_browser(proof, previous.as_deref()).await)? else {
        return Ok(again(Notice::Refused));
    };
    let browser = browser.into_bytes();
    let Some(mut response) = issue(&realm, &browser, &accepted, &valid).await? else {
        return Ok(again(Notice::Refused));
    };
    let cookies = response.headers_mut();
    cookies.append(
        header::SET_COOKIE,
        realm.set_cookie("session", Some(&encode(browser))),
    );
    Ok(response)
}

pub async fn sign_in(Extension(realm): Extension<Realm>, request: Request) -> Response {
    either(submit(realm, request).await)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "response_type=code&scope=openid&code_challenge_method=S256\
                        &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    fn check(extra: &str) -> Result<(bool, bool, Option<i64>), &'static str> {
        let fields = Fields::parse(format!("{BASE}{extra}").as_bytes());
        validate(&fields).map(|v| (v.prompt.silent, v.prompt.fresh, v.max_age))
    }

    #[test]
    fn optional_parameters() {
        assert_eq!(check(""), Ok((false, false, None)));
        assert_eq!(
            check("&unknown=1&unknown=2&claims=%7B%7D"),
            Ok((false, false, None))
        );
        assert_eq!(check("&prompt=none"), Ok((true, false, None)));
        assert_eq!(check("&prompt=login&max_age=0"), Ok((false, true, Some(0))));
        assert_eq!(
            check(&format!("&max_age={}", "9".repeat(40))),
            Ok((false, false, Some(i64::MAX)))
        );
        for (extra, code) in [
            ("&prompt=none+login", "invalid_request"),
            ("&max_age=-1", "invalid_request"),
            ("&scope=openid", "invalid_request"),
            ("&response_mode=fragment", "invalid_request"),
            ("&nonce=%00", "invalid_request"),
            ("&request=x", "request_not_supported"),
            ("&request_uri=x", "request_uri_not_supported"),
            ("&registration=x", "registration_not_supported"),
        ] {
            assert_eq!(check(extra), Err(code), "{extra}");
        }
    }

    #[test]
    fn required_parameters() {
        for (from, to, code) in [
            (
                "response_type=code",
                "response_type=token",
                "unsupported_response_type",
            ),
            ("response_type=code", "", "invalid_request"),
            ("scope=openid", "scope=profile", "invalid_scope"),
            ("method=S256", "method=plain", "invalid_request"),
            ("Sstw-cM", "Sstw", "invalid_request"),
        ] {
            assert!(BASE.contains(from));
            let fields = Fields::parse(BASE.replace(from, to).as_bytes());
            assert_eq!(validate(&fields).err(), Some(code), "{to}");
        }
    }

    #[test]
    fn form_target_is_the_callback_origin() {
        for (redirect, expected) in [
            ("https://app.example.test/a/b", "https://app.example.test"),
            ("http://127.0.0.1:9000/callback", "http://127.0.0.1:9000"),
        ] {
            let accepted = Accepted {
                client: "web",
                redirect,
                state: None,
            };
            assert_eq!(origin(accepted.redirect), expected);
        }
    }
}
