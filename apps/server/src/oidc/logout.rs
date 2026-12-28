//! Sign-out, also when an application starts it (OpenID Connect
//! RP-Initiated Logout 1.0).
use super::{
    authorize::{bound, either, genuine, origin},
    form::{self, outage, Fields},
    page::{self, Notice},
    Realm,
};
use axum::{
    extract::Request,
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Extension,
};
use iam_core::postgres::clients::PublicClient;

const LONGEST_STATE: usize = 2048;

/// What the application asked for. Every part has been checked.
#[derive(Default)]
struct Wish<'a> {
    /// The user that the application believes to be signed in.
    user: Option<String>,
    redirect: Option<&'a str>,
    state: Option<&'a str>,
}

/// None if anything is wrong. Never redirect then, and never sign out.
async fn wish<'a>(realm: &Realm, fields: &'a Fields) -> Result<Option<Wish<'a>>, Response> {
    let read = || -> Option<_> {
        let one = |name| fields.one(name).ok();
        Some((
            one("id_token_hint")?,
            one("client_id")?,
            one("post_logout_redirect_uri")?,
            one("state")?,
        ))
    };
    let Some((hint, named, redirect, state)) = read() else {
        return Ok(None);
    };
    let (mut user, mut client) = (None, named.map(str::to_owned));
    if let Some(hint) = hint {
        // An expired token is a valid hint. Its signature proves the origin.
        let claims = realm.keys().and_then(|keys| keys.open(hint));
        let Some(claims) = claims.filter(|claims| claims["iss"] == realm.issuer()) else {
            return Ok(None);
        };
        let (Some(subject), Some(audience)) = (claims["sub"].as_str(), claims["aud"].as_str())
        else {
            return Ok(None);
        };
        if named.is_some_and(|named| named != audience) {
            return Ok(None);
        }
        user = Some(subject.to_owned());
        client = Some(audience.to_owned());
    }
    if let Some(redirect) = redirect {
        let Some(client) = client else {
            return Ok(None);
        };
        let service = realm.sign_in();
        let Ok(client) = PublicClient::parse(service.realm(), "public", &client) else {
            return Ok(None);
        };
        let plain = redirect.bytes().all(|b| b.is_ascii_graphic());
        if !plain
            || !service
                .logout_registered(client, redirect)
                .await
                .map_err(outage)?
        {
            return Ok(None);
        }
    }
    if state.is_some_and(|state| state.len() > LONGEST_STATE) {
        return Ok(None);
    }
    Ok(Some(Wish {
        user,
        redirect,
        state,
    }))
}

/// Ask first, unless the application proved that it knows who is signed in.
/// Otherwise any site could sign people out with a link.
async fn start(realm: &Realm, headers: &HeaderMap, fields: &Fields) -> Result<Response, Response> {
    let Some(wish) = wish(realm, fields).await? else {
        return Ok(page::invalid_request());
    };
    if let Some(user) = &wish.user {
        let current = match realm.browser(headers) {
            Some(browser) => realm.sign_in().browser(&browser).await.map_err(outage)?,
            None => None,
        };
        if current.is_none_or(|browser| browser.user.to_string() == *user) {
            return leave(realm, headers, &wish).await;
        }
    }
    Ok(confirm(realm, headers, fields, &wish, Notice::None))
}

fn confirm(
    realm: &Realm,
    headers: &HeaderMap,
    fields: &Fields,
    wish: &Wish<'_>,
    notice: Notice,
) -> Response {
    let target = wish.redirect.map(origin);
    bound(realm, headers, |proof| {
        page::confirm_sign_out(realm, &fields.query(), proof, target, notice)
    })
}

async fn leave(realm: &Realm, headers: &HeaderMap, wish: &Wish<'_>) -> Result<Response, Response> {
    // Keep the cookie until the database has confirmed the end of the session.
    if let Some(browser) = realm.browser(headers) {
        realm.sign_in().sign_out(&browser).await.map_err(outage)?;
    }
    let mut response = match wish.redirect {
        None => page::signed_out(),
        Some(redirect) => {
            let mut target = redirect.to_owned();
            if let Some(state) = wish.state {
                let mut query = url::form_urlencoded::Serializer::new(String::new());
                query.append_pair("state", state);
                // Registered addresses never contain a query.
                target = format!("{target}?{}", query.finish());
            }
            let target = HeaderValue::from_str(&target).map_err(|_| page::invalid_request())?;
            (StatusCode::SEE_OTHER, [(header::LOCATION, target)]).into_response()
        }
    };
    for kind in ["session", "form"] {
        response
            .headers_mut()
            .append(header::SET_COOKIE, realm.set_cookie(kind, None));
    }
    Ok(response)
}

pub async fn get(Extension(realm): Extension<Realm>, request: Request) -> Response {
    let fields = Fields::parse(request.uri().query().unwrap_or_default().as_bytes());
    either(start(&realm, request.headers(), &fields).await)
}

/// Either the confirmation form, or an application that prefers POST. Browsers
/// send no cookie with the latter, so it continues with GET.
async fn submit(realm: Realm, request: Request) -> Result<Response, Response> {
    let fields = Fields::parse(request.uri().query().unwrap_or_default().as_bytes());
    let (headers, form) = form::read(request).await?;
    if form.one("proof") == Ok(None) {
        let target = format!("{}/logout?{}", realm.path(), form.query());
        return Ok((StatusCode::SEE_OTHER, [(header::LOCATION, target)]).into_response());
    }
    let Some(wish) = wish(&realm, &fields).await? else {
        return Ok(page::invalid_request());
    };
    if !genuine(&realm, &headers, &form) {
        return Ok(confirm(&realm, &headers, &fields, &wish, Notice::Stale));
    }
    leave(&realm, &headers, &wish).await
}

pub async fn post(Extension(realm): Extension<Realm>, request: Request) -> Response {
    either(submit(realm, request).await)
}
