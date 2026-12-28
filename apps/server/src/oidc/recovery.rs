//! Password reset by email. The pages exist only in realms with a sender.
//! No answer or status tells a visitor whether an account exists.
use super::{
    authorize::{bound, either, genuine},
    decode,
    form::{self, outage, Fields},
    page::{self, Reset},
    split, Realm,
};
use crate::provision::{screen, MINIMUM};
use axum::{extract::Request, http::HeaderMap, response::Response, Extension};

async fn available(realm: &Realm) -> Result<(), Response> {
    if realm.sign_in().email_enabled().await.map_err(outage)? {
        Ok(())
    } else {
        Err(crate::error::not_found())
    }
}

pub async fn ask(Extension(realm): Extension<Realm>, headers: HeaderMap) -> Response {
    either(
        available(&realm)
            .await
            .map(|()| bound(&realm, &headers, |proof| page::forgot(&realm, proof, false))),
    )
}

async fn queue(realm: Realm, request: Request) -> Result<Response, Response> {
    let (headers, form) = form::read(request).await?;
    available(&realm).await?;
    if !genuine(&realm, &headers, &form) {
        return Ok(bound(&realm, &headers, |proof| {
            page::forgot(&realm, proof, true)
        }));
    }
    // A name that cannot exist takes the same path as an unknown one.
    let login = form.one("login").ok().flatten().unwrap_or_default();
    let login = if login.contains('\0') { "" } else { login };
    realm.sign_in().request_reset(login).await.map_err(outage)?;
    Ok(page::link_requested())
}

pub async fn request(Extension(realm): Extension<Realm>, request: Request) -> Response {
    either(queue(realm, request).await)
}

/// The secret in its text and binary form. Repeated parameters are refused.
fn token(fields: &Fields) -> Option<(&str, Vec<u8>)> {
    let text = fields.one("token").ok()??;
    Some((text, decode(text)?))
}

/// Opening a link changes nothing, because mail scanners do it too.
async fn show(realm: Realm, headers: HeaderMap, fields: Fields) -> Result<Response, Response> {
    available(&realm).await?;
    let Some((text, secret)) = token(&fields) else {
        return Ok(page::link_ended(&realm));
    };
    if split(realm.sign_in().reset_link(&secret).await)?.is_none() {
        return Ok(page::link_ended(&realm));
    }
    Ok(bound(&realm, &headers, |proof| {
        page::reset(&realm, text, proof, Reset::Ask)
    }))
}

pub async fn open(Extension(realm): Extension<Realm>, request: Request) -> Response {
    let fields = Fields::parse(request.uri().query().unwrap_or_default().as_bytes());
    either(show(realm, request.headers().clone(), fields).await)
}

async fn replace(realm: Realm, request: Request) -> Result<Response, Response> {
    let (headers, form) = form::read(request).await?;
    available(&realm).await?;
    let Some((text, secret)) = token(&form) else {
        return Ok(page::link_ended(&realm));
    };
    let service = realm.sign_in();
    let Some((_, login)) = split(service.reset_link(&secret).await)? else {
        return Ok(page::link_ended(&realm));
    };
    let again = |reason| {
        bound(&realm, &headers, |proof| {
            page::reset(&realm, text, proof, reason)
        })
    };
    if !genuine(&realm, &headers, &form) {
        return Ok(again(Reset::Stale));
    }
    let (Ok(Some(password)), Ok(repeated)) = (form.one("password"), form.one("again")) else {
        return Ok(again(Reset::Refused));
    };
    if repeated != Some(password) {
        return Ok(again(Reset::Different));
    }
    if password.to_lowercase().contains(&login) {
        return Ok(again(Reset::Refused));
    }
    let changed = service.reset_password(&secret, MINIMUM, password.to_owned(), screen);
    Ok(match split(changed.await)? {
        Some(()) => page::password_changed(),
        None => again(Reset::Refused),
    })
}

pub async fn change(Extension(realm): Extension<Realm>, request: Request) -> Response {
    either(replace(realm, request).await)
}
