//! Loopback SCIM 2.0 user endpoint for two synthetic realms (#221).
//! Not connected to the health server, the OIDC example or any stored data.
#![forbid(unsafe_code)]
#[path = "scim/json.rs"]
mod json;
#[allow(dead_code)] // The page and login helpers serve the other examples.
#[path = "support/mod.rs"]
mod support;

use axum::{
    extract::{DefaultBodyLimit, FromRequest, Path, Query, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode as Status, Uri},
    middleware,
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use iam_core::{
    federation::scim::{
        self, Access, Change, CommitError, Directory, Error, Kind, Page, Resource, Service,
        MAX_PAGE,
    },
    organization::RealmUser,
    realm::RealmState,
};
use json::Node;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    io::Write,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use uuid::Uuid;

const HOST: &str = "127.0.0.1:8087";
/// Locations use this fixed origin, never the Host header.
const ORIGIN: &str = "http://127.0.0.1:8087";
const MEDIA: &str = "application/scim+json";
const MAX_BODY: usize = 64 * 1024;
const CORE_USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const PATCH_OP: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
const LIST: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
const ERROR: &str = "urn:ietf:params:scim:api:messages:2.0:Error";
const CONFIG: &str = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig";

/// Status and scimType only. Request data never enters an error response.
#[derive(Clone, Copy)]
struct Problem(Status, Option<&'static str>);

impl From<Error> for Problem {
    fn from(error: Error) -> Self {
        let bad = |kind| Self(Status::BAD_REQUEST, Some(kind));
        match error {
            Error::Unauthorized => Self(Status::UNAUTHORIZED, None),
            Error::Forbidden => Self(Status::FORBIDDEN, None),
            Error::NotFound => Self(Status::NOT_FOUND, None),
            Error::InvalidFilter => bad("invalidFilter"),
            Error::InvalidPath => bad("invalidPath"),
            Error::InvalidValue => bad("invalidValue"),
            Error::Mutability => bad("mutability"),
            Error::Uniqueness => Self(Status::CONFLICT, Some("uniqueness")),
            Error::PreconditionFailed => Self(Status::PRECONDITION_FAILED, None),
            Error::Unavailable => Self(Status::SERVICE_UNAVAILABLE, None),
        }
    }
}

fn reply(status: Status, body: impl Serialize) -> Response {
    let mut response = (status, Json(body)).into_response();
    let media = HeaderValue::from_static(MEDIA);
    response.headers_mut().insert(header::CONTENT_TYPE, media);
    response
}

impl IntoResponse for Problem {
    fn into_response(self) -> Response {
        #[derive(Serialize)]
        struct Body {
            schemas: [&'static str; 1],
            status: String,
            #[serde(rename = "scimType", skip_serializing_if = "Option::is_none")]
            kind: Option<&'static str>,
        }
        let body = Body {
            schemas: [ERROR],
            status: self.0.as_u16().to_string(),
            kind: self.1,
        };
        let mut response = reply(self.0, body);
        if self.0 == Status::UNAUTHORIZED {
            let ask = HeaderValue::from_static("Bearer");
            response.headers_mut().insert(header::WWW_AUTHENTICATE, ask);
        }
        response
    }
}

/// Stand-in for the durable account store. A login stays with its first owner.
struct Accounts {
    logins: HashMap<String, Uuid>,
    /// Accounts whose sessions a real store would have revoked.
    ended: usize,
    down: bool,
}

impl Directory for Accounts {
    fn commit(&mut self, change: Change<'_>) -> Result<(), CommitError> {
        if self.down {
            return Err(CommitError::Unavailable);
        }
        if change.kind != Kind::Delete {
            let login = change.user.user_name().to_ascii_lowercase();
            let owner = *self.logins.entry(login).or_insert(change.account.user);
            if owner != change.account.user {
                return Err(CommitError::Conflict);
            }
        }
        self.ended += usize::from(change.end_sessions);
        Ok(())
    }
}

struct Tenant {
    slug: &'static str,
    realm: Uuid,
    connection: Uuid,
    state: RealmState,
    service: Service,
    accounts: Accounts,
}

type Shared = Arc<Mutex<Vec<Tenant>>>;

/// The route and bearer token of one request. No Debug, to keep it out of logs.
struct Caller {
    tenants: Shared,
    slug: String,
    connection: Option<Uuid>,
    token: Vec<u8>,
}

impl Caller {
    /// Authenticate before the body is read. Unknown routes look like bad tokens.
    fn admit(
        tenants: Shared,
        (slug, connection): (String, String),
        headers: &HeaderMap,
        access: Access,
    ) -> Result<Self, Problem> {
        let mut values = headers.get_all(header::AUTHORIZATION).iter();
        let token = match (values.next(), values.next()) {
            (Some(value), None) => value
                .to_str()
                .ok()
                .and_then(|v| v.split_once(' '))
                .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
                .and_then(|(_, token)| B64.decode(token).ok()),
            _ => None,
        };
        let caller = Self {
            tenants,
            slug,
            connection: Uuid::parse_str(&connection).ok(),
            token: token.ok_or(Error::Unauthorized)?,
        };
        caller.with(|tenant, request| tenant.service.authorize(request, access))?;
        Ok(caller)
    }

    /// Run one operation under the lock. The core checks the credential again,
    /// so a revocation while the body was arriving takes effect.
    fn with<T>(
        &self,
        run: impl FnOnce(&mut Tenant, scim::Request<'_>) -> Result<T, Error>,
    ) -> Result<T, Problem> {
        let mut tenants = self.tenants.lock().map_err(|_| Error::Unavailable)?;
        let tenant = tenants
            .iter_mut()
            .find(|t| t.slug == self.slug && Some(t.connection) == self.connection)
            .ok_or(Error::Unauthorized)?;
        let request = scim::Request {
            realm: tenant.realm,
            connection: tenant.connection,
            state: tenant.state,
            token: &self.token,
            now: Instant::now(),
        };
        Ok(run(tenant, request)?)
    }

    fn base(&self) -> String {
        let connection = self.connection.unwrap_or_default();
        format!("{ORIGIN}/scim/v2/{}/{connection}", self.slug)
    }

    fn show(&self, status: Status, resource: &Resource) -> Response {
        let user = User::new(&self.base(), resource);
        let etag = HeaderValue::from_str(&user.meta.version);
        let location = HeaderValue::from_str(&user.meta.location);
        let mut response = reply(status, &user);
        let headers = response.headers_mut();
        if let (Ok(etag), Ok(location)) = (etag, location) {
            headers.insert(header::ETAG, etag);
            if status == Status::CREATED {
                headers.insert(header::LOCATION, location);
            }
        }
        response
    }
}

#[derive(Serialize)]
struct Email<'a> {
    value: &'a str,
    #[serde(rename = "type")]
    kind: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Meta {
    resource_type: &'static str,
    location: String,
    version: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct User<'a> {
    schemas: [&'static str; 1],
    id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    external_id: Option<&'a str>,
    user_name: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    display_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    emails: Option<[Email<'a>; 1]>,
    active: bool,
    meta: Meta,
}

impl<'a> User<'a> {
    fn new(base: &str, resource: &'a Resource) -> Self {
        let user = &resource.user;
        Self {
            schemas: [CORE_USER],
            id: resource.id.to_string(),
            external_id: user.external_id(),
            user_name: user.user_name(),
            display_name: user.display_name(),
            emails: user.email().map(|value| {
                [Email {
                    value,
                    kind: "work",
                }]
            }),
            active: user.active(),
            meta: Meta {
                resource_type: "User",
                location: format!("{base}/Users/{}", resource.id),
                version: format!("W/\"{}\"", resource.version),
            },
        }
    }
}

async fn read_json(request: Request) -> Result<Node, Problem> {
    let Json(node) = Json::<Node>::from_request(request, &())
        .await
        .map_err(|rejection| match rejection.status() {
            status @ (Status::PAYLOAD_TOO_LARGE | Status::UNSUPPORTED_MEDIA_TYPE) => {
                Problem(status, None)
            }
            _ => json::SYNTAX,
        })?;
    Ok(node)
}

/// One version tag or "*". Anything unreadable fails instead of matching.
fn version(headers: &HeaderMap) -> Result<Option<u64>, Error> {
    let mut values = headers.get_all(header::IF_MATCH).iter();
    let value = match (values.next(), values.next()) {
        (None, _) => return Ok(None),
        (Some(value), None) => value.to_str().map_err(|_| Error::PreconditionFailed)?,
        _ => return Err(Error::PreconditionFailed),
    };
    if value == "*" {
        return Ok(None);
    }
    value
        .strip_prefix("W/")
        .unwrap_or(value)
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .and_then(|v| v.parse().ok())
        .map(Some)
        .ok_or(Error::PreconditionFailed)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Search {
    filter: Option<String>,
    start_index: Option<i64>,
    count: Option<i64>,
}

fn search(uri: &Uri) -> Result<Search, Error> {
    let Query(search) = Query::try_from_uri(uri).map_err(|_| Error::InvalidValue)?;
    Ok(search)
}

type Route = Path<(String, String)>;
type UserRoute = Path<(String, String, String)>;

async fn list(
    State(tenants): State<Shared>,
    Path(route): Route,
    request: Request,
) -> Result<Response, Problem> {
    let caller = Caller::admit(tenants, route, request.headers(), Access::Read)?;
    let search = search(request.uri())?;
    // RFC 7644 reads a small start index as 1 and a negative count as 0.
    let start = usize::try_from(search.start_index.unwrap_or(1)).unwrap_or(1);
    let count = search
        .count
        .map_or(MAX_PAGE, |c| usize::try_from(c).unwrap_or(0));
    let page: Page = caller.with(|tenant, request| {
        tenant
            .service
            .list(request, search.filter.as_deref(), start, count)
    })?;
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Body<'a> {
        schemas: [&'static str; 1],
        total_results: usize,
        start_index: usize,
        items_per_page: usize,
        #[serde(rename = "Resources")]
        resources: Vec<User<'a>>,
    }
    let base = caller.base();
    let body = Body {
        schemas: [LIST],
        total_results: page.total,
        start_index: page.start_index,
        items_per_page: page.resources.len(),
        resources: page.resources.iter().map(|r| User::new(&base, r)).collect(),
    };
    Ok(reply(Status::OK, body))
}

async fn create(
    State(tenants): State<Shared>,
    Path(route): Route,
    request: Request,
) -> Result<Response, Problem> {
    let caller = Caller::admit(tenants, route, request.headers(), Access::Write)?;
    let body = read_json(request).await?;
    let attributes = json::resource(&body)?;
    let made = caller.with(|tenant, request| {
        tenant
            .service
            .create(request, &attributes, &mut tenant.accounts)
    })?;
    Ok(caller.show(Status::CREATED, &made))
}

/// Shared entry for single-user routes. A malformed ID is simply unknown.
fn admit_user(
    tenants: Shared,
    (slug, connection, id): (String, String, String),
    headers: &HeaderMap,
    access: Access,
) -> Result<(Caller, Uuid, Option<u64>), Problem> {
    let caller = Caller::admit(tenants, (slug, connection), headers, access)?;
    let id = Uuid::parse_str(&id).map_err(|_| Error::NotFound)?;
    let version = match access {
        Access::Read => None,
        Access::Write => version(headers)?,
    };
    Ok((caller, id, version))
}

async fn read(
    State(tenants): State<Shared>,
    Path(route): UserRoute,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let (caller, id, _) = admit_user(tenants, route, &headers, Access::Read)?;
    let found = caller.with(|tenant, request| tenant.service.get(request, id))?;
    Ok(caller.show(Status::OK, &found))
}

async fn replace(
    State(tenants): State<Shared>,
    Path(route): UserRoute,
    request: Request,
) -> Result<Response, Problem> {
    let (caller, id, version) = admit_user(tenants, route, request.headers(), Access::Write)?;
    let body = read_json(request).await?;
    let attributes = json::resource(&body)?;
    let changed = caller.with(|tenant, request| {
        tenant
            .service
            .replace(request, id, version, &attributes, &mut tenant.accounts)
    })?;
    Ok(caller.show(Status::OK, &changed))
}

async fn patch(
    State(tenants): State<Shared>,
    Path(route): UserRoute,
    request: Request,
) -> Result<Response, Problem> {
    let (caller, id, version) = admit_user(tenants, route, request.headers(), Access::Write)?;
    let body = read_json(request).await?;
    let operations = json::operations(&body)?;
    let changed = caller.with(|tenant, request| {
        tenant
            .service
            .patch(request, id, version, &operations, &mut tenant.accounts)
    })?;
    Ok(caller.show(Status::OK, &changed))
}

async fn delete(
    State(tenants): State<Shared>,
    Path(route): UserRoute,
    headers: HeaderMap,
) -> Result<Status, Problem> {
    let (caller, id, version) = admit_user(tenants, route, &headers, Access::Write)?;
    caller.with(|tenant, request| {
        tenant
            .service
            .delete(request, id, version, &mut tenant.accounts)
    })?;
    Ok(Status::NO_CONTENT)
}

async fn configuration(
    State(tenants): State<Shared>,
    Path(route): Route,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    #[derive(Serialize)]
    struct Feature {
        supported: bool,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Bulk {
        supported: bool,
        max_operations: usize,
        max_payload_size: usize,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Filter {
        supported: bool,
        max_results: usize,
    }
    #[derive(Serialize)]
    struct Scheme {
        #[serde(rename = "type")]
        kind: &'static str,
        name: &'static str,
        description: &'static str,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Body {
        schemas: [&'static str; 1],
        patch: Feature,
        bulk: Bulk,
        filter: Filter,
        change_password: Feature,
        sort: Feature,
        etag: Feature,
        authentication_schemes: [Scheme; 1],
    }
    Caller::admit(tenants, route, &headers, Access::Read)?;
    let body = Body {
        schemas: [CONFIG],
        patch: Feature { supported: true },
        bulk: Bulk {
            supported: false,
            max_operations: 0,
            max_payload_size: 0,
        },
        filter: Filter {
            supported: true,
            max_results: MAX_PAGE,
        },
        change_password: Feature { supported: false },
        sort: Feature { supported: false },
        etag: Feature { supported: true },
        authentication_schemes: [Scheme {
            kind: "oauthbearertoken",
            name: "Bearer token",
            description: "A credential issued for this connection",
        }],
    };
    Ok(reply(Status::OK, body))
}

fn app(tenants: Shared) -> Router {
    let users = "/scim/v2/{realm}/{connection}/Users";
    Router::new()
        .route(users, get(list).post(create))
        .route(
            &format!("{users}/{{id}}"),
            get(read).put(replace).patch(patch).delete(delete),
        )
        .route(
            "/scim/v2/{realm}/{connection}/ServiceProviderConfig",
            get(configuration),
        )
        .fallback(|| async { Problem(Status::NOT_FOUND, None) })
        .method_not_allowed_fallback(|| async { Problem(Status::METHOD_NOT_ALLOWED, None) })
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(middleware::from_fn(|request, next| {
            support::protect(HOST, request, next)
        }))
        .with_state(tenants)
}

/// Write `label base-url token` once per credential to the operator's file.
fn provision(file: &mut impl Write) -> std::io::Result<Vec<Tenant>> {
    let failed = |_| std::io::Error::other("credential provisioning failed");
    let mut tenants = Vec::new();
    for (slug, grants) in [
        ("east", &[Access::Write, Access::Read][..]),
        ("west", &[Access::Write][..]),
    ] {
        let manager = RealmUser {
            realm: Uuid::new_v4(),
            user: Uuid::new_v4(),
        };
        let connection = Uuid::new_v4();
        let mut service = Service::new(manager, connection).map_err(failed)?;
        for access in grants {
            let day = Duration::from_secs(24 * 3600);
            let (_, issued) = service
                .issue(manager, *access, day, Instant::now())
                .map_err(failed)?;
            let label = match access {
                Access::Read => "read",
                Access::Write => "write",
            };
            let token = B64.encode(issued.into_bytes());
            writeln!(
                file,
                "{slug}-{label} {ORIGIN}/scim/v2/{slug}/{connection} {token}"
            )?;
        }
        tenants.push(Tenant {
            slug,
            realm: manager.realm,
            connection,
            state: RealmState::Active,
            service,
            accounts: Accounts {
                // An account from outside this connection.
                logins: HashMap::from([("local-admin".into(), manager.user)]),
                ended: 0,
                down: false,
            },
        });
    }
    Ok(tenants)
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let listener = tokio::net::TcpListener::bind(HOST).await?;
    let tenants = provision(&mut support::private_file()?)?;
    axum::serve(listener, app(Arc::new(Mutex::new(tenants)))).await
}

#[cfg(test)]
#[path = "scim/tests.rs"]
mod tests;
