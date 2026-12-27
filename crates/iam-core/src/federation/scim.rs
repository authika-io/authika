//! Single-writer SCIM user provisioning for one realm connection (RFC 7644).
//! The transport parses JSON, bounds its size and maps errors to responses.
use crate::{
    client_secrets::{verify_digests, Issued},
    organization::RealmUser,
    password_policy::history::{Account, Denied},
    realm::RealmState,
};
use argon2::password_hash::Output;
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};
use uuid::Uuid;

mod filter;
mod resource;
use filter::Filter;
use resource::{read_only, Attribute};
pub use resource::{User, Value};

pub const MAX_PAGE: usize = 100;
pub const MAX_CREDENTIAL_LIFETIME: Duration = Duration::from_secs(90 * 24 * 3600);
const MAX_USERS: usize = 10000;
const MAX_OPERATIONS: usize = 16;
const MAX_CREDENTIALS: usize = 2;

/// Contains no submitted values. The comments give the HTTP status and scimType.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// 401. The same for an unknown realm, connection, token or expiry.
    Unauthorized,
    /// 403. The credential is valid but read-only.
    Forbidden,
    /// 404
    NotFound,
    /// 400 invalidFilter
    InvalidFilter,
    /// 400 invalidPath
    InvalidPath,
    /// 400 invalidValue
    InvalidValue,
    /// 400 mutability
    Mutability,
    /// 409 uniqueness
    Uniqueness,
    /// 412
    PreconditionFailed,
    /// 503. Nothing changed, so the client can retry.
    Unavailable,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
}

/// The realm and connection come from the trusted route, never from the body.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub realm: Uuid,
    pub connection: Uuid,
    pub state: RealmState,
    pub token: &'a [u8],
    pub now: Instant,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Add,
    Replace,
    Remove,
}

#[derive(Clone, Copy)]
pub struct Operation<'a> {
    pub action: Action,
    pub path: &'a str,
    pub value: Option<Value<'a>>,
}

#[derive(Clone)]
pub struct Resource {
    pub id: Uuid,
    /// Expose as a weak ETag and accept it through If-Match.
    pub version: u64,
    pub user: User,
}

pub struct Page {
    pub total: usize,
    pub start_index: usize,
    pub resources: Vec<Resource>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Create,
    Update,
    Delete,
}

pub struct Change<'a> {
    pub account: Account,
    pub kind: Kind,
    pub user: &'a User,
    /// Revoke sessions and refresh grants in the same transaction.
    pub end_sessions: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CommitError {
    /// Another account in the realm holds this login.
    Conflict,
    Unavailable,
}

/// Apply the change and its audit record atomically, or leave both unchanged.
/// Never link to an existing account by login or email. Deletion closes the
/// account and must keep its ID and login reserved.
pub trait Directory {
    fn commit(&mut self, change: Change<'_>) -> Result<(), CommitError>;
}

struct Credential {
    id: Uuid,
    verifier: Output,
    access: Access,
    expires: Instant,
}

struct Record {
    version: u64,
    user: User,
}

/// Keep one authoritative instance per connection. It can only see and change
/// the users that it created.
pub struct Service {
    manager: RealmUser,
    connection: Uuid,
    credentials: Vec<Credential>,
    users: BTreeMap<Uuid, Record>,
}

impl Service {
    /// Trusted provisioning only.
    pub fn new(manager: RealmUser, connection: Uuid) -> Result<Self, Denied> {
        if manager.realm.is_nil() || manager.user.is_nil() || connection.is_nil() {
            return Err(Denied);
        }
        Ok(Self {
            manager,
            connection,
            credentials: Vec::new(),
            users: BTreeMap::new(),
        })
    }

    /// Deliver the credential once over a protected channel. Two may be live
    /// at a time to allow rotation.
    pub fn issue(
        &mut self,
        actor: RealmUser,
        access: Access,
        lifetime: Duration,
        now: Instant,
    ) -> Result<(Uuid, Issued), Denied> {
        if actor != self.manager || lifetime.is_zero() || lifetime > MAX_CREDENTIAL_LIFETIME {
            return Err(Denied);
        }
        self.credentials.retain(|c| now < c.expires);
        if self.credentials.len() >= MAX_CREDENTIALS {
            return Err(Denied);
        }
        let expires = now.checked_add(lifetime).ok_or(Denied)?;
        let (issued, verifier) = Issued::generate().map_err(|_| Denied)?;
        let id = Uuid::new_v4();
        self.credentials.push(Credential {
            id,
            verifier,
            access,
            expires,
        });
        Ok((id, issued))
    }

    pub fn revoke(&mut self, actor: RealmUser, credential: Uuid) -> Result<(), Denied> {
        if actor != self.manager {
            return Err(Denied);
        }
        let index = self.credentials.iter().position(|c| c.id == credential);
        self.credentials.remove(index.ok_or(Denied)?);
        Ok(())
    }

    /// Every operation repeats this check. Call it first in a transport, so
    /// that an unauthenticated body is never read or parsed.
    pub fn authorize(&self, request: Request<'_>, needed: Access) -> Result<(), Error> {
        if request.realm != self.manager.realm
            || request.connection != self.connection
            || request.state != RealmState::Active
        {
            return Err(Error::Unauthorized);
        }
        // Compare every live slot before deciding.
        let access = self
            .credentials
            .iter()
            .filter(|c| request.now < c.expires)
            .filter(|c| verify_digests(Some(&c.verifier), None, request.token).is_ok())
            .fold(None, |_, c| Some(c.access))
            .ok_or(Error::Unauthorized)?;
        if needed == Access::Write && access != Access::Write {
            return Err(Error::Forbidden);
        }
        Ok(())
    }

    fn current(&self, id: Uuid, version: Option<u64>) -> Result<&Record, Error> {
        let record = self.users.get(&id).ok_or(Error::NotFound)?;
        if version.is_some_and(|v| v != record.version) {
            return Err(Error::PreconditionFailed);
        }
        Ok(record)
    }

    pub fn create(
        &mut self,
        request: Request<'_>,
        attributes: &[(&str, Value<'_>)],
        directory: &mut impl Directory,
    ) -> Result<Resource, Error> {
        self.authorize(request, Access::Write)?;
        let user = User::map(attributes, true)?;
        if self.users.len() >= MAX_USERS {
            return Err(Error::Unavailable);
        }
        self.store(Uuid::new_v4(), 1, user, Kind::Create, false, directory)
    }

    pub fn get(&self, request: Request<'_>, id: Uuid) -> Result<Resource, Error> {
        self.authorize(request, Access::Read)?;
        let record = self.current(id, None)?;
        Ok(Resource {
            id,
            version: record.version,
            user: record.user.clone(),
        })
    }

    /// Indexes start at 1. Smaller values count as 1, per RFC 7644.
    pub fn list(
        &self,
        request: Request<'_>,
        filter: Option<&str>,
        start_index: usize,
        count: usize,
    ) -> Result<Page, Error> {
        self.authorize(request, Access::Read)?;
        let filter = filter.map(Filter::parse).transpose()?;
        let matching = || {
            self.users
                .iter()
                .filter(|(id, r)| filter.as_ref().is_none_or(|f| f.matches(**id, &r.user)))
        };
        let start_index = start_index.max(1);
        Ok(Page {
            total: matching().count(),
            start_index,
            resources: matching()
                .skip(start_index - 1)
                .take(count.min(MAX_PAGE))
                .map(|(id, r)| Resource {
                    id: *id,
                    version: r.version,
                    user: r.user.clone(),
                })
                .collect(),
        })
    }

    /// Omitted attributes are cleared, except that active keeps its value.
    pub fn replace(
        &mut self,
        request: Request<'_>,
        id: Uuid,
        version: Option<u64>,
        attributes: &[(&str, Value<'_>)],
        directory: &mut impl Directory,
    ) -> Result<Resource, Error> {
        self.authorize(request, Access::Write)?;
        let active = self.current(id, version)?.user.active();
        let user = User::map(attributes, active)?;
        self.update(id, user, directory)
    }

    /// Apply all operations in order, or none of them.
    pub fn patch(
        &mut self,
        request: Request<'_>,
        id: Uuid,
        version: Option<u64>,
        operations: &[Operation<'_>],
        directory: &mut impl Directory,
    ) -> Result<Resource, Error> {
        self.authorize(request, Access::Write)?;
        let mut user = self.current(id, version)?.user.clone();
        if !(1..=MAX_OPERATIONS).contains(&operations.len()) {
            return Err(Error::InvalidValue);
        }
        for operation in operations {
            if read_only(operation.path) {
                return Err(Error::Mutability);
            }
            let attribute = Attribute::parse(operation.path).ok_or(Error::InvalidPath)?;
            match (operation.action, operation.value) {
                // All supported attributes hold one value, so add replaces it.
                (Action::Add | Action::Replace, Some(value)) => user.set(attribute, value)?,
                (Action::Remove, None) => user.clear(attribute)?,
                _ => return Err(Error::InvalidValue),
            }
        }
        self.update(id, user, directory)
    }

    pub fn delete(
        &mut self,
        request: Request<'_>,
        id: Uuid,
        version: Option<u64>,
        directory: &mut impl Directory,
    ) -> Result<(), Error> {
        self.authorize(request, Access::Write)?;
        let user = &self.current(id, version)?.user;
        self.commit(id, user, Kind::Delete, true, directory)?;
        self.users.remove(&id);
        Ok(())
    }

    fn update(
        &mut self,
        id: Uuid,
        user: User,
        directory: &mut impl Directory,
    ) -> Result<Resource, Error> {
        let record = self.current(id, None)?;
        if record.user == user {
            return Ok(Resource {
                id,
                version: record.version,
                user,
            });
        }
        let version = record.version.checked_add(1).ok_or(Error::Unavailable)?;
        let end_sessions = record.user.active() && !user.active();
        self.store(id, version, user, Kind::Update, end_sessions, directory)
    }

    /// Publish locally only after the directory has accepted the change.
    fn store(
        &mut self,
        id: Uuid,
        version: u64,
        user: User,
        kind: Kind,
        end_sessions: bool,
        directory: &mut impl Directory,
    ) -> Result<Resource, Error> {
        if self
            .users
            .iter()
            .any(|(other, r)| *other != id && r.user.collides(&user))
        {
            return Err(Error::Uniqueness);
        }
        self.commit(id, &user, kind, end_sessions, directory)?;
        let record = Record {
            version,
            user: user.clone(),
        };
        self.users.insert(id, record);
        Ok(Resource { id, version, user })
    }

    fn commit(
        &self,
        id: Uuid,
        user: &User,
        kind: Kind,
        end_sessions: bool,
        directory: &mut impl Directory,
    ) -> Result<(), Error> {
        let account = Account {
            realm: self.manager.realm,
            user: id,
        };
        directory
            .commit(Change {
                account,
                kind,
                user,
                end_sessions,
            })
            .map_err(|e| match e {
                CommitError::Conflict => Error::Uniqueness,
                CommitError::Unavailable => Error::Unavailable,
            })
    }
}

#[cfg(test)]
mod tests;
