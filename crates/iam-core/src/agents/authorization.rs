//! Exact audience, action and resource scopes. There are no wildcards and no
//! hierarchy, so a wider scope is always an explicit list.
use super::{
    identity::Agent,
    machine::{Machine, Principal},
    Denied,
};
use std::collections::BTreeSet;
use uuid::Uuid;

const PERMISSIONS: usize = 64;
/// Longest task grant in seconds.
pub const MAX_GRANT: u64 = 3600;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Action {
    Read,
    Write,
    Delete,
    Invoke,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Permission {
    pub audience: Uuid,
    pub action: Action,
    pub resource: Uuid,
}

impl Permission {
    pub(crate) fn valid(self) -> bool {
        !self.audience.is_nil() && !self.resource.is_nil()
    }
}

/// A non-empty, bounded permission set inside one realm.
#[derive(Clone, PartialEq, Eq)]
pub struct Scope {
    realm: Uuid,
    permissions: BTreeSet<Permission>,
}

impl Scope {
    pub fn new(realm: Uuid, permissions: &[Permission]) -> Result<Self, Denied> {
        let set: BTreeSet<_> = permissions.iter().copied().collect();
        if realm.is_nil()
            || !(1..=PERMISSIONS).contains(&permissions.len())
            || set.len() != permissions.len()
            || !set.iter().all(|p| p.valid())
        {
            return Err(Denied);
        }
        Ok(Self {
            realm,
            permissions: set,
        })
    }

    pub fn realm(&self) -> Uuid {
        self.realm
    }

    pub fn includes(&self, permission: Permission) -> bool {
        self.permissions.contains(&permission)
    }

    pub fn covers(&self, other: &Self) -> bool {
        self.realm == other.realm && other.permissions.is_subset(&self.permissions)
    }
}

/// Resolve from the protected operation, never from the agent's own claims.
#[derive(Clone, Copy)]
pub struct Request {
    pub realm: Uuid,
    pub permission: Permission,
}

/// Task-scoped authority for one agent. It can only be narrowed.
#[derive(Clone)]
pub struct Grant {
    agent: Machine,
    generation: u64,
    scope: Scope,
    issued: u64,
    expires: u64,
}

impl Grant {
    /// Reject an excessive request instead of silently clipping it.
    pub fn issue(agent: &Agent, requested: Scope, now: u64, lifetime: u64) -> Result<Self, Denied> {
        let principal = agent.principal();
        let expires = now.checked_add(lifetime).ok_or(Denied)?;
        if !principal.fresh(now)
            || !(1..=MAX_GRANT).contains(&lifetime)
            || expires > principal.expires()
            || !principal.scope().covers(&requested)
        {
            return Err(Denied);
        }
        Ok(Self {
            agent: principal.machine(),
            generation: principal.generation(),
            scope: requested,
            issued: now,
            expires,
        })
    }

    pub fn narrow(&self, requested: Scope) -> Result<Self, Denied> {
        if !self.scope.covers(&requested) {
            return Err(Denied);
        }
        Ok(Self {
            scope: requested,
            ..self.clone()
        })
    }

    pub(super) fn live(&self, current: &Principal, now: u64) -> bool {
        current.fresh(now)
            && current.machine() == self.agent
            && current.generation() == self.generation
            && now >= self.issued
            && now < self.expires
    }

    /// The caller supplies a snapshot resolved for this request. A directory
    /// outage supplies None.
    pub fn authorize(
        &self,
        current: Option<&Agent>,
        now: u64,
        request: Request,
    ) -> Result<(), Denied> {
        let principal = current.ok_or(Denied)?.principal();
        (self.live(principal, now)
            && request.realm == self.scope.realm
            && self.scope.includes(request.permission)
            && principal.scope().includes(request.permission))
        .then_some(())
        .ok_or(Denied)
    }
}
