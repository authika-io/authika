//! Time-bound delegation of one action on one resource. The delegator's own
//! authority is evaluated again on every use, so it can never be exceeded.
use crate::{
    authorization::{Action, Decision, Denied, HeldRole, Permission, Policy, Principal, Resource},
    organization::RealmUser,
};
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
use uuid::Uuid;

#[cfg(test)]
mod tests;

pub const MAX_LIFETIME: Duration = Duration::from_secs(30 * 86_400);
const CAPACITY: usize = 4096;

struct Delegation {
    delegator: RealmUser,
    delegate: RealmUser,
    permission: Permission,
    issued: Instant,
    expires: Instant,
}

/// Record both parties in the audit event for the delegated operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attribution {
    pub delegation: Uuid,
    pub delegator: RealmUser,
    pub delegate: RealmUser,
}

pub struct Delegations {
    manager: RealmUser,
    entries: HashMap<Uuid, Delegation>,
}

impl Delegations {
    /// The manager can revoke any delegation in the realm but cannot create
    /// one without holding the authority in the policy.
    pub fn new(manager: RealmUser) -> Result<Self, Denied> {
        if manager.realm.is_nil() || manager.user.is_nil() {
            return Err(Denied);
        }
        Ok(Self {
            manager,
            entries: HashMap::new(),
        })
    }

    /// The caller verifies that both accounts are active. Received delegations
    /// are ignored here, so a delegate cannot pass authority on.
    pub fn delegate(
        &mut self,
        policy: &Policy,
        delegator: Principal<'_>,
        delegate: RealmUser,
        permission: Permission,
        lifetime: Duration,
        now: Instant,
    ) -> Result<Uuid, Denied> {
        let resource = permission.resource(policy.realm()).ok_or(Denied)?;
        if policy.realm() != self.manager.realm
            || delegate.realm != policy.realm()
            || delegate.user.is_nil()
            || delegate == delegator.user
            || matches!(permission.action, Action::Grant | Action::Impersonate)
            || lifetime.is_zero()
            || lifetime > MAX_LIFETIME
            || !matches!(
                policy.evaluate(delegator, permission.action, resource),
                Decision::Allowed(_)
            )
        {
            return Err(Denied);
        }
        self.entries.retain(|_, entry| now < entry.expires);
        if self.entries.len() >= CAPACITY {
            return Err(Denied);
        }
        let id = Uuid::new_v4();
        self.entries.insert(
            id,
            Delegation {
                delegator: delegator.user,
                delegate,
                permission,
                issued: now,
                expires: now.checked_add(lifetime).ok_or(Denied)?,
            },
        );
        Ok(id)
    }

    /// `resolve` returns the current roles of an active delegator, or `Denied`
    /// for an inactive account or an outage. Use the answer immediately.
    pub fn authorize(
        &self,
        policy: &Policy,
        delegate: Principal<'_>,
        action: Action,
        resource: Resource,
        now: Instant,
        resolve: impl Fn(RealmUser) -> Result<Vec<HeldRole>, Denied>,
    ) -> Result<Attribution, Denied> {
        if policy.realm() != self.manager.realm
            || resource.realm != policy.realm()
            || matches!(
                policy.evaluate(delegate, action, resource),
                Decision::Forbidden(_)
            )
        {
            return Err(Denied);
        }
        for (id, entry) in &self.entries {
            if entry.delegate != delegate.user
                || !entry.permission.matches(action, resource)
                || now < entry.issued
                || now >= entry.expires
            {
                continue;
            }
            let Ok(roles) = resolve(entry.delegator) else {
                continue;
            };
            let delegator = Principal {
                user: entry.delegator,
                roles: &roles,
            };
            if let Decision::Allowed(_) = policy.evaluate(delegator, action, resource) {
                return Ok(Attribution {
                    delegation: *id,
                    delegator: entry.delegator,
                    delegate: entry.delegate,
                });
            }
        }
        Err(Denied)
    }

    pub fn revoke(&mut self, actor: RealmUser, id: Uuid) -> Result<(), Denied> {
        let entry = self.entries.get(&id).ok_or(Denied)?;
        if actor != entry.delegator && actor != self.manager {
            return Err(Denied);
        }
        self.entries.remove(&id);
        Ok(())
    }
}
