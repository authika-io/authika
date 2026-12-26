//! Deny-by-default policy over realm-owned resources. Trusted application code
//! resolves the principal, current role assignments and resource ownership.
use crate::organization::RealmUser;
use std::collections::HashSet;
use uuid::Uuid;

#[cfg(test)]
mod tests;

const MAX_RULES: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Denied;

/// The owner of a resource or role inside one realm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Boundary {
    Realm,
    Organization(Uuid),
    Client(Uuid),
}

impl Boundary {
    fn valid(self) -> bool {
        match self {
            Self::Realm => true,
            Self::Organization(id) | Self::Client(id) => !id.is_nil(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    User,
    Client,
    Role,
    Organization,
    Credential,
    Session,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Action {
    Read,
    Create,
    Update,
    Disable,
    Delete,
    Grant,
    Impersonate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resource {
    pub realm: Uuid,
    pub boundary: Boundary,
    pub kind: Kind,
    pub id: Uuid,
}

/// Without a target, every resource of this kind in the exact boundary matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Permission {
    pub action: Action,
    pub boundary: Boundary,
    pub kind: Kind,
    pub target: Option<Uuid>,
}

impl Permission {
    fn valid(self) -> bool {
        self.boundary.valid() && self.target.is_none_or(|id| !id.is_nil())
    }

    /// Ignores the realm. The owner of the permission checks it separately.
    pub(crate) fn matches(self, action: Action, resource: Resource) -> bool {
        self.boundary == resource.boundary && self.names(action, resource)
    }

    fn names(self, action: Action, resource: Resource) -> bool {
        self.action == action
            && self.kind == resource.kind
            && self.target.is_none_or(|id| id == resource.id)
    }

    /// The single resource named by this permission, if it names one.
    pub(crate) fn resource(self, realm: Uuid) -> Option<Resource> {
        self.valid().then_some(Resource {
            realm,
            boundary: self.boundary,
            kind: self.kind,
            id: self.target?,
        })
    }
}

/// The same role ID in another boundary is a different role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeldRole {
    pub boundary: Boundary,
    pub role: Uuid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Subject {
    User(Uuid),
    Role(HeldRole),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect {
    Allow,
    Deny,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rule {
    pub id: Uuid,
    pub effect: Effect,
    pub subject: Subject,
    pub permission: Permission,
}

impl Rule {
    fn valid(&self) -> bool {
        !self.id.is_nil()
            && self.permission.valid()
            && match self.subject {
                Subject::User(id) => !id.is_nil(),
                // Organization and client roles act only inside their owner.
                Subject::Role(held) => {
                    !held.role.is_nil()
                        && held.boundary.valid()
                        && (held.boundary == Boundary::Realm
                            || held.boundary == self.permission.boundary)
                }
            }
    }
}

/// Resolve both fields from one current snapshot. Never accept roles from a request.
#[derive(Clone, Copy)]
pub struct Principal<'a> {
    pub user: RealmUser,
    pub roles: &'a [HeldRole],
}

/// Rule IDs explain a decision to administrators. Return only a denial to callers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Allowed(Uuid),
    Forbidden(Uuid),
    NotGranted,
}

pub struct Policy {
    realm: Uuid,
    revision: u64,
    rules: Vec<Rule>,
}

impl Policy {
    pub fn new(realm: Uuid) -> Result<Self, Denied> {
        if realm.is_nil() {
            return Err(Denied);
        }
        Ok(Self {
            realm,
            revision: 0,
            rules: Vec::new(),
        })
    }

    pub fn realm(&self) -> Uuid {
        self.realm
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Requires independent policy-management permission. Replaces every rule
    /// or none of them.
    pub fn publish(&mut self, expected: u64, rules: Vec<Rule>) -> Result<(), Denied> {
        let mut ids = HashSet::new();
        if expected != self.revision
            || rules.len() > MAX_RULES
            || !rules.iter().all(|rule| rule.valid() && ids.insert(rule.id))
        {
            return Err(Denied);
        }
        self.revision = expected.checked_add(1).ok_or(Denied)?;
        self.rules = rules;
        Ok(())
    }

    /// Any matching denial wins. An allowance applies to its exact boundary,
    /// while a realm denial also covers organizations and clients.
    pub fn evaluate(
        &self,
        principal: Principal<'_>,
        action: Action,
        resource: Resource,
    ) -> Decision {
        if principal.user.realm != self.realm
            || resource.realm != self.realm
            || principal.user.user.is_nil()
            || resource.id.is_nil()
        {
            return Decision::NotGranted;
        }
        let mut decision = Decision::NotGranted;
        for rule in &self.rules {
            let subject = match rule.subject {
                Subject::User(id) => id == principal.user.user,
                Subject::Role(role) => principal.roles.contains(&role),
            };
            if !subject {
                continue;
            }
            let permission = rule.permission;
            match rule.effect {
                Effect::Deny
                    if permission.matches(action, resource)
                        || (permission.boundary == Boundary::Realm
                            && permission.names(action, resource)) =>
                {
                    return Decision::Forbidden(rule.id);
                }
                Effect::Allow if permission.matches(action, resource) => {
                    decision = Decision::Allowed(rule.id);
                }
                _ => (),
            }
        }
        decision
    }
}
