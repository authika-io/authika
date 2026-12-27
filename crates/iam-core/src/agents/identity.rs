//! AI agents are machines bound to one accountable owner and one purpose.
use super::{
    authorization::Scope,
    machine::{Administration, Directory, Event, Machine, Principal, Update},
    Denied,
};
use crate::{organization::RealmUser, realm::RealmSlug};
use std::collections::HashMap;
use uuid::Uuid;

/// A short lowercase label, such as `invoice-triage`. Never free text.
#[derive(Clone, PartialEq, Eq)]
pub struct Purpose(RealmSlug);

impl Purpose {
    pub fn parse(value: &str) -> Result<Self, Denied> {
        RealmSlug::parse(value).map(Self).map_err(|_| Denied)
    }
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

pub struct Enrollment {
    pub id: Uuid,
    pub owner: RealmUser,
    pub purpose: Purpose,
    pub scope: Scope,
    pub expires: u64,
}

/// Every field must match the enrollment, not only the identifier.
#[derive(Clone)]
pub struct Claim {
    pub agent: Machine,
    pub owner: RealmUser,
    pub purpose: Purpose,
}

struct Binding {
    owner: RealmUser,
    purpose: Purpose,
}

/// Only Registry::resolve creates this value.
pub struct Agent {
    principal: Principal,
    owner: RealmUser,
    purpose: Purpose,
}

impl Agent {
    pub fn principal(&self) -> &Principal {
        &self.principal
    }
    pub fn machine(&self) -> Machine {
        self.principal.machine()
    }
    pub fn owner(&self) -> RealmUser {
        self.owner
    }
    pub fn purpose(&self) -> &Purpose {
        &self.purpose
    }
}

/// One canonical registry per realm. Allocate agent and service identifiers
/// from the same namespace.
pub struct Registry {
    directory: Directory,
    bindings: HashMap<Uuid, Binding>,
}

impl Registry {
    pub fn new(manager: RealmUser, now: u64) -> Result<Self, Denied> {
        Ok(Self {
            directory: Directory::new(manager, now)?,
            bindings: HashMap::new(),
        })
    }

    pub fn revision(&self) -> u64 {
        self.directory.revision()
    }

    /// The caller verifies that the owner is an active account.
    pub fn enroll(
        &mut self,
        admin: Administration,
        now: u64,
        enrollment: Enrollment,
        audit: impl FnOnce(Event) -> Result<(), Denied>,
    ) -> Result<Machine, Denied> {
        let Enrollment {
            id,
            owner,
            purpose,
            scope,
            expires,
        } = enrollment;
        if owner.realm != self.directory.realm() || owner.user.is_nil() || owner.user == id {
            return Err(Denied);
        }
        let machine = self
            .directory
            .register(admin, now, id, scope, expires, audit)?;
        self.bindings.insert(id, Binding { owner, purpose });
        Ok(machine)
    }

    pub fn change(
        &mut self,
        admin: Administration,
        now: u64,
        id: Uuid,
        update: Update,
        audit: impl FnOnce(Event) -> Result<(), Denied>,
    ) -> Result<(), Denied> {
        self.directory.change(admin, now, id, update, audit)
    }

    /// The owner can permanently stop their own agent without the manager.
    pub fn disable(
        &mut self,
        actor: RealmUser,
        id: Uuid,
        audit: impl FnOnce(Event) -> Result<(), Denied>,
    ) -> Result<(), Denied> {
        if self.bindings.get(&id).ok_or(Denied)?.owner != actor {
            return Err(Denied);
        }
        self.directory.revoke(actor, id, audit)
    }

    /// The callback confirms that the owner's account is active right now.
    pub fn resolve(
        &mut self,
        claim: &Claim,
        now: u64,
        owner_active: impl FnOnce(RealmUser) -> Result<(), Denied>,
    ) -> Result<Agent, Denied> {
        let binding = self.bindings.get(&claim.agent.id).ok_or(Denied)?;
        if binding.owner != claim.owner || binding.purpose != claim.purpose {
            return Err(Denied);
        }
        let principal = self.directory.resolve(claim.agent, now)?;
        owner_active(claim.owner)?;
        Ok(Agent {
            principal,
            owner: claim.owner,
            purpose: claim.purpose.clone(),
        })
    }
}
