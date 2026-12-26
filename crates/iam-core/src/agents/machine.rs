//! Scoped non-human principals. A machine is never a RealmUser, so it cannot
//! hold a human duty or satisfy a human approval.
use super::{authorization::Scope, Denied};
use crate::organization::RealmUser;
use std::collections::HashMap;
use uuid::Uuid;

const CAPACITY: usize = 1024;
/// Longest registration in seconds. Renewal is an explicit management action.
pub const MAX_LIFETIME: u64 = 90 * 86400;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Machine {
    pub realm: Uuid,
    pub id: Uuid,
}

/// The service must verify the actor's current management authority.
#[derive(Clone, Copy)]
pub struct Administration {
    pub actor: RealmUser,
    pub expected_revision: u64,
}

pub enum Update {
    Renew {
        expires: u64,
    },
    /// Narrow only. Widening needs a new registration and a new review.
    Restrict(Scope),
    Suspend,
    Resume,
    /// Terminal. The identifier is never reused.
    Revoke,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Change {
    Register,
    Renew,
    Restrict,
    Suspend,
    Resume,
    Revoke,
}

/// Send only to a protected audit sink, never a public log.
#[derive(Clone, Copy)]
pub struct Event {
    pub machine: Machine,
    pub actor: RealmUser,
    pub revision: u64,
    pub change: Change,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Active,
    Suspended,
    Revoked,
}

struct Record {
    scope: Scope,
    expires: u64,
    generation: u64,
    state: State,
}

/// Facts resolved for one instant. Resolve again for every operation.
#[derive(Clone)]
pub struct Principal {
    machine: Machine,
    scope: Scope,
    expires: u64,
    generation: u64,
    resolved: u64,
}

impl Principal {
    pub fn machine(&self) -> Machine {
        self.machine
    }
    pub fn scope(&self) -> &Scope {
        &self.scope
    }
    pub fn expires(&self) -> u64 {
        self.expires
    }
    /// Changes whenever scope or state changes. Credentials, grants and
    /// approvals bound to an earlier generation stay invalid.
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub(super) fn fresh(&self, now: u64) -> bool {
        self.resolved == now && now < self.expires
    }
}

pub struct Directory {
    manager: RealmUser,
    revision: u64,
    observed: u64,
    records: HashMap<Uuid, Record>,
}

impl Directory {
    /// Provision exactly once per realm. Never recreate it after a lookup failure.
    pub fn new(manager: RealmUser, now: u64) -> Result<Self, Denied> {
        if manager.realm.is_nil() || manager.user.is_nil() {
            return Err(Denied);
        }
        Ok(Self {
            manager,
            revision: 0,
            observed: now,
            records: HashMap::new(),
        })
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub(super) fn realm(&self) -> Uuid {
        self.manager.realm
    }

    fn observe(&mut self, now: u64) -> Result<(), Denied> {
        if now < self.observed {
            return Err(Denied);
        }
        self.observed = now;
        Ok(())
    }

    fn next(&self, admin: Administration) -> Result<u64, Denied> {
        if admin.actor != self.manager || admin.expected_revision != self.revision {
            return Err(Denied);
        }
        self.revision.checked_add(1).ok_or(Denied)
    }

    pub fn register(
        &mut self,
        admin: Administration,
        now: u64,
        id: Uuid,
        scope: Scope,
        expires: u64,
        audit: impl FnOnce(Event) -> Result<(), Denied>,
    ) -> Result<Machine, Denied> {
        let revision = self.next(admin)?;
        self.observe(now)?;
        if id.is_nil()
            || id == self.manager.user
            || scope.realm() != self.realm()
            || !lifetime(now, expires)
            || self.records.len() >= CAPACITY
            || self.records.contains_key(&id)
        {
            return Err(Denied);
        }
        let machine = Machine {
            realm: self.realm(),
            id,
        };
        audit(Event {
            machine,
            actor: admin.actor,
            revision,
            change: Change::Register,
        })?;
        self.records.insert(
            id,
            Record {
                scope,
                expires,
                generation: 1,
                state: State::Active,
            },
        );
        self.revision = revision;
        Ok(machine)
    }

    /// Suspension and revocation take effect even when the audit sink refuses
    /// the event. The returned error then means "stopped but unrecorded".
    pub fn change(
        &mut self,
        admin: Administration,
        now: u64,
        id: Uuid,
        update: Update,
        audit: impl FnOnce(Event) -> Result<(), Denied>,
    ) -> Result<(), Denied> {
        let revision = self.next(admin)?;
        if !matches!(update, Update::Suspend | Update::Revoke) {
            self.observe(now)?;
        }
        let record = self.records.get_mut(&id).ok_or(Denied)?;
        let live = record.state != State::Revoked && now < record.expires;
        let generation = record.generation.checked_add(1).ok_or(Denied)?;
        let mut event = Event {
            machine: Machine {
                realm: self.manager.realm,
                id,
            },
            actor: admin.actor,
            revision,
            change: Change::Renew,
        };
        match update {
            Update::Renew { expires } if live && lifetime(now, expires) => {
                audit(event)?;
                record.expires = expires;
            }
            Update::Restrict(scope) if live && record.scope.covers(&scope) => {
                event.change = Change::Restrict;
                audit(event)?;
                record.scope = scope;
                record.generation = generation;
            }
            Update::Resume if live && record.state == State::Suspended => {
                event.change = Change::Resume;
                audit(event)?;
                record.state = State::Active;
                record.generation = generation;
            }
            Update::Suspend if record.state == State::Active => {
                event.change = Change::Suspend;
                record.state = State::Suspended;
                record.generation = generation;
                self.revision = revision;
                return audit(event);
            }
            Update::Revoke => return self.revoke(admin.actor, id, audit),
            _ => return Err(Denied),
        }
        self.revision = revision;
        Ok(())
    }

    /// Emergency stop. It needs no revision, so it cannot lose a write race.
    pub(super) fn revoke(
        &mut self,
        actor: RealmUser,
        id: Uuid,
        audit: impl FnOnce(Event) -> Result<(), Denied>,
    ) -> Result<(), Denied> {
        let record = self
            .records
            .get_mut(&id)
            .filter(|r| r.state != State::Revoked)
            .ok_or(Denied)?;
        record.state = State::Revoked;
        self.revision = self.revision.saturating_add(1);
        audit(Event {
            machine: Machine {
                realm: self.manager.realm,
                id,
            },
            actor,
            revision: self.revision,
            change: Change::Revoke,
        })
    }

    pub fn resolve(&mut self, machine: Machine, now: u64) -> Result<Principal, Denied> {
        self.observe(now)?;
        let record = self.records.get(&machine.id).ok_or(Denied)?;
        if machine.realm != self.realm() || record.state != State::Active || now >= record.expires {
            return Err(Denied);
        }
        Ok(Principal {
            machine,
            scope: record.scope.clone(),
            expires: record.expires,
            generation: record.generation,
            resolved: now,
        })
    }
}

fn lifetime(now: u64, expires: u64) -> bool {
    expires > now && expires - now <= MAX_LIFETIME
}
