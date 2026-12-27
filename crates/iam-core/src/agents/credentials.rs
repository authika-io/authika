//! Short-lived bearer credentials for one agent. This reuses the secret
//! generation and digest comparison of confidential clients.
use super::{
    identity::Agent,
    machine::{Machine, Principal},
    Denied,
};
use crate::{
    client_secrets::{verify_digests, Issued},
    organization::RealmUser,
};
use argon2::password_hash::Output;

pub const MAX_LIFETIME: u64 = 3600;
pub const MAX_OVERLAP: u64 = 300;

struct Slot {
    verifier: Output,
    expires: u64,
    generation: u64,
}

impl Slot {
    fn verifier(&self, principal: &Principal, now: u64) -> Option<&Output> {
        (now < self.expires && self.generation == principal.generation()).then_some(&self.verifier)
    }
}

#[derive(Clone, Copy)]
pub struct Rotation {
    pub actor: RealmUser,
    pub expected_revision: u64,
    pub lifetime: u64,
    /// Seconds the predecessor stays valid, never beyond its own expiry.
    pub overlap: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Change {
    Rotate,
    Revoke,
}

/// Send only to a protected audit sink, never a public log.
#[derive(Clone, Copy)]
pub struct Event {
    pub agent: Machine,
    pub actor: RealmUser,
    pub revision: u64,
    pub change: Change,
}

pub struct Credentials {
    operator: RealmUser,
    owner: RealmUser,
    agent: Machine,
    revision: u64,
    observed: u64,
    current: Option<Slot>,
    previous: Option<Slot>,
}

impl Credentials {
    /// Provision exactly once per agent. Never recreate it on a lookup failure.
    pub fn new(operator: RealmUser, agent: &Agent, now: u64) -> Result<Self, Denied> {
        if operator.user.is_nil()
            || operator.realm != agent.machine().realm
            || !agent.principal().fresh(now)
        {
            return Err(Denied);
        }
        Ok(Self {
            operator,
            owner: agent.owner(),
            agent: agent.machine(),
            revision: 0,
            observed: now,
            current: None,
            previous: None,
        })
    }

    fn observe<'a>(
        &mut self,
        current: Option<&'a Agent>,
        now: u64,
    ) -> Result<&'a Principal, Denied> {
        let principal = current.ok_or(Denied)?.principal();
        if now < self.observed || principal.machine() != self.agent || !principal.fresh(now) {
            return Err(Denied);
        }
        self.observed = now;
        for slot in [&mut self.current, &mut self.previous] {
            if slot
                .as_ref()
                .is_some_and(|s| s.verifier(principal, now).is_none())
            {
                *slot = None;
            }
        }
        Ok(principal)
    }

    /// Require audit acceptance before publishing a new credential.
    pub fn rotate(
        &mut self,
        rotation: Rotation,
        current: Option<&Agent>,
        now: u64,
        audit: impl FnOnce(Event) -> Result<(), Denied>,
    ) -> Result<Issued, Denied> {
        if rotation.actor != self.operator || rotation.expected_revision != self.revision {
            return Err(Denied);
        }
        let principal = self.observe(current, now)?;
        let revision = self.revision.checked_add(1).ok_or(Denied)?;
        let expires = now.checked_add(rotation.lifetime).ok_or(Denied)?;
        if !(1..=MAX_LIFETIME).contains(&rotation.lifetime)
            || expires > principal.expires()
            || rotation.overlap > MAX_OVERLAP
            || (rotation.overlap > 0 && self.current.is_none())
        {
            return Err(Denied);
        }
        let until = now.checked_add(rotation.overlap).ok_or(Denied)?;
        let (issued, verifier) = Issued::generate().map_err(|_| Denied)?;
        audit(Event {
            agent: self.agent,
            actor: rotation.actor,
            revision,
            change: Change::Rotate,
        })?;
        let old = self.current.replace(Slot {
            verifier,
            expires,
            generation: principal.generation(),
        });
        self.previous = old.filter(|_| rotation.overlap > 0).map(|slot| Slot {
            expires: slot.expires.min(until),
            ..slot
        });
        self.revision = revision;
        Ok(issued)
    }

    /// Compromise response for the operator or owner. It clears both slots
    /// first and depends on no clock, revision, directory or audit sink. An
    /// error after clearing means the event still needs recording.
    pub fn revoke(
        &mut self,
        actor: RealmUser,
        audit: impl FnOnce(Event) -> Result<(), Denied>,
    ) -> Result<(), Denied> {
        if actor != self.operator && actor != self.owner {
            return Err(Denied);
        }
        self.current = None;
        self.previous = None;
        self.revision = self.revision.saturating_add(1);
        audit(Event {
            agent: self.agent,
            actor,
            revision: self.revision,
            change: Change::Revoke,
        })
    }

    pub fn verify(
        &mut self,
        current: Option<&Agent>,
        now: u64,
        supplied: &[u8],
    ) -> Result<(), Denied> {
        self.observe(current, now)?;
        verify_digests(
            self.current.as_ref().map(|s| &s.verifier),
            self.previous.as_ref().map(|s| &s.verifier),
            supplied,
        )
        .map_err(|_| Denied)
    }
}
