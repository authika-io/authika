//! Just-in-time privileged access. An approver grants a bounded window, then the
//! subject elevates one session with fresh multi-factor evidence. The caller
//! supplies current sessions and one trusted monotonic clock.
use crate::{
    authorization::{Action, Denied, Permission, Resource},
    mfa_recovery::Session,
    organization::RealmUser,
    step_up::{Assurance, Operation as StepUpOperation, StepUp},
};
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
use uuid::Uuid;

#[cfg(test)]
mod tests;

/// Longest grant, longest wait before it starts and longest single elevation.
pub const MAX_WINDOW: Duration = Duration::from_secs(8 * 3600);
pub const MAX_LEAD: Duration = Duration::from_secs(30 * 86_400);
pub const ACTIVATION: Duration = Duration::from_secs(15 * 60);
const CAPACITY: usize = 4096;

/// Half open. Access starts at `starts` and is gone at `ends`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Window {
    pub starts: Instant,
    pub ends: Instant,
}

impl Window {
    fn contains(self, now: Instant) -> bool {
        self.starts <= now && now < self.ends
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Granted,
    Activated,
    Used,
    Revoked,
}

/// Identifiers only. The sink adds its own event ID and wall-clock time.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Event {
    pub grant: Uuid,
    pub operation: Operation,
    pub actor: RealmUser,
    pub subject: RealmUser,
    pub permission: Permission,
}

struct Elevation {
    session: Uuid,
    revision: u64,
    window: Window,
}

struct Grant {
    subject: RealmUser,
    permission: Permission,
    window: Window,
    pending: Option<StepUp>,
    elevation: Option<Elevation>,
}

impl Grant {
    fn event(&self, grant: Uuid, operation: Operation, actor: RealmUser) -> Event {
        Event {
            grant,
            operation,
            actor,
            subject: self.subject,
            permission: self.permission,
        }
    }
}

pub struct Privileges {
    approver: RealmUser,
    observed: Instant,
    grants: HashMap<Uuid, Grant>,
}

fn subject(session: Session) -> RealmUser {
    RealmUser {
        realm: session.account.realm,
        user: session.account.user,
    }
}

fn step_up(client: Uuid, grant: Uuid) -> StepUpOperation {
    StepUpOperation {
        client,
        action: grant,
        required: Assurance::MultiFactor,
    }
}

impl Privileges {
    pub fn new(approver: RealmUser, now: Instant) -> Result<Self, Denied> {
        if approver.realm.is_nil() || approver.user.is_nil() {
            return Err(Denied);
        }
        Ok(Self {
            approver,
            observed: now,
            grants: HashMap::new(),
        })
    }

    // Refuse earlier samples, so an expired window can never reopen.
    fn advance(&mut self, now: Instant) -> Result<(), Denied> {
        if now < self.observed {
            return Err(Denied);
        }
        self.observed = now;
        self.grants.retain(|_, grant| now < grant.window.ends);
        Ok(())
    }

    /// The caller authenticates the approver and verifies an active subject.
    /// A grant names one resource and conveys nothing before activation.
    pub fn grant(
        &mut self,
        actor: RealmUser,
        subject: RealmUser,
        permission: Permission,
        window: Window,
        now: Instant,
        accept: impl FnOnce(&Event) -> bool,
    ) -> Result<Uuid, Denied> {
        self.advance(now)?;
        if actor != self.approver
            || subject == actor
            || subject.realm != actor.realm
            || subject.user.is_nil()
            || permission.resource(actor.realm).is_none()
            || window.ends <= window.starts
            || window.ends <= now
            || window.ends.duration_since(window.starts) > MAX_WINDOW
            || window.starts.saturating_duration_since(now) > MAX_LEAD
            || self.grants.len() >= CAPACITY
        {
            return Err(Denied);
        }
        let id = Uuid::new_v4();
        let grant = Grant {
            subject,
            permission,
            window,
            pending: None,
            elevation: None,
        };
        if !accept(&grant.event(id, Operation::Granted, actor)) {
            return Err(Denied);
        }
        self.grants.insert(id, grant);
        Ok(id)
    }

    fn open(&mut self, session: Session, id: Uuid, now: Instant) -> Result<&mut Grant, Denied> {
        self.advance(now)?;
        let grant = self.grants.get_mut(&id).ok_or(Denied)?;
        if session.realm_state.require_active().is_err()
            || subject(session) != grant.subject
            || !grant.window.contains(now)
        {
            return Err(Denied);
        }
        Ok(grant)
    }

    /// Returns the challenge ID for a fresh multi-factor ceremony. A new request
    /// replaces an unfinished one.
    pub fn request(
        &mut self,
        session: Session,
        client: Uuid,
        id: Uuid,
        now: Instant,
    ) -> Result<Uuid, Denied> {
        let grant = self.open(session, id, now)?;
        let (pending, challenge) =
            StepUp::request(session, step_up(client, id), now).map_err(|_| Denied)?;
        grant.pending = Some(pending);
        Ok(challenge)
    }

    /// `proof` is the session as updated by the verifier of that ceremony.
    pub fn activate(
        &mut self,
        proof: Session,
        client: Uuid,
        id: Uuid,
        challenge: Uuid,
        now: Instant,
        accept: impl FnOnce(&Event) -> bool,
    ) -> Result<(), Denied> {
        let grant = self.open(proof, id, now)?;
        grant
            .pending
            .as_mut()
            .ok_or(Denied)?
            .redeem(step_up(client, id), Some((challenge, proof)), now)
            .map_err(|_| Denied)?;
        grant.pending = None;
        let ends = now.checked_add(ACTIVATION).ok_or(Denied)?;
        if !accept(&grant.event(id, Operation::Activated, grant.subject)) {
            return Err(Denied);
        }
        grant.elevation = Some(Elevation {
            session: proof.id,
            revision: proof.revision,
            window: Window {
                starts: now,
                ends: ends.min(grant.window.ends),
            },
        });
        Ok(())
    }

    /// Call immediately before the operation, under the same exclusive borrow.
    /// Returns the grant for attribution. Denied when the event is not accepted.
    pub fn authorize(
        &mut self,
        session: Session,
        action: Action,
        resource: Resource,
        now: Instant,
        accept: impl FnOnce(&Event) -> bool,
    ) -> Result<Uuid, Denied> {
        self.advance(now)?;
        let user = subject(session);
        if session.realm_state.require_active().is_err()
            || user.realm != self.approver.realm
            || resource.realm != self.approver.realm
        {
            return Err(Denied);
        }
        let (id, grant) = self
            .grants
            .iter()
            .find(|(_, grant)| {
                grant.subject == user
                    && grant.permission.matches(action, resource)
                    && grant.elevation.as_ref().is_some_and(|e| {
                        e.session == session.id
                            && e.revision == session.revision
                            && e.window.contains(now)
                    })
            })
            .ok_or(Denied)?;
        if !accept(&grant.event(*id, Operation::Used, user)) {
            return Err(Denied);
        }
        Ok(*id)
    }

    /// The approver or the subject can end a grant. Revocation always takes
    /// effect. `Denied` after an authorized call means the event is missing.
    pub fn revoke(
        &mut self,
        actor: RealmUser,
        id: Uuid,
        now: Instant,
        accept: impl FnOnce(&Event) -> bool,
    ) -> Result<(), Denied> {
        let grant = self.grants.get(&id).ok_or(Denied)?;
        if actor != self.approver && actor != grant.subject {
            return Err(Denied);
        }
        let event = grant.event(id, Operation::Revoked, actor);
        self.grants.remove(&id);
        self.advance(now)?;
        accept(&event).then_some(()).ok_or(Denied)
    }
}
