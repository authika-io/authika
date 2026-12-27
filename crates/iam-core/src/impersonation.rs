//! Bounded administrator impersonation. The actor keeps their own session and
//! never receives the subject's credentials, tokens or session.
use crate::{
    authorization::{
        Action, Boundary, Decision, Denied, HeldRole, Kind, Policy, Principal, Resource,
    },
    mfa_recovery::Session,
    organization::RealmUser,
};
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
use uuid::Uuid;

#[cfg(test)]
mod tests;

pub const MAX_LIFETIME: Duration = Duration::from_secs(15 * 60);
/// Multi-factor evidence at or beyond this age requires reauthentication.
pub const RECENT: Duration = Duration::from_secs(5 * 60);
const CAPACITY: usize = 1024;

/// Fixed values. Keep free text in the referenced case, never in the event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    SupportCase,
    SecurityIncident,
}

/// Resolve current status for every call. `privileged` covers any account with
/// administrative, approval or impersonation rights, directly or through a role.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Target {
    pub user: RealmUser,
    pub active: bool,
    pub privileged: bool,
}

#[derive(Clone, Copy)]
pub struct Request {
    pub target: Target,
    pub reason: Reason,
    pub case: Uuid,
    pub lifetime: Duration,
}

/// One operation with the current state of both parties.
#[derive(Clone, Copy)]
pub struct Use<'a> {
    pub actor: Principal<'a>,
    pub session: Session,
    pub target: Target,
    pub target_roles: &'a [HeldRole],
    pub action: Action,
    pub resource: Resource,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Started,
    Used(Action, Resource),
    Ended,
}

/// Always names the real actor alongside the impersonated subject.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Event {
    pub impersonation: Uuid,
    pub operation: Operation,
    pub actor: RealmUser,
    pub subject: RealmUser,
    pub reason: Reason,
    pub case: Uuid,
}

struct Active {
    actor: RealmUser,
    session: Uuid,
    revision: u64,
    subject: RealmUser,
    reason: Reason,
    case: Uuid,
    starts: Instant,
    ends: Instant,
}

impl Active {
    fn event(&self, impersonation: Uuid, operation: Operation) -> Event {
        Event {
            impersonation,
            operation,
            actor: self.actor,
            subject: self.subject,
            reason: self.reason,
            case: self.case,
        }
    }
}

pub struct Impersonations {
    realm: Uuid,
    active: HashMap<Uuid, Active>,
}

fn permitted(policy: &Policy, actor: Principal<'_>, session: Session, target: Target) -> bool {
    let resource = Resource {
        realm: target.user.realm,
        boundary: Boundary::Realm,
        kind: Kind::User,
        id: target.user.user,
    };
    session.realm_state.require_active().is_ok()
        && session.account.realm == actor.user.realm
        && session.account.user == actor.user.user
        && target.active
        && !target.privileged
        && target.user != actor.user
        && matches!(
            policy.evaluate(actor, Action::Impersonate, resource),
            Decision::Allowed(_)
        )
}

impl Impersonations {
    pub fn new(realm: Uuid) -> Result<Self, Denied> {
        if realm.is_nil() {
            return Err(Denied);
        }
        Ok(Self {
            realm,
            active: HashMap::new(),
        })
    }

    /// Returns a correlation ID, not a credential. Every use presents the
    /// actor's own live session again.
    pub fn start(
        &mut self,
        policy: &Policy,
        actor: Principal<'_>,
        session: Session,
        request: Request,
        now: Instant,
        accept: impl FnOnce(&Event) -> bool,
    ) -> Result<Uuid, Denied> {
        let recent = session.proven_factor.is_some_and(|id| !id.is_nil())
            && session
                .reauthenticated
                .and_then(|at| now.checked_duration_since(at))
                .is_some_and(|age| age < RECENT);
        self.active.retain(|_, entry| now < entry.ends);
        if policy.realm() != self.realm
            || !permitted(policy, actor, session, request.target)
            || !recent
            || session.id.is_nil()
            || request.case.is_nil()
            || request.lifetime.is_zero()
            || request.lifetime > MAX_LIFETIME
            || self.active.len() >= CAPACITY
            || self.active.contains_key(&session.id)
            || self.active.values().any(|e| e.session == session.id)
        {
            return Err(Denied);
        }
        let id = Uuid::new_v4();
        let entry = Active {
            actor: actor.user,
            session: session.id,
            revision: session.revision,
            subject: request.target.user,
            reason: request.reason,
            case: request.case,
            starts: now,
            ends: now.checked_add(request.lifetime).ok_or(Denied)?,
        };
        if !accept(&entry.event(id, Operation::Started)) {
            return Err(Denied);
        }
        self.active.insert(id, entry);
        Ok(id)
    }

    /// Requires the actor's current permission and the subject's own authority.
    /// Only ordinary profile operations are available. Credentials, sessions,
    /// roles, grants and deletion always require the subject in person.
    pub fn authorize(
        &mut self,
        policy: &Policy,
        id: Uuid,
        attempt: Use<'_>,
        now: Instant,
        accept: impl FnOnce(&Event) -> bool,
    ) -> Result<(), Denied> {
        let entry = self.active.get(&id).ok_or(Denied)?;
        if now >= entry.ends {
            self.active.remove(&id);
            return Err(Denied);
        }
        let subject = Principal {
            user: attempt.target.user,
            roles: attempt.target_roles,
        };
        if policy.realm() != self.realm
            || now < entry.starts
            || attempt.actor.user != entry.actor
            || attempt.session.id != entry.session
            || attempt.session.revision != entry.revision
            || attempt.target.user != entry.subject
            || !permitted(policy, attempt.actor, attempt.session, attempt.target)
            || !matches!(
                attempt.action,
                Action::Read | Action::Create | Action::Update
            )
            || matches!(
                attempt.resource.kind,
                Kind::Credential | Kind::Session | Kind::Role
            )
            || !matches!(
                policy.evaluate(subject, attempt.action, attempt.resource),
                Decision::Allowed(_)
            )
        {
            return Err(Denied);
        }
        let operation = Operation::Used(attempt.action, attempt.resource);
        accept(&entry.event(id, operation))
            .then_some(())
            .ok_or(Denied)
    }

    /// Only the actor ends an impersonation here. Revoking their session stops
    /// it as well. Ending always takes effect, even when the event is refused.
    pub fn end(
        &mut self,
        actor: RealmUser,
        id: Uuid,
        accept: impl FnOnce(&Event) -> bool,
    ) -> Result<(), Denied> {
        let entry = self.active.get(&id).ok_or(Denied)?;
        if entry.actor != actor {
            return Err(Denied);
        }
        let event = entry.event(id, Operation::Ended);
        self.active.remove(&id);
        accept(&event).then_some(()).ok_or(Denied)
    }
}
