//! Agent activity uses the shared audit journal, its retention and its search.
use super::{authorization::Permission, identity::Agent, machine::Machine, Denied};
use crate::{
    audit_events::{Details, EventV1, Outcome},
    organization::RealmUser,
};
use uuid::Uuid;

/// A decision without a matching execution means the effect is unknown.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Phase {
    /// Success means authorized and failure means denied.
    Decided,
    /// Success or failure of the authorized operation itself.
    Executed,
}

/// Fixed identifiers only. Arguments, results, purposes and tokens stay out.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Activity {
    pub agent: Machine,
    /// The person who lent the authority, or the owner without a delegation.
    pub delegator: RealmUser,
    pub permission: Permission,
    pub phase: Phase,
}

impl Activity {
    pub(crate) fn valid(&self, realm: Uuid) -> bool {
        self.agent.realm == realm
            && !self.agent.id.is_nil()
            && self.delegator.realm == realm
            && !self.delegator.user.is_nil()
            && self.delegator.user != self.agent.id
            && self.permission.valid()
    }
}

/// Take the agent from the resolved identity, never from its own claims.
pub fn event(
    at: u64,
    agent: &Agent,
    delegator: RealmUser,
    permission: Permission,
    phase: Phase,
    outcome: Outcome,
) -> Result<EventV1, Denied> {
    let activity = Activity {
        agent: agent.machine(),
        delegator,
        permission,
        phase,
    };
    let realm = agent.machine().realm;
    if !activity.valid(realm) {
        return Err(Denied);
    }
    Ok(EventV1 {
        realm,
        id: Uuid::new_v4(),
        at,
        outcome,
        details: Details::Agent(activity),
    })
}
