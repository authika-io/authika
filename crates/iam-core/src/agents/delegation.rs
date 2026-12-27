//! A person lends an agent part of their authority. A second person approves
//! each exact operation before it can run once.
use super::{
    authorization::{Permission, Scope},
    identity::Agent,
    machine::Machine,
    Denied,
};
use crate::organization::RealmUser;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use uuid::Uuid;

const CAPACITY: usize = 256;
/// Longest time in seconds between proposal and execution.
pub const MAX_PROPOSAL: u64 = 900;

/// Every field is part of the decision.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Operation {
    pub agent: Machine,
    pub delegator: RealmUser,
    pub permission: Permission,
    pub parameters: [u8; 32],
    pub policy_revision: u64,
}

impl Operation {
    /// Bind the exact argument bytes that will be executed.
    pub fn digest(arguments: &[u8]) -> [u8; 32] {
        Sha256::digest(arguments).into()
    }
}

/// Correlation only. Show the reviewer the original arguments and operation.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Proposal {
    pub id: Uuid,
    pub operation: Operation,
    pub expires: u64,
}

/// Facts read from one consistent, current policy snapshot.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub agent: &'a Agent,
    pub delegator: RealmUser,
    /// What the delegator may do themselves right now.
    pub authority: &'a Scope,
    pub policy_revision: u64,
}

struct Delegation {
    scope: Scope,
    expires: u64,
    generation: u64,
}

struct Pending {
    proposal: Proposal,
    owner: RealmUser,
    reviewer: Option<RealmUser>,
}

/// Proof of one execution. It cannot be cloned and is consumed by the call.
pub struct Authorized {
    operation: Operation,
    reviewer: RealmUser,
}

impl Authorized {
    pub fn operation(&self) -> Operation {
        self.operation
    }
    pub fn reviewer(&self) -> RealmUser {
        self.reviewer
    }
}

pub struct Desk {
    realm: Uuid,
    observed: u64,
    delegations: HashMap<(Uuid, Uuid), Delegation>,
    pending: HashMap<Uuid, Pending>,
}

impl Desk {
    pub fn new(realm: Uuid, now: u64) -> Result<Self, Denied> {
        if realm.is_nil() {
            return Err(Denied);
        }
        Ok(Self {
            realm,
            observed: now,
            delegations: HashMap::new(),
            pending: HashMap::new(),
        })
    }

    fn observe(&mut self, now: u64) -> Result<(), Denied> {
        if now < self.observed {
            return Err(Denied);
        }
        self.observed = now;
        self.delegations.retain(|_, d| now < d.expires);
        self.pending.retain(|_, p| now < p.proposal.expires);
        Ok(())
    }

    fn cancel(&mut self, agent: Uuid, delegator: Uuid) {
        self.pending.retain(|_, p| {
            let op = p.proposal.operation;
            op.agent.id != agent || op.delegator.user != delegator
        });
    }

    /// The caller authenticates the delegator. An agent cannot delegate, so
    /// chains are impossible. Replacing a delegation cancels its approvals.
    pub fn delegate(
        &mut self,
        now: u64,
        current: Option<Snapshot<'_>>,
        scope: Scope,
        expires: u64,
    ) -> Result<(), Denied> {
        let current = current.ok_or(Denied)?;
        self.observe(now)?;
        let principal = current.agent.principal();
        let machine = principal.machine();
        let key = (machine.id, current.delegator.user);
        if machine.realm != self.realm
            || current.delegator.realm != self.realm
            || current.delegator.user.is_nil()
            || !principal.fresh(now)
            || expires <= now
            || expires > principal.expires()
            || !principal.scope().covers(&scope)
            || !current.authority.covers(&scope)
            || (self.delegations.len() >= CAPACITY && !self.delegations.contains_key(&key))
        {
            return Err(Denied);
        }
        self.cancel(key.0, key.1);
        self.delegations.insert(
            key,
            Delegation {
                scope,
                expires,
                generation: principal.generation(),
            },
        );
        Ok(())
    }

    /// Withdrawal needs neither a clock nor a directory lookup.
    pub fn withdraw(&mut self, delegator: RealmUser, agent: Machine) -> Result<(), Denied> {
        if delegator.realm != self.realm || agent.realm != self.realm {
            return Err(Denied);
        }
        self.delegations
            .remove(&(agent.id, delegator.user))
            .ok_or(Denied)?;
        self.cancel(agent.id, delegator.user);
        Ok(())
    }

    /// Return the delegation deadline when every current fact still allows it.
    fn check(&self, now: u64, current: Snapshot<'_>, op: Operation) -> Result<u64, Denied> {
        let principal = current.agent.principal();
        let delegation = self
            .delegations
            .get(&(op.agent.id, op.delegator.user))
            .ok_or(Denied)?;
        (principal.fresh(now)
            && principal.machine() == op.agent
            && principal.generation() == delegation.generation
            && op.agent.realm == self.realm
            && current.delegator == op.delegator
            && op.delegator.realm == self.realm
            && current.policy_revision == op.policy_revision
            && current.authority.realm() == self.realm
            && [principal.scope(), current.authority, &delegation.scope]
                .iter()
                .all(|scope| scope.includes(op.permission)))
        .then_some(delegation.expires)
        .ok_or(Denied)
    }

    pub fn propose(
        &mut self,
        now: u64,
        current: Option<Snapshot<'_>>,
        operation: Operation,
        lifetime: u64,
    ) -> Result<Proposal, Denied> {
        let current = current.ok_or(Denied)?;
        self.observe(now)?;
        let deadline = self.check(now, current, operation)?;
        let expires = now.checked_add(lifetime).ok_or(Denied)?;
        if !(1..=MAX_PROPOSAL).contains(&lifetime)
            || expires > deadline
            || self.pending.len() >= CAPACITY
        {
            return Err(Denied);
        }
        let proposal = Proposal {
            id: Uuid::new_v4(),
            operation,
            expires,
        };
        self.pending.insert(
            proposal.id,
            Pending {
                proposal,
                owner: current.agent.owner(),
                reviewer: None,
            },
        );
        Ok(proposal)
    }

    /// The reviewer is a separately authenticated person. The delegator and
    /// the agent's owner are interested parties and cannot approve. The
    /// callback confirms review authority and returns the policy revision.
    pub fn approve(
        &mut self,
        reviewer: RealmUser,
        now: u64,
        proposal: Proposal,
        recheck: impl FnOnce(RealmUser, &Proposal) -> Result<u64, Denied>,
    ) -> Result<(), Denied> {
        self.observe(now)?;
        let pending = self.pending.get_mut(&proposal.id).ok_or(Denied)?;
        if pending.proposal != proposal
            || pending.reviewer.is_some()
            || reviewer.realm != self.realm
            || reviewer.user.is_nil()
            || reviewer == proposal.operation.delegator
            || reviewer == pending.owner
            || reviewer.user == proposal.operation.agent.id
            || recheck(reviewer, &proposal)? != proposal.operation.policy_revision
        {
            return Err(Denied);
        }
        pending.reviewer = Some(reviewer);
        Ok(())
    }

    /// Consume the approval after rechecking every current fact.
    pub fn execute(
        &mut self,
        now: u64,
        current: Option<Snapshot<'_>>,
        proposal: Proposal,
    ) -> Result<Authorized, Denied> {
        let current = current.ok_or(Denied)?;
        self.observe(now)?;
        let pending = self.pending.get(&proposal.id).ok_or(Denied)?;
        let reviewer = pending.reviewer.ok_or(Denied)?;
        if pending.proposal != proposal {
            return Err(Denied);
        }
        self.check(now, current, proposal.operation)?;
        self.pending.remove(&proposal.id);
        Ok(Authorized {
            operation: proposal.operation,
            reviewer,
        })
    }
}
