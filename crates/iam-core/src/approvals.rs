//! Two-person control over one isolated role. Only trusted application code
//! may resolve actors, policy revisions and the current authorization check.
use crate::{
    organization::RealmUser,
    roles::{Denied, Role, RoleKey},
};
use std::collections::HashMap;
use uuid::Uuid;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Duty {
    Propose,
    Review,
}

/// All fields are part of the decision, including the direction of the change.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Change {
    pub key: RoleKey,
    pub target: RealmUser,
    pub grant: bool,
    pub policy_revision: u64,
}

/// Correlation only. The caller must display the original change to the reviewer.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Proposal {
    pub id: Uuid,
    pub requester: RealmUser,
    pub change: Change,
}

pub struct ControlledRole {
    role: Role,
    key: RoleKey,
    manager: RealmUser,
    duties: HashMap<Uuid, Duty>,
    pending: Option<Proposal>,
    revision: u64,
}

impl ControlledRole {
    /// Provision a new, empty role. Never also provision it under an
    /// unrestricted membership path.
    pub fn provision(key: RoleKey, manager: RealmUser) -> Result<Self, Denied> {
        Ok(Self {
            role: Role::provision(key, manager)?,
            key,
            manager,
            duties: HashMap::new(),
            pending: None,
            revision: 0,
        })
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    fn next(&self, expected: u64) -> Result<u64, Denied> {
        if self.revision != expected {
            return Err(Denied);
        }
        expected.checked_add(1).ok_or(Denied)
    }

    /// The caller verifies current management authority for this exact role.
    /// A duty switch requires explicit removal followed by a fresh grant.
    pub fn set_duty(
        &mut self,
        actor: RealmUser,
        key: RoleKey,
        expected: u64,
        subject: RealmUser,
        duty: Option<Duty>,
    ) -> Result<(), Denied> {
        if actor != self.manager
            || key != self.key
            || subject.realm != key.realm
            || subject.user.is_nil()
            || subject == actor
        {
            return Err(Denied);
        }
        let next = self.next(expected)?;
        match duty {
            Some(value) => {
                if self.duties.len() >= 256 || self.duties.contains_key(&subject.user) {
                    return Err(Denied);
                }
                self.duties.insert(subject.user, value);
            }
            None => {
                self.duties.remove(&subject.user).ok_or(Denied)?;
            }
        }
        self.revision = next;
        self.pending = None;
        Ok(())
    }

    fn authorized(&self, actor: RealmUser, duty: Duty) -> bool {
        actor.realm == self.key.realm && self.duties.get(&actor.user) == Some(&duty)
    }

    /// Replacing a proposal invalidates every copy of the previous review.
    pub fn propose(
        &mut self,
        actor: RealmUser,
        expected: u64,
        change: Change,
    ) -> Result<Proposal, Denied> {
        let next = self.next(expected)?;
        if !self.authorized(actor, Duty::Propose)
            || actor == change.target
            || change.target == self.manager
            || self.role.contains(change.key, change.target)? == change.grant
        {
            return Err(Denied);
        }
        let proposal = Proposal {
            id: Uuid::new_v4(),
            requester: actor,
            change,
        };
        self.pending = Some(proposal);
        self.revision = next;
        Ok(proposal)
    }

    /// The trusted callback must reauthorize both actors and the target
    /// against a single current snapshot and return its policy revision.
    /// Apply immediately under the same exclusive borrow, never mint a grant.
    pub fn approve(
        &mut self,
        reviewer: RealmUser,
        proposal: Proposal,
        recheck: impl FnOnce(RealmUser, Proposal) -> Result<u64, Denied>,
    ) -> Result<(), Denied> {
        let change = proposal.change;
        if self.pending != Some(proposal)
            || reviewer == proposal.requester
            || reviewer == change.target
            || !self.authorized(reviewer, Duty::Review)
            || !self.authorized(proposal.requester, Duty::Propose)
            || recheck(reviewer, proposal)? != change.policy_revision
        {
            return Err(Denied);
        }
        let next = self.revision.checked_add(1).ok_or(Denied)?;
        self.role
            .set_membership(self.manager, change.key, change.target, change.grant)?;
        self.pending = None;
        self.revision = next;
        Ok(())
    }

    /// For internal evaluation after independent authorization.
    pub fn contains(&self, key: RoleKey, subject: RealmUser) -> Result<bool, Denied> {
        self.role.contains(key, subject)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::roles::Scope;
    use std::{sync::Mutex, thread};

    const KEY: RoleKey = RoleKey {
        realm: Uuid::from_u128(1),
        scope: Scope::Client(Uuid::from_u128(2)),
        role: Uuid::from_u128(3),
    };
    const fn actor(id: u128) -> RealmUser {
        RealmUser {
            realm: KEY.realm,
            user: Uuid::from_u128(id),
        }
    }
    const MANAGER: RealmUser = actor(4);
    const MAKER: RealmUser = actor(5);
    const REVIEWER: RealmUser = actor(6);
    const FOREIGN: RealmUser = RealmUser {
        realm: Uuid::from_u128(9),
        ..REVIEWER
    };
    const CHANGE: Change = Change {
        key: KEY,
        target: actor(7),
        grant: true,
        policy_revision: 10,
    };

    fn configured() -> ControlledRole {
        let mut role = ControlledRole::provision(KEY, MANAGER).unwrap();
        role.set_duty(MANAGER, KEY, 0, MAKER, Some(Duty::Propose))
            .unwrap();
        role.set_duty(MANAGER, KEY, 1, REVIEWER, Some(Duty::Review))
            .unwrap();
        role
    }

    #[test]
    fn exact_operation_fresh_authorization_and_replay() {
        let mut role = configured();
        let p = role.propose(MAKER, 2, CHANGE).unwrap();
        for actor in [MAKER, FOREIGN, CHANGE.target, MANAGER] {
            assert_eq!(role.approve(actor, p, |_, _| unreachable!()), Err(Denied));
        }
        for change in [
            Change {
                grant: false,
                ..CHANGE
            },
            Change {
                target: actor(8),
                ..CHANGE
            },
            Change {
                policy_revision: 11,
                ..CHANGE
            },
            Change {
                key: RoleKey {
                    scope: Scope::Realm,
                    ..KEY
                },
                ..CHANGE
            },
        ] {
            assert_eq!(
                role.approve(REVIEWER, Proposal { change, ..p }, |_, _| unreachable!()),
                Err(Denied)
            );
        }
        assert_eq!(role.approve(REVIEWER, p, |_, _| Err(Denied)), Err(Denied));
        assert_eq!(role.approve(REVIEWER, p, |_, _| Ok(11)), Err(Denied));
        assert_eq!(role.contains(KEY, CHANGE.target), Ok(false));
        // A fresh proposal supersedes even a byte-identical operation.
        let replacement = role.propose(MAKER, 3, CHANGE).unwrap();
        assert_eq!(role.approve(REVIEWER, p, |_, _| Ok(10)), Err(Denied));
        role.approve(REVIEWER, replacement, |_, _| Ok(10)).unwrap();
        assert_eq!(role.contains(KEY, CHANGE.target), Ok(true));
        assert_eq!(
            role.approve(REVIEWER, replacement, |_, _| Ok(10)),
            Err(Denied)
        );
        let removal = role
            .propose(
                MAKER,
                5,
                Change {
                    grant: false,
                    ..CHANGE
                },
            )
            .unwrap();
        role.approve(REVIEWER, removal, |_, _| Ok(10)).unwrap();
        assert_eq!(role.contains(KEY, CHANGE.target), Ok(false));
    }

    #[test]
    fn duty_changes_invalidate_pending_reviews() {
        let mut role = configured();
        let p = role.propose(MAKER, 2, CHANGE).unwrap();
        for actor in [MANAGER, FOREIGN, actor(0)] {
            assert_eq!(
                role.set_duty(MANAGER, KEY, 3, actor, Some(Duty::Review)),
                Err(Denied)
            );
        }
        assert_eq!(
            role.set_duty(MAKER, KEY, 3, actor(8), Some(Duty::Review)),
            Err(Denied)
        );
        assert_eq!(
            role.set_duty(MANAGER, KEY, 3, MAKER, Some(Duty::Review)),
            Err(Denied)
        );
        role.set_duty(MANAGER, KEY, 3, REVIEWER, None).unwrap();
        role.set_duty(MANAGER, KEY, 4, REVIEWER, Some(Duty::Review))
            .unwrap();
        assert_eq!(role.approve(REVIEWER, p, |_, _| Ok(10)), Err(Denied));
        assert!(role
            .propose(
                MAKER,
                5,
                Change {
                    target: MAKER,
                    ..CHANGE
                }
            )
            .is_err());
        let self_target = role
            .propose(
                MAKER,
                5,
                Change {
                    target: REVIEWER,
                    ..CHANGE
                },
            )
            .unwrap();
        assert_eq!(
            role.approve(REVIEWER, self_target, |_, _| Ok(10)),
            Err(Denied)
        );
        assert_eq!(role.contains(KEY, FOREIGN), Err(Denied));
        assert_eq!(format!("{Denied:?}"), "Denied");
    }

    #[test]
    fn concurrent_grants_and_reviews_have_one_winner() {
        let shared = Mutex::new(configured());
        thread::scope(|s| {
            let assign = |duty| {
                shared
                    .lock()
                    .unwrap()
                    .set_duty(MANAGER, KEY, 2, actor(8), Some(duty))
            };
            let left = s.spawn(move || assign(Duty::Review));
            let right = s.spawn(move || assign(Duty::Propose));
            assert_ne!(left.join().unwrap().is_ok(), right.join().unwrap().is_ok());
        });
        let p = shared.lock().unwrap().propose(MAKER, 3, CHANGE).unwrap();
        thread::scope(|s| {
            let approve = || shared.lock().unwrap().approve(REVIEWER, p, |_, _| Ok(10));
            let left = s.spawn(approve);
            let right = s.spawn(approve);
            assert_ne!(left.join().unwrap().is_ok(), right.join().unwrap().is_ok());
        });
        assert_eq!(shared.lock().unwrap().revision(), 5);
    }
}
