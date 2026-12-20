//! Single-manager group hierarchy over a fixed set of independently authorized roles.
use super::{Denied, RealmUser, Role, RoleKey};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct GroupKey {
    pub realm: Uuid,
    pub group: Uuid,
}

#[derive(Default)]
struct Group {
    members: HashSet<Uuid>,
    parents: HashSet<Uuid>,
    grants: HashSet<RoleKey>,
}

pub struct Directory {
    manager: RealmUser,
    roles: HashMap<RoleKey, Role>,
    groups: HashMap<Uuid, Group>,
}

impl Directory {
    /// Trusted provisioning only. Require authority over every supplied role and
    /// every group in the directory. Reject conflicting copies of a role.
    pub fn provision(
        manager: RealmUser,
        roles: impl IntoIterator<Item = Role>,
    ) -> Result<Self, Denied> {
        let mut registered = HashMap::new();
        for role in roles {
            if role.manager != manager || registered.insert(role.key, role).is_some() {
                return Err(Denied);
            }
        }
        if registered.is_empty() {
            return Err(Denied);
        }
        Ok(Self {
            manager,
            roles: registered,
            groups: HashMap::new(),
        })
    }

    fn authorize(&self, actor: RealmUser, key: GroupKey) -> Result<(), Denied> {
        if actor != self.manager || key.realm != actor.realm || key.group.is_nil() {
            return Err(Denied);
        }
        Ok(())
    }

    pub fn create(&mut self, actor: RealmUser, key: GroupKey) -> Result<bool, Denied> {
        self.authorize(actor, key)?;
        if self.groups.contains_key(&key.group) {
            return Ok(false);
        }
        if self.groups.len() >= 256 {
            return Err(Denied);
        }
        self.groups.insert(key.group, Group::default());
        Ok(true)
    }

    pub fn set_member(
        &mut self,
        actor: RealmUser,
        key: GroupKey,
        member: RealmUser,
        grant: bool,
    ) -> Result<bool, Denied> {
        self.authorize(actor, key)?;
        if member.realm != actor.realm || member.user.is_nil() || member == actor {
            return Err(Denied);
        }
        let group = self.groups.get_mut(&key.group).ok_or(Denied)?;
        Ok(if grant {
            group.members.insert(member.user)
        } else {
            group.members.remove(&member.user)
        })
    }

    // Visit each ancestor once even in a diamond. The starting groups count.
    fn reaches(
        &self,
        mut pending: Vec<Uuid>,
        matches: impl Fn(Uuid, &Group) -> bool,
    ) -> Result<bool, Denied> {
        let mut seen = HashSet::new();
        while let Some(id) = pending.pop() {
            if !seen.insert(id) {
                continue;
            }
            let group = self.groups.get(&id).ok_or(Denied)?;
            if matches(id, group) {
                return Ok(true);
            }
            pending.extend(&group.parents);
        }
        Ok(false)
    }

    /// The child inherits grants from the parent, never the reverse.
    pub fn set_parent(
        &mut self,
        actor: RealmUser,
        child: GroupKey,
        parent: GroupKey,
        grant: bool,
    ) -> Result<bool, Denied> {
        self.authorize(actor, child)?;
        self.authorize(actor, parent)?;
        if !self.groups.contains_key(&parent.group)
            || self.reaches(vec![parent.group], |id, _| id == child.group)?
        {
            return Err(Denied);
        }
        let group = self.groups.get_mut(&child.group).ok_or(Denied)?;
        Ok(if grant {
            group.parents.insert(parent.group)
        } else {
            group.parents.remove(&parent.group)
        })
    }

    pub fn set_role(
        &mut self,
        actor: RealmUser,
        key: GroupKey,
        role: RoleKey,
        grant: bool,
    ) -> Result<bool, Denied> {
        self.authorize(actor, key)?;
        if !self.roles.contains_key(&role) {
            return Err(Denied);
        }
        let group = self.groups.get_mut(&key.group).ok_or(Denied)?;
        Ok(if grant {
            group.grants.insert(role)
        } else {
            group.grants.remove(&role)
        })
    }

    pub fn set_direct(
        &mut self,
        actor: RealmUser,
        role: RoleKey,
        member: RealmUser,
        grant: bool,
    ) -> Result<bool, Denied> {
        self.roles
            .get_mut(&role)
            .ok_or(Denied)?
            .set_membership(actor, role, member, grant)
    }

    /// Internal policy query for an independently resolved, active subject.
    pub fn contains(&self, role: RoleKey, subject: RealmUser) -> Result<bool, Denied> {
        if self
            .roles
            .get(&role)
            .ok_or(Denied)?
            .contains(role, subject)?
        {
            return Ok(true);
        }
        let starts = self
            .groups
            .iter()
            .filter_map(|(id, group)| group.members.contains(&subject.user).then_some(*id))
            .collect();
        self.reaches(starts, |_, group| group.grants.contains(&role))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::roles::Scope;
    use std::sync::Mutex;

    const REALM: Uuid = Uuid::from_u128(1);
    const OTHER: Uuid = Uuid::from_u128(9);
    const ADMIN: RealmUser = RealmUser {
        realm: REALM,
        user: Uuid::from_u128(2),
    };
    const USER: RealmUser = RealmUser {
        realm: REALM,
        user: Uuid::from_u128(3),
    };
    const ROLE: RoleKey = RoleKey {
        realm: REALM,
        scope: Scope::Realm,
        role: Uuid::from_u128(4),
    };
    const CLIENT: RoleKey = RoleKey {
        scope: Scope::Client(Uuid::from_u128(5)),
        ..ROLE
    };
    const A: GroupKey = GroupKey {
        realm: REALM,
        group: Uuid::from_u128(6),
    };
    const B: GroupKey = GroupKey {
        realm: REALM,
        group: Uuid::from_u128(7),
    };
    const C: GroupKey = GroupKey {
        realm: REALM,
        group: Uuid::from_u128(8),
    };

    fn directory() -> Directory {
        let roles = [ROLE, CLIENT].map(|key| Role::provision(key, ADMIN).unwrap());
        let mut d = Directory::provision(ADMIN, roles).unwrap();
        for group in [A, B, C] {
            assert_eq!(d.create(ADMIN, group), Ok(true));
        }
        d
    }

    #[test]
    fn inherited_roles_follow_each_live_path_without_crossing_client_scope() {
        let mut d = directory();
        assert_eq!(d.set_member(ADMIN, A, USER, true), Ok(true));
        assert_eq!(d.set_member(ADMIN, A, USER, true), Ok(false));
        assert_eq!(d.set_role(ADMIN, C, CLIENT, true), Ok(true));
        assert_eq!(d.set_parent(ADMIN, A, B, true), Ok(true));
        assert_eq!(d.set_parent(ADMIN, B, C, true), Ok(true));
        assert_eq!(d.set_parent(ADMIN, C, A, true), Err(Denied));
        assert_eq!(d.set_parent(ADMIN, A, A, true), Err(Denied));
        assert_eq!(d.contains(CLIENT, USER), Ok(true));
        assert_eq!(d.contains(ROLE, USER), Ok(false));
        assert_eq!(d.set_parent(ADMIN, A, C, true), Ok(true));
        assert_eq!(d.set_parent(ADMIN, B, C, false), Ok(true));
        assert_eq!(d.contains(CLIENT, USER), Ok(true));
        assert_eq!(d.set_parent(ADMIN, A, C, false), Ok(true));
        assert_eq!(d.contains(CLIENT, USER), Ok(false));
        d.set_role(ADMIN, A, CLIENT, true).unwrap();
        d.set_direct(ADMIN, CLIENT, USER, true).unwrap();
        d.set_role(ADMIN, A, CLIENT, false).unwrap();
        assert_eq!(d.contains(CLIENT, USER), Ok(true));
        d.set_direct(ADMIN, CLIENT, USER, false).unwrap();
        assert_eq!(d.contains(CLIENT, USER), Ok(false));
        d.set_role(ADMIN, A, ROLE, true).unwrap();
        d.set_member(ADMIN, A, USER, false).unwrap();
        d.set_member(ADMIN, B, USER, true).unwrap();
        assert_eq!(d.contains(ROLE, USER), Ok(false));
    }

    #[test]
    fn reject_invalid_scope_and_self_escalation_before_mutating() {
        let mut d = directory();
        for group in [
            GroupKey { realm: OTHER, ..A },
            GroupKey {
                group: Uuid::nil(),
                ..A
            },
            GroupKey { group: OTHER, ..A },
        ] {
            assert_eq!(d.set_member(ADMIN, group, USER, true), Err(Denied));
            assert_eq!(d.set_parent(ADMIN, B, group, true), Err(Denied));
            assert_eq!(d.set_role(ADMIN, group, ROLE, true), Err(Denied));
        }
        for member in [
            ADMIN,
            RealmUser {
                realm: OTHER,
                ..USER
            },
            RealmUser {
                user: Uuid::nil(),
                ..USER
            },
        ] {
            assert_eq!(d.set_member(ADMIN, A, member, true), Err(Denied));
        }
        d.set_member(ADMIN, A, USER, true).unwrap();
        assert_eq!(d.set_parent(USER, A, B, true), Err(Denied));
        assert_eq!(d.set_role(USER, A, ROLE, true), Err(Denied));
        assert_eq!(
            d.set_role(
                ADMIN,
                A,
                RoleKey {
                    realm: OTHER,
                    ..ROLE
                },
                true
            ),
            Err(Denied)
        );
        assert_eq!(
            d.set_role(
                ADMIN,
                A,
                RoleKey {
                    scope: Scope::Client(OTHER),
                    ..ROLE
                },
                true
            ),
            Err(Denied)
        );
        assert_eq!(d.contains(ROLE, USER), Ok(false));
        assert_eq!(
            d.contains(
                ROLE,
                RealmUser {
                    realm: OTHER,
                    ..USER
                }
            ),
            Err(Denied)
        );
        assert_eq!(format!("{Denied:?}"), "Denied");
        assert!(Directory::provision(ADMIN, [Role::provision(ROLE, USER).unwrap()]).is_err());
        assert!(Directory::provision(
            ADMIN,
            [ROLE, ROLE].map(|key| Role::provision(key, ADMIN).unwrap())
        )
        .is_err());
    }

    #[test]
    fn opposite_concurrent_edges_cannot_both_commit() {
        let d = Mutex::new(directory());
        std::thread::scope(|s| {
            let link = |a, b| d.lock().unwrap().set_parent(ADMIN, a, b, true);
            let one = s.spawn(move || link(A, B));
            let two = s.spawn(move || link(B, A));
            let results = [one.join().unwrap(), two.join().unwrap()];
            assert!(results.contains(&Ok(true)));
            assert!(results.contains(&Err(Denied)));
        });
    }

    #[test]
    fn bounded_directory_keeps_existing_membership_on_retry() {
        let mut d = directory();
        d.set_role(ADMIN, A, ROLE, true).unwrap();
        d.set_member(ADMIN, A, USER, true).unwrap();
        for i in 10..263 {
            d.create(
                ADMIN,
                GroupKey {
                    realm: REALM,
                    group: Uuid::from_u128(i),
                },
            )
            .unwrap();
        }
        assert_eq!(d.create(ADMIN, GroupKey { group: OTHER, ..A }), Err(Denied));
        assert_eq!(d.create(ADMIN, A), Ok(false));
        assert_eq!(d.contains(ROLE, USER), Ok(true));
    }
}
