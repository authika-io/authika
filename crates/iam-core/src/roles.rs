//! Single-process role assignments for trusted application code.
//! Resolve current active principals and client ownership before use.
use crate::organization::RealmUser;
use std::collections::HashSet;
use uuid::Uuid;

pub mod groups;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scope {
    Realm,
    Client(Uuid),
}

/// Immutable lookup key. The same role UUID may occur in multiple scopes.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct RoleKey {
    pub realm: Uuid,
    pub scope: Scope,
    pub role: Uuid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Denied;

/// Membership conveys no role-management authority.
pub struct Role {
    key: RoleKey,
    manager: RealmUser,
    members: HashSet<Uuid>,
}

impl Role {
    /// Trusted provisioning only. Require independent management permission
    /// for this exact role, including its client when applicable.
    pub fn provision(key: RoleKey, manager: RealmUser) -> Result<Self, Denied> {
        if key.realm.is_nil()
            || key.role.is_nil()
            || matches!(key.scope, Scope::Client(id) if id.is_nil())
            || manager.realm != key.realm
            || manager.user.is_nil()
        {
            return Err(Denied);
        }
        Ok(Self {
            key,
            manager,
            members: HashSet::new(),
        })
    }

    fn check(&self, key: RoleKey, subject: RealmUser) -> Result<(), Denied> {
        if key != self.key || subject.realm != key.realm || subject.user.is_nil() {
            return Err(Denied);
        }
        Ok(())
    }

    /// Returns true only for a change. Repeated grants and removals are safe.
    pub fn set_membership(
        &mut self,
        actor: RealmUser,
        key: RoleKey,
        target: RealmUser,
        granted: bool,
    ) -> Result<bool, Denied> {
        if actor != self.manager || actor == target {
            return Err(Denied);
        }
        self.check(key, target)?;
        Ok(if granted {
            self.members.insert(target.user)
        } else {
            self.members.remove(&target.user)
        })
    }

    /// Internal policy evaluation for a resolved subject. Do not expose
    /// this as an unauthenticated membership lookup.
    pub fn contains(&self, key: RoleKey, subject: RealmUser) -> Result<bool, Denied> {
        self.check(key, subject)?;
        Ok(self.members.contains(&subject.user))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    const MANAGER: RealmUser = RealmUser {
        realm: Uuid::from_u128(1),
        user: Uuid::from_u128(2),
    };
    const MEMBER: RealmUser = RealmUser {
        user: Uuid::from_u128(3),
        ..MANAGER
    };
    const KEY: RoleKey = RoleKey {
        realm: MANAGER.realm,
        scope: Scope::Realm,
        role: Uuid::from_u128(4),
    };

    #[test]
    fn client_and_realm_roles_never_imply_each_other() {
        let client = RoleKey {
            scope: Scope::Client(Uuid::from_u128(5)),
            ..KEY
        };
        let mut role = Role::provision(client, MANAGER).unwrap();
        assert_eq!(role.set_membership(MANAGER, client, MEMBER, true), Ok(true));
        for other in [
            KEY,
            RoleKey {
                scope: Scope::Client(Uuid::from_u128(6)),
                ..KEY
            },
            RoleKey {
                role: Uuid::from_u128(7),
                ..client
            },
        ] {
            assert_eq!(role.contains(other, MEMBER), Err(Denied));
            assert_eq!(
                role.set_membership(MANAGER, other, MEMBER, false),
                Err(Denied)
            );
            let mut independent = Role::provision(other, MANAGER).unwrap();
            assert_eq!(independent.contains(other, MEMBER), Ok(false));
            assert_eq!(
                independent.set_membership(MANAGER, client, MEMBER, true),
                Err(Denied)
            );
        }
        assert_eq!(role.contains(client, MEMBER), Ok(true));
    }

    #[test]
    fn reject_invalid_identifiers_and_foreign_principals() {
        let nil = Uuid::nil();
        let other = Uuid::from_u128(9);
        for key in [
            RoleKey { role: nil, ..KEY },
            RoleKey { realm: nil, ..KEY },
            RoleKey {
                scope: Scope::Client(nil),
                ..KEY
            },
        ] {
            assert!(Role::provision(key, MANAGER).is_err());
        }
        let mut role = Role::provision(KEY, MANAGER).unwrap();
        for actor in [
            RealmUser {
                realm: other,
                ..MANAGER
            },
            RealmUser {
                user: nil,
                ..MANAGER
            },
        ] {
            assert!(Role::provision(KEY, actor).is_err());
            assert_eq!(role.set_membership(actor, KEY, MEMBER, true), Err(Denied));
        }
        for target in [
            RealmUser {
                realm: other,
                ..MEMBER
            },
            RealmUser {
                user: nil,
                ..MEMBER
            },
        ] {
            assert_eq!(role.set_membership(MANAGER, KEY, target, true), Err(Denied));
            assert_eq!(role.contains(KEY, target), Err(Denied));
        }
        assert_eq!(
            role.set_membership(
                MANAGER,
                RoleKey {
                    realm: other,
                    ..KEY
                },
                MEMBER,
                true
            ),
            Err(Denied)
        );
        assert_eq!(role.contains(KEY, MEMBER), Ok(false));
        assert_eq!(format!("{Denied:?}"), "Denied");
    }

    #[test]
    fn no_self_assignment_or_delegation() {
        let mut role = Role::provision(KEY, MANAGER).unwrap();
        assert_eq!(
            role.set_membership(MANAGER, KEY, MANAGER, true),
            Err(Denied)
        );
        assert_eq!(role.set_membership(MANAGER, KEY, MEMBER, true), Ok(true));
        let peer = RealmUser {
            user: Uuid::from_u128(8),
            ..MEMBER
        };
        assert_eq!(role.set_membership(MEMBER, KEY, peer, true), Err(Denied));
        assert_eq!(role.contains(KEY, peer), Ok(false));
        assert_eq!(role.set_membership(MEMBER, KEY, MEMBER, false), Err(Denied));
        assert_eq!(role.set_membership(MANAGER, KEY, MEMBER, false), Ok(true));
        assert_eq!(role.set_membership(MANAGER, KEY, MEMBER, false), Ok(false));
        assert_eq!(role.contains(KEY, MEMBER), Ok(false));
    }

    #[test]
    fn concurrent_grants_change_state_once() {
        let role = Mutex::new(Role::provision(KEY, MANAGER).unwrap());
        std::thread::scope(|s| {
            let grant = || {
                role.lock()
                    .unwrap()
                    .set_membership(MANAGER, KEY, MEMBER, true)
                    .unwrap()
            };
            let a = s.spawn(grant);
            let b = s.spawn(grant);
            assert_ne!(a.join().unwrap(), b.join().unwrap());
        });
        assert_eq!(role.lock().unwrap().contains(KEY, MEMBER), Ok(true));
    }
}
