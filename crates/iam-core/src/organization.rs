//! Single-process organization membership. The application supplies freshly
//! authenticated actors and resolves active realm users before each command.
//! Never construct an actor directly from request parameters.
use std::collections::HashMap;
use std::time::Instant;
use uuid::Uuid;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RealmUser {
    pub realm: Uuid,
    pub user: Uuid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Denied;

/// Correlation ID only. Possession alone cannot establish membership.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Invitation(Uuid);

enum Membership {
    Pending(Invitation, Instant),
    Active,
}

pub struct Organization {
    id: Uuid,
    administrator: RealmUser,
    members: HashMap<Uuid, Membership>,
}

impl Organization {
    /// Provisioning requires platform authorization. The founding administrator
    /// defines the realm and cannot delegate administrative privileges here.
    pub fn new(id: Uuid, administrator: RealmUser) -> Result<Self, Denied> {
        if id.is_nil() || administrator.realm.is_nil() || administrator.user.is_nil() {
            return Err(Denied);
        }
        Ok(Self {
            id,
            administrator,
            members: HashMap::new(),
        })
    }

    pub fn key(&self) -> (Uuid, Uuid) {
        (self.administrator.realm, self.id)
    }

    fn authorize(&self, actor: RealmUser, target: RealmUser) -> Result<(), Denied> {
        if actor != self.administrator
            || target.realm != actor.realm
            || target.user.is_nil()
            || target == actor
        {
            return Err(Denied);
        }
        Ok(())
    }

    pub fn invite(
        &mut self,
        actor: RealmUser,
        target: RealmUser,
        expires: Instant,
    ) -> Result<Invitation, Denied> {
        self.authorize(actor, target)?;
        let now = Instant::now();
        if expires <= now {
            return Err(Denied);
        }
        match self.members.get(&target.user) {
            None => (),
            Some(Membership::Pending(_, deadline)) if *deadline <= now => (),
            _ => return Err(Denied),
        }
        let invitation = Invitation(Uuid::new_v4());
        self.members
            .insert(target.user, Membership::Pending(invitation, expires));
        Ok(invitation)
    }

    pub fn accept(&mut self, actor: RealmUser, invitation: Invitation) -> Result<(), Denied> {
        if actor.realm != self.administrator.realm {
            return Err(Denied);
        }
        let membership = self.members.get_mut(&actor.user).ok_or(Denied)?;
        match membership {
            Membership::Pending(expected, expires)
                if *expected == invitation && Instant::now() < *expires =>
            {
                *membership = Membership::Active;
                Ok(())
            }
            _ => Err(Denied),
        }
    }

    /// Cancel either a pending invitation or an active membership.
    pub fn revoke(&mut self, actor: RealmUser, target: RealmUser) -> Result<(), Denied> {
        self.authorize(actor, target)?;
        self.members.remove(&target.user);
        Ok(())
    }

    pub fn is_member(&self, actor: RealmUser, target: RealmUser) -> Result<bool, Denied> {
        self.authorize(actor, target)?;
        Ok(matches!(
            self.members.get(&target.user),
            Some(Membership::Active)
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const ADMIN: RealmUser = RealmUser {
        realm: Uuid::from_u128(1),
        user: Uuid::from_u128(2),
    };
    const USER: RealmUser = RealmUser {
        user: Uuid::from_u128(3),
        ..ADMIN
    };

    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(60)
    }

    #[test]
    fn acceptance_is_single_use_and_reinvitation_never_restores_old_authority() {
        let mut org = Organization::new(Uuid::new_v4(), ADMIN).unwrap();
        assert_eq!(org.invite(ADMIN, USER, Instant::now()), Err(Denied));
        let first = org.invite(ADMIN, USER, deadline()).unwrap();
        assert_eq!(org.invite(ADMIN, USER, deadline()), Err(Denied));
        assert_eq!(org.is_member(ADMIN, USER), Ok(false));
        org.accept(USER, first).unwrap();
        assert_eq!(org.accept(USER, first), Err(Denied));
        assert_eq!(org.is_member(ADMIN, USER), Ok(true));
        assert_eq!(org.revoke(USER, USER), Err(Denied));
        org.revoke(ADMIN, USER).unwrap();
        assert_eq!(org.accept(USER, first), Err(Denied));
        let second = org.invite(ADMIN, USER, deadline()).unwrap();
        assert_eq!(org.accept(USER, first), Err(Denied));
        org.revoke(ADMIN, USER).unwrap();
        assert_eq!(org.accept(USER, second), Err(Denied));
        assert_eq!(org.is_member(ADMIN, USER), Ok(false));
    }

    #[test]
    fn same_local_ids_in_other_realm_grant_no_authority() {
        let id = Uuid::new_v4();
        let other_realm = Uuid::new_v4();
        let foreign_admin = RealmUser {
            realm: other_realm,
            ..ADMIN
        };
        let foreign_user = RealmUser {
            realm: other_realm,
            ..USER
        };
        let mut east = Organization::new(id, ADMIN).unwrap();
        let mut west = Organization::new(id, foreign_admin).unwrap();
        assert_ne!(east.key(), west.key());
        assert_eq!(west.invite(ADMIN, foreign_user, deadline()), Err(Denied));
        assert_eq!(east.invite(ADMIN, foreign_user, deadline()), Err(Denied));
        let invite = east.invite(ADMIN, USER, deadline()).unwrap();
        assert_eq!(east.accept(foreign_user, invite), Err(Denied));
        assert_eq!(east.is_member(foreign_admin, USER), Err(Denied));
        assert_eq!(east.revoke(foreign_admin, USER), Err(Denied));
        east.accept(USER, invite).unwrap();
        assert_eq!(west.is_member(foreign_admin, foreign_user), Ok(false));
    }

    #[test]
    fn invitation_is_bound_to_one_organization_and_recipient() {
        let other = RealmUser {
            user: Uuid::new_v4(),
            ..ADMIN
        };
        let mut blue = Organization::new(Uuid::new_v4(), ADMIN).unwrap();
        let mut red = Organization::new(Uuid::new_v4(), other).unwrap();
        let blue_invite = blue.invite(ADMIN, USER, deadline()).unwrap();
        let red_invite = red.invite(other, USER, deadline()).unwrap();
        assert_eq!(red.is_member(ADMIN, USER), Err(Denied));
        assert_eq!(blue.accept(other, blue_invite), Err(Denied));
        assert_eq!(red.accept(USER, blue_invite), Err(Denied));
        red.accept(USER, red_invite).unwrap();
        blue.accept(USER, blue_invite).unwrap();
    }
}
