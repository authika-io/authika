//! Optional organization fixture. A trusted service authenticates the actor and
//! supplies the verified realm. Every mutation locks the organization row, checks
//! current authority and records one event in the same transaction.
use super::{identity_error, RealmRepository, RealmScope, RepositoryError};
use crate::{
    activation::{Challenge, Delivery},
    organization::RealmUser,
    realm::{RealmSlug, RealmState},
};
use sqlx::{Postgres, Transaction};
use std::time::{Duration, Instant};
use uuid::Uuid;

#[cfg(test)]
mod tests;

const MAX_LIFETIME: Duration = Duration::from_secs(7 * 86_400);

/// Always carry the owning realm. The same organization ID may exist in another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OrganizationKey {
    pub realm: Uuid,
    pub organization: Uuid,
}

impl OrganizationKey {
    fn id(self, scope: RealmScope) -> Result<Uuid, RepositoryError> {
        if self.realm != scope.0 {
            return Err(RepositoryError::Unavailable);
        }
        if self.organization.is_nil() {
            return Err(RepositoryError::InvalidId);
        }
        Ok(self.organization)
    }
}

/// One authorized mutation. Dropping it without `finish` rolls back.
struct Change {
    tx: Transaction<'static, Postgres>,
    realm: Uuid,
    organization: Uuid,
    actor: Uuid,
}

impl Change {
    async fn begin(
        repository: &RealmRepository,
        scope: RealmScope,
        key: OrganizationKey,
        actor: RealmUser,
        administrator: bool,
    ) -> Result<Self, RepositoryError> {
        let organization = key.id(scope)?;
        let actor = scope.user_id(actor)?;
        let mut tx = repository.pool.begin().await.map_err(identity_error)?;
        let authorized: Option<i32> = sqlx::query_scalar(
            "SELECT 1 FROM demo_organizations o JOIN realms r ON r.id=o.realm_id
             JOIN users u ON u.realm_id=o.realm_id AND u.id=$3
             WHERE o.realm_id=$1 AND o.id=$2 AND (o.administrator_id=u.id OR NOT $4)
               AND o.state='active' AND r.state='active' AND u.state='active'
             FOR UPDATE OF o FOR SHARE OF r,u",
        )
        .bind(scope.0)
        .bind(organization)
        .bind(actor)
        .bind(administrator)
        .fetch_optional(&mut *tx)
        .await
        .map_err(identity_error)?;
        authorized.ok_or(RepositoryError::Unavailable)?;
        Ok(Self {
            tx,
            realm: scope.0,
            organization,
            actor,
        })
    }

    async fn require_active(&mut self, target: Uuid) -> Result<(), RepositoryError> {
        let active: Option<i32> = sqlx::query_scalar(
            "SELECT 1 FROM users WHERE realm_id=$1 AND id=$2 AND state='active' FOR SHARE",
        )
        .bind(self.realm)
        .bind(target)
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(identity_error)?;
        active.map(|_| ()).ok_or(RepositoryError::Unavailable)
    }

    /// Changing state without a recorded event is impossible through this path.
    async fn finish(
        mut self,
        operation: &str,
        target: Option<Uuid>,
        role: Option<Uuid>,
    ) -> Result<(), RepositoryError> {
        sqlx::query(
            "WITH advanced AS (
                UPDATE demo_organizations SET version=version+1
                WHERE realm_id=$1 AND id=$2 RETURNING version
             ) INSERT INTO demo_organization_events
                (realm_id,organization_id,version,operation,actor_id,target_id,role_id)
               SELECT $1,$2,version,$3,$4,$5,$6 FROM advanced",
        )
        .bind(self.realm)
        .bind(self.organization)
        .bind(operation)
        .bind(self.actor)
        .bind(target)
        .bind(role)
        .execute(&mut *self.tx)
        .await
        .map_err(identity_error)?;
        self.tx.commit().await.map_err(identity_error)
    }
}

impl RealmRepository {
    /// Requires platform or realm permission to provision organizations.
    /// The administrator manages this organization only.
    pub async fn create_organization(
        &self,
        scope: RealmScope,
        key: OrganizationKey,
        administrator: RealmUser,
        slug: &RealmSlug,
    ) -> Result<(), RepositoryError> {
        let organization = key.id(scope)?;
        let administrator = scope.user_id(administrator)?;
        let result = sqlx::query(
            "INSERT INTO demo_organizations(realm_id,id,slug,administrator_id)
             SELECT r.id,$2,$3,u.id FROM realms r JOIN users u ON u.realm_id=r.id
             WHERE r.id=$1 AND u.id=$4 AND r.state='active' AND u.state='active'
             FOR SHARE OF r,u",
        )
        .bind(scope.0)
        .bind(organization)
        .bind(slug.as_str())
        .bind(administrator)
        .execute(&self.pool)
        .await
        .map_err(identity_error)?;
        if result.rows_affected() != 1 {
            return Err(RepositoryError::Unavailable);
        }
        Ok(())
    }

    /// Requires platform or realm lifecycle permission, verified by the caller.
    /// Returns false for a stale version or an unchanged state.
    pub async fn set_organization_state(
        &self,
        scope: RealmScope,
        key: OrganizationKey,
        expected: i64,
        state: RealmState,
    ) -> Result<bool, RepositoryError> {
        let organization = key.id(scope)?;
        let state = match state {
            RealmState::Active => "active",
            RealmState::Disabled => "disabled",
        };
        let result = sqlx::query(
            "UPDATE demo_organizations SET state=$4,version=version+1
             WHERE realm_id=$1 AND id=$2 AND version=$3 AND state<>$4",
        )
        .bind(scope.0)
        .bind(organization)
        .bind(expected)
        .bind(state)
        .execute(&self.pool)
        .await
        .map_err(identity_error)?;
        Ok(result.rows_affected() == 1)
    }

    /// Deliver the returned material privately to the named recipient. Only a
    /// digest is stored. A live invitation or membership yields `Conflict`.
    pub async fn invite_member(
        &self,
        scope: RealmScope,
        key: OrganizationKey,
        actor: RealmUser,
        target: RealmUser,
        lifetime: Duration,
    ) -> Result<Delivery, RepositoryError> {
        let user = scope.user_id(target)?;
        if lifetime.is_zero() || lifetime.subsec_nanos() != 0 || lifetime > MAX_LIFETIME {
            return Err(RepositoryError::InvalidRegistration);
        }
        if actor == target {
            return Err(RepositoryError::Unavailable);
        }
        let mut change = Change::begin(self, scope, key, actor, true).await?;
        change.require_active(user).await?;
        let (challenge, delivery) =
            Challenge::issue(Instant::now()).map_err(|_| RepositoryError::Internal)?;
        let result = sqlx::query(
            "INSERT INTO demo_organization_invitations AS i
                (realm_id,organization_id,user_id,digest,issued_at,expires_at)
             SELECT $1,$2,$3,$4,t.now,t.now+$5*interval '1 second'
             FROM (SELECT clock_timestamp() AS now) t
             WHERE NOT EXISTS (SELECT 1 FROM demo_organization_members
                WHERE realm_id=$1 AND organization_id=$2 AND user_id=$3)
             ON CONFLICT (realm_id,organization_id,user_id) DO UPDATE
                SET digest=excluded.digest,issued_at=excluded.issued_at,
                    expires_at=excluded.expires_at
                WHERE i.expires_at<=excluded.issued_at",
        )
        .bind(scope.0)
        .bind(change.organization)
        .bind(user)
        .bind(challenge.storage())
        .bind(lifetime.as_secs() as i64)
        .execute(&mut *change.tx)
        .await
        .map_err(identity_error)?;
        if result.rows_affected() != 1 {
            return Err(RepositoryError::Conflict);
        }
        change.finish("invite", Some(user), None).await?;
        Ok(delivery)
    }

    /// The recipient must be authenticated separately. The proof alone never
    /// identifies them. A failed attempt leaves the invitation pending.
    pub async fn accept_invitation(
        &self,
        scope: RealmScope,
        key: OrganizationKey,
        recipient: RealmUser,
        proof: &[u8],
    ) -> Result<(), RepositoryError> {
        let mut change = Change::begin(self, scope, key, recipient, false).await?;
        let stored: Option<Vec<u8>> = sqlx::query_scalar(
            "DELETE FROM demo_organization_invitations
             WHERE realm_id=$1 AND organization_id=$2 AND user_id=$3
               AND issued_at<=clock_timestamp() AND clock_timestamp()<expires_at
             RETURNING digest",
        )
        .bind(scope.0)
        .bind(change.organization)
        .bind(change.actor)
        .fetch_optional(&mut *change.tx)
        .await
        .map_err(identity_error)?;
        // Returning early drops the transaction and restores the invitation.
        Challenge::check_stored(&stored.ok_or(RepositoryError::Unavailable)?, proof)
            .map_err(|_| RepositoryError::Unavailable)?;
        sqlx::query(
            "INSERT INTO demo_organization_members(realm_id,organization_id,user_id)
             VALUES ($1,$2,$3)",
        )
        .bind(scope.0)
        .bind(change.organization)
        .bind(change.actor)
        .execute(&mut *change.tx)
        .await
        .map_err(identity_error)?;
        let recipient = change.actor;
        change.finish("accept", Some(recipient), None).await
    }

    /// Returns true only when a pending invitation was withdrawn.
    pub async fn cancel_invitation(
        &self,
        scope: RealmScope,
        key: OrganizationKey,
        actor: RealmUser,
        target: RealmUser,
    ) -> Result<bool, RepositoryError> {
        let user = scope.user_id(target)?;
        let mut change = Change::begin(self, scope, key, actor, true).await?;
        let result = sqlx::query(
            "DELETE FROM demo_organization_invitations
             WHERE realm_id=$1 AND organization_id=$2 AND user_id=$3",
        )
        .bind(scope.0)
        .bind(change.organization)
        .bind(user)
        .execute(&mut *change.tx)
        .await
        .map_err(identity_error)?;
        if result.rows_affected() != 1 {
            return Ok(false);
        }
        change.finish("cancel", Some(user), None).await?;
        Ok(true)
    }

    /// Removes the membership and every role grant that depended on it.
    pub async fn remove_member(
        &self,
        scope: RealmScope,
        key: OrganizationKey,
        actor: RealmUser,
        target: RealmUser,
    ) -> Result<bool, RepositoryError> {
        let user = scope.user_id(target)?;
        if actor == target {
            return Err(RepositoryError::Unavailable);
        }
        let mut change = Change::begin(self, scope, key, actor, true).await?;
        let result = sqlx::query(
            "DELETE FROM demo_organization_members
             WHERE realm_id=$1 AND organization_id=$2 AND user_id=$3",
        )
        .bind(scope.0)
        .bind(change.organization)
        .bind(user)
        .execute(&mut *change.tx)
        .await
        .map_err(identity_error)?;
        if result.rows_affected() != 1 {
            return Ok(false);
        }
        change.finish("remove", Some(user), None).await?;
        Ok(true)
    }

    /// Internal policy query. Membership grants no realm or client role.
    pub async fn is_organization_member(
        &self,
        scope: RealmScope,
        key: OrganizationKey,
        subject: RealmUser,
    ) -> Result<bool, RepositoryError> {
        let organization = key.id(scope)?;
        let user = scope.user_id(subject)?;
        sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM demo_organization_members m
             JOIN demo_organizations o ON (o.realm_id,o.id)=(m.realm_id,m.organization_id)
             JOIN realms r ON r.id=m.realm_id
             JOIN users u ON (u.realm_id,u.id)=(m.realm_id,m.user_id)
             WHERE m.realm_id=$1 AND m.organization_id=$2 AND m.user_id=$3
               AND o.state='active' AND r.state='active' AND u.state='active')",
        )
        .bind(scope.0)
        .bind(organization)
        .bind(user)
        .fetch_one(&self.pool)
        .await
        .map_err(|_| RepositoryError::Internal)
    }

    pub async fn define_organization_role(
        &self,
        scope: RealmScope,
        key: OrganizationKey,
        actor: RealmUser,
        role: Uuid,
    ) -> Result<(), RepositoryError> {
        if role.is_nil() {
            return Err(RepositoryError::InvalidId);
        }
        let mut change = Change::begin(self, scope, key, actor, true).await?;
        sqlx::query(
            "INSERT INTO demo_organization_roles(realm_id,organization_id,role_id)
             VALUES ($1,$2,$3)",
        )
        .bind(scope.0)
        .bind(change.organization)
        .bind(role)
        .execute(&mut *change.tx)
        .await
        .map_err(identity_error)?;
        change.finish("define_role", None, Some(role)).await
    }

    /// Returns true only for a change. A grant requires a current, active member
    /// and a role defined in this organization. Administrators cannot self-assign.
    pub async fn set_organization_role(
        &self,
        scope: RealmScope,
        key: OrganizationKey,
        actor: RealmUser,
        role: Uuid,
        target: RealmUser,
        granted: bool,
    ) -> Result<bool, RepositoryError> {
        let user = scope.user_id(target)?;
        if actor == target {
            return Err(RepositoryError::Unavailable);
        }
        let mut change = Change::begin(self, scope, key, actor, true).await?;
        let statement = if granted {
            change.require_active(user).await?;
            let assignable: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM demo_organization_members m
                 JOIN demo_organization_roles d USING (realm_id,organization_id)
                 WHERE m.realm_id=$1 AND m.organization_id=$2 AND m.user_id=$3 AND d.role_id=$4)",
            )
            .bind(scope.0)
            .bind(change.organization)
            .bind(user)
            .bind(role)
            .fetch_one(&mut *change.tx)
            .await
            .map_err(identity_error)?;
            if !assignable {
                return Err(RepositoryError::Unavailable);
            }
            "INSERT INTO demo_organization_role_grants(realm_id,organization_id,user_id,role_id)
             VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING"
        } else {
            "DELETE FROM demo_organization_role_grants
             WHERE realm_id=$1 AND organization_id=$2 AND user_id=$3 AND role_id=$4"
        };
        let result = sqlx::query(statement)
            .bind(scope.0)
            .bind(change.organization)
            .bind(user)
            .bind(role)
            .execute(&mut *change.tx)
            .await
            .map_err(identity_error)?;
        if result.rows_affected() != 1 {
            return Ok(false);
        }
        let operation = if granted { "grant_role" } else { "revoke_role" };
        change.finish(operation, Some(user), Some(role)).await?;
        Ok(true)
    }

    /// Internal policy query for this exact organization. Never reuse the answer
    /// for a realm role, a client role or another organization.
    pub async fn holds_organization_role(
        &self,
        scope: RealmScope,
        key: OrganizationKey,
        role: Uuid,
        subject: RealmUser,
    ) -> Result<bool, RepositoryError> {
        let organization = key.id(scope)?;
        let user = scope.user_id(subject)?;
        sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM demo_organization_role_grants g
             JOIN demo_organizations o ON (o.realm_id,o.id)=(g.realm_id,g.organization_id)
             JOIN realms r ON r.id=g.realm_id
             JOIN users u ON (u.realm_id,u.id)=(g.realm_id,g.user_id)
             WHERE g.realm_id=$1 AND g.organization_id=$2 AND g.user_id=$3 AND g.role_id=$4
               AND o.state='active' AND r.state='active' AND u.state='active')",
        )
        .bind(scope.0)
        .bind(organization)
        .bind(user)
        .bind(role)
        .fetch_one(&self.pool)
        .await
        .map_err(|_| RepositoryError::Internal)
    }
}
