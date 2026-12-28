//! Personal data export, erasure and retention for one realm.
//! The caller authenticates the operator and verifies their duties. Needs
//! migrations 0005 to 0009.
use super::{RealmRepository, RealmScope};
use crate::organization::RealmUser;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

#[derive(Debug, PartialEq, Eq)]
pub enum PrivacyError {
    /// Missing duty, foreign realm or a release by the person who placed the hold.
    Denied,
    InvalidPolicy,
    /// Missing row or a state that does not permit the change.
    Unavailable,
    Held,
    /// A table references personal data but this module does not know it.
    UnknownData,
    Internal,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Duty {
    /// Export data, request erasure and set policy.
    Requests,
    /// Place and release retention holds.
    Holds,
    /// Execute scheduled expiry under an existing policy.
    Scheduler,
}

/// Verified operator in one realm. One person needs separate assignments per duty.
#[derive(Clone, Copy)]
pub struct Operator {
    pub realm: Uuid,
    pub id: Uuid,
    pub duty: Duty,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Removed {
    pub sessions: u64,
    /// Old browser sessions. Those of an erased account are not counted.
    pub browsers: u64,
    /// Old outbox rows. Those of an erased account are not counted.
    pub messages: u64,
    pub accounts: u64,
}

impl Removed {
    /// Whether a batch of `limit` accounts per step may have left work behind.
    /// Every account in the first step loses at least one session or message.
    fn full(&self, limit: u16) -> bool {
        let limit = u64::from(limit);
        self.accounts >= limit || self.sessions + self.browsers + self.messages >= limit
    }
}

/// Result of one scheduled run over all assigned realms.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Sweep {
    pub realms: usize,
    pub removed: Removed,
    /// Realms that stopped with an error. The other realms were still handled.
    pub failed: Vec<Uuid>,
}

fn internal(_: sqlx::Error) -> PrivacyError {
    PrivacyError::Internal
}

fn authorize(scope: RealmScope, operator: Operator, duty: Duty) -> Result<Uuid, PrivacyError> {
    if operator.realm != scope.0 || operator.id.is_nil() || operator.duty != duty {
        return Err(PrivacyError::Denied);
    }
    Ok(operator.id)
}

fn subject(scope: RealmScope, user: RealmUser) -> Result<Uuid, PrivacyError> {
    scope.user_id(user).map_err(|_| PrivacyError::Denied)
}

/// New tables that reference a user or session must be added to the export,
/// the erasure and docs/privacy.md before this check passes again.
async fn known_data_only(tx: &mut Transaction<'_, Postgres>) -> Result<bool, PrivacyError> {
    // Limit each supported relationship to its expected parent. Do not silently
    // skip cascading children of a demo account or of an erasure request.
    let (accounts, unknown): (bool, bool) = sqlx::query_as(
        "WITH demo AS (SELECT to_regclass('public.demo_accounts') AS id)
         SELECT id IS NOT NULL, EXISTS (
           SELECT 1 FROM pg_constraint WHERE contype='f' AND (
             (confrelid='users'::regclass
              AND conrelid NOT IN ('auth_sessions'::regclass,'privacy_erasures'::regclass,
                                   'user_passwords'::regclass,'browser_sessions'::regclass,
                                   'user_contacts'::regclass,'email_messages'::regclass,
                                   'legacy_links'::regclass)
              AND conrelid IS DISTINCT FROM demo.id)
             OR (confrelid='auth_sessions'::regclass
                 AND conrelid NOT IN ('session_grants'::regclass,'refresh_tokens'::regclass))
             OR (confrelid='browser_sessions'::regclass AND conrelid<>'session_grants'::regclass)
             OR confrelid IN ('privacy_erasures'::regclass,'user_passwords'::regclass,
                              'session_grants'::regclass,'refresh_tokens'::regclass,
                              'user_contacts'::regclass,'email_messages'::regclass,
                              'legacy_links'::regclass,demo.id)
           )
         ) FROM demo",
    )
    .fetch_one(&mut **tx)
    .await
    .map_err(internal)?;
    if unknown {
        return Err(PrivacyError::UnknownData);
    }
    Ok(accounts)
}

/// Callers hold row locks on these users, so a competing hold is either visible
/// here or waits until the account is gone.
async fn erase(
    tx: &mut Transaction<'_, Postgres>,
    scope: RealmScope,
    users: &[Uuid],
    accounts_present: bool,
) -> Result<Removed, PrivacyError> {
    if accounts_present {
        sqlx::query("DELETE FROM public.demo_accounts WHERE realm_id=$1 AND user_id=ANY($2)")
            .bind(scope.0)
            .bind(users)
            .execute(&mut **tx)
            .await
            .map_err(internal)?;
    }
    // Grants and refresh tokens go with their session. Passwords, browser
    // sessions, the address and queued email go with the account below.
    let sessions = sqlx::query("DELETE FROM auth_sessions WHERE realm_id=$1 AND user_id=ANY($2)")
        .bind(scope.0)
        .bind(users)
        .execute(&mut **tx)
        .await
        .map_err(internal)?
        .rows_affected();
    sqlx::query("DELETE FROM privacy_erasures WHERE realm_id=$1 AND user_id=ANY($2)")
        .bind(scope.0)
        .bind(users)
        .execute(&mut **tx)
        .await
        .map_err(internal)?;
    let accounts = sqlx::query("DELETE FROM users WHERE realm_id=$1 AND id=ANY($2)")
        .bind(scope.0)
        .bind(users)
        .execute(&mut **tx)
        .await
        .map_err(internal)?
        .rows_affected();
    sqlx::query(
        "INSERT INTO privacy_tombstones(realm_id,user_id)
         SELECT $1,unnest($2::uuid[]) ON CONFLICT DO NOTHING",
    )
    .bind(scope.0)
    .bind(users)
    .execute(&mut **tx)
    .await
    .map_err(internal)?;
    Ok(Removed {
        sessions,
        browsers: 0,
        messages: 0,
        accounts,
    })
}

impl RealmRepository {
    pub async fn set_retention(
        &self,
        scope: RealmScope,
        operator: Operator,
        session_days: u16,
        grace_days: u16,
    ) -> Result<(), PrivacyError> {
        authorize(scope, operator, Duty::Requests)?;
        if !(1..=3650).contains(&session_days) || !(1..=30).contains(&grace_days) {
            return Err(PrivacyError::InvalidPolicy);
        }
        sqlx::query(
            "INSERT INTO privacy_policies(realm_id,session_days,grace_days) VALUES ($1,$2,$3)
             ON CONFLICT (realm_id) DO UPDATE
             SET session_days=excluded.session_days, grace_days=excluded.grace_days",
        )
        .bind(scope.0)
        .bind(i32::from(session_days))
        .bind(i32::from(grace_days))
        .execute(&self.pool)
        .await
        .map_err(internal)?;
        Ok(())
    }

    /// One snapshot with explicitly allowed fields. Deliver it only to the
    /// verified subject and never log it.
    pub async fn export_user(
        &self,
        scope: RealmScope,
        operator: Operator,
        user: RealmUser,
    ) -> Result<String, PrivacyError> {
        authorize(scope, operator, Duty::Requests)?;
        let user = subject(scope, user)?;
        let mut tx = self.pool.begin().await.map_err(internal)?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(internal)?;
        let profile: Option<String> = if known_data_only(&mut tx).await? {
            sqlx::query_scalar(
                "SELECT jsonb_build_object('destination',destination,'verified',verified,
                    'revision',revision,'minimum',minimum,'issued_at',issued_at)::text
                 FROM public.demo_accounts WHERE realm_id=$1 AND user_id=$2",
            )
            .bind(scope.0)
            .bind(user)
            .fetch_optional(&mut *tx)
            .await
            .map_err(internal)?
        } else {
            None
        };
        let document: Option<String> = sqlx::query_scalar(
            "SELECT jsonb_build_object(
                'format', 1,
                'account', jsonb_build_object('realm_id',u.realm_id,'id',u.id,'login',u.login,'state',u.state),
                'profile', $3::text::jsonb,
                'sessions', coalesce((SELECT jsonb_agg(jsonb_build_object(
                    'realm_id',s.realm_id,'session_id',s.session_id,'user_id',s.user_id,
                    'client_id',s.client_id,'issued_at',s.issued_at,'last_activity',s.last_activity,
                    'idle_seconds',s.idle_seconds,'expires_at',s.expires_at,'revoked',s.revoked,
                    'version',s.version) ORDER BY s.issued_at, s.session_id)
                    FROM auth_sessions s WHERE s.realm_id=u.realm_id AND s.user_id=u.id), '[]'),
                'password', (SELECT jsonb_build_object('revision',p.revision,'minimum',p.minimum,
                    'changed_at',p.changed_at) FROM user_passwords p
                    WHERE p.realm_id=u.realm_id AND p.user_id=u.id),
                'browsers', coalesce((SELECT jsonb_agg(jsonb_build_object(
                    'browser_id',b.browser_id,'authenticated_at',b.authenticated_at,
                    'last_activity',b.last_activity,'idle_seconds',b.idle_seconds,
                    'expires_at',b.expires_at,'revoked',b.revoked)
                    ORDER BY b.authenticated_at, b.browser_id)
                    FROM browser_sessions b WHERE b.realm_id=u.realm_id AND b.user_id=u.id), '[]'),
                'grants', coalesce((SELECT jsonb_agg(jsonb_build_object(
                    'session_id',g.session_id,'browser_id',g.browser_id,'redirect_uri',g.redirect_uri,
                    'scope',g.scope,'issued_at',g.issued_at) ORDER BY g.issued_at, g.session_id)
                    FROM session_grants g JOIN auth_sessions s
                      ON s.realm_id=g.realm_id AND s.session_id=g.session_id
                    WHERE s.realm_id=u.realm_id AND s.user_id=u.id), '[]'),
                'contact', (SELECT jsonb_build_object('address',c.address,'language',c.language,
                    'confirmed_at',c.confirmed_at) FROM user_contacts c
                    WHERE c.realm_id=u.realm_id AND c.user_id=u.id),
                'source', (SELECT jsonb_build_object('issuer',l.issuer,'subject',l.subject,
                    'linked_at',l.linked_at) FROM legacy_links l
                    WHERE l.realm_id=u.realm_id AND l.user_id=u.id),
                'messages', coalesce((SELECT jsonb_agg(jsonb_build_object(
                    'template',m.template,'state',m.state,'attempts',m.attempts,'created_at',m.created_at)
                    ORDER BY m.created_at, m.message_id)
                    FROM email_messages m WHERE m.realm_id=u.realm_id AND m.user_id=u.id), '[]'),
                'erasure', (SELECT jsonb_build_object('requested_at', e.requested_at, 'due_at', e.due_at)
                    FROM privacy_erasures e WHERE e.realm_id=u.realm_id AND e.user_id=u.id)
             )::text FROM users u WHERE u.realm_id=$1 AND u.id=$2",
        )
        .bind(scope.0)
        .bind(user)
        .bind(profile)
        .fetch_optional(&mut *tx)
        .await
        .map_err(internal)?;
        document.ok_or(PrivacyError::Unavailable)
    }

    /// Requires a disabled account, which already revoked its sessions. A repeat
    /// keeps the first deadline.
    pub async fn request_erasure(
        &self,
        scope: RealmScope,
        operator: Operator,
        user: RealmUser,
    ) -> Result<(), PrivacyError> {
        let actor = authorize(scope, operator, Duty::Requests)?;
        let user = subject(scope, user)?;
        let mut tx = self.pool.begin().await.map_err(internal)?;
        let disabled: Option<bool> = sqlx::query_scalar(
            "SELECT state='disabled' FROM users WHERE realm_id=$1 AND id=$2 FOR UPDATE",
        )
        .bind(scope.0)
        .bind(user)
        .fetch_optional(&mut *tx)
        .await
        .map_err(internal)?;
        if disabled != Some(true) {
            return Err(PrivacyError::Unavailable);
        }
        sqlx::query(
            "INSERT INTO privacy_erasures(realm_id,user_id,requested_by,due_at)
             SELECT realm_id,$2,$3,clock_timestamp()+grace_days*interval '1 day'
             FROM privacy_policies WHERE realm_id=$1 ON CONFLICT DO NOTHING",
        )
        .bind(scope.0)
        .bind(user)
        .bind(actor)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
        let recorded: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM privacy_erasures WHERE realm_id=$1 AND user_id=$2)",
        )
        .bind(scope.0)
        .bind(user)
        .fetch_one(&mut *tx)
        .await
        .map_err(internal)?;
        if !recorded {
            return Err(PrivacyError::InvalidPolicy);
        }
        tx.commit().await.map_err(internal)
    }

    pub async fn place_hold(
        &self,
        scope: RealmScope,
        operator: Operator,
        user: RealmUser,
        hold: Uuid,
    ) -> Result<(), PrivacyError> {
        let actor = authorize(scope, operator, Duty::Holds)?;
        let user = subject(scope, user)?;
        if hold.is_nil() {
            return Err(PrivacyError::Unavailable);
        }
        let mut tx = self.pool.begin().await.map_err(internal)?;
        let present: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM users WHERE realm_id=$1 AND id=$2 FOR UPDATE")
                .bind(scope.0)
                .bind(user)
                .fetch_optional(&mut *tx)
                .await
                .map_err(internal)?;
        if present.is_none() {
            return Err(PrivacyError::Unavailable);
        }
        let result = sqlx::query(
            "INSERT INTO privacy_holds(realm_id,hold_id,user_id,placed_by)
             VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING",
        )
        .bind(scope.0)
        .bind(hold)
        .bind(user)
        .bind(actor)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
        if result.rows_affected() != 1 {
            return Err(PrivacyError::Unavailable);
        }
        tx.commit().await.map_err(internal)
    }

    /// A second holds operator must release. Releases cannot be undone or repeated.
    pub async fn release_hold(
        &self,
        scope: RealmScope,
        operator: Operator,
        hold: Uuid,
    ) -> Result<(), PrivacyError> {
        let actor = authorize(scope, operator, Duty::Holds)?;
        let placed_by: Option<Uuid> = sqlx::query_scalar(
            "SELECT placed_by FROM privacy_holds
             WHERE realm_id=$1 AND hold_id=$2 AND released_at IS NULL",
        )
        .bind(scope.0)
        .bind(hold)
        .fetch_optional(&self.pool)
        .await
        .map_err(internal)?;
        if placed_by.ok_or(PrivacyError::Unavailable)? == actor {
            return Err(PrivacyError::Denied);
        }
        let result = sqlx::query(
            "UPDATE privacy_holds SET released_by=$3, released_at=clock_timestamp()
             WHERE realm_id=$1 AND hold_id=$2 AND released_at IS NULL AND placed_by<>$3",
        )
        .bind(scope.0)
        .bind(hold)
        .bind(actor)
        .execute(&self.pool)
        .await
        .map_err(internal)?;
        if result.rows_affected() != 1 {
            return Err(PrivacyError::Unavailable);
        }
        Ok(())
    }

    /// One worker per authorized realm. The caller supplies a trusted,
    /// current assignment lookup. Recheck it before every batch and retry.
    /// Dropping or signalling the stop sender drains the current transaction.
    pub async fn run_retention(
        &self,
        scope: RealmScope,
        limit: u16,
        period: std::time::Duration,
        mut assignment: impl FnMut() -> Option<Operator>,
        mut stop: tokio::sync::oneshot::Receiver<()>,
    ) -> Result<(), PrivacyError> {
        use std::time::Duration;
        use tokio::sync::oneshot::error::TryRecvError;
        if !(Duration::from_secs(60)..=Duration::from_secs(86400)).contains(&period)
            || !(1..=1000).contains(&limit)
        {
            return Err(PrivacyError::InvalidPolicy);
        }
        let mut retries = 0;
        while matches!(stop.try_recv(), Err(TryRecvError::Empty)) {
            let operator = assignment().ok_or(PrivacyError::Denied)?;
            authorize(scope, operator, Duty::Scheduler)?;
            let delay = match self.enforce_retention(scope, limit).await {
                Ok(removed) => {
                    retries = 0;
                    // Drain a backlog without a tight loop or accumulating missed ticks.
                    if removed.full(limit) {
                        Duration::from_secs(1)
                    } else {
                        period
                    }
                }
                Err(PrivacyError::Internal) if retries < 3 => {
                    retries += 1;
                    Duration::from_secs(1 << (retries - 1))
                }
                Err(error) => return Err(error),
            };
            tokio::select! {
                _ = &mut stop => break,
                _ = tokio::time::sleep(delay) => {}
            }
        }
        Ok(())
    }

    /// Names the standing operator of the scheduled run, or revokes it with
    /// None. The person who assigns cannot be the operator.
    pub async fn assign_scheduler(
        &self,
        scope: RealmScope,
        operator: Operator,
        scheduler: Option<Uuid>,
    ) -> Result<(), PrivacyError> {
        let assigner = authorize(scope, operator, Duty::Requests)?;
        let query = match scheduler {
            None => sqlx::query("DELETE FROM privacy_schedulers WHERE realm_id=$1").bind(scope.0),
            Some(id) if id.is_nil() || id == assigner => return Err(PrivacyError::Denied),
            Some(id) => sqlx::query(
                "INSERT INTO privacy_schedulers(realm_id,operator_id,assigned_by) VALUES ($1,$2,$3)
                 ON CONFLICT (realm_id) DO UPDATE SET operator_id=excluded.operator_id,
                 assigned_by=excluded.assigned_by, assigned_at=clock_timestamp()",
            )
            .bind(scope.0)
            .bind(id)
            .bind(assigner),
        };
        query.execute(&self.pool).await.map_err(internal)?;
        Ok(())
    }

    /// One scheduled run over every realm with an assigned scheduler. Realms
    /// without one are left alone. Repeat it from an external timer.
    pub async fn sweep_retention(&self, limit: u16) -> Result<Sweep, PrivacyError> {
        let realms: Vec<Uuid> =
            sqlx::query_scalar("SELECT realm_id FROM privacy_schedulers ORDER BY realm_id")
                .fetch_all(&self.pool)
                .await
                .map_err(internal)?;
        let mut sweep = Sweep {
            realms: realms.len(),
            ..Sweep::default()
        };
        for realm in realms {
            // The identifier comes from the assignment table, never from a request.
            if self
                .sweep_realm(RealmScope(realm), limit, &mut sweep.removed)
                .await
                .is_err()
            {
                sweep.failed.push(realm);
            }
        }
        Ok(sweep)
    }

    /// Repeats batches until the backlog is gone. An internal error retries
    /// after one, two and four seconds.
    async fn sweep_realm(
        &self,
        scope: RealmScope,
        limit: u16,
        total: &mut Removed,
    ) -> Result<(), PrivacyError> {
        let mut retries = 0;
        loop {
            match self.assigned_batch(scope, limit).await {
                Ok(None) => return Ok(()),
                Ok(Some(removed)) => {
                    retries = 0;
                    total.sessions += removed.sessions;
                    total.browsers += removed.browsers;
                    total.messages += removed.messages;
                    total.accounts += removed.accounts;
                    if !removed.full(limit) {
                        return Ok(());
                    }
                }
                Err(PrivacyError::Internal) if retries < 3 => {
                    tokio::time::sleep(std::time::Duration::from_secs(1 << retries)).await;
                    retries += 1;
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// None means that the assignment was revoked since the run started.
    async fn assigned_batch(
        &self,
        scope: RealmScope,
        limit: u16,
    ) -> Result<Option<Removed>, PrivacyError> {
        let id: Option<Uuid> =
            sqlx::query_scalar("SELECT operator_id FROM privacy_schedulers WHERE realm_id=$1")
                .bind(scope.0)
                .fetch_optional(&self.pool)
                .await
                .map_err(internal)?;
        let Some(id) = id else { return Ok(None) };
        let operator = Operator {
            realm: scope.0,
            id,
            duty: Duty::Scheduler,
        };
        authorize(scope, operator, Duty::Scheduler)?;
        self.enforce_retention(scope, limit).await.map(Some)
    }

    /// Scheduler entry point. Each call is one transaction over at most `limit`
    /// accounts per step, so a failed run changes nothing and can be repeated.
    /// Competing workers skip each other's locked accounts.
    async fn enforce_retention(
        &self,
        scope: RealmScope,
        limit: u16,
    ) -> Result<Removed, PrivacyError> {
        if !(1..=1000).contains(&limit) {
            return Err(PrivacyError::InvalidPolicy);
        }
        let mut tx = self.pool.begin().await.map_err(internal)?;
        let accounts_present = known_data_only(&mut tx).await?;
        let days: Option<i32> =
            sqlx::query_scalar("SELECT session_days FROM privacy_policies WHERE realm_id=$1")
                .bind(scope.0)
                .fetch_optional(&mut *tx)
                .await
                .map_err(internal)?;
        // Without a configured policy nothing may be removed.
        let days = days.ok_or(PrivacyError::InvalidPolicy)?;
        let stale: Vec<Uuid> = sqlx::query_scalar(
            "SELECT u.id FROM users u WHERE u.realm_id=$1
             AND NOT EXISTS (SELECT 1 FROM privacy_holds h WHERE h.realm_id=u.realm_id
                             AND h.user_id=u.id AND h.released_at IS NULL)
             AND (EXISTS (SELECT 1 FROM auth_sessions s WHERE s.realm_id=u.realm_id AND s.user_id=u.id
                          AND s.expires_at + $2*interval '1 day' <= statement_timestamp())
               OR EXISTS (SELECT 1 FROM browser_sessions b WHERE b.realm_id=u.realm_id AND b.user_id=u.id
                          AND b.expires_at + $2*interval '1 day' <= statement_timestamp()
                          AND NOT EXISTS (SELECT 1 FROM session_grants g WHERE g.realm_id=b.realm_id
                                          AND g.browser_id=b.browser_id))
               OR EXISTS (SELECT 1 FROM email_messages m WHERE m.realm_id=u.realm_id AND m.user_id=u.id
                          AND m.expires_at + $2*interval '1 day' <= statement_timestamp()))
             ORDER BY u.id LIMIT $3 FOR UPDATE OF u SKIP LOCKED",
        )
        .bind(scope.0)
        .bind(days)
        .bind(i64::from(limit))
        .fetch_all(&mut *tx)
        .await
        .map_err(internal)?;
        // Recheck holds in a new statement now that the accounts are locked.
        let sessions = sqlx::query(
            "DELETE FROM auth_sessions s WHERE s.realm_id=$1 AND s.user_id=ANY($2)
             AND s.expires_at + $3*interval '1 day' <= statement_timestamp()
             AND NOT EXISTS (SELECT 1 FROM privacy_holds h WHERE h.realm_id=s.realm_id
                             AND h.user_id=s.user_id AND h.released_at IS NULL)",
        )
        .bind(scope.0)
        .bind(&stale)
        .bind(days)
        .execute(&mut *tx)
        .await
        .map_err(internal)?
        .rows_affected();
        // A browser session stays while a client session still refers to it.
        let browsers = sqlx::query(
            "DELETE FROM browser_sessions b WHERE b.realm_id=$1 AND b.user_id=ANY($2)
             AND b.expires_at + $3*interval '1 day' <= statement_timestamp()
             AND NOT EXISTS (SELECT 1 FROM session_grants g WHERE g.realm_id=b.realm_id
                             AND g.browser_id=b.browser_id)
             AND NOT EXISTS (SELECT 1 FROM privacy_holds h WHERE h.realm_id=b.realm_id
                             AND h.user_id=b.user_id AND h.released_at IS NULL)",
        )
        .bind(scope.0)
        .bind(&stale)
        .bind(days)
        .execute(&mut *tx)
        .await
        .map_err(internal)?
        .rows_affected();
        let messages = sqlx::query(
            "DELETE FROM email_messages m WHERE m.realm_id=$1 AND m.user_id=ANY($2)
             AND m.expires_at + $3*interval '1 day' <= statement_timestamp()
             AND NOT EXISTS (SELECT 1 FROM privacy_holds h WHERE h.realm_id=m.realm_id
                             AND h.user_id=m.user_id AND h.released_at IS NULL)",
        )
        .bind(scope.0)
        .bind(&stale)
        .bind(days)
        .execute(&mut *tx)
        .await
        .map_err(internal)?
        .rows_affected();
        let due: Vec<Uuid> = sqlx::query_scalar(
            "SELECT u.id FROM users u JOIN privacy_erasures e ON e.realm_id=u.realm_id AND e.user_id=u.id
             WHERE u.realm_id=$1 AND u.state='disabled' AND e.due_at <= statement_timestamp()
             AND NOT EXISTS (SELECT 1 FROM privacy_holds h WHERE h.realm_id=u.realm_id
                             AND h.user_id=u.id AND h.released_at IS NULL)
             ORDER BY u.id LIMIT $2 FOR UPDATE OF u SKIP LOCKED",
        )
        .bind(scope.0)
        .bind(i64::from(limit))
        .fetch_all(&mut *tx)
        .await
        .map_err(internal)?;
        let free: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM unnest($2::uuid[]) AS id WHERE NOT EXISTS
             (SELECT 1 FROM privacy_holds h WHERE h.realm_id=$1 AND h.user_id=id
              AND h.released_at IS NULL)",
        )
        .bind(scope.0)
        .bind(&due)
        .fetch_all(&mut *tx)
        .await
        .map_err(internal)?;
        let erased = erase(&mut tx, scope, &free, accounts_present).await?;
        tx.commit().await.map_err(internal)?;
        Ok(Removed {
            sessions: sessions + erased.sessions,
            browsers,
            messages,
            accounts: erased.accounts,
        })
    }

    /// Opaque identifiers to keep outside this database's backups.
    pub async fn erased_users(
        &self,
        scope: RealmScope,
        operator: Operator,
    ) -> Result<Vec<Uuid>, PrivacyError> {
        authorize(scope, operator, Duty::Requests)?;
        sqlx::query_scalar(
            "SELECT user_id FROM privacy_tombstones WHERE realm_id=$1 ORDER BY user_id",
        )
        .bind(scope.0)
        .fetch_all(&self.pool)
        .await
        .map_err(internal)
    }

    /// After a restore, repeat an erasure that the backup predates. An active
    /// hold still blocks. Returns false if the account is already absent.
    pub async fn reapply_erasure(
        &self,
        scope: RealmScope,
        operator: Operator,
        user: RealmUser,
    ) -> Result<bool, PrivacyError> {
        authorize(scope, operator, Duty::Requests)?;
        let user = subject(scope, user)?;
        let mut tx = self.pool.begin().await.map_err(internal)?;
        let accounts_present = known_data_only(&mut tx).await?;
        sqlx::query("SELECT 1 FROM users WHERE realm_id=$1 AND id=$2 FOR UPDATE")
            .bind(scope.0)
            .bind(user)
            .execute(&mut *tx)
            .await
            .map_err(internal)?;
        let held: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM privacy_holds
             WHERE realm_id=$1 AND user_id=$2 AND released_at IS NULL)",
        )
        .bind(scope.0)
        .bind(user)
        .fetch_one(&mut *tx)
        .await
        .map_err(internal)?;
        if held {
            return Err(PrivacyError::Held);
        }
        let removed = erase(&mut tx, scope, &[user], accounts_present).await?;
        tx.commit().await.map_err(internal)?;
        Ok(removed.accounts == 1)
    }
}

#[cfg(test)]
mod tests {
    use super::super::sessions::SessionTarget;
    use super::*;
    use crate::realm::RealmSlug;

    /// A sweep handles every assigned realm, including those of other tests.
    static SWEEPS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    struct Fixture {
        repo: RealmRepository,
        second: RealmRepository,
        scope: RealmScope,
        other: RealmScope,
        user: Uuid,
        requests: Operator,
        holds: Operator,
        releases: Operator,
    }

    impl Fixture {
        fn person(&self) -> RealmUser {
            self.scope.subject(self.user)
        }

        async fn sql(&self, statement: &'static str) {
            sqlx::query(statement)
                .bind(self.scope.0)
                .bind(self.user)
                .execute(&self.repo.pool)
                .await
                .unwrap();
        }

        async fn has_profile(&self, scope: RealmScope) -> bool {
            sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM public.demo_accounts WHERE realm_id=$1 AND user_id=$2)",
            )
            .bind(scope.0)
            .bind(self.user)
            .fetch_one(&self.repo.pool)
            .await
            .unwrap()
        }

        /// Rows that hold sign-in state for the account.
        async fn sign_in_rows(&self, scope: RealmScope) -> i64 {
            sqlx::query_scalar(
                "SELECT (SELECT count(*) FROM user_passwords WHERE realm_id=$1)
                      + (SELECT count(*) FROM browser_sessions WHERE realm_id=$1)
                      + (SELECT count(*) FROM user_contacts WHERE realm_id=$1)
                      + (SELECT count(*) FROM legacy_links WHERE realm_id=$1)
                      + (SELECT count(*) FROM email_messages WHERE realm_id=$1)
                      + (SELECT count(*) FROM session_grants WHERE realm_id=$1)
                      + (SELECT count(*) FROM refresh_tokens WHERE realm_id=$1)",
            )
            .bind(scope.0)
            .fetch_one(&self.repo.pool)
            .await
            .unwrap()
        }

        async fn count(&self, scope: RealmScope) -> (i64, i64) {
            sqlx::query_as(
                "SELECT (SELECT count(*) FROM users WHERE realm_id=$1 AND id=$2),
                        (SELECT count(*) FROM auth_sessions WHERE realm_id=$1 AND user_id=$2)",
            )
            .bind(scope.0)
            .bind(self.user)
            .fetch_one(&self.repo.pool)
            .await
            .unwrap()
        }
    }

    fn with_profiles() -> bool {
        std::env::var("AUTHIKA_TEST_PROFILES").as_deref() == Ok("1")
    }

    // Two realms reuse the same user, client and session identifiers.
    async fn fixture() -> Fixture {
        let options: sqlx::postgres::PgConnectOptions = std::env::var("AUTHIKA_TEST_DATABASE_URL")
            .unwrap()
            .parse()
            .unwrap();
        let repo = super::super::tests::local_repo(options.clone()).await;
        let second = super::super::tests::local_repo(options).await;
        let scope = RealmScope::fixture(Uuid::new_v4()).unwrap();
        let other = RealmScope::fixture(Uuid::new_v4()).unwrap();
        let user = Uuid::new_v4();
        let session = Uuid::new_v4();
        for tenant in [scope, other] {
            repo.create(tenant.0, &RealmSlug::parse(&tenant.0.to_string()).unwrap())
                .await
                .unwrap();
            repo.create_user(tenant, tenant.subject(user), "synthetic")
                .await
                .unwrap();
            if with_profiles() {
                sqlx::query(
                    "INSERT INTO public.demo_accounts
                     (realm_id,user_id,destination,verified,revision,minimum,hashes,proof,issued_at)
                     VALUES ($1,$2,$3,true,2,16,ARRAY['private-hash'],decode(repeat('ab',32),'hex'),now())",
                )
                .bind(tenant.0)
                .bind(user)
                .bind(Uuid::new_v4())
                .execute(&repo.pool)
                .await
                .unwrap();
            }
            repo.register_client(tenant, tenant.public("web"), "https://web.example.test/cb")
                .await
                .unwrap();
            repo.issue_session(
                tenant,
                SessionTarget {
                    realm: tenant.0,
                    session,
                    subject: tenant.subject(user),
                    client: tenant.public("web"),
                },
            )
            .await
            .unwrap();
            // The same account with a password and one signed-in browser.
            for statement in [
                "INSERT INTO user_passwords(realm_id,user_id,minimum,hashes)
                 VALUES ($1,$2,15,ARRAY['private-hash'])",
                "INSERT INTO browser_sessions(realm_id,browser_id,user_id,token_digest,
                   authenticated_at,last_activity,idle_seconds,expires_at)
                 SELECT $1,$3,$2,decode(repeat('ab',32),'hex'),t,t,300,t+interval '1 hour'
                 FROM (SELECT now()-interval '40 days' AS t) AS sampled",
                "INSERT INTO session_grants(realm_id,session_id,browser_id,client_id,redirect_uri,
                   scope,nonce,challenge,code_digest,issued_at)
                 SELECT $1,$3,$3,client_id,redirect_uri,'openid','private-nonce',
                   decode(repeat('ab',32),'hex'),decode(repeat('ab',32),'hex'),now()
                 FROM client_redirects WHERE realm_id=$1 AND $2<>$3",
                "INSERT INTO refresh_tokens(realm_id,token_digest,session_id)
                 SELECT $1,decode(repeat('ab',32),'hex'),$3 WHERE $2<>$3",
                "INSERT INTO user_contacts(realm_id,user_id,destination,address,language)
                 VALUES ($1,$2,$3,'subject@example.test','en')",
                "INSERT INTO legacy_links(realm_id,issuer,subject,user_id,proof_digest,proof_until)
                 SELECT $1,'https://old.example.test/realms/a','source-1',$2,
                   decode(repeat('ab',32),'hex'),now() WHERE $2<>$3",
                "INSERT INTO email_messages(realm_id,message_id,user_id,destination,template,
                   created_at,expires_at,proof_digest,proof_until)
                 SELECT $1,$3,$2,$3,'password_reset',t,t+interval '15 minutes',
                   decode(repeat('ab',32),'hex'),t FROM (SELECT now() AS t) AS sampled",
            ] {
                sqlx::query(statement)
                    .bind(tenant.0)
                    .bind(user)
                    .bind(session)
                    .execute(&repo.pool)
                    .await
                    .unwrap();
            }
        }
        let operator = |duty| Operator {
            realm: scope.0,
            id: Uuid::new_v4(),
            duty,
        };
        Fixture {
            repo,
            second,
            scope,
            other,
            user,
            requests: operator(Duty::Requests),
            holds: operator(Duty::Holds),
            releases: operator(Duty::Holds),
        }
    }

    const DUE: &str = "UPDATE privacy_erasures SET requested_at=now()-interval '2 days',
        due_at=now()-interval '1 second' WHERE realm_id=$1 AND user_id=$2";

    #[tokio::test]
    #[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
    async fn scheduler_rechecks_duty_on_retry_and_stops_cleanly() {
        use std::time::Duration;
        let f = fixture().await;
        let period = Duration::from_secs(60);
        let scheduler = Operator {
            duty: Duty::Scheduler,
            ..f.requests
        };
        let (stop, rx) = tokio::sync::oneshot::channel();
        stop.send(()).unwrap();
        assert_eq!(
            f.repo
                .run_retention(f.scope, 10, period, || panic!(), rx)
                .await,
            Ok(())
        );
        for assignment in [
            None,
            Some(f.requests),
            Some(f.holds),
            Some(Operator {
                realm: f.other.0,
                ..scheduler
            }),
        ] {
            let (_stop, rx) = tokio::sync::oneshot::channel();
            assert_eq!(
                f.repo
                    .run_retention(f.scope, 10, period, || assignment, rx)
                    .await,
                Err(PrivacyError::Denied)
            );
        }
        let (_stop, rx) = tokio::sync::oneshot::channel();
        assert_eq!(
            f.repo
                .run_retention(f.scope, 10, period, || Some(scheduler), rx)
                .await,
            Err(PrivacyError::InvalidPolicy)
        );
        assert_eq!(
            f.repo.set_retention(f.scope, scheduler, 30, 1).await,
            Err(PrivacyError::Denied)
        );
        f.repo
            .set_retention(f.scope, f.requests, 30, 1)
            .await
            .unwrap();
        f.repo.disable_user(f.scope, f.person()).await.unwrap();
        f.repo
            .request_erasure(f.scope, f.requests, f.person())
            .await
            .unwrap();
        f.sql(DUE).await;

        f.second.pool.close().await;
        let (_stop, rx) = tokio::sync::oneshot::channel();
        let mut attempts = 0;
        let revoked = || {
            attempts += 1;
            (attempts == 1).then_some(scheduler)
        };
        assert_eq!(
            f.second
                .run_retention(f.scope, 1, period, revoked, rx)
                .await,
            Err(PrivacyError::Denied)
        );
        assert_eq!(attempts, 2);
        assert_eq!(f.count(f.scope).await, (1, 1));

        let (stop, rx) = tokio::sync::oneshot::channel();
        let observe = async {
            while f.count(f.scope).await != (0, 0) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            stop.send(()).unwrap();
        };
        let run = f
            .repo
            .run_retention(f.scope, 1, period, || Some(scheduler), rx);
        tokio::time::timeout(Duration::from_secs(10), async {
            let (result, ()) = tokio::join!(run, observe);
            result.unwrap();
        })
        .await
        .unwrap();
        assert_eq!(f.count(f.other).await, (1, 1));
    }

    // Parallel tests share the assignment table, so check only these realms.
    #[tokio::test]
    #[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
    async fn scheduled_sweep_follows_assignments() {
        let _alone = SWEEPS.lock().await;
        let f = fixture().await;
        let (repo, scope, machine) = (&f.repo, f.scope, Some(Uuid::new_v4()));
        for (operator, id) in [
            (f.holds, machine),
            (
                Operator {
                    realm: f.other.0,
                    ..f.requests
                },
                machine,
            ),
            (f.requests, Some(f.requests.id)),
            (f.requests, Some(Uuid::nil())),
        ] {
            assert_eq!(
                repo.assign_scheduler(scope, operator, id).await,
                Err(PrivacyError::Denied)
            );
        }
        repo.set_retention(scope, f.requests, 30, 1).await.unwrap();
        repo.disable_user(scope, f.person()).await.unwrap();
        repo.request_erasure(scope, f.requests, f.person())
            .await
            .unwrap();
        f.sql(DUE).await;
        // An overdue erasure alone gives the run no authority.
        repo.sweep_retention(1).await.unwrap();
        assert_eq!(f.count(scope).await, (1, 1));

        // A realm without a policy fails alone.
        let foreign = Operator {
            realm: f.other.0,
            ..f.requests
        };
        repo.assign_scheduler(f.other, foreign, machine)
            .await
            .unwrap();
        repo.assign_scheduler(scope, f.requests, machine)
            .await
            .unwrap();
        let sweep = repo.sweep_retention(1).await.unwrap();
        assert!(sweep.failed.contains(&f.other.0) && !sweep.failed.contains(&scope.0));
        assert!(sweep.realms >= 2 && sweep.removed.accounts >= 1);
        assert_eq!(f.count(scope).await, (0, 0));
        assert_eq!(f.count(f.other).await, (1, 1));

        repo.assign_scheduler(f.other, foreign, None).await.unwrap();
        assert_eq!(repo.assigned_batch(f.other, 1).await, Ok(None));
        repo.assign_scheduler(scope, f.requests, None)
            .await
            .unwrap();
        assert!(repo.sweep_retention(1).await.is_ok());
        repo.pool.close().await;
        assert_eq!(repo.sweep_retention(1).await, Err(PrivacyError::Internal));
    }

    #[tokio::test]
    #[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
    async fn sweep_drains_mixed_session_backlogs() {
        let _alone = SWEEPS.lock().await;
        let f = fixture().await;
        let (repo, scope) = (&f.repo, f.scope);
        repo.set_retention(scope, f.requests, 30, 1).await.unwrap();
        repo.assign_scheduler(scope, f.requests, Some(Uuid::new_v4()))
            .await
            .unwrap();
        // Six accounts, alternately with an old browser and an old client session.
        f.sql(
            "WITH people AS (
               INSERT INTO users(realm_id,id,login)
               SELECT $1,('00000000-0000-4000-8000-00000000000'||n)::uuid,'old-'||n
               FROM generate_series(1,6) AS n WHERE $2 IS NOT NULL RETURNING realm_id,id,login
             ), browsers AS (
               INSERT INTO browser_sessions(realm_id,browser_id,user_id,token_digest,
                 authenticated_at,last_activity,idle_seconds,expires_at)
               SELECT realm_id,id,id,sha256(login::bytea),now()-interval '90 days',
                 now()-interval '90 days',300,now()-interval '89 days'
               FROM people WHERE right(login,1)::integer%2=1
             ) SELECT 1",
        )
        .await;
        f.sql(
            "INSERT INTO auth_sessions(realm_id,session_id,user_id,client_id,issued_at,last_activity,idle_seconds,expires_at)
             SELECT realm_id,id,id,'web',now()-interval '90 days',now()-interval '90 days',300,now()-interval '89 days'
             FROM users WHERE realm_id=$1 AND id<>$2 AND right(login,1)::integer%2=0",
        )
        .await;
        for limit in [1, 2] {
            let mut total = Removed::default();
            repo.sweep_realm(scope, limit, &mut total).await.unwrap();
            let expected = if limit == 1 { 3 } else { 0 };
            assert_eq!((total.browsers, total.sessions), (expected, expected));
        }
        let full = |sessions, browsers, accounts| {
            Removed {
                sessions,
                browsers,
                messages: 0,
                accounts,
            }
            .full(2)
        };
        assert!(full(1, 1, 0) && full(0, 2, 0) && full(2, 0, 0) && full(0, 0, 2));
        assert!(!full(1, 0, 1) && !full(0, 1, 0));
    }

    #[tokio::test]
    #[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
    async fn export_is_scoped_and_complete() {
        let f = fixture().await;
        let (repo, scope) = (&f.repo, f.scope);
        let document = repo
            .export_user(scope, f.requests, f.person())
            .await
            .unwrap();
        let expected: bool = sqlx::query_scalar(
            "SELECT ($3::jsonb->'account') = (SELECT to_jsonb(u) FROM users u WHERE realm_id=$1 AND id=$2)
             AND ($3::jsonb->'sessions'->0) = (SELECT to_jsonb(s) FROM auth_sessions s WHERE realm_id=$1 AND user_id=$2)
             AND jsonb_array_length($3::jsonb->'sessions') = 1",
        )
        .bind(scope.0)
        .bind(f.user)
        .bind(&document)
        .fetch_one(&repo.pool)
        .await
        .unwrap();
        assert!(expected);
        assert!(!document.contains(&f.other.0.to_string()));
        for private in ["private-hash", "private-nonce", &"ab".repeat(32)] {
            assert!(!document.contains(private));
        }
        let document: serde_json::Value = serde_json::from_str(&document).unwrap();
        assert_eq!(document["password"]["minimum"], 15);
        assert_eq!(document["browsers"].as_array().unwrap().len(), 1);
        assert_eq!(document["grants"][0]["scope"], "openid");
        assert_eq!(document["source"]["subject"], "source-1");
        assert_eq!(document["contact"]["address"], "subject@example.test");
        assert_eq!(document["messages"][0]["template"], "password_reset");
        if with_profiles() {
            let profile = &document["profile"];
            assert_eq!(profile.as_object().unwrap().len(), 5);
            let destination: Uuid = sqlx::query_scalar(
                "SELECT destination FROM public.demo_accounts WHERE realm_id=$1 AND user_id=$2",
            )
            .bind(scope.0)
            .bind(f.user)
            .fetch_one(&repo.pool)
            .await
            .unwrap();
            assert_eq!(profile["destination"], destination.to_string());
            assert_eq!(profile["verified"], true);
            assert_eq!(profile["revision"], 2);
            assert_eq!(profile["minimum"], 16);
            assert!(profile["issued_at"].is_string());
            assert!(!document.to_string().contains("private-hash"));
            assert!(!document.to_string().contains(&"ab".repeat(32)));
        } else {
            assert_eq!(document.get("profile"), Some(&serde_json::Value::Null));
        }
        let foreign = Operator {
            realm: f.other.0,
            ..f.requests
        };
        for (operator, user) in [
            (f.holds, f.person()),
            (foreign, f.person()),
            (f.requests, f.other.subject(f.user)),
        ] {
            assert_eq!(
                repo.export_user(scope, operator, user).await,
                Err(PrivacyError::Denied)
            );
        }
        assert_eq!(
            repo.export_user(scope, f.requests, scope.subject(Uuid::new_v4()))
                .await,
            Err(PrivacyError::Unavailable)
        );
        // A table this module does not know must stop exports and deletion.
        let mut tx = f.second.pool.begin().await.unwrap();
        sqlx::raw_sql(
            "CREATE TABLE privacy_unknown (realm_id uuid, user_id uuid,
             FOREIGN KEY (realm_id,user_id) REFERENCES users(realm_id,id) ON DELETE CASCADE)",
        )
        .execute(&mut *tx)
        .await
        .unwrap();
        assert_eq!(
            known_data_only(&mut tx).await,
            Err(PrivacyError::UnknownData)
        );
        tx.rollback().await.unwrap();
        let mut tx = f.second.pool.begin().await.unwrap();
        sqlx::raw_sql(
            "CREATE TABLE unknown_browser_child (realm_id uuid, browser_id uuid,
             FOREIGN KEY (realm_id,browser_id) REFERENCES browser_sessions(realm_id,browser_id))",
        )
        .execute(&mut *tx)
        .await
        .unwrap();
        assert_eq!(
            known_data_only(&mut tx).await,
            Err(PrivacyError::UnknownData)
        );
        tx.rollback().await.unwrap();
        if with_profiles() {
            let mut tx = f.second.pool.begin().await.unwrap();
            sqlx::query(
                "CREATE TABLE unknown_profile_child (
                realm_id uuid, user_id uuid, FOREIGN KEY (realm_id,user_id)
                REFERENCES public.demo_accounts(realm_id,user_id) ON DELETE CASCADE)",
            )
            .execute(&mut *tx)
            .await
            .unwrap();
            assert_eq!(
                known_data_only(&mut tx).await,
                Err(PrivacyError::UnknownData)
            );
            tx.rollback().await.unwrap();
        }
        repo.pool.close().await;
        assert_eq!(
            repo.export_user(scope, f.requests, f.person()).await,
            Err(PrivacyError::Internal)
        );
    }

    #[tokio::test]
    #[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
    async fn erasure_waits_for_deadline_and_holds() {
        let f = fixture().await;
        let (repo, scope, user) = (&f.repo, f.scope, f.person());
        // Nothing may be deleted before a policy, disablement and deadline exist.
        assert_eq!(
            repo.enforce_retention(scope, 10).await,
            Err(PrivacyError::InvalidPolicy)
        );
        for (sessions, grace) in [(0, 1), (3651, 1), (1, 0), (1, 31)] {
            assert_eq!(
                repo.set_retention(scope, f.requests, sessions, grace).await,
                Err(PrivacyError::InvalidPolicy)
            );
        }
        assert_eq!(
            repo.set_retention(scope, f.holds, 30, 7).await,
            Err(PrivacyError::Denied)
        );
        assert_eq!(
            repo.request_erasure(scope, f.requests, user).await,
            Err(PrivacyError::Unavailable)
        );
        assert!(repo.disable_user(scope, user).await.unwrap());
        assert_eq!(
            repo.request_erasure(scope, f.requests, user).await,
            Err(PrivacyError::InvalidPolicy)
        );
        repo.set_retention(scope, f.requests, 30, 7).await.unwrap();
        repo.request_erasure(scope, f.requests, user).await.unwrap();
        assert_eq!(
            repo.enforce_retention(scope, 10).await,
            Ok(Removed::default())
        );
        f.sql(DUE).await;
        // A repeated request keeps the elapsed deadline.
        repo.request_erasure(scope, f.requests, user).await.unwrap();

        let hold = Uuid::new_v4();
        assert_eq!(
            repo.place_hold(scope, f.requests, user, hold).await,
            Err(PrivacyError::Denied)
        );
        repo.place_hold(scope, f.holds, user, hold).await.unwrap();
        assert_eq!(
            repo.enforce_retention(scope, 10).await,
            Ok(Removed::default())
        );
        assert_eq!(
            repo.reapply_erasure(scope, f.requests, user).await,
            Err(PrivacyError::Held)
        );
        for (operator, error) in [
            (f.holds, PrivacyError::Denied),
            (f.requests, PrivacyError::Denied),
            (
                Operator {
                    realm: f.other.0,
                    ..f.releases
                },
                PrivacyError::Denied,
            ),
        ] {
            assert_eq!(repo.release_hold(scope, operator, hold).await, Err(error));
        }
        assert_eq!(f.count(scope).await, (1, 1));
        repo.release_hold(scope, f.releases, hold).await.unwrap();
        assert_eq!(
            repo.release_hold(scope, f.releases, hold).await,
            Err(PrivacyError::Unavailable)
        );

        // Fail the last write of a run. Earlier deletions must roll back so the
        // scheduler can repeat the same call.
        let name = format!("fail_{}", f.user.simple());
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "ALTER TABLE privacy_tombstones ADD CONSTRAINT {name} CHECK (user_id <> '{}') NOT VALID",
            f.user
        )))
        .execute(&f.second.pool)
        .await
        .unwrap();
        assert_eq!(
            repo.enforce_retention(scope, 10).await,
            Err(PrivacyError::Internal)
        );
        assert_eq!(f.count(scope).await, (1, 1));
        if with_profiles() {
            assert!(f.has_profile(scope).await);
        }
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "ALTER TABLE privacy_tombstones DROP CONSTRAINT {name}"
        )))
        .execute(&f.second.pool)
        .await
        .unwrap();

        // Two schedulers may overlap. Exactly one removes the account.
        let (a, b) = tokio::join!(
            repo.enforce_retention(scope, 10),
            f.second.enforce_retention(scope, 10)
        );
        assert_eq!(a.unwrap().accounts + b.unwrap().accounts, 1);
        assert_eq!(
            repo.enforce_retention(scope, 10).await,
            Ok(Removed::default())
        );
        assert_eq!(f.count(scope).await, (0, 0));
        assert_eq!(f.sign_in_rows(scope).await, 0);
        assert_eq!(f.sign_in_rows(f.other).await, 7);
        if with_profiles() {
            assert!(!f.has_profile(scope).await);
            assert!(f.has_profile(f.other).await);
        }
        assert_eq!(f.count(f.other).await, (1, 1));
        assert_eq!(repo.erased_users(scope, f.requests).await, Ok(vec![f.user]));
        assert_eq!(
            repo.place_hold(scope, f.holds, user, Uuid::new_v4()).await,
            Err(PrivacyError::Unavailable)
        );
        assert!(repo.create_user(scope, user, "returned").await.is_err());
        assert_eq!(
            repo.reapply_erasure(scope, f.requests, user).await,
            Ok(false)
        );
    }

    #[tokio::test]
    #[ignore = "requires migrated disposable PostgreSQL on 127.0.0.1"]
    async fn expired_sessions_and_failed_runs() {
        let f = fixture().await;
        let (repo, scope) = (&f.repo, f.scope);
        repo.set_retention(scope, f.requests, 30, 1).await.unwrap();
        f.sql(
            "INSERT INTO auth_sessions(realm_id,session_id,user_id,client_id,issued_at,last_activity,idle_seconds,expires_at)
             SELECT $1,gen_random_uuid(),$2,'web',now()-age,now()-age,300,now()-age+interval '1 hour'
             FROM unnest(ARRAY[interval '29 days',interval '31 days',interval '90 days']) AS age",
        )
        .await;
        f.sql(
            "INSERT INTO email_messages(realm_id,message_id,user_id,destination,template,created_at,expires_at)
             SELECT realm_id,gen_random_uuid(),user_id,destination,'password_changed',
                    now()-interval '32 days',now()-interval '31 days'
             FROM user_contacts WHERE realm_id=$1 AND user_id=$2",
        )
        .await;
        let hold = Uuid::new_v4();
        repo.place_hold(scope, f.holds, f.person(), hold)
            .await
            .unwrap();
        assert_eq!(
            repo.enforce_retention(scope, 10).await,
            Ok(Removed::default())
        );
        repo.release_hold(scope, f.releases, hold).await.unwrap();

        // A locked account is skipped instead of blocking the whole realm.
        let mut lock = f.second.pool.begin().await.unwrap();
        sqlx::query("SELECT 1 FROM users WHERE realm_id=$1 AND id=$2 FOR UPDATE")
            .bind(scope.0)
            .bind(f.user)
            .execute(&mut *lock)
            .await
            .unwrap();
        assert_eq!(
            repo.enforce_retention(scope, 10).await,
            Ok(Removed::default())
        );
        lock.rollback().await.unwrap();
        assert_eq!(f.count(scope).await, (1, 4));
        assert_eq!(
            repo.enforce_retention(scope, 10).await,
            Ok(Removed {
                sessions: 2,
                browsers: 0,
                messages: 1,
                accounts: 0
            })
        );
        assert_eq!(f.count(scope).await, (1, 2));
        assert_eq!(f.count(f.other).await, (1, 1));
        for limit in [0, 1001] {
            assert_eq!(
                repo.enforce_retention(scope, limit).await,
                Err(PrivacyError::InvalidPolicy)
            );
        }

        // An old browser session stays only while a client session refers to it.
        assert_eq!(f.sign_in_rows(scope).await, 7);
        f.sql("DELETE FROM session_grants WHERE realm_id=$1 AND $2 IS NOT NULL")
            .await;
        repo.enforce_retention(scope, 10).await.unwrap();
        assert_eq!(f.sign_in_rows(scope).await, 5);

        // Simulate a restore that predates an erasure recorded elsewhere.
        assert_eq!(
            repo.reapply_erasure(scope, f.requests, f.person()).await,
            Ok(true)
        );
        assert_eq!(f.count(scope).await, (0, 0));
        assert_eq!(f.sign_in_rows(scope).await, 0);
        assert_eq!(f.sign_in_rows(f.other).await, 7);
        if with_profiles() {
            assert!(!f.has_profile(scope).await);
            assert!(f.has_profile(f.other).await);
        }
        assert_eq!(f.count(f.other).await, (1, 1));
    }
}
