//! Reviewed bulk imports for the disposable fixture in examples/migration/jobs.sql.
//! The caller authenticates actors. Every duty is rechecked in the transaction
//! that changes state, and imported accounts and clients stay disabled.
mod jit;
#[cfg(test)]
mod tests;

pub use jit::Login;

use super::{clients::PublicClient, RealmRepository, RealmScope};
use crate::{organization::RealmUser, realm::RealmSlug};
use sha2::{Digest as _, Sha256};
use sqlx::{Postgres, Transaction};
use std::collections::HashSet;
use uuid::Uuid;

const MAX_ENTRIES: usize = 10_000;

/// Fixed categories only. No SQL text, identifiers or source values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Denied,
    /// The reviewed plan no longer matches the stored plan or realm inventory.
    Stale,
    /// The job is in another state, or a target already exists.
    Conflict,
    /// A created resource was modified or removed after the import.
    Changed,
    /// Another record depends on a created resource.
    Referenced,
    /// Outcome unknown. Retry the identical request to learn it.
    Unavailable,
}

impl Error {
    fn outcome(self) -> &'static str {
        match self {
            Self::Invalid => "invalid",
            Self::Denied => "denied",
            Self::Stale => "stale",
            Self::Conflict => "conflict",
            Self::Changed => "changed",
            Self::Referenced => "referenced",
            Self::Unavailable => "unavailable",
        }
    }
}

fn database(err: sqlx::Error) -> Error {
    match err {
        sqlx::Error::Database(db) if db.is_unique_violation() => Error::Conflict,
        sqlx::Error::Database(db) if db.is_foreign_key_violation() => Error::Referenced,
        sqlx::Error::Database(db) if db.is_check_violation() => Error::Invalid,
        _ => Error::Unavailable,
    }
}

/// One person holds one duty per realm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Duty {
    Propose,
    Review,
    Operate,
    Audit,
}

impl Duty {
    fn name(self) -> &'static str {
        match self {
            Self::Propose => "propose",
            Self::Review => "review",
            Self::Operate => "operate",
            Self::Audit => "audit",
        }
    }
}

/// Identity data. Deliberately omit Debug.
#[derive(Clone, PartialEq, Eq)]
pub enum Entry {
    User {
        source: String,
        target: Uuid,
        login: String,
    },
    Client {
        source: String,
        client_id: String,
        redirect: String,
    },
}

pub struct Draft {
    pub issuer: String,
    pub entries: Vec<Entry>,
}

/// Names the exact plan a person reviewed. It authenticates nobody.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PlanId([u8; 32]);

impl PlanId {
    pub fn parse(hex: &str) -> Result<Self, Error> {
        let mut bytes = [0; 32];
        if hex.len() != 64
            || !hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(Error::Invalid);
        }
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(|_| Error::Invalid)?;
        }
        Ok(Self(bytes))
    }

    pub fn hex(self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobState {
    Proposed,
    Approved,
    Applied,
    RolledBack,
}

impl JobState {
    fn parse(value: &str) -> Result<Self, Error> {
        Ok(match value {
            "proposed" => Self::Proposed,
            "approved" => Self::Approved,
            "applied" => Self::Applied,
            "rolled_back" => Self::RolledBack,
            _ => return Err(Error::Unavailable),
        })
    }
}

pub struct Item {
    pub entry: Entry,
    /// A target, login or source link already exists. Propose again without it.
    pub conflict: bool,
}

/// The complete scoped plan for an authorized reader.
pub struct View {
    pub plan: PlanId,
    pub issuer: String,
    pub state: JobState,
    /// The realm changed after the proposal, so this job can never apply.
    pub stale: bool,
    pub items: Vec<Item>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Done {
    Committed,
    /// This exact request had already succeeded. Nothing changed again.
    Replayed,
}

impl Done {
    fn outcome(self) -> &'static str {
        match self {
            Self::Committed => "committed",
            Self::Replayed => "replayed",
        }
    }
}

/// Fixed words and counts. The job and actor are internal pseudonymous IDs.
#[derive(Debug, PartialEq, Eq)]
pub struct Event {
    pub id: i64,
    pub unix_seconds: i64,
    pub job: Option<Uuid>,
    pub actor: Option<Uuid>,
    pub action: String,
    pub outcome: String,
    pub users: i32,
    pub clients: i32,
}

struct Row {
    kind: String,
    source: String,
    target: String,
    value: String,
}

impl Row {
    fn new(entry: &Entry) -> Self {
        let (kind, source, target, value) = match entry {
            Entry::User {
                source,
                target,
                login,
            } => ("user", source, target.to_string(), login),
            Entry::Client {
                source,
                client_id,
                redirect,
            } => ("client", source, client_id.clone(), redirect),
        };
        Self {
            kind: kind.into(),
            source: source.clone(),
            target,
            value: value.clone(),
        }
    }

    fn entry(self) -> Result<Entry, Error> {
        match self.kind.as_str() {
            "user" => Ok(Entry::User {
                source: self.source,
                target: self.target.parse().map_err(|_| Error::Unavailable)?,
                login: self.value,
            }),
            "client" => Ok(Entry::Client {
                source: self.source,
                client_id: self.target,
                redirect: self.value,
            }),
            _ => Err(Error::Unavailable),
        }
    }
}

/// Match the source identifier grammar of the offline rehearsal.
pub(crate) fn source_id(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._@-".contains(&b))
}

/// Logins and client IDs share one canonical grammar in migration 0002.
pub(crate) fn canonical(realm: Uuid, value: &str) -> bool {
    PublicClient::parse(realm, "public", value).is_ok()
}

fn synthetic_host(host: &str) -> bool {
    host.len() <= 253
        && host.ends_with(".test")
        && host.split('.').all(|label| RealmSlug::parse(label).is_ok())
}

/// Reserved test names only until a live source is reviewed.
pub(crate) fn synthetic_issuer(value: &str) -> bool {
    value.strip_prefix("https://").is_some_and(synthetic_host)
}

fn synthetic_redirect(value: &str) -> bool {
    value.len() <= 1024
        && value
            .strip_prefix("https://")
            .and_then(|rest| rest.split_once('/'))
            .is_some_and(|(host, path)| {
                let path = path.strip_suffix('/').unwrap_or(path);
                synthetic_host(host)
                    && (path.is_empty()
                        || path.split('/').all(|part| {
                            !part.is_empty()
                                && part
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
                        }))
            })
}

fn validate(realm: Uuid, draft: &Draft) -> Result<Vec<Row>, Error> {
    if !synthetic_issuer(&draft.issuer) || !(1..=MAX_ENTRIES).contains(&draft.entries.len()) {
        return Err(Error::Invalid);
    }
    let mut seen = HashSet::new();
    for entry in &draft.entries {
        let (kind, source, valid) = match entry {
            Entry::User {
                source,
                target,
                login,
            } => (
                0,
                source,
                !target.is_nil()
                    && canonical(realm, login)
                    && seen.insert((1, target.to_string()))
                    && seen.insert((2, login.clone())),
            ),
            Entry::Client {
                source,
                client_id,
                redirect,
            } => (
                3,
                source,
                canonical(realm, client_id)
                    && synthetic_redirect(redirect)
                    && seen.insert((4, client_id.clone())),
            ),
        };
        if !valid || !source_id(source) || !seen.insert((kind, source.clone())) {
            return Err(Error::Invalid);
        }
    }
    Ok(draft.entries.iter().map(Row::new).collect())
}

/// Length prefixes keep adjacent fields unambiguous.
fn plan_id(scope: RealmScope, job: Uuid, issuer: &str, inventory: &[u8], rows: &[Row]) -> PlanId {
    let mut hash = Sha256::new();
    let mut field = |bytes: &[u8]| {
        hash.update((bytes.len() as u64).to_be_bytes());
        hash.update(bytes);
    };
    field(b"authika-migration-plan-v1");
    field(scope.0.as_bytes());
    field(job.as_bytes());
    field(issuer.as_bytes());
    field(inventory);
    for row in rows {
        for part in [&row.kind, &row.source, &row.target, &row.value] {
            field(part.as_bytes());
        }
    }
    PlanId(hash.finalize().into())
}

type Tx = Transaction<'static, Postgres>;

struct Job {
    issuer: String,
    inventory: Vec<u8>,
    plan: PlanId,
    state: JobState,
    requester: Uuid,
    reviewer: Option<Uuid>,
    receipt: Option<i64>,
    rows: Vec<Row>,
}

impl Job {
    fn count(&self, kind: &str) -> u64 {
        self.rows.iter().filter(|row| row.kind == kind).count() as u64
    }
}

/// Resolve the scope from the authorized route, never from a request field.
#[derive(Clone, Copy)]
pub struct Migrations<'a> {
    pub repository: &'a RealmRepository,
    pub scope: RealmScope,
}

impl Migrations<'_> {
    async fn begin(&self) -> Result<Tx, Error> {
        let mut tx = self.repository.pool.begin().await.map_err(database)?;
        sqlx::raw_sql("SET LOCAL lock_timeout='5s'; SET LOCAL statement_timeout='30s'")
            .execute(&mut *tx)
            .await
            .map_err(database)?;
        Ok(tx)
    }

    /// Account and client creation takes a share lock on the realm row. An exclusive
    /// lock here therefore keeps the inventory fixed until this transaction ends.
    async fn authorize(
        &self,
        tx: &mut Tx,
        actor: RealmUser,
        duties: &[Duty],
    ) -> Result<Duty, Error> {
        let user = self.scope.user_id(actor).map_err(|_| Error::Denied)?;
        sqlx::query("SELECT 1 FROM realms WHERE id=$1 AND state='active' FOR UPDATE")
            .bind(self.scope.0)
            .fetch_optional(&mut **tx)
            .await
            .map_err(database)?
            .ok_or(Error::Denied)?;
        let held = self.duty(tx, user).await?;
        duties
            .iter()
            .copied()
            .find(|duty| held.as_deref() == Some(duty.name()))
            .ok_or(Error::Denied)
    }

    async fn duty(&self, tx: &mut Tx, user: Uuid) -> Result<Option<String>, Error> {
        sqlx::query_scalar(
            "SELECT o.duty FROM demo_migration_operators o
             JOIN users u ON (u.realm_id,u.id)=(o.realm_id,o.user_id)
             WHERE o.realm_id=$1 AND o.user_id=$2 AND u.state='active' FOR SHARE OF o,u",
        )
        .bind(self.scope.0)
        .bind(user)
        .fetch_optional(&mut **tx)
        .await
        .map_err(database)
    }

    async fn event(
        &self,
        tx: &mut Tx,
        actor: Option<Uuid>,
        job: Option<Uuid>,
        action: &str,
        outcome: &str,
        (users, clients): (u64, u64),
    ) -> Result<(), Error> {
        sqlx::query(
            "INSERT INTO demo_migration_events(realm_id,actor,job_id,action,outcome,users,clients)
             VALUES ($1,$2,$3,$4,$5,$6,$7)",
        )
        .bind(self.scope.0)
        .bind(actor)
        .bind(job)
        .bind(action)
        .bind(outcome)
        .bind(users as i32)
        .bind(clients as i32)
        .execute(&mut **tx)
        .await
        .map_err(database)?;
        Ok(())
    }

    /// The failed transaction is gone, so record its refusal separately. A lost
    /// refusal record turns the reply into Unavailable. Nothing was changed.
    async fn refused<T>(
        &self,
        actor: Option<Uuid>,
        job: Option<Uuid>,
        action: &str,
        result: Result<T, Error>,
    ) -> Result<T, Error> {
        if let Err(error) = &result {
            let mut tx = self.begin().await.map_err(|_| Error::Unavailable)?;
            self.event(&mut tx, actor, job, action, error.outcome(), (0, 0))
                .await
                .map_err(|_| Error::Unavailable)?;
            tx.commit().await.map_err(|_| Error::Unavailable)?;
        }
        result
    }

    fn local(&self, actor: RealmUser) -> Option<Uuid> {
        (actor.realm == self.scope.0).then_some(actor.user)
    }

    /// Requires platform authorization outside this module. Reassignment is refused.
    pub async fn assign(&self, user: RealmUser, duty: Duty) -> Result<(), Error> {
        let user = self.scope.user_id(user).map_err(|_| Error::Denied)?;
        sqlx::query(
            "INSERT INTO demo_migration_operators(realm_id,user_id,duty) VALUES ($1,$2,$3)",
        )
        .bind(self.scope.0)
        .bind(user)
        .bind(duty.name())
        .execute(&self.repository.pool)
        .await
        .map_err(database)?;
        Ok(())
    }

    /// Hash everything an import could collide with. Any unrelated account or
    /// client change also invalidates the plan, so freeze realm writes first.
    async fn inventory(&self, tx: &mut Tx) -> Result<Vec<u8>, Error> {
        sqlx::query_scalar(
            r#"SELECT sha256(convert_to(concat_ws('|', r.version,
               coalesce((SELECT string_agg(concat_ws(' ',id,login,state),E'\n' ORDER BY id)
                 FROM users WHERE realm_id=r.id),''),
               coalesce((SELECT string_agg(concat_ws(' ',client_id,state),E'\n' ORDER BY client_id)
                 FROM public_clients WHERE realm_id=r.id),''),
               coalesce((SELECT string_agg(concat_ws(' ',client_id,redirect_uri),E'\n'
                   ORDER BY client_id,redirect_uri)
                 FROM client_redirects WHERE realm_id=r.id),''),
               coalesce((SELECT string_agg(concat_ws(' ',issuer,source,user_id),E'\n'
                   ORDER BY issuer,source)
                 FROM demo_migration_links WHERE realm_id=r.id),'')),'UTF8'))
               FROM realms r WHERE r.id=$1"#,
        )
        .bind(self.scope.0)
        .fetch_one(&mut **tx)
        .await
        .map_err(database)
    }

    /// Recompute the digest from stored rows, so an edited plan reads as stale.
    async fn load(&self, tx: &mut Tx, id: Uuid) -> Result<Job, Error> {
        type Stored = (
            String,
            Vec<u8>,
            Vec<u8>,
            String,
            Uuid,
            Option<Uuid>,
            Option<i64>,
        );
        let (issuer, inventory, digest, state, requester, reviewer, receipt): Stored =
            sqlx::query_as(
                "SELECT issuer,inventory,digest,state,requester,reviewer,receipt
                 FROM demo_migration_jobs WHERE realm_id=$1 AND id=$2 FOR UPDATE",
            )
            .bind(self.scope.0)
            .bind(id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(database)?
            .ok_or(Error::Denied)?;
        let rows: Vec<(String, String, String, String)> = sqlx::query_as(
            "SELECT kind,source,target,value FROM demo_migration_rows
             WHERE realm_id=$1 AND job_id=$2 ORDER BY ordinal",
        )
        .bind(self.scope.0)
        .bind(id)
        .fetch_all(&mut **tx)
        .await
        .map_err(database)?;
        let rows: Vec<Row> = rows
            .into_iter()
            .map(|(kind, source, target, value)| Row {
                kind,
                source,
                target,
                value,
            })
            .collect();
        let plan = plan_id(self.scope, id, &issuer, &inventory, &rows);
        if plan.0.as_slice() != digest {
            return Err(Error::Stale);
        }
        Ok(Job {
            issuer,
            inventory,
            plan,
            state: JobState::parse(&state)?,
            requester,
            reviewer,
            receipt,
            rows,
        })
    }

    async fn conflicts(&self, tx: &mut Tx, id: Uuid) -> Result<Vec<bool>, Error> {
        sqlx::query_scalar(
            "SELECT CASE WHEN r.kind='user' THEN
                 EXISTS(SELECT 1 FROM users u WHERE u.realm_id=r.realm_id AND u.id=r.target::uuid)
                 OR EXISTS(SELECT 1 FROM users u WHERE u.realm_id=r.realm_id AND u.login=r.value)
                 OR EXISTS(SELECT 1 FROM demo_migration_links l WHERE l.realm_id=r.realm_id
                           AND l.issuer=j.issuer AND l.source=r.source)
               ELSE EXISTS(SELECT 1 FROM public_clients c
                           WHERE c.realm_id=r.realm_id AND c.client_id=r.target) END
             FROM demo_migration_rows r
             JOIN demo_migration_jobs j ON (j.realm_id,j.id)=(r.realm_id,r.job_id)
             WHERE r.realm_id=$1 AND r.job_id=$2 ORDER BY r.ordinal",
        )
        .bind(self.scope.0)
        .bind(id)
        .fetch_all(&mut **tx)
        .await
        .map_err(database)
    }

    /// Store an immutable plan. The caller picks a fresh job ID and reuses it to
    /// retry. The same ID with other content, or after a realm change, conflicts.
    pub async fn propose(
        &self,
        actor: RealmUser,
        job: Uuid,
        draft: &Draft,
    ) -> Result<PlanId, Error> {
        let result = self.try_propose(actor, job, draft).await;
        self.refused(self.local(actor), Some(job), "propose", result)
            .await
    }

    async fn try_propose(
        &self,
        actor: RealmUser,
        job: Uuid,
        draft: &Draft,
    ) -> Result<PlanId, Error> {
        let mut tx = self.begin().await?;
        self.authorize(&mut tx, actor, &[Duty::Propose]).await?;
        if job.is_nil() {
            return Err(Error::Invalid);
        }
        let rows = validate(self.scope.0, draft)?;
        let inventory = self.inventory(&mut tx).await?;
        let plan = plan_id(self.scope, job, &draft.issuer, &inventory, &rows);
        let inserted = sqlx::query(
            "INSERT INTO demo_migration_jobs(realm_id,id,issuer,inventory,digest,requester)
             VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING",
        )
        .bind(self.scope.0)
        .bind(job)
        .bind(&draft.issuer)
        .bind(&inventory)
        .bind(plan.0.as_slice())
        .bind(actor.user)
        .execute(&mut *tx)
        .await
        .map_err(database)?;
        let done = if inserted.rows_affected() == 1 {
            let column =
                |part: fn(&Row) -> &String| rows.iter().map(part).cloned().collect::<Vec<String>>();
            sqlx::query(
                "INSERT INTO demo_migration_rows(realm_id,job_id,ordinal,kind,source,target,value)
                 SELECT $1,$2,n,k,s,t,v FROM unnest($3::text[],$4::text[],$5::text[],$6::text[])
                 WITH ORDINALITY AS input(k,s,t,v,n)",
            )
            .bind(self.scope.0)
            .bind(job)
            .bind(column(|r| &r.kind))
            .bind(column(|r| &r.source))
            .bind(column(|r| &r.target))
            .bind(column(|r| &r.value))
            .execute(&mut *tx)
            .await
            .map_err(database)?;
            Done::Committed
        } else {
            let stored = self.load(&mut tx, job).await?;
            if stored.plan != plan || stored.requester != actor.user {
                return Err(Error::Conflict);
            }
            Done::Replayed
        };
        let count = |kind| rows.iter().filter(|row| row.kind == kind).count() as u64;
        self.event(
            &mut tx,
            Some(actor.user),
            Some(job),
            "propose",
            done.outcome(),
            (count("user"), count("client")),
        )
        .await?;
        tx.commit().await.map_err(database)?;
        Ok(plan)
    }

    /// Current conflicts and staleness for anyone holding a plan duty.
    pub async fn view(&self, actor: RealmUser, job: Uuid) -> Result<View, Error> {
        let result = self.try_view(actor, job).await;
        self.refused(self.local(actor), Some(job), "view", result)
            .await
    }

    async fn try_view(&self, actor: RealmUser, id: Uuid) -> Result<View, Error> {
        let mut tx = self.begin().await?;
        self.authorize(
            &mut tx,
            actor,
            &[Duty::Propose, Duty::Review, Duty::Operate],
        )
        .await?;
        let job = self.load(&mut tx, id).await?;
        let pending = matches!(job.state, JobState::Proposed | JobState::Approved);
        let stale = pending && self.inventory(&mut tx).await? != job.inventory;
        let conflicts = if pending {
            self.conflicts(&mut tx, id).await?
        } else {
            vec![false; job.rows.len()]
        };
        let items = job
            .rows
            .into_iter()
            .zip(conflicts)
            .map(|(row, conflict)| {
                Ok(Item {
                    entry: row.entry()?,
                    conflict,
                })
            })
            .collect::<Result<_, Error>>()?;
        Ok(View {
            plan: job.plan,
            issuer: job.issuer,
            state: job.state,
            stale,
            items,
        })
    }

    pub async fn approve(&self, actor: RealmUser, job: Uuid, plan: PlanId) -> Result<Done, Error> {
        self.change(actor, job, plan, Step::Approve).await
    }

    /// Create every resource of an approved plan, or none.
    pub async fn apply(&self, actor: RealmUser, job: Uuid, plan: PlanId) -> Result<Done, Error> {
        self.change(actor, job, plan, Step::Apply).await
    }

    /// Remove every resource this job created, or none. Later activation, edits
    /// or references block it, because deletion would then lose someone's work.
    pub async fn rollback(&self, actor: RealmUser, job: Uuid, plan: PlanId) -> Result<Done, Error> {
        self.change(actor, job, plan, Step::Rollback).await
    }

    async fn change(
        &self,
        actor: RealmUser,
        job: Uuid,
        plan: PlanId,
        step: Step,
    ) -> Result<Done, Error> {
        let result = self.try_change(actor, job, plan, step).await;
        self.refused(self.local(actor), Some(job), step.name(), result)
            .await
    }

    async fn try_change(
        &self,
        actor: RealmUser,
        id: Uuid,
        plan: PlanId,
        step: Step,
    ) -> Result<Done, Error> {
        let mut tx = self.begin().await?;
        self.authorize(&mut tx, actor, &[step.duty()]).await?;
        let job = self.load(&mut tx, id).await?;
        if job.plan != plan {
            return Err(Error::Stale);
        }
        let (from, to) = step.states();
        let done = if job.state == to {
            // Only the original reviewer can learn that an approval already happened.
            if step == Step::Approve && job.reviewer != Some(actor.user) {
                return Err(Error::Conflict);
            }
            Done::Replayed
        } else if job.state != from {
            return Err(Error::Conflict);
        } else {
            match step {
                Step::Approve => self.record_approval(&mut tx, actor, id, &job).await?,
                Step::Apply => self.create(&mut tx, id, &job).await?,
                Step::Rollback => self.remove(&mut tx, id, &job).await?,
            }
            Done::Committed
        };
        self.event(
            &mut tx,
            Some(actor.user),
            Some(id),
            step.name(),
            done.outcome(),
            (job.count("user"), job.count("client")),
        )
        .await?;
        tx.commit().await.map_err(database)?;
        Ok(done)
    }

    async fn record_approval(
        &self,
        tx: &mut Tx,
        actor: RealmUser,
        id: Uuid,
        job: &Job,
    ) -> Result<(), Error> {
        if actor.user == job.requester {
            return Err(Error::Denied);
        }
        if self.inventory(tx).await? != job.inventory {
            return Err(Error::Stale);
        }
        if self.conflicts(tx, id).await?.contains(&true) {
            return Err(Error::Conflict);
        }
        sqlx::query(
            "UPDATE demo_migration_jobs SET state='approved',reviewer=$3 WHERE realm_id=$1 AND id=$2",
        )
        .bind(self.scope.0)
        .bind(id)
        .bind(actor.user)
        .execute(&mut **tx)
        .await
        .map_err(database)?;
        Ok(())
    }

    async fn create(&self, tx: &mut Tx, id: Uuid, job: &Job) -> Result<(), Error> {
        // An approval lapses with the reviewer's own authority.
        let reviewer = job.reviewer.ok_or(Error::Denied)?;
        if self.duty(tx, reviewer).await?.as_deref() != Some(Duty::Review.name()) {
            return Err(Error::Denied);
        }
        if self.inventory(tx).await? != job.inventory {
            return Err(Error::Stale);
        }
        let (users, clients) = (job.count("user"), job.count("client"));
        for (statement, expected) in [
            (
                "INSERT INTO users(realm_id,id,login,state)
                 SELECT realm_id,target::uuid,value,'disabled' FROM demo_migration_rows
                 WHERE realm_id=$1 AND job_id=$2 AND kind='user'",
                users,
            ),
            (
                "INSERT INTO demo_migration_links(realm_id,issuer,source,user_id)
                 SELECT r.realm_id,j.issuer,r.source,r.target::uuid FROM demo_migration_rows r
                 JOIN demo_migration_jobs j ON (j.realm_id,j.id)=(r.realm_id,r.job_id)
                 WHERE r.realm_id=$1 AND r.job_id=$2 AND r.kind='user'",
                users,
            ),
            (
                "INSERT INTO public_clients(realm_id,client_id,state)
                 SELECT realm_id,target,'disabled' FROM demo_migration_rows
                 WHERE realm_id=$1 AND job_id=$2 AND kind='client'",
                clients,
            ),
            (
                "INSERT INTO client_redirects(realm_id,client_id,redirect_uri)
                 SELECT realm_id,target,value FROM demo_migration_rows
                 WHERE realm_id=$1 AND job_id=$2 AND kind='client'",
                clients,
            ),
            (
                // Rows created by this transaction carry this ID in xmin. Any
                // later update replaces it, including one that restores old values.
                "UPDATE demo_migration_jobs
                 SET state='applied',receipt=pg_current_xact_id()::xid::text::bigint
                 WHERE realm_id=$1 AND id=$2",
                1,
            ),
        ] {
            let result = sqlx::query(statement)
                .bind(self.scope.0)
                .bind(id)
                .execute(&mut **tx)
                .await
                .map_err(database)?;
            if result.rows_affected() != expected {
                return Err(Error::Unavailable);
            }
        }
        Ok(())
    }

    async fn remove(&self, tx: &mut Tx, id: Uuid, job: &Job) -> Result<(), Error> {
        let receipt = job.receipt.ok_or(Error::Changed)?;
        let (users, clients) = (job.count("user"), job.count("client"));
        // Foreign keys reject deletion while any other record depends on a row.
        for (statement, expected) in [
            (
                "DELETE FROM demo_migration_links t
                 USING demo_migration_rows r, demo_migration_jobs j
                 WHERE r.realm_id=$1 AND r.job_id=$2 AND r.kind='user'
                   AND (j.realm_id,j.id)=(r.realm_id,r.job_id)
                   AND t.realm_id=r.realm_id AND t.issuer=j.issuer AND t.source=r.source
                   AND t.user_id=r.target::uuid AND t.xmin::text::bigint=$3",
                users,
            ),
            (
                "DELETE FROM users t USING demo_migration_rows r
                 WHERE r.realm_id=$1 AND r.job_id=$2 AND r.kind='user'
                   AND t.realm_id=r.realm_id AND t.id=r.target::uuid
                   AND t.login=r.value AND t.state='disabled' AND t.xmin::text::bigint=$3",
                users,
            ),
            (
                "DELETE FROM client_redirects t USING demo_migration_rows r
                 WHERE r.realm_id=$1 AND r.job_id=$2 AND r.kind='client'
                   AND t.realm_id=r.realm_id AND t.client_id=r.target
                   AND t.redirect_uri=r.value AND t.xmin::text::bigint=$3",
                clients,
            ),
            (
                "DELETE FROM public_clients t USING demo_migration_rows r
                 WHERE r.realm_id=$1 AND r.job_id=$2 AND r.kind='client'
                   AND t.realm_id=r.realm_id AND t.client_id=r.target
                   AND t.state='disabled' AND t.xmin::text::bigint=$3",
                clients,
            ),
        ] {
            let result = sqlx::query(statement)
                .bind(self.scope.0)
                .bind(id)
                .bind(receipt)
                .execute(&mut **tx)
                .await
                .map_err(database)?;
            if result.rows_affected() != expected {
                return Err(Error::Changed);
            }
        }
        sqlx::query(
            "UPDATE demo_migration_jobs SET state='rolled_back' WHERE realm_id=$1 AND id=$2",
        )
        .bind(self.scope.0)
        .bind(id)
        .execute(&mut **tx)
        .await
        .map_err(database)?;
        Ok(())
    }

    /// Events of this realm in ascending order. Pass the last ID to continue.
    pub async fn history(
        &self,
        actor: RealmUser,
        after: i64,
        limit: u16,
    ) -> Result<Vec<Event>, Error> {
        let result = self.try_history(actor, after, limit).await;
        self.refused(self.local(actor), None, "history", result)
            .await
    }

    async fn try_history(
        &self,
        actor: RealmUser,
        after: i64,
        limit: u16,
    ) -> Result<Vec<Event>, Error> {
        type Stored = (
            i64,
            i64,
            Option<Uuid>,
            Option<Uuid>,
            String,
            String,
            i32,
            i32,
        );
        let mut tx = self.begin().await?;
        self.authorize(&mut tx, actor, &[Duty::Audit]).await?;
        if after < 0 || !(1..=100).contains(&limit) {
            return Err(Error::Invalid);
        }
        let rows: Vec<Stored> = sqlx::query_as(
            "SELECT id,floor(extract(epoch FROM at))::bigint,job_id,actor,action,outcome,users,clients
             FROM demo_migration_events WHERE realm_id=$1 AND id>$2 ORDER BY id LIMIT $3",
        )
        .bind(self.scope.0)
        .bind(after)
        .bind(i64::from(limit))
        .fetch_all(&mut *tx)
        .await
        .map_err(database)?;
        Ok(rows
            .into_iter()
            .map(
                |(id, unix_seconds, job, actor, action, outcome, users, clients)| Event {
                    id,
                    unix_seconds,
                    job,
                    actor,
                    action,
                    outcome,
                    users,
                    clients,
                },
            )
            .collect())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    Approve,
    Apply,
    Rollback,
}

impl Step {
    fn name(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Apply => "apply",
            Self::Rollback => "rollback",
        }
    }

    fn duty(self) -> Duty {
        match self {
            Self::Approve => Duty::Review,
            Self::Apply | Self::Rollback => Duty::Operate,
        }
    }

    fn states(self) -> (JobState, JobState) {
        match self {
            Self::Approve => (JobState::Proposed, JobState::Approved),
            Self::Apply => (JobState::Approved, JobState::Applied),
            Self::Rollback => (JobState::Applied, JobState::RolledBack),
        }
    }
}
