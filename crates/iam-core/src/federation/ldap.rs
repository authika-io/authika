//! Single-writer LDAP federation policy. A trusted client owns the sockets,
//! TLS and wire protocol. No password is ever stored.
use super::{active_directory, dns_name};
use crate::{
    password_policy::history::{Account, Denied},
    realm::RealmState,
};
use std::collections::{BTreeSet, HashMap, HashSet};
use uuid::Uuid;

pub mod client;
mod dn;
pub use dn::Dn;

const MAX_ENTRIES: usize = 10000;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Ldaps,
    /// The upgrade must succeed before any other operation.
    StartTls,
    /// Always rejected. Listed so that imported settings fail explicitly.
    Plain,
}

/// Trusted administrator input. The secret and anchor are opaque references.
#[derive(Clone, PartialEq, Eq)]
pub struct Settings {
    pub realm: Uuid,
    pub id: Uuid,
    pub host: String,
    pub port: u16,
    pub transport: Transport,
    pub trust_anchor: Uuid,
    pub bind_dn: String,
    pub bind_secret: Uuid,
    pub base_dn: String,
    /// Directory group name to local group ID. Others are ignored.
    pub groups: Vec<(String, Uuid)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Profile {
    /// inetOrgPerson with uid, entryUUID and memberOf.
    Standard,
    ActiveDirectory,
}

impl Profile {
    fn names(self) -> &'static [&'static str] {
        match self {
            Self::Standard => &["entryUUID", "uid", "memberOf"],
            Self::ActiveDirectory => &active_directory::ATTRIBUTES,
        }
    }

    fn filter(self, login: Option<&str>) -> String {
        let class = match self {
            Self::Standard => "(objectClass=inetOrgPerson)",
            Self::ActiveDirectory => "(objectCategory=person)(objectClass=user)",
        };
        match (self, login) {
            (Self::Standard, None) => class.into(),
            (_, None) => format!("(&{class})"),
            (_, Some(login)) => format!("(&{class}({}={}))", self.names()[1], escape(login)),
        }
    }
}

/// RFC 4515 assertion value escaping.
fn escape(value: &str) -> String {
    value.chars().fold(String::new(), |mut out, c| {
        match c {
            '*' => out.push_str("\\2a"),
            '(' => out.push_str("\\28"),
            ')' => out.push_str("\\29"),
            '\\' => out.push_str("\\5c"),
            '\0' => out.push_str("\\00"),
            c => out.push(c),
        }
        out
    })
}

pub struct Config {
    settings: Settings,
    profile: Profile,
    base: Dn,
    groups: Vec<(Dn, Uuid)>,
}

impl Config {
    pub fn standard(settings: Settings) -> Result<Self, Denied> {
        Self::build(settings, Profile::Standard)
    }

    pub(super) fn build(settings: Settings, profile: Profile) -> Result<Self, Denied> {
        if settings.transport == Transport::Plain
            || settings.port == 0
            || !dns_name(&settings.host)
            || [
                settings.realm,
                settings.id,
                settings.trust_anchor,
                settings.bind_secret,
            ]
            .iter()
            .any(Uuid::is_nil)
        {
            return Err(Denied);
        }
        Dn::parse(&settings.bind_dn)?;
        let base = Dn::parse(&settings.base_dn)?;
        let mut groups: Vec<(Dn, Uuid)> = Vec::new();
        for (name, id) in &settings.groups {
            let name = Dn::parse(name)?;
            if id.is_nil() || groups.iter().any(|(known, _)| *known == name) {
                return Err(Denied);
            }
            groups.push((name, *id));
        }
        Ok(Self {
            settings,
            profile,
            base,
            groups,
        })
    }

    pub fn host(&self) -> &str {
        &self.settings.host
    }
    pub fn port(&self) -> u16 {
        self.settings.port
    }
    pub fn transport(&self) -> Transport {
        self.settings.transport
    }
    /// Resolve within this realm and connection only.
    pub fn trust_anchor(&self) -> Uuid {
        self.settings.trust_anchor
    }
    pub fn bind_dn(&self) -> &str {
        &self.settings.bind_dn
    }
    /// An opaque handle for the realm-scoped secret resolver.
    pub fn bind_secret(&self) -> Uuid {
        self.settings.bind_secret
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    Tls12,
    Tls13,
    Older,
}

/// What the TLS library verified, never what the configuration requested.
#[derive(Clone)]
pub struct Peer {
    pub host: String,
    pub trust_anchor: Uuid,
    pub protocol: Protocol,
}

/// Contains personal data, so there is deliberately no Debug implementation.
#[derive(Clone)]
pub struct Entry {
    pub dn: String,
    pub attributes: Vec<(String, Vec<Vec<u8>>)>,
}

impl Entry {
    /// Reject repeated names and options such as a truncated value range.
    fn values(&self, name: &str) -> Result<&[Vec<u8>], Denied> {
        let mut found: Option<&[Vec<u8>]> = None;
        for (key, values) in &self.attributes {
            let (base, options) = key
                .split_once(';')
                .map_or((&**key, false), |(b, _)| (b, true));
            if base.eq_ignore_ascii_case(name) {
                if options || found.is_some() {
                    return Err(Denied);
                }
                found = Some(values);
            }
        }
        Ok(found.unwrap_or_default())
    }

    pub(super) fn single(&self, name: &str) -> Result<&[u8], Denied> {
        match self.values(name)? {
            [value] => Ok(value),
            _ => Err(Denied),
        }
    }

    pub(super) fn text(&self, name: &str) -> Result<&str, Denied> {
        std::str::from_utf8(self.single(name)?).map_err(|_| Denied)
    }
}

pub struct Query<'a> {
    pub base: &'a str,
    pub filter: String,
    pub attributes: &'static [&'static str],
    pub limit: usize,
}

/// Complete means the server returned success after the final page, with no
/// size limit, referral or skipped entry.
pub struct Snapshot {
    pub entries: Vec<Entry>,
    pub complete: bool,
}

/// Bound time and response size. Never follow referrals or fall back to an
/// unprotected connection. Do not log names, filters or passwords.
pub trait Client {
    /// Establish verified TLS only. Send no credentials here.
    fn connect(&mut self, config: &Config) -> Result<Peer, Denied>;
    /// Bind the service account on that connection, then search the subtree.
    fn search(&mut self, config: &Config, query: &Query<'_>) -> Result<Snapshot, Denied>;
    /// Simple bind on a separate, equally verified connection that is closed
    /// afterwards. The service connection must never change identity.
    fn verify_password(&mut self, config: &Config, dn: &str, password: &str) -> Result<(), Denied>;
}

#[derive(Clone)]
pub struct Change {
    pub account: Account,
    pub login: String,
    pub active: bool,
    pub groups: BTreeSet<Uuid>,
    /// Revoke sessions and refresh grants in the same transaction.
    pub end_sessions: bool,
}

/// Apply every change and its audit record atomically, or none of them.
/// Never link to an existing local account by login. Report a collision as
/// Denied and leave it to an operator.
pub trait Writer {
    fn apply(&mut self, changes: &[Change]) -> Result<(), Denied>;
}

#[derive(Clone, Copy)]
pub struct SyncPlan {
    pub state: RealmState,
    pub expected_revision: u64,
    /// Refuse the whole run when it would close more accounts than this.
    pub max_deactivations: usize,
    /// Trusted Unix time in seconds.
    pub now: u64,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub provisioned: usize,
    pub updated: usize,
    pub deactivated: usize,
}

/// Apply authentication rate limits before use and answer uniformly.
#[derive(Clone, Copy)]
pub struct Attempt<'a> {
    pub state: RealmState,
    pub login: &'a str,
    pub password: &'a str,
    /// Trusted Unix time in seconds.
    pub now: u64,
}

struct Mapped {
    subject: Uuid,
    login: String,
    active: bool,
    groups: BTreeSet<Uuid>,
}

#[derive(Clone, PartialEq, Eq)]
struct Link {
    account: Account,
    login: String,
    active: bool,
    groups: BTreeSet<Uuid>,
}

/// Keep one authoritative instance per directory connection.
pub struct Federation {
    config: Config,
    links: HashMap<Uuid, Link>,
    revision: u64,
}

fn valid_login(login: &str) -> bool {
    (1..=255).contains(&login.len()) && login.bytes().all(|b| b.is_ascii_graphic())
}

fn valid_password(password: &str) -> bool {
    (1..=1024).contains(&password.len()) && !password.contains('\0')
}

impl Federation {
    pub fn new(config: Config) -> Self {
        Self {
            config,
            links: HashMap::new(),
            revision: 0,
        }
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    fn search(
        &self,
        client: &mut impl Client,
        login: Option<&str>,
        limit: usize,
    ) -> Result<Vec<Entry>, Denied> {
        let config = &self.config;
        let peer = client.connect(config)?;
        if peer.host != config.host()
            || peer.trust_anchor != config.trust_anchor()
            || peer.protocol == Protocol::Older
        {
            return Err(Denied);
        }
        let query = Query {
            base: &config.settings.base_dn,
            filter: config.profile.filter(login),
            attributes: config.profile.names(),
            limit,
        };
        let found = client.search(config, &query)?;
        if !found.complete || found.entries.len() > limit {
            return Err(Denied);
        }
        Ok(found.entries)
    }

    fn map(&self, entry: &Entry, now: u64) -> Result<Mapped, Denied> {
        let config = &self.config;
        if !Dn::parse(&entry.dn)?.beneath(&config.base) {
            return Err(Denied);
        }
        let [subject, login, member, ..] = config.profile.names() else {
            return Err(Denied);
        };
        let (subject, active) = match config.profile {
            Profile::Standard => {
                let id = Uuid::parse_str(entry.text(subject)?).map_err(|_| Denied)?;
                (id, true)
            }
            Profile::ActiveDirectory => (
                active_directory::guid(entry.single(subject)?)?,
                active_directory::enabled(entry, now)?,
            ),
        };
        let login = entry.text(login)?;
        if subject.is_nil() || !valid_login(login) {
            return Err(Denied);
        }
        let mut groups = BTreeSet::new();
        for value in entry.values(member)? {
            let name = Dn::parse(std::str::from_utf8(value).map_err(|_| Denied)?)?;
            let known = config.groups.iter().find(|(known, _)| *known == name);
            // An inactive account keeps no group authority.
            groups.extend(known.filter(|_| active).map(|(_, id)| *id));
        }
        Ok(Mapped {
            subject,
            login: login.to_ascii_lowercase(),
            active,
            groups,
        })
    }

    /// Only a complete, valid snapshot may change accounts. Entries are matched
    /// by immutable subject, so a recycled login starts a new account.
    pub fn sync(
        &mut self,
        plan: SyncPlan,
        client: &mut impl Client,
        writer: &mut impl Writer,
    ) -> Result<Report, Denied> {
        if plan.state != RealmState::Active || plan.expected_revision != self.revision {
            return Err(Denied);
        }
        let next = self.revision.checked_add(1).ok_or(Denied)?;
        let entries = self.search(client, None, MAX_ENTRIES)?;
        let mut links = self.links.clone();
        let mut seen = HashSet::new();
        let mut logins = HashSet::new();
        for entry in &entries {
            let found = self.map(entry, plan.now)?;
            if !seen.insert(found.subject) || !logins.insert(found.login.clone()) {
                return Err(Denied);
            }
            let account = match links.get(&found.subject) {
                Some(link) => link.account,
                None if found.active => Account {
                    realm: self.config.settings.realm,
                    user: Uuid::new_v4(),
                },
                None => continue,
            };
            let link = Link {
                account,
                login: found.login,
                active: found.active,
                groups: found.groups,
            };
            links.insert(found.subject, link);
        }
        for (subject, link) in &mut links {
            if !seen.contains(subject) {
                link.active = false;
                link.groups.clear();
            }
        }

        let mut report = Report::default();
        let mut changes = Vec::new();
        for (subject, link) in &links {
            let old = self.links.get(subject);
            if old == Some(link) {
                continue;
            }
            let deactivated = !link.active && old.is_some_and(|l| l.active);
            // Existing sessions can carry claims from a removed directory group.
            let end_sessions =
                deactivated || old.is_some_and(|l| !l.groups.is_subset(&link.groups));
            match old {
                None => report.provisioned += 1,
                _ if deactivated => report.deactivated += 1,
                _ => report.updated += 1,
            }
            changes.push(Change {
                account: link.account,
                login: link.login.clone(),
                active: link.active,
                groups: link.groups.clone(),
                end_sessions,
            });
        }
        if report.deactivated > plan.max_deactivations {
            return Err(Denied);
        }
        // Close accounts first, so that a recycled login is free to assign.
        changes.sort_by_key(|c| c.active);
        if !changes.is_empty() {
            writer.apply(&changes)?;
        }
        self.links = links;
        self.revision = next;
        Ok(report)
    }

    /// Resolve an account that a sync has already provisioned. The caller must
    /// still complete the login flow, including MFA, before issuing a session.
    pub fn authenticate(
        &self,
        attempt: Attempt<'_>,
        client: &mut impl Client,
    ) -> Result<Account, Denied> {
        if attempt.state != RealmState::Active
            || !valid_login(attempt.login)
            || !valid_password(attempt.password)
        {
            return Err(Denied);
        }
        // A limit of two is enough to detect an ambiguous login.
        let entries = self.search(client, Some(attempt.login), 2)?;
        let [entry] = entries.as_slice() else {
            return Err(Denied);
        };
        let found = self.map(entry, attempt.now)?;
        let link = self.links.get(&found.subject).ok_or(Denied)?;
        // Do not issue a session with stale local identity or group claims
        // while a rename or removal is waiting for the next successful sync.
        if !found.active
            || !link.active
            || !found.login.eq_ignore_ascii_case(attempt.login)
            || found.login != link.login
            || !link.groups.is_subset(&found.groups)
        {
            return Err(Denied);
        }
        client.verify_password(&self.config, &entry.dn, attempt.password)?;
        Ok(link.account)
    }
}

#[cfg(test)]
mod tests;
