//! Custom login domains across realms. A domain serves hosted login only. The
//! realm issuer is fixed at registration and never follows the domain.
//! All timestamps are trusted Unix seconds. DNS and TLS stay in adapters.
use crate::realm::RealmSlug;
use std::collections::HashMap;
use uuid::Uuid;

#[cfg(test)]
mod tests;

const DAY: u64 = 86_400;
/// An unproven claim lapses after this time.
pub const CLAIM: u64 = 7 * DAY;
/// A successful ownership check is valid for this long.
pub const OWNERSHIP: u64 = 30 * DAY;
/// Start renewal this long before the certificate expires.
pub const RENEWAL: u64 = 30 * DAY;
const MAX_DOMAINS: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Denied;

/// Publish `value` as a TXT record at `name`. It proves control and is public.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub name: String,
    pub value: String,
}

/// Facts from a certificate whose chain and key the TLS adapter has verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificate {
    pub names: Vec<String>,
    pub not_before: u64,
    pub not_after: u64,
}

impl Certificate {
    fn valid(&self, now: u64) -> bool {
        self.not_before <= now && now < self.not_after
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Route<'a> {
    pub realm: Uuid,
    pub issuer: &'a str,
}

struct Domain {
    value: String,
    claimed: u64,
    checked: Option<u64>,
    certificate: Option<Certificate>,
}

impl Domain {
    fn owned(&self, now: u64) -> bool {
        self.checked
            .is_some_and(|at| now.checked_sub(at).is_some_and(|age| age < OWNERSHIP))
    }

    fn serving(&self, now: u64) -> bool {
        self.owned(now) && self.certificate.as_ref().is_some_and(|c| c.valid(now))
    }
}

pub struct Domains {
    platform: String,
    issuers: HashMap<Uuid, String>,
    entries: HashMap<(Uuid, String), Domain>,
}

/// Canonical ASCII names with an alphabetic top-level label. Internationalized
/// names need their A-label form. Leave room for the verification prefix.
fn check_host(host: &str) -> Result<(), Denied> {
    let labels: Vec<_> = host.split('.').collect();
    if host.len() > 244
        || labels.len() < 2
        || labels.iter().any(|label| RealmSlug::parse(label).is_err())
        || !labels[labels.len() - 1]
            .bytes()
            .all(|b| b.is_ascii_lowercase())
    {
        return Err(Denied);
    }
    Ok(())
}

/// Split an HTTPS URL into host and path. Ports, user information, queries,
/// fragments, escapes and dot segments are not part of the accepted grammar.
fn split_url(url: &str) -> Result<(&str, &str), Denied> {
    let rest = url.strip_prefix("https://").ok_or(Denied)?;
    let (host, path) = rest.split_at(rest.find('/').ok_or(Denied)?);
    check_host(host)?;
    if path.split('/').any(|part| part == "." || part == "..")
        || !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._~-".contains(&b))
    {
        return Err(Denied);
    }
    Ok((host, path))
}

impl Domains {
    /// Names at or below the platform suffix cannot be claimed.
    pub fn new(platform: &str) -> Result<Self, Denied> {
        check_host(platform)?;
        Ok(Self {
            platform: platform.to_owned(),
            issuers: HashMap::new(),
            entries: HashMap::new(),
        })
    }

    /// Requires platform authorization. The issuer cannot be replaced.
    pub fn register_realm(&mut self, realm: Uuid, issuer: &str) -> Result<(), Denied> {
        split_url(issuer)?;
        if realm.is_nil()
            || self.issuers.contains_key(&realm)
            || self.issuers.values().any(|known| known == issuer)
        {
            return Err(Denied);
        }
        self.issuers.insert(realm, issuer.to_owned());
        Ok(())
    }

    fn entry(&self, realm: Uuid, host: &str) -> Result<&Domain, Denied> {
        self.entries.get(&(realm, host.to_owned())).ok_or(Denied)
    }

    /// The caller authorizes domain management for this realm. A claim reserves
    /// nothing, and other realms may hold their own pending claims.
    pub fn claim(&mut self, realm: Uuid, host: &str, now: u64) -> Result<Record, Denied> {
        check_host(host)?;
        let below = host.strip_suffix(self.platform.as_str());
        if !self.issuers.contains_key(&realm)
            || below.is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('.'))
        {
            return Err(Denied);
        }
        self.entries.retain(|_, domain| {
            domain.checked.is_some() || now < domain.claimed.saturating_add(CLAIM)
        });
        if self.entry(realm, host).is_err() {
            if self.entries.keys().filter(|(r, _)| *r == realm).count() >= MAX_DOMAINS {
                return Err(Denied);
            }
            self.entries.insert(
                (realm, host.to_owned()),
                Domain {
                    value: format!("authika-verification={}", Uuid::new_v4().simple()),
                    claimed: now,
                    checked: None,
                    certificate: None,
                },
            );
        }
        self.record(realm, host)
    }

    pub fn record(&self, realm: Uuid, host: &str) -> Result<Record, Denied> {
        Ok(Record {
            name: format!("_authika.{host}"),
            value: self.entry(realm, host)?.value.clone(),
        })
    }

    /// Run for the first proof and again well before `OWNERSHIP` elapses.
    /// `lookup` returns every TXT value, or `Denied` for a resolver failure.
    /// An authoritative answer without the record ends existing ownership.
    pub fn verify(
        &mut self,
        realm: Uuid,
        host: &str,
        now: u64,
        lookup: impl FnOnce(&str) -> Result<Vec<String>, Denied>,
    ) -> Result<(), Denied> {
        let domain = self.entry(realm, host)?;
        if domain.checked.is_none() && now >= domain.claimed.saturating_add(CLAIM) {
            return Err(Denied);
        }
        let record = self.record(realm, host)?;
        let proven = lookup(&record.name)?.contains(&record.value);
        let key = (realm, host.to_owned());
        if !proven {
            if domain.checked.is_some() {
                self.entries.remove(&key);
            }
            return Err(Denied);
        }
        let held = |(other, name): &(Uuid, String), domain: &Domain| {
            name == host && *other != realm && domain.checked.is_some()
        };
        if self.entries.iter().any(|(k, d)| held(k, d) && d.owned(now)) {
            return Err(Denied);
        }
        // Drop lapsed owners together with their certificates.
        self.entries.retain(|k, d| !held(k, d));
        self.entries.get_mut(&key).ok_or(Denied)?.checked = Some(now);
        Ok(())
    }

    /// Accept an exact name that is valid now and lasts at least as long as the
    /// certificate it replaces. A rejected renewal keeps the current one.
    pub fn install(
        &mut self,
        realm: Uuid,
        host: &str,
        certificate: Certificate,
        now: u64,
    ) -> Result<(), Denied> {
        let domain = self
            .entries
            .get_mut(&(realm, host.to_owned()))
            .ok_or(Denied)?;
        if !domain.owned(now)
            || !certificate.valid(now)
            || !certificate.names.iter().any(|name| name == host)
            || domain
                .certificate
                .as_ref()
                .is_some_and(|current| certificate.not_after < current.not_after)
        {
            return Err(Denied);
        }
        domain.certificate = Some(certificate);
        Ok(())
    }

    /// Also true while no certificate is installed.
    pub fn renewal_due(&self, realm: Uuid, host: &str, now: u64) -> Result<bool, Denied> {
        Ok(self
            .entry(realm, host)?
            .certificate
            .as_ref()
            .is_none_or(|c| now >= c.not_after.saturating_sub(RENEWAL)))
    }

    /// Resolve the realm for a request host after TLS termination.
    pub fn route(&self, host: &str, now: u64) -> Result<Route<'_>, Denied> {
        let (key, _) = self
            .entries
            .iter()
            .find(|((_, name), domain)| name == host && domain.serving(now))
            .ok_or(Denied)?;
        Ok(Route {
            realm: key.0,
            issuer: self.issuers.get(&key.0).ok_or(Denied)?,
        })
    }

    /// Check an internal hosted-login redirect. Client redirect URIs keep their
    /// separate exact allowlist. `issuer` comes from the authorization request.
    pub fn check_continuation(
        &self,
        realm: Uuid,
        issuer: &str,
        url: &str,
        now: u64,
    ) -> Result<(), Denied> {
        let registered = self.issuers.get(&realm).ok_or(Denied)?;
        let (host, path) = split_url(url)?;
        let own = split_url(registered)?.0 == host
            || self
                .route(host, now)
                .is_ok_and(|route| route.realm == realm);
        if issuer != registered || !own || !path.starts_with("/login/") {
            return Err(Denied);
        }
        Ok(())
    }

    /// Stops routing immediately and discards the certificate.
    pub fn remove(&mut self, realm: Uuid, host: &str) -> Result<(), Denied> {
        self.entries
            .remove(&(realm, host.to_owned()))
            .map(|_| ())
            .ok_or(Denied)
    }
}
