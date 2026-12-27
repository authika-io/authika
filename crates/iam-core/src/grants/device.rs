//! Single-writer device authorization (RFC 8628). The caller authenticates
//! clients and sessions first. A grant is evidence for a signer, not a token.
use super::Scopes;
use crate::{
    client_secrets::Issued as Secret,
    mfa_recovery::Session,
    password_policy::history::{Account, Denied},
    realm::RealmState,
};
use argon2::password_hash::rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
use uuid::Uuid;

pub const LIFETIME: Duration = Duration::from_secs(600);
pub const INTERVAL: Duration = Duration::from_secs(5);
pub const MAX_PER_CLIENT: usize = 64;
const MAX_PENDING: usize = 256;
const MAX_FAILURES: u32 = 5;
const MAX_TRACKED: usize = 4096;
/// The RFC 8628 example set. No vowels and no digits, so no words or lookalikes.
const ALPHABET: &[u8; 20] = b"BCDFGHJKLMNPQRSTVWXZ";

/// Resolve from the current trusted registration, never from request fields.
/// Enabled must reflect permission to use this grant type.
pub struct Client {
    pub realm: Uuid,
    pub id: Uuid,
    pub state: RealmState,
    pub enabled: bool,
    pub scopes: Scopes,
}

/// No Clone or Debug. Send once to the device over a protected channel.
pub struct Issued {
    device_code: [u8; 32],
    user_code: String,
}

impl Issued {
    pub fn device_code(&self) -> &[u8; 32] {
        &self.device_code
    }
    pub fn user_code(&self) -> &str {
        &self.user_code
    }
    pub fn expires_in(&self) -> Duration {
        LIFETIME
    }
    pub fn interval(&self) -> Duration {
        INTERVAL
    }
}

/// Show the client and every scope to the person before they decide.
pub struct Review {
    pub id: Uuid,
    pub client: Uuid,
    pub scopes: Scopes,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    Approve,
    Refuse,
}

pub struct Grant {
    pub realm: Uuid,
    pub client: Uuid,
    pub account: Account,
    pub session: Uuid,
    pub session_revision: u64,
    pub scopes: Scopes,
}

/// Names follow the RFC 8628 token errors. Denied maps to invalid_grant.
#[derive(Debug, PartialEq, Eq)]
pub enum PollError {
    Pending,
    SlowDown,
    Refused,
    Expired,
    Unavailable,
    Denied,
}

/// Check the approving account, its session revision and the client in one
/// current snapshot. Return Denied only when no answer is available.
pub trait Authority {
    fn permits(&self, grant: &Grant) -> Result<bool, Denied>;
}

#[derive(Clone, Copy)]
struct Reviewer {
    account: Account,
    session: Uuid,
    revision: u64,
}

impl Reviewer {
    fn matches(self, session: Session) -> bool {
        self.account == session.account
            && self.session == session.id
            && self.revision == session.revision
    }
}

enum State {
    Waiting,
    Reviewing(Uuid, Reviewer),
    Approved(Reviewer),
    Refused,
}

struct Entry {
    client: Uuid,
    scopes: Scopes,
    user_code: String,
    started: Instant,
    interval: Duration,
    polled: Option<Instant>,
    state: State,
}

fn live(started: Instant, now: Instant) -> bool {
    now.checked_duration_since(started)
        .is_some_and(|age| age < LIFETIME)
}

/// Keep one authoritative instance per realm. Device codes are held as digests.
pub struct DeviceGrants {
    realm: Uuid,
    entries: HashMap<[u8; 32], Entry>,
    failures: HashMap<Uuid, (u32, Instant)>,
}

fn user_code() -> Result<String, Denied> {
    let mut code = String::with_capacity(8);
    while code.len() < 8 {
        let mut bytes = [0; 16];
        OsRng.try_fill_bytes(&mut bytes).map_err(|_| Denied)?;
        // Discard the top of the range so that every letter is equally likely.
        let letters = bytes.iter().filter(|b| **b < 240);
        code.extend(
            letters
                .map(|b| char::from(ALPHABET[usize::from(b % 20)]))
                .take(8 - code.len()),
        );
    }
    Ok(code)
}

fn normalize(typed: &str) -> Option<String> {
    if typed.len() > 32 {
        return None;
    }
    let code: String = typed
        .chars()
        .filter(|c| !matches!(c, ' ' | '-'))
        .map(|c| c.to_ascii_uppercase())
        .collect();
    (code.len() == 8 && code.bytes().all(|b| ALPHABET.contains(&b))).then_some(code)
}

impl DeviceGrants {
    pub fn new(realm: Uuid) -> Result<Self, Denied> {
        if realm.is_nil() {
            return Err(Denied);
        }
        Ok(Self {
            realm,
            entries: HashMap::new(),
            failures: HashMap::new(),
        })
    }

    fn accepts(&self, client: &Client) -> bool {
        client.realm == self.realm
            && !client.id.is_nil()
            && client.enabled
            && client.state == RealmState::Active
    }

    /// Rate limit this public endpoint before calling.
    pub fn begin(&mut self, client: &Client, scope: &str, now: Instant) -> Result<Issued, Denied> {
        if !self.accepts(client) {
            return Err(Denied);
        }
        let scopes = Scopes::parse(scope)?;
        if !scopes.within(&client.scopes) {
            return Err(Denied);
        }
        self.entries.retain(|_, e| live(e.started, now));
        let owned = self.entries.values().filter(|e| e.client == client.id);
        if self.entries.len() >= MAX_PENDING || owned.count() >= MAX_PER_CLIENT {
            return Err(Denied);
        }
        let user_code = user_code()?;
        if self.entries.values().any(|e| e.user_code == user_code) {
            return Err(Denied);
        }
        let device_code = Secret::generate().map_err(|_| Denied)?.0.into_bytes();
        let shown = format!("{}-{}", &user_code[..4], &user_code[4..]);
        self.entries.insert(
            Sha256::digest(device_code).into(),
            Entry {
                client: client.id,
                scopes,
                user_code,
                started: now,
                interval: INTERVAL,
                polled: None,
                state: State::Waiting,
            },
        );
        Ok(Issued {
            device_code,
            user_code: shown,
        })
    }

    /// The first session to enter a code claims it until expiry. Require a
    /// typed code and an explicit confirmation, including for prefilled links.
    pub fn review(
        &mut self,
        session: Session,
        typed: &str,
        now: Instant,
    ) -> Result<Review, Denied> {
        let user = session.account.user;
        if session.account.realm != self.realm
            || user.is_nil()
            || session.id.is_nil()
            || session.realm_state != RealmState::Active
        {
            return Err(Denied);
        }
        self.failures.retain(|_, (_, since)| live(*since, now));
        let failures = self.failures.get(&user).map_or(0, |(count, _)| *count);
        if failures >= MAX_FAILURES || (failures == 0 && self.failures.len() >= MAX_TRACKED) {
            return Err(Denied);
        }
        let found = normalize(typed).and_then(|code| {
            self.entries
                .values_mut()
                .find(|e| e.user_code == code && live(e.started, now))
        });
        if let Some(entry) = found {
            let id = match entry.state {
                State::Waiting => Some(Uuid::new_v4()),
                State::Reviewing(id, by) if by.matches(session) => Some(id),
                _ => None,
            };
            if let Some(id) = id {
                entry.state = State::Reviewing(
                    id,
                    Reviewer {
                        account: session.account,
                        session: session.id,
                        revision: session.revision,
                    },
                );
                return Ok(Review {
                    id,
                    client: entry.client,
                    scopes: entry.scopes.clone(),
                });
            }
        }
        self.failures.entry(user).or_insert((0, now)).0 += 1;
        Err(Denied)
    }

    /// Require CSRF protection. The review ID alone conveys no authority.
    pub fn decide(
        &mut self,
        session: Session,
        review: Uuid,
        choice: Choice,
        now: Instant,
    ) -> Result<(), Denied> {
        if session.realm_state != RealmState::Active {
            return Err(Denied);
        }
        let (entry, reviewer) = self
            .entries
            .values_mut()
            .find_map(|e| match e.state {
                State::Reviewing(id, by)
                    if id == review && by.matches(session) && live(e.started, now) =>
                {
                    Some((e, by))
                }
                _ => None,
            })
            .ok_or(Denied)?;
        entry.state = match choice {
            Choice::Approve => State::Approved(reviewer),
            Choice::Refuse => State::Refused,
        };
        Ok(())
    }

    /// Success, refusal and expiry remove the code. An unavailable authority
    /// leaves it approved so that the device can poll again.
    pub fn poll(
        &mut self,
        client: &Client,
        device_code: &[u8],
        authority: &impl Authority,
        now: Instant,
    ) -> Result<Grant, PollError> {
        if !self.accepts(client) || device_code.len() != 32 {
            return Err(PollError::Denied);
        }
        let key: [u8; 32] = Sha256::digest(device_code).into();
        let entry = self
            .entries
            .get_mut(&key)
            .filter(|e| e.client == client.id)
            .ok_or(PollError::Denied)?;
        let last = entry.polled.unwrap_or(entry.started);
        let since = now.checked_duration_since(last).ok_or(PollError::Denied)?;
        if !live(entry.started, now) {
            self.entries.remove(&key);
            return Err(PollError::Expired);
        }
        let early = entry.polled.is_some() && since < entry.interval;
        entry.polled = Some(now);
        if early {
            entry.interval += INTERVAL;
            return Err(PollError::SlowDown);
        }
        let by = match entry.state {
            State::Waiting | State::Reviewing(..) => return Err(PollError::Pending),
            State::Refused => {
                self.entries.remove(&key);
                return Err(PollError::Refused);
            }
            State::Approved(by) => by,
        };
        let grant = Grant {
            realm: self.realm,
            client: entry.client,
            account: by.account,
            session: by.session,
            session_revision: by.revision,
            scopes: entry.scopes.clone(),
        };
        // The registration may have lost a scope since the code was issued.
        let permitted = grant.scopes.within(&client.scopes)
            && authority
                .permits(&grant)
                .map_err(|_| PollError::Unavailable)?;
        self.entries.remove(&key);
        permitted.then_some(grant).ok_or(PollError::Refused)
    }
}

#[cfg(test)]
mod tests;
