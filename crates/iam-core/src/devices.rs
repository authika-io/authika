//! Synthetic, single-writer device recognition. Never a source of authentication proof.
use crate::{
    mfa_recovery::Session,
    password_policy::history::{Account, Denied},
    step_up::{Assurance, Operation, StepUp},
};
use argon2::password_hash::{
    rand_core::{OsRng, RngCore},
    Output,
};
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};
use uuid::Uuid;

const MAX_DEVICES: usize = 8;
const LIFETIME: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// A secret for private delivery. Never log or put this in a URL.
pub struct Cookie([u8; 32]);
impl Cookie {
    pub fn into_bytes(self) -> [u8; 32] {
        self.0
    }

    fn issue() -> Result<(Self, Output), Denied> {
        let mut bytes = [0; 32];
        OsRng.try_fill_bytes(&mut bytes).map_err(|_| Denied)?;
        Ok((Self(bytes), digest(&bytes)?))
    }
}

fn digest(bytes: &[u8; 32]) -> Result<Output, Denied> {
    Output::new(&Sha256::digest(bytes)).map_err(|_| Denied)
}

struct Record {
    id: Uuid,
    expires: Instant,
    verifier: Output,
}

/// Only an advisory risk signal. A missing cookie can also mean a cleared browser.
pub struct Observation {
    replacement: Option<Cookie>,
}

impl Observation {
    pub fn into_cookie(self) -> Option<Cookie> {
        self.replacement
    }

    pub fn unfamiliar(&self) -> bool {
        self.replacement.is_none()
    }

    /// May strengthen, never reduce the server's assurance requirement.
    pub fn required(&self, minimum: Assurance) -> Assurance {
        if self.unfamiliar() {
            Assurance::MultiFactor
        } else {
            minimum
        }
    }
}

pub struct Devices {
    account: Account,
    client: Uuid,
    records: Vec<Record>,
    pending: Option<(Operation, StepUp)>,
    observed: Instant,
}

impl Devices {
    pub fn new(account: Account, client: Uuid, now: Instant) -> Result<Self, Denied> {
        if account.realm.is_nil() || account.user.is_nil() || client.is_nil() {
            return Err(Denied);
        }
        Ok(Self {
            account,
            client,
            records: Vec::new(),
            pending: None,
            observed: now,
        })
    }

    fn check(
        &mut self,
        session: Option<Session>,
        client: Uuid,
        now: Instant,
    ) -> Result<Session, Denied> {
        let session = session.ok_or(Denied)?;
        if session.account != self.account
            || client != self.client
            || session.id.is_nil()
            || session.realm_state.require_active().is_err()
            || now < self.observed
        {
            return Err(Denied);
        }
        self.observed = now;
        self.records.retain(|record| record.expires > now);
        Ok(session)
    }

    /// Start only at the user's explicit request. A newer ceremony supersedes the older one.
    pub fn request(
        &mut self,
        session: Option<Session>,
        client: Uuid,
        now: Instant,
    ) -> Result<Uuid, Denied> {
        let session = self.check(session, client, now)?;
        if self.records.len() >= MAX_DEVICES {
            return Err(Denied);
        }
        let operation = Operation {
            client,
            action: Uuid::new_v4(),
            required: Assurance::MultiFactor,
        };
        let (challenge, id) = StepUp::request(session, operation, now)?;
        self.pending = Some((operation, challenge));
        Ok(id)
    }

    /// The trusted verifier supplies a fresh proof and the challenge it verified.
    pub fn enroll(
        &mut self,
        verified: Option<(Uuid, Session)>,
        client: Uuid,
        now: Instant,
    ) -> Result<(Uuid, Cookie), Denied> {
        self.check(verified.map(|(_, session)| session), client, now)?;
        let (operation, challenge) = self.pending.as_mut().ok_or(Denied)?;
        challenge.redeem(*operation, verified, now)?;
        self.pending = None;
        let expires = now.checked_add(LIFETIME).ok_or(Denied)?;
        let (cookie, verifier) = Cookie::issue()?;
        let id = Uuid::new_v4();
        self.records.push(Record {
            id,
            expires,
            verifier,
        });
        Ok((id, cookie))
    }

    /// Rotate on every match, without extending expiry. Never enroll on a miss.
    pub fn observe(
        &mut self,
        session: Option<Session>,
        client: Uuid,
        supplied: Option<&[u8]>,
        now: Instant,
    ) -> Result<Observation, Denied> {
        self.check(session, client, now)?;
        let unknown = Observation { replacement: None };
        let Some(bytes) = supplied.and_then(|s| s.try_into().ok()) else {
            return Ok(unknown);
        };
        let candidate = digest(bytes)?;
        let mut matched = None;
        for record in &mut self.records {
            if record.verifier == candidate {
                matched = Some(record);
            }
        }
        let Some(record) = matched else {
            return Ok(unknown);
        };
        let (cookie, verifier) = Cookie::issue()?;
        record.verifier = verifier;
        Ok(Observation {
            replacement: Some(cookie),
        })
    }

    /// Return only revocation handles, never browser details or secret material.
    pub fn list(
        &mut self,
        session: Option<Session>,
        client: Uuid,
        now: Instant,
    ) -> Result<Vec<Uuid>, Denied> {
        self.check(session, client, now)?;
        Ok(self.records.iter().map(|record| record.id).collect())
    }

    pub fn revoke(
        &mut self,
        session: Option<Session>,
        client: Uuid,
        id: Uuid,
        now: Instant,
    ) -> Result<(), Denied> {
        self.check(session, client, now)?;
        let index = self
            .records
            .iter()
            .position(|record| record.id == id)
            .ok_or(Denied)?;
        self.records.swap_remove(index);
        Ok(())
    }

    /// Withdraw consent. A pending proof must not recreate forgotten trust.
    pub fn forget_all(
        &mut self,
        session: Option<Session>,
        client: Uuid,
        now: Instant,
    ) -> Result<(), Denied> {
        self.check(session, client, now)?;
        self.records.clear();
        self.pending = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::realm::RealmState;
    use std::{sync::Mutex, thread};

    fn fixture() -> (Devices, Session, Uuid, Instant) {
        let now = Instant::now();
        let id = Uuid::new_v4;
        let session = Session {
            account: Account {
                realm: id(),
                user: id(),
            },
            realm_state: RealmState::Active,
            id: id(),
            revision: 1,
            reauthenticated: Some(now),
            proven_factor: Some(id()),
        };
        let client = id();
        (
            Devices::new(session.account, client, now).unwrap(),
            session,
            client,
            now,
        )
    }

    #[test]
    fn isolated_step_up_rejects_replay_outage_and_expired_assurance() {
        let (mut devices, s, c, now) = fixture();
        let id = Uuid::new_v4;
        assert!(Devices::new(s.account, Uuid::nil(), now).is_err());
        let challenge = devices.request(Some(s), c, now).unwrap();
        let valid = Some((challenge, s));
        for other in [
            Session {
                account: Account {
                    realm: id(),
                    ..s.account
                },
                ..s
            },
            Session {
                account: Account {
                    user: id(),
                    ..s.account
                },
                ..s
            },
            Session {
                realm_state: RealmState::Disabled,
                ..s
            },
            Session { revision: 2, ..s },
            Session { id: id(), ..s },
            Session {
                proven_factor: None,
                ..s
            },
        ] {
            assert!(devices.enroll(Some((challenge, other)), c, now).is_err());
        }
        assert!(devices.enroll(None, c, now).is_err());
        assert!(devices.enroll(valid, id(), now).is_err());
        assert!(devices.enroll(Some((id(), s)), c, now).is_err());
        assert!(devices
            .enroll(valid, c, now + Duration::from_secs(300))
            .is_err());
        assert!(devices.enroll(valid, c, now).is_err());
    }

    #[test]
    fn loss_and_replay_strengthen_assurance_and_rotation_never_extends_trust() {
        let (mut devices, s, c, now) = fixture();
        let challenge = devices.request(Some(s), c, now).unwrap();
        let valid = Some((challenge, s));
        let (id, cookie) = devices.enroll(valid, c, now).unwrap();
        assert!(devices.enroll(valid, c, now).is_err());
        let original = cookie.into_bytes();
        for input in [None, Some(&[0; 31][..]), Some(&[0; 32][..])] {
            let result = devices.observe(Some(s), c, input, now).unwrap();
            assert!(result.unfamiliar());
            assert!(result.required(Assurance::Primary) == Assurance::MultiFactor);
        }
        assert_eq!(devices.list(Some(s), c, now).unwrap(), vec![id]);
        let before = now + LIFETIME - Duration::from_nanos(1);
        let lock = Mutex::new(devices);
        let replacement = thread::scope(|scope| {
            let check = || {
                lock.lock()
                    .unwrap()
                    .observe(Some(s), c, Some(&original), before)
                    .unwrap()
            };
            let a = scope.spawn(check);
            let b = scope.spawn(check);
            let results = [a.join().unwrap(), b.join().unwrap()];
            assert_ne!(results[0].unfamiliar(), results[1].unfamiliar());
            for result in &results {
                assert!(result.required(Assurance::MultiFactor) == Assurance::MultiFactor);
            }
            results
                .into_iter()
                .find_map(Observation::into_cookie)
                .unwrap()
        });
        let mut devices = lock.into_inner().unwrap();
        let end = now + LIFETIME;
        assert!(devices
            .observe(Some(s), c, Some(&replacement.into_bytes()), end)
            .unwrap()
            .unfamiliar());
        assert!(devices.list(Some(s), c, end).unwrap().is_empty());
    }

    #[test]
    fn withdrawal_removes_records_and_pending_consent() {
        let (mut devices, s, c, now) = fixture();
        let mut known = Vec::new();
        for _ in 0..MAX_DEVICES {
            let nonce = devices.request(Some(s), c, now).unwrap();
            known.push(devices.enroll(Some((nonce, s)), c, now).unwrap());
        }
        assert!(devices.request(Some(s), c, now).is_err());
        let (id, cookie) = known.pop().unwrap();
        let foreign = Session {
            account: Account {
                realm: Uuid::new_v4(),
                ..s.account
            },
            ..s
        };
        for actor in [None, Some(foreign)] {
            assert!(devices.list(actor, c, now).is_err());
            assert!(devices.revoke(actor, c, id, now).is_err());
            assert!(devices.forget_all(actor, c, now).is_err());
        }
        devices.revoke(Some(s), c, id, now).unwrap();
        assert!(devices
            .observe(Some(s), c, Some(&cookie.into_bytes()), now)
            .unwrap()
            .unfamiliar());
        let nonce = devices.request(Some(s), c, now).unwrap();
        devices.forget_all(Some(s), c, now).unwrap();
        assert!(devices.enroll(Some((nonce, s)), c, now).is_err());
        assert!(devices.list(Some(s), c, now).unwrap().is_empty());
    }
}
