//! Authorized application code supplies the account and committed address revision.
use crate::{
    password_policy::history::{Account, Denied},
    realm::RealmState,
};
use argon2::password_hash::{
    rand_core::{OsRng, RngCore},
    Output,
};
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};

/// Opaque material for the private delivery adapter. Never log or serialize it.
pub struct Delivery([u8; 32]);
impl Delivery {
    pub fn into_bytes(self) -> [u8; 32] {
        self.0
    }
}

pub(crate) struct Challenge {
    digest: Output,
    issued: Instant,
    expires: Instant,
}
impl Challenge {
    pub(crate) fn storage(&self) -> &[u8] {
        self.digest.as_bytes()
    }

    // The persistent adapter enforces the deadline under the database lock.
    pub(crate) fn check_stored(stored: &[u8], proof: &[u8]) -> Result<(), Denied> {
        let expected = Output::new(stored).map_err(|_| Denied)?;
        (Self::digest(proof)? == expected)
            .then_some(())
            .ok_or(Denied)
    }

    pub(crate) fn digest(bytes: &[u8]) -> Result<Output, Denied> {
        if bytes.len() != 32 {
            return Err(Denied);
        }
        Output::new(&Sha256::digest(bytes)).map_err(|_| Denied)
    }
    pub(crate) fn issue(now: Instant) -> Result<(Self, Delivery), Denied> {
        let mut bytes = [0u8; 32];
        OsRng.try_fill_bytes(&mut bytes).map_err(|_| Denied)?;
        let expires = now.checked_add(Duration::from_secs(900)).ok_or(Denied)?;
        Ok((
            Self {
                digest: Self::digest(&bytes)?,
                issued: now,
                expires,
            },
            Delivery(bytes),
        ))
    }
    pub(crate) fn check(&self, bytes: &[u8], now: Instant) -> Result<(), Denied> {
        if now < self.issued || now >= self.expires || Self::digest(bytes)? != self.digest {
            return Err(Denied);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub account: Account,
    /// Never reuse a revision, even if an address is changed back.
    pub address_revision: u64,
    pub lifecycle_revision: u64,
}

impl Binding {
    pub(crate) fn validate(self, state: RealmState) -> Result<(), Denied> {
        if self.account.realm.is_nil()
            || self.account.user.is_nil()
            || state.require_active().is_err()
        {
            return Err(Denied);
        }
        Ok(())
    }
}

/// One instance per pending account, serialized together with its lifecycle.
pub struct Activation {
    binding: Binding,
    challenge: Option<Challenge>,
    verified: bool,
}

impl Activation {
    pub fn pending(binding: Binding, state: RealmState) -> Result<Self, Denied> {
        binding.validate(state)?;
        Ok(Self {
            binding,
            challenge: None,
            verified: false,
        })
    }

    pub fn change_address(
        &mut self,
        current: Binding,
        state: RealmState,
        next_revision: u64,
    ) -> Result<(), Denied> {
        current.validate(state)?;
        if current != self.binding || next_revision <= current.address_revision {
            return Err(Denied);
        }
        self.binding.address_revision = next_revision;
        self.verified = false;
        self.challenge = None;
        Ok(())
    }

    pub fn issue(
        &mut self,
        current: Binding,
        state: RealmState,
        now: Instant,
    ) -> Result<Delivery, Denied> {
        current.validate(state)?;
        if self.binding != current || self.verified {
            return Err(Denied);
        }
        let (challenge, delivery) = Challenge::issue(now)?;
        self.challenge = Some(challenge);
        Ok(delivery)
    }

    pub fn confirm(
        &mut self,
        current: Binding,
        state: RealmState,
        bytes: &[u8],
        now: Instant,
    ) -> Result<(), Denied> {
        current.validate(state)?;
        if current != self.binding {
            return Err(Denied);
        }
        self.challenge.as_ref().ok_or(Denied)?.check(bytes, now)?;
        self.challenge = None;
        self.verified = true;
        Ok(())
    }

    pub fn verified(&self, current: Binding, state: RealmState) -> bool {
        self.verified && current == self.binding && current.validate(state).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;
    use RealmState::{Active, Disabled};
    const B: Binding = Binding {
        account: Account {
            realm: Uuid::from_u128(1),
            user: Uuid::from_u128(2),
        },
        address_revision: 1,
        lifecycle_revision: 0,
    };

    #[test]
    fn address_replacement_and_scope() {
        let mut a = Activation::pending(B, Active).unwrap();
        let now = Instant::now();
        let old = a.issue(B, Active, now).unwrap().into_bytes();
        let fresh = a.issue(B, Active, now).unwrap().into_bytes();
        for wrong in [&old[..], &fresh[..31], &[]] {
            assert_eq!(a.confirm(B, Active, wrong, now), Err(Denied));
        }
        let other = Binding {
            account: Account {
                realm: Uuid::from_u128(4),
                ..B.account
            },
            ..B
        };
        for foreign in [
            other,
            Binding {
                lifecycle_revision: 1,
                ..B
            },
            Binding {
                address_revision: 2,
                ..B
            },
        ] {
            assert_eq!(a.confirm(foreign, Active, &fresh, now), Err(Denied));
        }
        assert_eq!(a.confirm(B, Disabled, &fresh, now), Err(Denied));
        assert_eq!(
            a.confirm(B, Active, &fresh, now + Duration::from_secs(900)),
            Err(Denied)
        );
        a.change_address(B, Active, 2).unwrap();
        let next = Binding {
            address_revision: 2,
            ..B
        };
        assert_eq!(a.confirm(next, Active, &fresh, now), Err(Denied));
        assert_eq!(a.change_address(next, Active, 1), Err(Denied));
        let code = a.issue(next, Active, now).unwrap().into_bytes();
        a.confirm(next, Active, &code, now).unwrap();
        assert!(a.verified(next, Active));
        assert!(!a.verified(B, Active));
        assert!(!a.verified(next, Disabled));
        assert!(a.issue(next, Active, now).is_err());
    }

    #[test]
    fn concurrent_redemption_has_one_winner() {
        use std::{sync::Mutex, thread};
        let now = Instant::now();
        let mut a = Activation::pending(B, Active).unwrap();
        let code = a.issue(B, Active, now).unwrap().into_bytes();
        let shared = Mutex::new(a);
        thread::scope(|s| {
            let attempt = || shared.lock().unwrap().confirm(B, Active, &code, now);
            let one = s.spawn(attempt);
            let two = s.spawn(attempt);
            assert_ne!(one.join().unwrap().is_ok(), two.join().unwrap().is_ok());
        });
    }
}
