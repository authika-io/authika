//! Single-account, in-memory verifier. Call only from an authorized blocking worker.
use super::{
    history::{Account, Comparison, Denied, History},
    PasswordPolicy, Screening, LIMIT,
};
use crate::realm::RealmState;
use argon2::{
    password_hash::{
        rand_core::{OsRng, RngCore},
        Error, SaltString,
    },
    Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version,
};
use std::collections::HashMap;
use uuid::Uuid;

const CURRENT: (u32, u32) = (32768, 3);
const PREVIOUS: (u32, u32) = (19456, 2);

// No Debug, Display, serialization or public accessors for verifier material.
struct Verifier(String);

impl Verifier {
    fn create(input: &str, profile: (u32, u32)) -> Result<Self, Denied> {
        let params = Params::new(profile.0, profile.1, 1, Some(32)).map_err(|_| Denied)?;
        let mut bytes = [0u8; 16];
        OsRng.try_fill_bytes(&mut bytes).map_err(|_| Denied)?;
        let salt = SaltString::encode_b64(&bytes).map_err(|_| Denied)?;
        let hash = Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password(input.as_bytes(), &salt)
            .map_err(|_| Denied)?;
        Ok(Self(hash.to_string()))
    }

    // Only accept known profiles before allocating memory for verification.
    fn check(&self, input: &str) -> Result<Option<(u32, u32)>, Denied> {
        if self.0.len() > 256 || input.is_empty() || input.len() > LIMIT * 4 {
            return Err(Denied);
        }
        let parsed = PasswordHash::new(&self.0).map_err(|_| Denied)?;
        let cost = (
            parsed.params.get_decimal("m").ok_or(Denied)?,
            parsed.params.get_decimal("t").ok_or(Denied)?,
        );
        if parsed.algorithm.as_str() != "argon2id"
            || parsed.version != Some(19)
            || parsed.params.iter().count() != 3
            || parsed.params.get_decimal("p") != Some(1)
            || !matches!(cost, CURRENT | PREVIOUS)
            || parsed.hash.ok_or(Denied)?.len() != 32
            || parsed
                .salt
                .ok_or(Denied)?
                .decode_b64(&mut [0u8; 16])
                .map_err(|_| Denied)?
                .len()
                != 16
        {
            return Err(Denied);
        }
        match Argon2::default().verify_password(input.as_bytes(), &parsed) {
            Ok(()) => Ok(Some(cost)),
            Err(Error::Password) => Ok(None),
            Err(_) => Err(Denied),
        }
    }
}

pub struct Credential {
    account: Account,
    history: History,
    minimum: usize,
    records: HashMap<Uuid, Verifier>,
}

impl Credential {
    pub fn enroll(
        account: Account,
        state: RealmState,
        policy: &PasswordPolicy,
        prior_limit: usize,
        input: &str,
        screen: impl FnOnce(&str) -> Screening,
    ) -> Result<Self, Denied> {
        let id = Uuid::new_v4();
        let history = History::load(account, 0, prior_limit, &[id])?;
        policy
            .check_change(account.realm, state, None, input, screen)
            .map_err(|_| Denied)?;
        let records = HashMap::from([(id, Verifier::create(input, CURRENT)?)]);
        Ok(Self {
            account,
            history,
            minimum: policy.minimum,
            records,
        })
    }

    /// Rehash only after a successful match. Never treat a rehash as a password change.
    pub fn verify(
        &mut self,
        account: Account,
        state: RealmState,
        input: &str,
    ) -> Result<(), Denied> {
        if self.account != account || state.require_active().is_err() {
            return Err(Denied);
        }
        let id = self.history.entries.front().ok_or(Denied)?;
        let record = self.records.get_mut(id).ok_or(Denied)?;
        if record.check(input)?.ok_or(Denied)? != CURRENT {
            *record = Verifier::create(input, CURRENT)?;
        }
        Ok(())
    }

    /// One path for both authorized changes and recovery. No fallback on verifier errors.
    pub fn replace(
        &mut self,
        account: Account,
        state: RealmState,
        expected: u64,
        policy: &PasswordPolicy,
        input: &str,
        screen: impl FnOnce(&str) -> Screening,
    ) -> Result<u64, Denied> {
        if self.account != account
            || expected != self.history.revision
            || policy.minimum < self.minimum
        {
            return Err(Denied);
        }
        policy
            .check_change(account.realm, state, None, input, screen)
            .map_err(|_| Denied)?;
        let staged = Verifier::create(input, CURRENT)?;
        let id = Uuid::new_v4();
        let revision =
            self.history
                .replace(account, state, expected, id, |_, _, stored| {
                    match self.records.get(&stored).map(|v| v.check(input)) {
                        Some(Ok(None)) => Comparison::Different,
                        Some(Ok(Some(_))) => Comparison::Reused,
                        _ => Comparison::Unavailable,
                    }
                })?;
        self.minimum = policy.minimum;
        self.records.insert(id, staged);
        self.records
            .retain(|key, _| self.history.entries.contains(key));
        Ok(revision)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use RealmState::{Active, Disabled};
    const A: Account = Account {
        realm: Uuid::from_u128(1),
        user: Uuid::from_u128(2),
    };
    const FIRST: &str = "synthetic credential alpha";
    const SECOND: &str = "synthetic credential beta";
    fn clear(_: &str) -> Screening {
        Screening::Clear
    }

    #[test]
    fn change_and_recovery_preserve_scope_and_history() {
        let policy = PasswordPolicy::new(A.realm, 15).unwrap();
        let mut c = Credential::enroll(A, Active, &policy, 1, FIRST, clear).unwrap();
        assert_eq!(c.verify(A, Disabled, FIRST), Err(Denied));
        for other in [
            Account { realm: A.user, ..A },
            Account { user: A.realm, ..A },
        ] {
            assert_eq!(c.verify(other, Active, FIRST), Err(Denied));
            assert_eq!(
                c.replace(other, Active, 0, &policy, SECOND, |_| unreachable!()),
                Err(Denied)
            );
        }
        assert_eq!(format!("{:?}", c.verify(A, Active, SECOND)), "Err(Denied)");
        assert_eq!(c.replace(A, Active, 0, &policy, SECOND, clear), Ok(1));
        assert_eq!(
            c.replace(A, Active, 0, &policy, FIRST, |_| unreachable!()),
            Err(Denied)
        );
        assert_eq!(c.replace(A, Active, 1, &policy, FIRST, clear), Err(Denied));
        assert_eq!(c.verify(A, Active, FIRST), Err(Denied));
        assert_eq!(c.verify(A, Active, SECOND), Ok(()));
    }

    #[test]
    fn random_salts_and_verified_upgrade_only() {
        let policy = PasswordPolicy::new(A.realm, 15).unwrap();
        let mut c = Credential::enroll(A, Active, &policy, 1, FIRST, clear).unwrap();
        let id = c.history.entries[0];
        let reference = Verifier::create(FIRST, CURRENT).unwrap();
        assert!(reference.0 != c.records[&id].0);
        c.records
            .insert(id, Verifier::create(FIRST, PREVIOUS).unwrap());
        assert_eq!(c.verify(A, Active, SECOND), Err(Denied));
        assert!(c.records[&id].0.contains("m=19456,t=2,p=1"));
        c.verify(A, Active, FIRST).unwrap();
        assert!(c.records[&id].0.contains("m=32768,t=3,p=1"));
        assert_eq!(c.history.revision, 0);
        let invalid = Verifier(c.records[&id].0.replace("m=32768", "m=99999999"));
        assert_eq!(invalid.check(FIRST), Err(Denied));
        assert_eq!(Verifier("invalid".into()).check(FIRST), Err(Denied));
    }
}
