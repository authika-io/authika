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
const STORED_PRIOR: usize = 3;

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
    fn parse(&self) -> Result<(PasswordHash<'_>, (u32, u32)), Denied> {
        if self.0.len() > 256 {
            return Err(Denied);
        }
        let parsed = PasswordHash::new(&self.0).map_err(|_| Denied)?;
        let cost = (
            parsed.params.get_decimal("m").ok_or(Denied)?,
            parsed.params.get_decimal("t").ok_or(Denied)?,
        );
        if parsed.algorithm.as_str() != "argon2id"
            || parsed.version != Some(19)
            || !matches!(cost, CURRENT | PREVIOUS)
            || parsed.params.as_str() != format!("m={},t={},p=1", cost.0, cost.1)
            || parsed.to_string() != self.0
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
        Ok((parsed, cost))
    }

    fn check(&self, input: &str) -> Result<Option<(u32, u32)>, Denied> {
        if input.is_empty() || input.len() > LIMIT * 4 {
            return Err(Denied);
        }
        let (parsed, cost) = self.parse()?;
        match Argon2::default().verify_password(input.as_bytes(), &parsed) {
            Ok(()) => Ok(Some(cost)),
            Err(Error::Password) => Ok(None),
            Err(_) => Err(Denied),
        }
    }
}

/// Spend the work of one check when there is no account to check. The caller
/// always refuses afterwards.
pub(crate) fn decoy(input: &str) {
    static RECORD: std::sync::OnceLock<Option<Verifier>> = std::sync::OnceLock::new();
    let record = RECORD.get_or_init(|| Verifier::create("decoy", CURRENT).ok());
    if let Some(record) = record {
        let _ = std::hint::black_box(record.check(input));
    }
}

pub struct Credential {
    account: Account,
    history: History,
    minimum: usize,
    records: HashMap<Uuid, Verifier>,
}

impl Credential {
    #[cfg(test)]
    pub(crate) fn legacy_fixture(input: &str) -> String {
        Verifier::create(input, PREVIOUS).unwrap().0
    }

    // The durable schema tracks exactly three prior verifiers. A rehash
    // leaves the replacement revision unchanged. Reject truncated histories.
    fn stored_count(revision: u64) -> usize {
        1 + revision.min(STORED_PRIOR as u64) as usize
    }

    /// Load only from an authorized account row. References are local to
    /// this history, so a reload may allocate fresh IDs without changing order.
    pub(crate) fn from_storage(
        account: Account,
        revision: u64,
        minimum: usize,
        hashes: Vec<String>,
    ) -> Result<Self, Denied> {
        PasswordPolicy::new(account.realm, minimum).map_err(|_| Denied)?;
        if hashes.len() != Self::stored_count(revision) {
            return Err(Denied);
        }
        let ids: Vec<_> = hashes.iter().map(|_| Uuid::new_v4()).collect();
        let history = History::load(account, revision, STORED_PRIOR, &ids)?;
        let mut records = HashMap::new();
        for (id, hash) in ids.into_iter().zip(hashes) {
            let verifier = Verifier(hash);
            verifier.parse()?;
            if records.values().any(|v: &Verifier| v.0 == verifier.0) {
                return Err(Denied);
            }
            records.insert(id, verifier);
        }
        Ok(Self {
            account,
            history,
            minimum,
            records,
        })
    }

    /// Sensitive SQL bind values only. Preserve current-first order.
    pub(crate) fn storage(&self) -> Result<Vec<String>, Denied> {
        if self.history.entries.len() != Self::stored_count(self.history.revision) {
            return Err(Denied);
        }
        self.history
            .entries
            .iter()
            .map(|id| {
                let v = self.records.get(id).ok_or(Denied)?;
                v.parse()?;
                Ok(v.0.clone())
            })
            .collect()
    }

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

    #[test]
    fn stored_history_preserves_order_policy_and_verified_upgrade() {
        let hashes = vec![
            Verifier::create(SECOND, PREVIOUS).unwrap().0,
            Verifier::create(FIRST, CURRENT).unwrap().0,
        ];
        let mut restored = Credential::from_storage(A, 1, 21, hashes.clone()).unwrap();
        assert_eq!(restored.verify(A, Active, FIRST), Err(Denied));
        assert!(restored.storage().unwrap() == hashes);
        restored.verify(A, Active, SECOND).unwrap();
        let upgraded = restored.storage().unwrap();
        assert!(upgraded[0] != hashes[0] && upgraded[1] == hashes[1]);
        let mut reloaded = Credential::from_storage(A, 1, 21, upgraded).unwrap();
        let weak = PasswordPolicy::new(A.realm, 15).unwrap();
        assert_eq!(
            reloaded.replace(A, Active, 1, &weak, FIRST, |_| unreachable!()),
            Err(Denied)
        );
        let policy = PasswordPolicy::new(A.realm, 21).unwrap();
        assert_eq!(
            reloaded.replace(A, Active, 1, &policy, FIRST, clear),
            Err(Denied)
        );
    }

    #[test]
    fn storage_rejects_missing_duplicate_and_corrupt_history() {
        let valid = Verifier::create(FIRST, CURRENT).unwrap().0;
        for (rev, hashes) in [
            (0, vec![]),
            (1, vec![valid.clone()]),
            (1, vec![valid.clone(), valid.clone()]),
            (4, vec![valid.clone(); 5]),
            (1, vec![valid.clone(), "corrupted".into()]),
            (0, vec![valid.replace("m=32768,t=3", "t=3,m=32768")]),
            (0, vec![valid.replace("p=1", "p=2")]),
            (0, vec![valid.replace("argon2id", "argon2i")]),
        ] {
            assert!(Credential::from_storage(A, rev, 15, hashes).is_err());
        }
        assert!(Credential::from_storage(A, 0, 1, vec![valid]).is_err());
        assert_eq!(Credential::stored_count(u64::MAX), 4);
    }
}
