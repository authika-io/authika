//! Realm-owned password selection rules. Call only after authorizing the change.
use crate::realm::RealmState;
use uuid::Uuid;

const FLOOR: usize = 15;
const LIMIT: usize = 256;

/// Immutable server-side configuration. No password or user data is retained.
pub struct PasswordPolicy {
    realm: Uuid,
    minimum: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PolicyError {
    InvalidConfiguration,
    IneligibleRealm,
    Rejected,
    ScreeningUnavailable,
}

#[derive(Clone, Copy)]
pub enum Screening {
    Clear,
    Blocked,
    Unavailable,
}

impl PasswordPolicy {
    pub fn new(realm: Uuid, minimum: usize) -> Result<Self, PolicyError> {
        if realm.is_nil() || !(FLOOR..=LIMIT).contains(&minimum) {
            return Err(PolicyError::InvalidConfiguration);
        }
        Ok(Self { realm, minimum })
    }

    /// The caller resolves the target realm, its current state and optional client
    /// minimum from trusted configuration. Screen the exact candidate locally.
    pub fn check_change(
        &self,
        target: Uuid,
        state: RealmState,
        client_minimum: Option<usize>,
        candidate: &str,
        screen: impl FnOnce(&str) -> Screening,
    ) -> Result<(), PolicyError> {
        if target != self.realm || state.require_active().is_err() {
            return Err(PolicyError::IneligibleRealm);
        }
        let minimum = client_minimum.unwrap_or(self.minimum);
        if !(self.minimum..=LIMIT).contains(&minimum) {
            return Err(PolicyError::InvalidConfiguration);
        }
        // Every Unicode scalar fits in at most four UTF-8 bytes.
        if candidate.len() > LIMIT * 4 || !(minimum..=LIMIT).contains(&candidate.chars().count()) {
            return Err(PolicyError::Rejected);
        }
        match screen(candidate) {
            Screening::Clear => Ok(()),
            Screening::Blocked => Err(PolicyError::Rejected),
            Screening::Unavailable => Err(PolicyError::ScreeningUnavailable),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use RealmState::{Active, Disabled};

    const EAST: Uuid = Uuid::from_u128(1);
    const WEST: Uuid = Uuid::from_u128(2);

    #[test]
    fn rejects_invalid_configuration_before_screening() {
        for (realm, min) in [(Uuid::nil(), 15), (EAST, 14), (EAST, 257)] {
            assert!(matches!(
                PasswordPolicy::new(realm, min),
                Err(PolicyError::InvalidConfiguration)
            ));
        }
        let policy = PasswordPolicy::new(EAST, 20).unwrap();
        for min in [0, 15, 19, 257, usize::MAX] {
            assert_eq!(
                policy.check_change(EAST, Active, Some(min), &"x".repeat(32), |_| unreachable!()),
                Err(PolicyError::InvalidConfiguration)
            );
        }
    }

    #[test]
    fn realm_and_client_minima_include_boundary_and_preserve_input() {
        let policy = PasswordPolicy::new(EAST, 15).unwrap();
        for (client, minimum) in [(None, 15), (Some(15), 15), (Some(22), 22), (Some(256), 256)] {
            let input = format!(" {} ", "🦀".repeat(minimum - 2));
            assert_eq!(
                policy.check_change(EAST, Active, client, &input, |value| {
                    assert_eq!(value, input);
                    Screening::Clear
                }),
                Ok(())
            );
            assert_eq!(
                policy.check_change(EAST, Active, client, &input[1..], |_| unreachable!()),
                Err(PolicyError::Rejected)
            );
        }
        for input in ["", &"x".repeat(257), &"🦀".repeat(257)] {
            assert_eq!(
                policy.check_change(EAST, Active, None, input, |_| unreachable!()),
                Err(PolicyError::Rejected)
            );
        }
    }

    #[test]
    fn refuses_ineligible_realms_before_screening() {
        let policy = PasswordPolicy::new(EAST, 15).unwrap();
        for (target, state) in [(EAST, Disabled), (WEST, Active), (Uuid::nil(), Active)] {
            assert_eq!(
                policy.check_change(target, state, None, "synthetic input", |_| unreachable!()),
                Err(PolicyError::IneligibleRealm)
            );
        }
    }

    #[test]
    fn screening_fails_closed_without_echoing_input() {
        let policy = PasswordPolicy::new(EAST, 15).unwrap();
        let input = "synthetic input";
        for (result, error) in [
            (Screening::Unavailable, PolicyError::ScreeningUnavailable),
            (Screening::Blocked, PolicyError::Rejected),
        ] {
            let decision = policy.check_change(EAST, Active, None, input, |_| result);
            assert_eq!(decision, Err(error));
            assert!(!format!("{decision:?}").contains(input));
        }
    }

    #[test]
    fn concurrent_client_rules_do_not_modify_the_realm() {
        let policy = PasswordPolicy::new(EAST, 15).unwrap();
        std::thread::scope(|scope| {
            let strict = scope.spawn(|| {
                policy.check_change(EAST, Active, Some(16), "synthetic input", |_| {
                    Screening::Clear
                })
            });
            let default = scope.spawn(|| {
                policy.check_change(EAST, Active, None, "synthetic input", |_| Screening::Clear)
            });
            assert_eq!(strict.join().unwrap(), Err(PolicyError::Rejected));
            assert_eq!(default.join().unwrap(), Ok(()));
        });
    }
}
