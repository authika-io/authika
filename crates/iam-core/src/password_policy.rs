//! Realm-owned password selection rules. Call only after authorizing the change.
pub mod credential;
pub mod history;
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

/// One trusted entry per applicable client, including explicit inheritance.
#[derive(Clone, Copy)]
pub struct ClientConstraint {
    pub realm: Uuid,
    pub client: Uuid,
    pub minimum: Option<usize>,
}

impl PasswordPolicy {
    /// Resolve once for the whole account, independent of the requesting client.
    /// None means that the authoritative lookup failed.
    pub fn for_account(
        &self,
        constraints: Option<&[ClientConstraint]>,
    ) -> Result<Self, PolicyError> {
        let mut seen = std::collections::HashSet::new();
        let mut minimum = self.minimum;
        for rule in constraints.ok_or(PolicyError::InvalidConfiguration)? {
            if rule.realm != self.realm || rule.client.is_nil() || !seen.insert(rule.client) {
                return Err(PolicyError::InvalidConfiguration);
            }
            if let Some(value) = rule.minimum {
                if !(self.minimum..=LIMIT).contains(&value) {
                    return Err(PolicyError::InvalidConfiguration);
                }
                minimum = minimum.max(value);
            }
        }
        Self::new(self.realm, minimum)
    }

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

    #[test]
    fn account_floor_is_independent_of_client_order_and_entry_point() {
        let base = PasswordPolicy::new(EAST, 16).unwrap();
        let strict = ClientConstraint {
            realm: EAST,
            client: Uuid::from_u128(3),
            minimum: Some(24),
        };
        let default = ClientConstraint {
            client: Uuid::from_u128(4),
            minimum: None,
            ..strict
        };
        for entries in [[strict, default], [default, strict]] {
            let shared = base.for_account(Some(&entries)).unwrap();
            std::thread::scope(|scope| {
                for _ in 0..2 {
                    scope.spawn(|| {
                        assert_eq!(
                            shared.check_change(
                                EAST,
                                Active,
                                None,
                                &"x".repeat(23),
                                |_| unreachable!()
                            ),
                            Err(PolicyError::Rejected)
                        );
                        assert_eq!(
                            shared.check_change(EAST, Active, None, &"x".repeat(24), |_| {
                                Screening::Clear
                            }),
                            Ok(())
                        );
                    });
                }
            });
        }
        assert_eq!(base.for_account(Some(&[])).unwrap().minimum, 16);
        for entries in [
            None,
            Some(vec![strict, strict]),
            Some(vec![ClientConstraint {
                realm: WEST,
                ..strict
            }]),
            Some(vec![ClientConstraint {
                client: Uuid::nil(),
                ..strict
            }]),
            Some(vec![ClientConstraint {
                minimum: Some(15),
                ..strict
            }]),
            Some(vec![ClientConstraint {
                minimum: Some(257),
                ..strict
            }]),
        ] {
            assert!(matches!(
                base.for_account(entries.as_deref()),
                Err(PolicyError::InvalidConfiguration)
            ));
        }
    }
}
