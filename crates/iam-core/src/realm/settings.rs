//! Versioned realm policy. Authorize the operation before resolving the trusted
//! realm ID and current lifecycle state. Serialize both with this settings record.
use super::RealmState;
use crate::{password_policy::PasswordPolicy, session::SessionPolicy};
use std::time::Duration;
use uuid::Uuid;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    pub password_minimum: usize,
    pub idle: Duration,
    pub absolute: Duration,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SettingsError {
    Denied,
    Invalid,
    Conflict,
    Exhausted,
}

impl Settings {
    pub(super) fn validate(self, realm: Uuid) -> Result<(), SettingsError> {
        PasswordPolicy::new(realm, self.password_minimum).map_err(|_| SettingsError::Invalid)?;
        SessionPolicy::new(realm, self.idle, self.absolute).map_err(|_| SettingsError::Invalid)?;
        // Persistable whole seconds with a signed 32-bit upper bound.
        if self.absolute.as_secs() > i32::MAX as u64
            || self.absolute.subsec_nanos() != 0
            || self.idle.subsec_nanos() != 0
        {
            return Err(SettingsError::Invalid);
        }
        Ok(())
    }
}

pub struct RealmSettings {
    realm: Uuid,
    version: i64,
    values: Settings,
}

impl RealmSettings {
    /// Initialize once while provisioning the realm, never on a failed read.
    pub fn new(realm: Uuid, values: Settings) -> Result<Self, SettingsError> {
        values.validate(realm)?;
        Ok(Self {
            realm,
            version: 0,
            values,
        })
    }

    pub fn read(&self, scope: Uuid, state: RealmState) -> Result<(i64, Settings), SettingsError> {
        if scope != self.realm || state.require_active().is_err() {
            return Err(SettingsError::Denied);
        }
        Ok((self.version, self.values))
    }

    /// Replace the entire policy or leave both the version and values unchanged.
    pub fn replace(
        &mut self,
        scope: Uuid,
        state: RealmState,
        expected: i64,
        values: Settings,
    ) -> Result<i64, SettingsError> {
        let (version, _) = self.read(scope, state)?;
        if expected != version {
            return Err(SettingsError::Conflict);
        }
        values.validate(scope)?;
        let next = version.checked_add(1).ok_or(SettingsError::Exhausted)?;
        self.values = values;
        self.version = next;
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::{Barrier, Mutex},
        thread,
    };
    use RealmState::{Active, Disabled};

    const EAST: Uuid = Uuid::from_u128(1);
    const WEST: Uuid = Uuid::from_u128(2);
    const INITIAL: Settings = Settings {
        password_minimum: 15,
        idle: Duration::from_secs(300),
        absolute: Duration::from_secs(3600),
    };

    #[test]
    fn rejects_invalid_policies_atomically() {
        assert!(RealmSettings::new(Uuid::nil(), INITIAL).is_err());
        let mut record = RealmSettings::new(EAST, INITIAL).unwrap();
        for bad in [
            Settings {
                password_minimum: 14,
                ..INITIAL
            },
            Settings {
                idle: Duration::ZERO,
                ..INITIAL
            },
            Settings {
                absolute: Duration::from_secs(299),
                ..INITIAL
            },
            Settings {
                idle: Duration::from_millis(500),
                ..INITIAL
            },
            Settings {
                absolute: Duration::from_secs(i32::MAX as u64 + 1),
                ..INITIAL
            },
        ] {
            assert!(RealmSettings::new(EAST, bad).is_err());
            assert_eq!(
                record.replace(EAST, Active, 0, bad),
                Err(SettingsError::Invalid)
            );
            assert!(record.read(EAST, Active) == Ok((0, INITIAL)));
        }
    }

    #[test]
    fn deny_before_version_or_validation_and_never_wrap() {
        let mut record = RealmSettings::new(EAST, INITIAL).unwrap();
        for (realm, state) in [(WEST, Active), (Uuid::nil(), Active), (EAST, Disabled)] {
            assert!(matches!(
                record.read(realm, state),
                Err(SettingsError::Denied)
            ));
            assert_eq!(
                record.replace(
                    realm,
                    state,
                    -1,
                    Settings {
                        password_minimum: 1,
                        ..INITIAL
                    }
                ),
                Err(SettingsError::Denied)
            );
        }
        assert_eq!(
            record.replace(EAST, Active, -1, INITIAL),
            Err(SettingsError::Conflict)
        );
        assert!(record.read(EAST, Active) == Ok((0, INITIAL)));
        record.version = i64::MAX;
        assert_eq!(
            record.replace(
                EAST,
                Active,
                i64::MAX,
                Settings {
                    password_minimum: 20,
                    ..INITIAL
                }
            ),
            Err(SettingsError::Exhausted)
        );
        assert!(record.read(EAST, Active) == Ok((i64::MAX, INITIAL)));
    }

    #[test]
    fn one_writer_wins_and_replay_cannot_overwrite() {
        let record = Mutex::new(RealmSettings::new(EAST, INITIAL).unwrap());
        let barrier = Barrier::new(2);
        let write = |minimum| {
            let (version, mut values) = record.lock().unwrap().read(EAST, Active).unwrap();
            values.password_minimum = minimum;
            barrier.wait();
            record
                .lock()
                .unwrap()
                .replace(EAST, Active, version, values)
        };
        let minimum = thread::scope(|s| {
            let a = s.spawn(|| write(16));
            let b = s.spawn(|| write(17));
            match (a.join().unwrap(), b.join().unwrap()) {
                (Ok(1), Err(SettingsError::Conflict)) => 16,
                (Err(SettingsError::Conflict), Ok(1)) => 17,
                other => panic!("unexpected results {other:?}"),
            }
        });
        let mut current = record.into_inner().unwrap();
        assert_eq!(
            current.replace(EAST, Active, 0, INITIAL),
            Err(SettingsError::Conflict)
        );
        assert!(
            current.read(EAST, Active)
                == Ok((
                    1,
                    Settings {
                        password_minimum: minimum,
                        ..INITIAL
                    }
                ))
        );
        assert_eq!(current.replace(EAST, Active, 1, INITIAL), Ok(2));
    }
}
