//! Versioned text import and export of one realm's settings (#235).
//!
//! The format has a fixed set of lines in a fixed order, so reviews and Git
//! diffs stay stable. There is no field for a secret, and anything that looks
//! like one is refused by line number without repeating it.
use super::{
    settings::{RealmSettings, Settings, SettingsError},
    RealmState,
};
use crate::organization::RealmUser;
use std::time::Duration;
use uuid::Uuid;

const MAX_BYTES: usize = 4096;
const KEYS: [&str; 6] = [
    "authika-config",
    "realm",
    "version",
    "password_minimum",
    "idle_seconds",
    "absolute_seconds",
];
const SENSITIVE: [&str; 7] = [
    "secret",
    "password",
    "token",
    "key",
    "credential",
    "://",
    "-----begin",
];

/// Line zero means the document as a whole. Input is never repeated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Denied,
    Invalid { line: usize },
    Secret { line: usize },
    Conflict,
    Exhausted,
}

impl From<SettingsError> for Error {
    fn from(error: SettingsError) -> Self {
        match error {
            SettingsError::Denied => Self::Denied,
            SettingsError::Invalid => Self::Invalid { line: 0 },
            SettingsError::Conflict => Self::Conflict,
            SettingsError::Exhausted => Self::Exhausted,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Change {
    pub setting: &'static str,
    pub from: u64,
    pub to: u64,
}

fn fields(values: Settings) -> [(&'static str, u64); 3] {
    [
        (KEYS[3], values.password_minimum as u64),
        (KEYS[4], values.idle.as_secs()),
        (KEYS[5], values.absolute.as_secs()),
    ]
}

pub(super) fn changes(from: Settings, to: Settings) -> Vec<Change> {
    fields(from)
        .into_iter()
        .zip(fields(to))
        .filter(|((_, from), (_, to))| from != to)
        .map(|((setting, from), (_, to))| Change { setting, from, to })
        .collect()
}

pub struct DryRun {
    pub version: i64,
    pub changes: Vec<Change>,
}

pub(super) struct Document {
    realm: Uuid,
    /// None is written as an asterisk and accepted only by the GitOps planner.
    version: Option<i64>,
    pub(super) values: Settings,
}

/// Only the canonical decimal form is accepted.
fn number(text: &str) -> Option<u64> {
    text.parse().ok().filter(|n: &u64| n.to_string() == text)
}

impl Document {
    fn parse(text: &str) -> Result<Self, Error> {
        if text.len() > MAX_BYTES {
            return Err(Error::Invalid { line: 0 });
        }
        for (index, line) in text.lines().enumerate() {
            let key = line.split('=').next().unwrap_or_default();
            let lower = line.to_ascii_lowercase();
            if !KEYS.contains(&key) && SENSITIVE.iter().any(|word| lower.contains(word)) {
                return Err(Error::Secret { line: index + 1 });
            }
        }
        let mut rest = text;
        let mut values = [""; KEYS.len()];
        for (index, key) in KEYS.iter().enumerate() {
            let invalid = Error::Invalid { line: index + 1 };
            let (line, tail) = rest.split_once('\n').ok_or(invalid)?;
            values[index] = line
                .strip_prefix(key)
                .and_then(|line| line.strip_prefix('='))
                .ok_or(invalid)?;
            rest = tail;
        }
        if !rest.is_empty() {
            return Err(Error::Invalid {
                line: KEYS.len() + 1,
            });
        }
        let at = |index: usize| Error::Invalid { line: index + 1 };
        if values[0] != "1" {
            return Err(at(0));
        }
        let realm = Uuid::parse_str(values[1])
            .ok()
            .filter(|id| id.to_string() == values[1])
            .ok_or(at(1))?;
        let version = match values[2] {
            "*" => None,
            text => Some(
                number(text)
                    .and_then(|n| i64::try_from(n).ok())
                    .ok_or(at(2))?,
            ),
        };
        let seconds = |index| {
            number(values[index])
                .map(Duration::from_secs)
                .ok_or(at(index))
        };
        Ok(Self {
            realm,
            version,
            values: Settings {
                password_minimum: number(values[3])
                    .and_then(|n| usize::try_from(n).ok())
                    .ok_or(at(3))?,
                idle: seconds(4)?,
                absolute: seconds(5)?,
            },
        })
    }
}

/// One realm's settings and the administrator allowed to import and export them.
/// The caller supplies a freshly authenticated actor and the current realm state.
pub struct Configuration {
    pub(super) manager: RealmUser,
    settings: RealmSettings,
}

impl Configuration {
    pub fn new(manager: RealmUser, values: Settings) -> Result<Self, Error> {
        if manager.user.is_nil() {
            return Err(Error::Denied);
        }
        Ok(Self {
            manager,
            settings: RealmSettings::new(manager.realm, values)?,
        })
    }

    pub(super) fn current(&self, state: RealmState) -> Result<(i64, Settings), Error> {
        Ok(self.settings.read(self.manager.realm, state)?)
    }

    pub fn read(
        &self,
        caller: Option<RealmUser>,
        state: RealmState,
    ) -> Result<(i64, Settings), Error> {
        if caller != Some(self.manager) {
            return Err(Error::Denied);
        }
        self.current(state)
    }

    pub fn export(&self, caller: Option<RealmUser>, state: RealmState) -> Result<String, Error> {
        let (version, values) = self.read(caller, state)?;
        let mut text = format!(
            "{}=1\n{}={}\n{}={version}\n",
            KEYS[0], KEYS[1], self.manager.realm, KEYS[2]
        );
        for (key, value) in fields(values) {
            text.push_str(&format!("{key}={value}\n"));
        }
        Ok(text)
    }

    /// Check a document against the live realm. The flag says whether it named
    /// the version it was written for.
    pub(super) fn check(
        &self,
        state: RealmState,
        text: &str,
    ) -> Result<(Document, bool, DryRun), Error> {
        let (version, live) = self.current(state)?;
        let document = Document::parse(text)?;
        if document.realm != self.manager.realm {
            return Err(Error::Denied);
        }
        if document.version.is_some_and(|expected| expected != version) {
            return Err(Error::Conflict);
        }
        document.values.validate(document.realm)?;
        let pinned = document.version.is_some();
        let changes = changes(live, document.values);
        Ok((document, pinned, DryRun { version, changes }))
    }

    /// Validate and compare without changing anything.
    pub fn dry_run(
        &self,
        caller: Option<RealmUser>,
        state: RealmState,
        text: &str,
    ) -> Result<DryRun, Error> {
        self.read(caller, state)?;
        match self.check(state, text)? {
            (_, true, plan) => Ok(plan),
            _ => Err(Error::Conflict),
        }
    }

    /// Apply the whole document or nothing. Returns the resulting version.
    pub fn import(
        &mut self,
        caller: Option<RealmUser>,
        state: RealmState,
        text: &str,
    ) -> Result<i64, Error> {
        self.read(caller, state)?;
        match self.check(state, text)? {
            (document, true, plan) => self.replace(state, plan.version, document.values),
            _ => Err(Error::Conflict),
        }
    }

    pub(super) fn replace(
        &mut self,
        state: RealmState,
        expected: i64,
        values: Settings,
    ) -> Result<i64, Error> {
        let (version, live) = self.current(state)?;
        if version == expected && live == values {
            return Ok(version);
        }
        Ok(self
            .settings
            .replace(self.manager.realm, state, expected, values)?)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::realm::RealmState::{Active, Disabled};
    use std::{sync::Mutex, thread, time::Duration};

    pub const EAST: Uuid = Uuid::from_u128(1);
    pub const MANAGER: RealmUser = RealmUser {
        realm: EAST,
        user: Uuid::from_u128(2),
    };
    pub const INITIAL: Settings = Settings {
        password_minimum: 15,
        idle: Duration::from_secs(300),
        absolute: Duration::from_secs(3600),
    };
    const TEXT: &str = "authika-config=1\n\
        realm=00000000-0000-0000-0000-000000000001\n\
        version=0\n\
        password_minimum=15\n\
        idle_seconds=300\n\
        absolute_seconds=3600\n";

    pub fn configuration() -> Configuration {
        Configuration::new(MANAGER, INITIAL).unwrap()
    }

    #[test]
    fn exports_are_canonical_and_round_trip() {
        let mut c = configuration();
        assert_eq!(c.export(Some(MANAGER), Active).unwrap(), TEXT);
        let plan = c.dry_run(Some(MANAGER), Active, TEXT).unwrap();
        assert!(plan.changes.is_empty());
        // Applying an unchanged document does not create a version.
        assert_eq!(c.import(Some(MANAGER), Active, TEXT), Ok(0));
        let text = TEXT.replace("minimum=15", "minimum=20");
        assert_eq!(c.import(Some(MANAGER), Active, &text), Ok(1));
        let current = c.export(Some(MANAGER), Active).unwrap();
        assert_eq!(current, text.replace("version=0", "version=1"));
        // Exporting before a change allows recovery with a reviewed version edit.
        let restore = TEXT.replace("version=0", "version=1");
        assert_eq!(c.import(Some(MANAGER), Active, &restore), Ok(2));
        assert!(c.read(Some(MANAGER), Active).unwrap().1 == INITIAL);
    }

    #[test]
    fn dry_run_lists_changes_without_applying_them() {
        let c = configuration();
        let text = TEXT
            .replace("minimum=15", "minimum=20")
            .replace("idle_seconds=300", "idle_seconds=600");
        let plan = c.dry_run(Some(MANAGER), Active, &text).unwrap();
        assert_eq!(
            plan.changes,
            [
                Change {
                    setting: "password_minimum",
                    from: 15,
                    to: 20
                },
                Change {
                    setting: "idle_seconds",
                    from: 300,
                    to: 600
                },
            ]
        );
        assert_eq!(c.export(Some(MANAGER), Active).unwrap(), TEXT);
    }

    #[test]
    fn secrets_are_refused_without_repeating_them() {
        for line in [
            "client_secret=hunter2-synthetic",
            "smtp_password=hunter2-synthetic",
            "API-Key=hunter2-synthetic",
            "refresh_token=hunter2-synthetic",
            "credential=hunter2-synthetic",
            "# -----BEGIN PRIVATE KEY-----",
            "database_url=postgres://demo:hunter2-synthetic@localhost/x",
        ] {
            let error = configuration()
                .import(Some(MANAGER), Active, &format!("{TEXT}{line}\n"))
                .unwrap_err();
            assert_eq!(error, Error::Secret { line: 7 });
            assert!(!format!("{error:?}").contains("hunter2"));
        }
        // A secret pasted into a known field is still only a line number.
        let text = TEXT.replace("minimum=15", "minimum=hunter2-synthetic");
        assert_eq!(
            configuration().import(Some(MANAGER), Active, &text),
            Err(Error::Invalid { line: 4 })
        );
    }

    #[test]
    fn malformed_documents_change_nothing() {
        let mut c = configuration();
        let long = format!("{TEXT}{}", "#".repeat(4096));
        for (text, line) in [
            ("", 1),
            (long.as_str(), 0),
            (&TEXT.replace("config=1", "config=2"), 1),
            (&TEXT.replace("minimum=15", "minimum=015"), 4),
            (&TEXT.replace("minimum=15", "minimum=+15"), 4),
            (&TEXT.replace("minimum=15", "minimum= 15"), 4),
            (&TEXT.replace("minimum=15", "minimum=-1"), 4),
            (&TEXT.replace("password_minimum=15\n", ""), 4),
            (&TEXT.replace("version=0", "version=-1"), 3),
            (&TEXT.replace('\n', "\r\n"), 1),
            (TEXT.trim_end(), 6),
            (&format!("{TEXT}theme=blue\n"), 7),
            (&format!("{TEXT}idle_seconds=300\n"), 7),
            // Well formed, but the policy itself rejects the values.
            (&TEXT.replace("minimum=15", "minimum=14"), 0),
            (
                &TEXT.replace("absolute_seconds=3600", "absolute_seconds=1"),
                0,
            ),
        ] {
            assert_eq!(
                c.import(Some(MANAGER), Active, text),
                Err(Error::Invalid { line }),
                "{text}"
            );
        }
        assert_eq!(c.export(Some(MANAGER), Active).unwrap(), TEXT);
    }

    #[test]
    fn denies_callers_disabled_realms_and_foreign_documents() {
        let mut c = configuration();
        let other = RealmUser {
            realm: EAST,
            user: Uuid::from_u128(9),
        };
        let foreign = RealmUser {
            realm: Uuid::from_u128(9),
            ..MANAGER
        };
        for (caller, state) in [
            (None, Active),
            (Some(other), Active),
            (Some(foreign), Active),
            (Some(MANAGER), Disabled),
        ] {
            assert_eq!(c.export(caller, state), Err(Error::Denied));
            assert_eq!(c.dry_run(caller, state, "bad").err(), Some(Error::Denied));
            assert_eq!(c.import(caller, state, "bad"), Err(Error::Denied));
        }
        let west = TEXT.replace("000000000001", "000000000009");
        assert_eq!(c.import(Some(MANAGER), Active, &west), Err(Error::Denied));
    }

    #[test]
    fn stale_and_unpinned_imports_conflict() {
        let mut c = configuration();
        let text = TEXT.replace("minimum=15", "minimum=20");
        c.import(Some(MANAGER), Active, &text).unwrap();
        for stale in [&text, &text.replace("version=0", "version=*")] {
            assert_eq!(
                c.dry_run(Some(MANAGER), Active, stale).err(),
                Some(Error::Conflict)
            );
            assert_eq!(c.import(Some(MANAGER), Active, stale), Err(Error::Conflict));
        }
    }

    #[test]
    fn concurrent_imports_have_one_winner() {
        let c = Mutex::new(configuration());
        let wins = thread::scope(|s| {
            let workers = [16, 17, 18].map(|n| {
                let c = &c;
                s.spawn(move || {
                    let text = TEXT.replace("minimum=15", &format!("minimum={n}"));
                    c.lock()
                        .unwrap()
                        .import(Some(MANAGER), Active, &text)
                        .is_ok()
                })
            });
            workers.map(|w| w.join().unwrap())
        });
        assert_eq!(wins.iter().filter(|won| **won).count(), 1);
    }
}
