//! Single-process profile for trusted application code. Resolve active actors
//! and recheck administrative authority on each call. Never use as token claims.
use crate::organization::RealmUser;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Denied,
    InvalidKey,
    InvalidValue,
}

/// Closed schema. No caller-supplied visibility or arbitrary claim names.
enum Field {
    DisplayLabel,
    Department,
    SupportReference,
}

impl Field {
    fn parse(key: &str) -> Result<Self, Error> {
        match key {
            "display_label" => Ok(Self::DisplayLabel),
            "department" => Ok(Self::Department),
            "support_reference" => Ok(Self::SupportReference),
            _ => Err(Error::InvalidKey),
        }
    }

    fn validate(&self, value: &str) -> Result<String, Error> {
        let limit = match self {
            Self::DisplayLabel => 128,
            Self::Department => 64,
            Self::SupportReference => 32,
        };
        if value.is_empty()
            || value.len() > limit
            || value.trim() != value
            || value.chars().any(char::is_control)
            || (matches!(self, Self::SupportReference)
                && !value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        {
            return Err(Error::InvalidValue);
        }
        Ok(value.to_owned())
    }
}

/// Values are deliberately excluded from Debug and serialization.
pub struct Profile {
    subject: RealmUser,
    manager: RealmUser,
    display_label: Option<String>,
    department: Option<String>,
    support_reference: Option<String>,
}

impl Profile {
    /// Trusted provisioning only. Require a separate authorized manager.
    pub fn new(subject: RealmUser, manager: RealmUser) -> Result<Self, Error> {
        if subject.realm.is_nil()
            || manager.realm != subject.realm
            || subject.user.is_nil()
            || manager.user.is_nil()
            || subject == manager
        {
            return Err(Error::Denied);
        }
        Ok(Self {
            subject,
            manager,
            display_label: None,
            department: None,
            support_reference: None,
        })
    }

    fn authorize(
        &self,
        actor: RealmUser,
        target: RealmUser,
        key: &str,
        write: bool,
    ) -> Result<Field, Error> {
        if target != self.subject || (actor != self.manager && actor != self.subject) {
            return Err(Error::Denied);
        }
        let field = Field::parse(key)?;
        if actor == self.subject
            && (matches!(field, Field::SupportReference)
                || (write && matches!(field, Field::Department)))
        {
            return Err(Error::Denied);
        }
        Ok(field)
    }

    /// Explicit read of a single field. Keep returned text out of logs.
    pub fn get(
        &self,
        actor: RealmUser,
        target: RealmUser,
        key: &str,
    ) -> Result<Option<&str>, Error> {
        Ok(match self.authorize(actor, target, key, false)? {
            Field::DisplayLabel => self.display_label.as_deref(),
            Field::Department => self.department.as_deref(),
            Field::SupportReference => self.support_reference.as_deref(),
        })
    }

    /// Replace one field or delete with None. Rejection preserves prior state.
    pub fn set(
        &mut self,
        actor: RealmUser,
        target: RealmUser,
        key: &str,
        value: Option<&str>,
    ) -> Result<(), Error> {
        let field = self.authorize(actor, target, key, true)?;
        let value = value.map(|s| field.validate(s)).transpose()?;
        match field {
            Field::DisplayLabel => self.display_label = value,
            Field::Department => self.department = value,
            Field::SupportReference => self.support_reference = value,
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn user(realm: u128, id: u128) -> RealmUser {
        RealmUser {
            realm: Uuid::from_u128(realm),
            user: Uuid::from_u128(id),
        }
    }

    #[test]
    fn checks_realm_actor_and_target_before_input() {
        let s = user(1, 1);
        let m = user(1, 2);
        for manager in [s, user(1, 0), user(2, 2)] {
            assert!(Profile::new(s, manager).is_err());
        }
        assert!(Profile::new(user(0, 1), user(0, 2)).is_err());
        assert!(Profile::new(user(1, 0), m).is_err());
        let mut p = Profile::new(s, m).unwrap();
        for (actor, target) in [
            (user(2, 2), s),
            (user(2, 1), s),
            (user(1, 3), s),
            (m, user(2, 1)),
            (s, m),
        ] {
            assert_eq!(p.get(actor, target, "display_label"), Err(Error::Denied));
            assert_eq!(
                p.set(actor, target, "unknown", Some("")),
                Err(Error::Denied)
            );
            assert_eq!(p.set(actor, target, "department", None), Err(Error::Denied));
        }
    }

    #[test]
    fn visibility_is_fixed_even_for_missing_fields_and_deletes() {
        let s = user(1, 1);
        let m = user(1, 2);
        let mut p = Profile::new(s, m).unwrap();
        p.set(s, s, "display_label", Some("Demo")).unwrap();
        assert_eq!(p.get(m, s, "display_label"), Ok(Some("Demo")));
        p.set(m, s, "department", Some("Test")).unwrap();
        assert_eq!(p.get(s, s, "department"), Ok(Some("Test")));
        assert_eq!(p.get(s, s, "support_reference"), Err(Error::Denied));
        p.set(m, s, "support_reference", Some("case-1")).unwrap();
        assert_eq!(p.get(s, s, "support_reference"), Err(Error::Denied));
        for key in ["department", "support_reference"] {
            for value in [Some("new"), None] {
                assert_eq!(p.set(s, s, key, value), Err(Error::Denied));
            }
        }
        assert_eq!(p.get(m, s, "support_reference"), Ok(Some("case-1")));
        p.set(m, s, "support_reference", None).unwrap();
        assert_eq!(p.get(m, s, "support_reference"), Ok(None));
    }

    #[test]
    fn rejects_reserved_names_and_invalid_replacements_without_echoing_input() {
        let s = user(1, 1);
        let m = user(1, 2);
        let mut p = Profile::new(s, m).unwrap();
        for key in [
            "sub",
            "iss",
            "roles",
            "realm_id",
            "password",
            "authika.admin",
            "Display_label",
            "department ",
            "",
        ] {
            assert_eq!(p.set(m, s, key, Some("demo")), Err(Error::InvalidKey));
            assert_eq!(p.get(m, s, key), Err(Error::InvalidKey));
        }
        for (key, value) in [
            ("display_label", "é".repeat(64)),
            ("department", "a".repeat(64)),
            ("support_reference", "b".repeat(32)),
        ] {
            p.set(m, s, key, Some(&value)).unwrap();
            for invalid in [
                "",
                " x",
                "x ",
                "synthetic\nlabel",
                "a\0b",
                &format!("{value}x"),
            ] {
                let err = p.set(m, s, key, Some(invalid)).unwrap_err();
                assert_eq!(format!("{err:?}"), "InvalidValue");
                assert_eq!(p.get(m, s, key), Ok(Some(value.as_str())));
            }
        }
        assert_eq!(
            p.set(m, s, "support_reference", Some("case/1")),
            Err(Error::InvalidValue)
        );
    }
}
