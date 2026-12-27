//! Pure realm domain model. No transport, persistence or authorization adapter.

pub mod configuration;
pub mod gitops;
pub mod settings;
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RealmSlug(String);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidRealmSlug;

impl RealmSlug {
    /// Canonical ASCII slug; reject rather than silently normalize.
    pub fn parse(value: &str) -> Result<Self, InvalidRealmSlug> {
        let bytes = value.as_bytes();
        let alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        if bytes.is_empty()
            || bytes.len() > 63
            || !alnum(bytes[0])
            || !alnum(bytes[bytes.len() - 1])
            || !bytes.iter().all(|&b| alnum(b) || b == b'-')
        {
            return Err(InvalidRealmSlug);
        }
        Ok(Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RealmState {
    Active,
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RealmDisabled;

impl RealmState {
    /// Necessary but not sufficient for authentication: callers must also
    /// validate client, user, policy and current persisted realm state.
    pub fn require_active(self) -> Result<(), RealmDisabled> {
        match self {
            Self::Active => Ok(()),
            Self::Disabled => Err(RealmDisabled),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_slug_is_preserved() {
        for slug in ["a", "company-42", "0"] {
            assert_eq!(RealmSlug::parse(slug).unwrap().as_str(), slug);
        }
        assert!(RealmSlug::parse(&"a".repeat(63)).is_ok());
    }

    #[test]
    fn ambiguous_or_invalid_slugs_are_rejected() {
        for slug in [
            "", "A", "-a", "a-", "a/b", "a.b", "a b", "a%2fb", "é", "a\n", "a_b",
        ] {
            assert_eq!(RealmSlug::parse(slug), Err(InvalidRealmSlug));
        }
        assert_eq!(RealmSlug::parse(&"a".repeat(64)), Err(InvalidRealmSlug));
    }

    #[test]
    fn disabled_realm_fails_closed() {
        assert_eq!(RealmState::Active.require_active(), Ok(()));
        assert_eq!(RealmState::Disabled.require_active(), Err(RealmDisabled));
    }
}
