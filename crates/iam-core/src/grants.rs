//! OAuth extension grants for trusted application code. No tokens are signed here.

use crate::password_policy::history::Denied;
use std::collections::BTreeSet;

pub mod device;
pub mod exchange;

/// A nonempty set of case-sensitive OAuth scope tokens. Order carries no meaning.
#[derive(Clone, PartialEq, Eq)]
pub struct Scopes(BTreeSet<String>);

impl Scopes {
    /// Reject anything outside the RFC 6749 scope grammar, including duplicates.
    pub fn parse(value: &str) -> Result<Self, Denied> {
        let mut scopes = BTreeSet::new();
        for token in value.split(' ') {
            if !(1..=128).contains(&token.len())
                || !token
                    .bytes()
                    .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
                || scopes.len() >= 32
                || !scopes.insert(token.to_owned())
            {
                return Err(Denied);
            }
        }
        Ok(Self(scopes))
    }

    pub fn within(&self, allowed: &Self) -> bool {
        self.0.is_subset(&allowed.0)
    }

    pub fn iter(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(String::as_str)
    }
}

#[cfg(test)]
mod tests {
    use super::Scopes;

    #[test]
    fn scopes_are_strict_and_compare_as_sets() {
        let all = Scopes::parse("profile orders:read").unwrap();
        assert!(all == Scopes::parse("orders:read profile").unwrap());
        assert!(Scopes::parse("profile").unwrap().within(&all));
        assert!(!all.within(&Scopes::parse("profile").unwrap()));
        assert!(!Scopes::parse("Profile").unwrap().within(&all));
        for bad in [
            "",
            " ",
            "a  b",
            " a",
            "a ",
            "a a",
            "a\tb",
            "a\"b",
            "a\\b",
            "caf\u{e9}",
            &"x".repeat(129),
        ] {
            assert!(Scopes::parse(bad).is_err());
        }
        let many: Vec<_> = (0..33).map(|n| n.to_string()).collect();
        assert!(Scopes::parse(&many.join(" ")).is_err());
        assert!(Scopes::parse(&many[1..].join(" ")).is_ok());
    }
}
