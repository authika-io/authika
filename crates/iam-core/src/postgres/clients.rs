//! Validated registration input for the public_clients table.
use super::{RealmScope, RepositoryError};
use uuid::Uuid;

/// Credentials have no place in public registration. Deliberately omit Debug.
#[derive(Clone, Copy)]
pub struct PublicClient<'a> {
    realm: Uuid,
    id: &'a str,
}

impl<'a> PublicClient<'a> {
    /// Match the exact, case-sensitive identifier grammar in migration 0002.
    pub fn parse(realm: Uuid, kind: &str, id: &'a str) -> Result<Self, RepositoryError> {
        if realm.is_nil() {
            return Err(RepositoryError::InvalidId);
        }
        let alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        if kind != "public"
            || !(1..=63).contains(&id.len())
            || !alnum(id.as_bytes()[0])
            || !id
                .bytes()
                .all(|b| alnum(b) || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(RepositoryError::InvalidRegistration);
        }
        Ok(Self { realm, id })
    }

    pub(super) fn scoped_id(self, scope: RealmScope) -> Result<&'a str, RepositoryError> {
        if self.realm != scope.0 {
            return Err(RepositoryError::Unavailable);
        }
        Ok(self.id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_public_type_and_canonical_ids_only() {
        let realm = Uuid::new_v4();
        for kind in ["", "PUBLIC", " public", "confidential", "unknown"] {
            assert_eq!(
                PublicClient::parse(realm, kind, "web").err(),
                Some(RepositoryError::InvalidRegistration)
            );
        }
        for id in [
            "",
            ".app",
            "_app",
            "-app",
            "App",
            "a\0",
            "é",
            "a\n",
            &"x".repeat(64),
        ] {
            assert_eq!(
                PublicClient::parse(realm, "public", id).err(),
                Some(RepositoryError::InvalidRegistration)
            );
        }
        assert_eq!(
            PublicClient::parse(Uuid::nil(), "public", "web").err(),
            Some(RepositoryError::InvalidId)
        );
        for id in ["a", "0._-app", &"a".repeat(63)] {
            let client = PublicClient::parse(realm, "public", id).unwrap();
            assert_eq!(client.scoped_id(RealmScope(realm)), Ok(id));
            assert_eq!(
                client.scoped_id(RealmScope(Uuid::new_v4())),
                Err(RepositoryError::Unavailable)
            );
        }
    }
}
