//! Configuration snapshots only. Never cache authentication or authorization outcomes.
pub mod invalidation;
pub mod memory;
pub mod shared;
use crate::password_policy::{ClientConstraint, PasswordPolicy};
use std::time::{Duration, Instant};
use uuid::Uuid;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    Invalid,
    Denied,
    Unavailable,
    Conflict,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Scope {
    realm: Uuid,
    client: Uuid,
}

impl Scope {
    pub fn new(realm: Uuid, client: Uuid) -> Result<Self, Error> {
        if realm.is_nil() || client.is_nil() {
            return Err(Error::Invalid);
        }
        Ok(Self { realm, client })
    }

    pub fn ids(self) -> (Uuid, Uuid) {
        (self.realm, self.client)
    }
}

/// A trusted store returns this key only after checking actor and lifecycle state.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Key {
    pub scope: Scope,
    pub version: u64,
}

#[derive(Clone, Copy)]
pub struct Entry {
    key: Key,
    minimum: Option<usize>,
    loaded: Instant,
    expires: Instant,
}

impl Entry {
    /// Measure freshness from the authoritative load, never from a later cache hit.
    pub fn new(
        key: Key,
        rule: ClientConstraint,
        loaded: Instant,
        ttl: Duration,
    ) -> Result<Self, Error> {
        if ttl.is_zero()
            || ttl > Duration::from_secs(60)
            || key.scope.ids() != (rule.realm, rule.client)
        {
            return Err(Error::Invalid);
        }
        if let Some(minimum) = rule.minimum {
            PasswordPolicy::new(rule.realm, minimum).map_err(|_| Error::Invalid)?;
        }
        Ok(Self {
            key,
            minimum: rule.minimum,
            loaded,
            expires: loaded.checked_add(ttl).ok_or(Error::Invalid)?,
        })
    }

    pub fn key(self) -> Key {
        self.key
    }

    pub fn valid_at(self, now: Instant) -> bool {
        self.loaded <= now && now < self.expires
    }
}

/// A miss permits a fresh authoritative load. Errors never permit fallback to
/// an older version. Evict only the indicated scope through the given version.
pub trait Cache: Send + Sync {
    fn get(&self, key: Key, now: Instant) -> Result<Option<Entry>, Error>;
    fn insert(&self, entry: Entry, now: Instant) -> Result<(), Error>;
    fn invalidate_through(&self, key: Key) -> Result<(), Error>;
}

/// Resolve a fresh, authorized key on every lookup, even for warm entries.
/// Revalidate the authoritative version at the point of committing any decision.
pub fn lookup(
    cache: &dyn Cache,
    scope: Scope,
    current: impl FnOnce(Scope) -> Result<Key, Error>,
    now: Instant,
) -> Result<Option<ClientConstraint>, Error> {
    let key = current(scope)?;
    if key.scope != scope {
        return Err(Error::Denied);
    }
    let Some(entry) = cache.get(key, now)? else {
        return Ok(None);
    };
    if entry.key != key {
        return Err(Error::Conflict);
    }
    Ok(entry.valid_at(now).then_some(ClientConstraint {
        realm: scope.realm,
        client: scope.client,
        minimum: entry.minimum,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Stub(Result<Option<Entry>, Error>);
    impl Cache for Stub {
        fn get(&self, _: Key, _: Instant) -> Result<Option<Entry>, Error> {
            self.0
        }
        fn insert(&self, _: Entry, _: Instant) -> Result<(), Error> {
            Err(Error::Unavailable)
        }
        fn invalidate_through(&self, _: Key) -> Result<(), Error> {
            Err(Error::Unavailable)
        }
    }

    #[test]
    fn bounded_and_scoped() {
        let realm = Uuid::from_u128(1);
        let client = Uuid::from_u128(2);
        let scope = Scope::new(realm, client).unwrap();
        let key = Key { scope, version: 0 };
        let now = Instant::now();
        let rule = ClientConstraint {
            realm,
            client,
            minimum: Some(18),
        };
        let ttl = Duration::from_secs(60);
        let hit = Stub(Ok(Some(Entry::new(key, rule, now, ttl).unwrap())));
        assert!(Scope::new(Uuid::nil(), client).is_err());
        assert!(Entry::new(key, rule, now, Duration::ZERO).is_err());
        assert!(Entry::new(key, rule, now, ttl + Duration::from_nanos(1)).is_err());
        assert!(Entry::new(
            key,
            ClientConstraint {
                client: realm,
                ..rule
            },
            now,
            ttl
        )
        .is_err());
        assert!(Entry::new(
            key,
            ClientConstraint {
                minimum: Some(1),
                ..rule
            },
            now,
            ttl
        )
        .is_err());
        assert_eq!(
            lookup(&hit, scope, |_| Ok(key), now)
                .unwrap()
                .unwrap()
                .minimum,
            Some(18)
        );
        assert!(lookup(&hit, scope, |_| Ok(key), now + ttl)
            .unwrap()
            .is_none());
        assert!(lookup(&Stub(Ok(None)), scope, |_| Ok(key), now)
            .unwrap()
            .is_none());
        assert_eq!(
            lookup(&Stub(Err(Error::Unavailable)), scope, |_| Ok(key), now).err(),
            Some(Error::Unavailable)
        );
        assert_eq!(
            lookup(&hit, scope, |_| Err(Error::Denied), now).err(),
            Some(Error::Denied)
        );
        assert_eq!(
            lookup(&hit, scope, |_| Ok(Key { version: 1, ..key }), now).err(),
            Some(Error::Conflict)
        );
        let other = Scope::new(client, realm).unwrap();
        assert_eq!(
            lookup(&hit, other, |_| Ok(key), now).err(),
            Some(Error::Denied)
        );
    }
}
