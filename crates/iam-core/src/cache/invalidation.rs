//! Consume post-commit events. Broker delivery is never proof of freshness.
use super::{lookup, Cache, Error, Key, Scope};
use crate::password_policy::ClientConstraint;
use std::time::Instant;

/// Both fields come from a trusted post-commit receipt. Re-read the store
/// before eviction so an uncommitted revision cannot evict a live entry.
pub fn after_commit(
    cache: &dyn Cache,
    previous: Key,
    committed: Key,
    authoritative: impl FnOnce(Scope) -> Result<Key, Error>,
) -> Result<(), Error> {
    if previous.scope != committed.scope || previous.version >= committed.version {
        return Err(Error::Invalid);
    }
    let head = authoritative(previous.scope)?;
    if head.scope != previous.scope {
        return Err(Error::Denied);
    }
    if head.version < committed.version {
        return Err(Error::Conflict);
    }
    cache.invalidate_through(previous)
}

/// Reauthorize and recheck after reading the adapter. A store transaction
/// must still compare the version when committing any resulting change.
pub fn checked_read(
    cache: &dyn Cache,
    scope: Scope,
    mut current: impl FnMut(Scope) -> Result<Key, Error>,
    now: Instant,
) -> Result<Option<(Key, ClientConstraint)>, Error> {
    let before = current(scope)?;
    let Some(rule) = lookup(cache, scope, |_| Ok(before), now)? else {
        return Ok(None);
    };
    let after = current(scope)?;
    if after.scope != scope {
        return Err(Error::Denied);
    }
    if before != after {
        return Err(Error::Conflict);
    }
    Ok(Some((before, rule)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::{memory::Memory, Entry};
    use std::{thread, time::Duration};
    use uuid::Uuid;

    fn item(n: u128, version: u64) -> Key {
        Key {
            scope: Scope::new(Uuid::from_u128(n), Uuid::from_u128(2)).unwrap(),
            version,
        }
    }

    fn warm(cache: &Memory, key: Key, now: Instant) {
        let (realm, client) = key.scope.ids();
        let rule = ClientConstraint {
            realm,
            client,
            minimum: Some(18),
        };
        let entry = Entry::new(key, rule, now, Duration::from_secs(30)).unwrap();
        cache.insert(entry, now).unwrap();
    }

    #[test]
    fn lost_or_racing_event_cannot_authorize_stale_data() {
        let cache = Memory::new(4).unwrap();
        let now = Instant::now();
        let v1 = item(1, 1);
        let v2 = item(1, 2);
        warm(&cache, v1, now);
        assert!(checked_read(&cache, v1.scope, |_| Ok(v2), now)
            .unwrap()
            .is_none());
        let mut sequence = [Ok(v1), Ok(v2)].into_iter();
        assert_eq!(
            checked_read(&cache, v1.scope, |_| sequence.next().unwrap(), now).err(),
            Some(Error::Conflict)
        );
        for err in [Error::Unavailable, Error::Denied] {
            let mut replies = [Ok(v1), Err(err)].into_iter();
            assert_eq!(
                checked_read(&cache, v1.scope, |_| replies.next().unwrap(), now).err(),
                Some(err)
            );
        }
        warm(&cache, v2, now);
        let (key, rule) = checked_read(&cache, v1.scope, |_| Ok(v2), now)
            .unwrap()
            .unwrap();
        assert!(key == v2);
        assert_eq!(rule.minimum, Some(18));
    }

    #[test]
    fn only_observed_commits_evict_and_replays_preserve_newer_entries() {
        let cache = Memory::new(4).unwrap();
        let now = Instant::now();
        let a = item(1, 1);
        let b = item(1, 2);
        let c = item(1, 3);
        let foreign = item(3, 1);
        for k in [a, b, c, foreign] {
            warm(&cache, k, now);
        }
        assert_eq!(after_commit(&cache, a, b, |_| Ok(a)), Err(Error::Conflict));
        assert_eq!(
            after_commit(&cache, a, a, |_| unreachable!()),
            Err(Error::Invalid)
        );
        assert_eq!(
            after_commit(&cache, a, b, |_| Ok(foreign)),
            Err(Error::Denied)
        );
        assert_eq!(
            after_commit(&cache, a, b, |_| Err(Error::Unavailable)),
            Err(Error::Unavailable)
        );
        assert!(cache.get(a, now).unwrap().is_some());
        thread::scope(|s| {
            for (prev, next) in [(b, c), (a, b), (b, c)] {
                let cache = &cache;
                s.spawn(move || after_commit(cache, prev, next, |_| Ok(c)).unwrap());
            }
        });
        for k in [a, b] {
            assert!(cache.get(k, now).unwrap().is_none());
        }
        for k in [c, foreign] {
            assert!(cache.get(k, now).unwrap().is_some());
        }
    }
}
