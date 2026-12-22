//! Small bounded FIFO. A single lock serializes changes and eviction.
use super::{Cache, Entry, Error, Key};
use std::collections::VecDeque;
use std::sync::{Mutex, MutexGuard};
use std::time::Instant;

pub struct Memory {
    limit: usize,
    entries: Mutex<VecDeque<Entry>>,
}

impl Memory {
    pub fn new(limit: usize) -> Result<Self, Error> {
        if !(1..=1024).contains(&limit) {
            return Err(Error::Invalid);
        }
        Ok(Self {
            limit,
            entries: Mutex::new(VecDeque::with_capacity(limit)),
        })
    }

    fn lock(&self) -> Result<MutexGuard<'_, VecDeque<Entry>>, Error> {
        self.entries.lock().map_err(|_| Error::Unavailable)
    }
}

impl Cache for Memory {
    fn get(&self, key: Key, now: Instant) -> Result<Option<Entry>, Error> {
        let entries = self.lock()?;
        Ok(entries
            .iter()
            .find(|e| e.key == key && e.valid_at(now))
            .copied())
    }

    fn insert(&self, entry: Entry, now: Instant) -> Result<(), Error> {
        if !entry.valid_at(now) {
            return Err(Error::Invalid);
        }
        let mut entries = self.lock()?;
        entries.retain(|e| now < e.expires);
        if let Some(old) = entries.iter().find(|e| e.key == entry.key) {
            // A replay neither refreshes the deadline nor changes FIFO position.
            return if old.minimum == entry.minimum {
                Ok(())
            } else {
                Err(Error::Conflict)
            };
        }
        if entries.len() == self.limit {
            entries.pop_front();
        }
        entries.push_back(entry);
        Ok(())
    }

    fn invalidate_through(&self, key: Key) -> Result<(), Error> {
        self.lock()?
            .retain(|e| e.key.scope != key.scope || e.key.version > key.version);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cache::{lookup, Scope},
        password_policy::ClientConstraint,
    };
    use std::{thread, time::Duration};
    use uuid::Uuid;

    fn key(realm: u128, client: u128, version: u64) -> Key {
        Key {
            scope: Scope::new(Uuid::from_u128(realm), Uuid::from_u128(client)).unwrap(),
            version,
        }
    }

    fn entry(key: Key, minimum: usize, now: Instant) -> Entry {
        let (realm, client) = key.scope.ids();
        Entry::new(
            key,
            ClientConstraint {
                realm,
                client,
                minimum: Some(minimum),
            },
            now,
            Duration::from_secs(5),
        )
        .unwrap()
    }

    #[test]
    fn fifo_is_scoped_and_never_renews_a_hit() {
        assert!(Memory::new(0).is_err());
        assert!(Memory::new(1025).is_err());
        let cache = Memory::new(2).unwrap();
        let now = Instant::now();
        let later = now + Duration::from_secs(1);
        let a = key(1, 2, 1);
        let b = key(2, 2, 1);
        let c = key(1, 3, 1);
        cache.insert(entry(a, 18, now), now).unwrap();
        assert!(cache.get(b, now).unwrap().is_none());
        assert!(cache.get(c, now).unwrap().is_none());
        assert!(cache.get(key(1, 2, 2), now).unwrap().is_none());
        cache.insert(entry(b, 16, now), now).unwrap();
        cache.insert(entry(a, 18, later), later).unwrap();
        assert_eq!(
            cache.insert(entry(a, 19, later), later),
            Err(Error::Conflict)
        );
        assert_eq!(cache.get(a, later).unwrap().unwrap().loaded, now);
        cache.insert(entry(c, 20, later), later).unwrap();
        assert!(cache.get(a, later).unwrap().is_none());
        assert!(cache.get(b, later).unwrap().is_some());
        assert!(cache.get(c, later).unwrap().is_some());
        let expired = now + Duration::from_secs(5);
        assert!(cache.get(b, expired).unwrap().is_none());
        assert_eq!(
            cache.insert(entry(a, 15, now), expired),
            Err(Error::Invalid)
        );
        assert!(lookup(&cache, c.scope, |_| Err(Error::Denied), later).is_err());
    }

    #[test]
    fn concurrent_publish_and_poison() {
        let cache = Memory::new(1).unwrap();
        let now = Instant::now();
        let k = key(1, 2, 1);
        thread::scope(|s| {
            let a = s.spawn(|| cache.insert(entry(k, 15, now), now));
            let b = s.spawn(|| cache.insert(entry(k, 16, now), now));
            let results = [a.join().unwrap(), b.join().unwrap()];
            assert!(results.contains(&Ok(())));
            assert!(results.contains(&Err(Error::Conflict)));
        });
        thread::scope(|s| {
            let failed = s.spawn(|| {
                let _guard = cache.lock().unwrap();
                panic!("synthetic outage")
            });
            assert!(failed.join().is_err());
        });
        assert_eq!(cache.get(k, now).err(), Some(Error::Unavailable));
        assert_eq!(cache.invalidate_through(k), Err(Error::Unavailable));
    }
}
