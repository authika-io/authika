//! Per-realm, in-memory projection of trusted outbox events.
//! Days are UTC days since the Unix epoch. Only the consumer supplies today.
use std::{
    collections::{BTreeMap, HashMap},
    hash::Hash,
};
use uuid::Uuid;

pub mod activity;
pub mod alerts;
pub mod dashboard;
pub mod risk;

const WINDOW_DAYS: u32 = 30;
const DAILY_LIMIT: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum EventKind {
    LoginSucceeded,
    LoginFailed,
    Logout,
}

/// Project only the immutable event envelope. Never use a subject ID for id.
pub struct Event<K = EventKind> {
    pub realm: Uuid,
    pub id: Uuid,
    pub day: u32,
    pub kind: K,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Rejection {
    InvalidRealm,
    InvalidEvent,
    OutsideWindow,
    ClockRegression,
    ConflictingReplay,
    DayFull,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Delivery {
    Counted,
    Duplicate,
}

struct Daily<K> {
    seen: HashMap<Uuid, K>,
    counts: HashMap<K, usize>,
}

impl<K> Default for Daily<K> {
    fn default() -> Self {
        Self {
            seen: HashMap::new(),
            counts: HashMap::new(),
        }
    }
}

pub struct Counters<K = EventKind> {
    realm: Uuid,
    today: u32,
    days: BTreeMap<u32, Daily<K>>,
}

impl<K: Copy + Eq + Hash> Counters<K> {
    pub fn new(realm: Uuid, today: u32) -> Result<Self, Rejection> {
        if realm.is_nil() {
            return Err(Rejection::InvalidRealm);
        }
        Ok(Self {
            realm,
            today,
            days: BTreeMap::new(),
        })
    }

    /// Schedule this even on inactive realms to expire old event IDs and totals.
    pub fn advance(&mut self, today: u32) -> Result<(), Rejection> {
        if today < self.today {
            return Err(Rejection::ClockRegression);
        }
        if today != self.today {
            self.days.retain(|day, _| today - *day < WINDOW_DAYS);
            self.today = today;
        }
        Ok(())
    }

    fn check(&self, realm: Uuid, day: u32) -> Result<(), Rejection> {
        if realm != self.realm {
            return Err(Rejection::InvalidRealm);
        }
        if day > self.today || self.today - day >= WINDOW_DAYS {
            return Err(Rejection::OutsideWindow);
        }
        Ok(())
    }

    pub fn record(&mut self, today: u32, event: Event<K>) -> Result<Delivery, Rejection> {
        self.advance(today)?;
        self.check(event.realm, event.day)?;
        if event.id.is_nil() {
            return Err(Rejection::InvalidEvent);
        }
        // Search at most 30 buckets so an ID cannot migrate between days.
        for (&day, bucket) in &self.days {
            if let Some(&kind) = bucket.seen.get(&event.id) {
                return if day == event.day && kind == event.kind {
                    Ok(Delivery::Duplicate)
                } else {
                    Err(Rejection::ConflictingReplay)
                };
            }
        }
        let bucket = self.days.entry(event.day).or_default();
        if bucket.seen.len() >= DAILY_LIMIT {
            return Err(Rejection::DayFull);
        }
        bucket.seen.insert(event.id, event.kind);
        *bucket.counts.entry(event.kind).or_default() += 1;
        Ok(Delivery::Counted)
    }

    /// The caller must derive realm from an authorized read context.
    pub fn count(
        &mut self,
        today: u32,
        realm: Uuid,
        day: u32,
        kind: K,
    ) -> Result<usize, Rejection> {
        self.advance(today)?;
        self.check(realm, day)?;
        Ok(self
            .days
            .get(&day)
            .and_then(|d| d.counts.get(&kind))
            .copied()
            .unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use EventKind::*;

    const EAST: Uuid = Uuid::from_u128(1);
    const WEST: Uuid = Uuid::from_u128(2);
    fn event(realm: Uuid) -> Event {
        Event {
            realm,
            id: Uuid::from_u128(42),
            day: 10,
            kind: LoginSucceeded,
        }
    }

    #[test]
    fn replay_and_same_id_across_realms() {
        let mut east = Counters::new(EAST, 11).unwrap();
        let mut west = Counters::new(WEST, 11).unwrap();
        assert_eq!(east.record(11, event(EAST)), Ok(Delivery::Counted));
        assert_eq!(east.record(11, event(EAST)), Ok(Delivery::Duplicate));
        assert_eq!(east.record(11, event(WEST)), Err(Rejection::InvalidRealm));
        assert_eq!(
            east.count(11, WEST, 10, LoginSucceeded),
            Err(Rejection::InvalidRealm)
        );
        assert_eq!(west.record(11, event(WEST)), Ok(Delivery::Counted));
        assert_eq!(east.count(11, EAST, 10, LoginSucceeded), Ok(1));
        assert_eq!(west.count(11, WEST, 10, LoginSucceeded), Ok(1));
    }

    #[test]
    fn changed_envelope_cannot_reclassify_an_event() {
        let mut east = Counters::new(EAST, 11).unwrap();
        east.record(11, event(EAST)).unwrap();
        for changed in [
            Event {
                day: 11,
                ..event(EAST)
            },
            Event {
                kind: LoginFailed,
                ..event(EAST)
            },
        ] {
            assert_eq!(east.record(11, changed), Err(Rejection::ConflictingReplay));
        }
        assert_eq!(east.count(11, EAST, 11, LoginSucceeded), Ok(0));
        assert_eq!(east.count(11, EAST, 10, LoginFailed), Ok(0));
    }

    #[test]
    fn retention_uses_event_day_and_cannot_rewind() {
        let mut east = Counters::new(EAST, 0).unwrap();
        assert_eq!(east.record(0, event(EAST)), Err(Rejection::OutsideWindow));
        assert_eq!(east.record(39, event(EAST)), Ok(Delivery::Counted));
        assert_eq!(
            east.count(40, EAST, 10, LoginSucceeded),
            Err(Rejection::OutsideWindow)
        );
        assert!(east.days.is_empty());
        assert_eq!(
            east.record(39, event(EAST)),
            Err(Rejection::ClockRegression)
        );
        assert_eq!(east.record(40, event(EAST)), Err(Rejection::OutsideWindow));
    }

    #[test]
    fn full_bucket_preserves_deduplication_and_other_days() {
        let mut east = Counters::new(EAST, 11).unwrap();
        for n in 1..=DAILY_LIMIT {
            east.record(
                11,
                Event {
                    id: Uuid::from_u128(n as u128),
                    ..event(EAST)
                },
            )
            .unwrap();
        }
        assert_eq!(east.record(11, event(EAST)), Ok(Delivery::Duplicate));
        let next = Uuid::from_u128(DAILY_LIMIT as u128 + 1);
        assert_eq!(
            east.record(
                11,
                Event {
                    id: next,
                    ..event(EAST)
                }
            ),
            Err(Rejection::DayFull)
        );
        assert_eq!(east.count(11, EAST, 10, LoginSucceeded), Ok(DAILY_LIMIT));
        assert_eq!(
            east.record(
                11,
                Event {
                    id: next,
                    day: 11,
                    ..event(EAST)
                }
            ),
            Ok(Delivery::Counted)
        );
    }
}
