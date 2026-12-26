//! Scoped, windowed totals for logins (#226) and administration (#227).
//! Totals say whether they are complete, so that an outage never reads as zero.
use super::{Counters, Delivery, Event, Rejection, WINDOW_DAYS};
use crate::{
    audit_events::{Action, Resource},
    organization::RealmUser,
};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    hash::Hash,
};
use uuid::Uuid;

/// An administrative operation without its actor or target identifier.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Administrative {
    pub action: Action,
    pub resource: Resource,
    pub succeeded: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Denied,
    Invalid,
    Rejected(Rejection),
}

impl From<Rejection> for Error {
    fn from(value: Rejection) -> Self {
        Self::Rejected(value)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Coverage {
    /// Nothing arrived and nobody confirmed the feed.
    Missing,
    /// The day is still open, was reopened or lost events.
    Partial,
    /// The consumer confirmed every event for a finished day.
    Complete,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Total {
    Missing,
    AtLeast(usize),
    Exact(usize),
}

#[derive(Debug, PartialEq, Eq)]
pub struct Day<K: Eq + Hash> {
    pub day: u32,
    pub coverage: Coverage,
    pub counts: HashMap<K, usize>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Report<K: Eq + Hash> {
    pub realm: Uuid,
    pub days: Vec<Day<K>>,
}

impl<K: Eq + Hash> Report<K> {
    /// Sum matching kinds without hiding gaps in the window.
    pub fn total(&self, matches: impl Fn(&K) -> bool) -> Total {
        if self.days.iter().all(|d| d.coverage == Coverage::Missing) {
            return Total::Missing;
        }
        let sum = self
            .days
            .iter()
            .flat_map(|day| &day.counts)
            .filter(|(kind, _)| matches(kind))
            .map(|(_, count)| count)
            .sum();
        if self.days.iter().all(|d| d.coverage == Coverage::Complete) {
            Total::Exact(sum)
        } else {
            Total::AtLeast(sum)
        }
    }
}

/// One realm's projection with separate feed and read principals.
pub struct Activity<K> {
    consumer: RealmUser,
    reader: RealmUser,
    counters: Counters<K>,
    /// Whether the day had finished when the consumer confirmed it.
    confirmed: BTreeMap<u32, bool>,
    overflowed: BTreeSet<u32>,
}

impl<K: Copy + Eq + Hash> Activity<K> {
    pub fn new(consumer: RealmUser, reader: RealmUser, today: u32) -> Result<Self, Error> {
        if consumer.realm != reader.realm
            || consumer.user.is_nil()
            || reader.user.is_nil()
            || consumer == reader
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            consumer,
            reader,
            counters: Counters::new(consumer.realm, today)?,
            confirmed: BTreeMap::new(),
            overflowed: BTreeSet::new(),
        })
    }

    /// Schedule daily, including for idle realms.
    pub fn advance(&mut self, today: u32) -> Result<(), Error> {
        self.counters.advance(today)?;
        self.confirmed.retain(|day, _| today - *day < WINDOW_DAYS);
        self.overflowed.retain(|day| today - *day < WINDOW_DAYS);
        Ok(())
    }

    /// Leave a rejected event unacknowledged in the outbox and alert.
    pub fn record(
        &mut self,
        caller: Option<RealmUser>,
        today: u32,
        event: Event<K>,
    ) -> Result<Delivery, Error> {
        if caller != Some(self.consumer) {
            return Err(Error::Denied);
        }
        self.advance(today)?;
        let day = event.day;
        let result = self.counters.record(today, event);
        match result {
            // The earlier confirmation was wrong, so require a new one.
            Ok(Delivery::Counted) => {
                if let Some(finished) = self.confirmed.get_mut(&day) {
                    *finished = false;
                }
            }
            Err(Rejection::DayFull) => {
                self.overflowed.insert(day);
            }
            _ => (),
        }
        Ok(result?)
    }

    /// Call after every outbox event for the day has been acknowledged. Confirming
    /// today only shows that the feed works. Confirm again once the day ends.
    pub fn confirm(
        &mut self,
        caller: Option<RealmUser>,
        today: u32,
        day: u32,
    ) -> Result<(), Error> {
        if caller != Some(self.consumer) {
            return Err(Error::Denied);
        }
        self.advance(today)?;
        self.counters.check(self.consumer.realm, day)?;
        if self.overflowed.contains(&day) {
            return Err(Rejection::DayFull.into());
        }
        self.confirmed.insert(day, day < today);
        Ok(())
    }

    /// Both days are inclusive UTC days inside the retained window.
    pub fn report(
        &mut self,
        caller: Option<RealmUser>,
        today: u32,
        from: u32,
        to: u32,
    ) -> Result<Report<K>, Error> {
        if caller != Some(self.reader) {
            return Err(Error::Denied);
        }
        self.advance(today)?;
        for day in [from, to] {
            self.counters.check(self.reader.realm, day)?;
        }
        if from > to {
            return Err(Rejection::OutsideWindow.into());
        }
        let days = (from..=to)
            .map(|day| {
                let bucket = self.counters.days.get(&day);
                let coverage = match self.confirmed.get(&day) {
                    Some(true) => Coverage::Complete,
                    Some(false) => Coverage::Partial,
                    None if bucket.is_some() => Coverage::Partial,
                    None => Coverage::Missing,
                };
                Day {
                    day,
                    coverage,
                    counts: bucket.map(|b| b.counts.clone()).unwrap_or_default(),
                }
            })
            .collect();
        Ok(Report {
            realm: self.reader.realm,
            days,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::EventKind::{self, *};
    use super::*;
    use crate::audit_events::testing::*;
    use crate::audit_events::{Action, Details, EventV1, Outcome, Resource, DAY};
    use std::{sync::Mutex, thread};

    const CONSUMER: RealmUser = WRITER;
    fn logins(today: u32) -> Activity<EventKind> {
        Activity::new(CONSUMER, READER, today).unwrap()
    }
    fn failed(id: u128, day: u32) -> Event {
        EventV1 {
            outcome: Outcome::Failure,
            details: Details::Login { subject: None },
            ..login(id, u64::from(day) * DAY)
        }
        .projection()
        .unwrap()
    }
    fn succeeded(id: u128, day: u32) -> Event {
        login(id, u64::from(day) * DAY).projection().unwrap()
    }

    #[test]
    fn windows_distinguish_missing_partial_and_zero() {
        let mut a = logins(10);
        for (id, day) in [(1, 8), (2, 8), (3, 9)] {
            a.record(Some(CONSUMER), 10, succeeded(id, day)).unwrap();
        }
        a.confirm(Some(CONSUMER), 10, 8).unwrap();
        a.confirm(Some(CONSUMER), 10, 9).unwrap();
        let two = a.report(Some(READER), 10, 8, 9).unwrap();
        assert_eq!(two.total(|k| *k == LoginSucceeded), Total::Exact(3));
        assert_eq!(two.total(|k| *k == LoginFailed), Total::Exact(0));
        // Nothing was confirmed or received for day 7.
        let three = a.report(Some(READER), 10, 7, 9).unwrap();
        assert_eq!(three.total(|k| *k == LoginSucceeded), Total::AtLeast(3));
        assert_eq!(three.days[0].coverage, Coverage::Missing);
        let none = a.report(Some(READER), 10, 6, 7).unwrap();
        assert_eq!(none.total(|_| true), Total::Missing);
        // Today can be observed but never complete, even after the date changes.
        assert_eq!(
            a.report(Some(READER), 10, 10, 10).unwrap().total(|_| true),
            Total::Missing
        );
        a.confirm(Some(CONSUMER), 10, 10).unwrap();
        for today in [10, 11] {
            let report = a.report(Some(READER), today, 10, 10).unwrap();
            assert_eq!(report.total(|_| true), Total::AtLeast(0));
        }
    }

    #[test]
    fn late_events_reopen_a_day_and_duplicates_do_not() {
        let mut a = logins(10);
        a.record(Some(CONSUMER), 10, failed(1, 9)).unwrap();
        a.confirm(Some(CONSUMER), 10, 9).unwrap();
        a.record(Some(CONSUMER), 10, failed(1, 9)).unwrap();
        let read =
            |a: &mut Activity<EventKind>| a.report(Some(READER), 10, 9, 9).unwrap().total(|_| true);
        assert_eq!(read(&mut a), Total::Exact(1));
        a.record(Some(CONSUMER), 10, failed(2, 9)).unwrap();
        assert_eq!(read(&mut a), Total::AtLeast(2));
        a.confirm(Some(CONSUMER), 10, 9).unwrap();
        assert_eq!(read(&mut a), Total::Exact(2));
    }

    #[test]
    fn overflow_can_never_be_confirmed() {
        let mut a = logins(10);
        for n in 0..super::super::DAILY_LIMIT as u128 {
            a.record(Some(CONSUMER), 10, failed(n, 9)).unwrap();
        }
        assert_eq!(
            a.record(Some(CONSUMER), 10, failed(9999, 9)),
            Err(Error::Rejected(Rejection::DayFull))
        );
        assert_eq!(
            a.confirm(Some(CONSUMER), 10, 9),
            Err(Error::Rejected(Rejection::DayFull))
        );
        assert!(matches!(
            a.report(Some(READER), 10, 9, 9).unwrap().total(|_| true),
            Total::AtLeast(_)
        ));
    }

    #[test]
    fn denies_other_principals_and_realms_before_validation() {
        let mut a = logins(10);
        for caller in [None, Some(READER), Some(foreign(CONSUMER))] {
            assert_eq!(a.record(caller, 0, failed(1, 9)), Err(Error::Denied));
            assert_eq!(a.confirm(caller, 0, 99), Err(Error::Denied));
        }
        for caller in [None, Some(CONSUMER), Some(foreign(READER))] {
            assert_eq!(a.report(caller, 0, 9, 1).err(), Some(Error::Denied));
        }
        let west = Event {
            realm: WEST,
            ..failed(1, 9)
        };
        assert_eq!(
            a.record(Some(CONSUMER), 10, west),
            Err(Error::Rejected(Rejection::InvalidRealm))
        );
        for (from, to) in [(9, 8), (9, 11), (0, 100)] {
            assert_eq!(
                a.report(Some(READER), 10, from, to).err(),
                Some(Error::Rejected(Rejection::OutsideWindow))
            );
        }
        assert!(Activity::<EventKind>::new(CONSUMER, foreign(READER), 10).is_err());
        assert!(Activity::<EventKind>::new(CONSUMER, CONSUMER, 10).is_err());
    }

    #[test]
    fn restart_reports_missing_until_replay_restores_the_same_totals() {
        let events = || [failed(1, 9), succeeded(2, 9)];
        let mut before = logins(10);
        let mut after = logins(10);
        for a in [&mut before, &mut after] {
            assert_eq!(
                a.report(Some(READER), 10, 9, 9).unwrap().total(|_| true),
                Total::Missing
            );
            for event in events() {
                a.record(Some(CONSUMER), 10, event).unwrap();
            }
            a.confirm(Some(CONSUMER), 10, 9).unwrap();
        }
        assert_eq!(
            before.report(Some(READER), 10, 9, 9),
            after.report(Some(READER), 10, 9, 9)
        );
        // Expiry removes coverage along with the counts.
        after.advance(39).unwrap();
        assert!(after.confirmed.is_empty());
    }

    #[test]
    fn administrative_totals_keep_action_target_and_outcome_only() {
        let mut a = Activity::<Administrative>::new(CONSUMER, READER, 10).unwrap();
        let denied = EventV1 {
            outcome: Outcome::Failure,
            ..admin(2, 9 * DAY)
        };
        for event in [admin(1, 9 * DAY), denied, admin(3, 9 * DAY)] {
            let event = event.administrative_projection().unwrap();
            a.record(Some(CONSUMER), 10, event).unwrap();
        }
        a.confirm(Some(CONSUMER), 10, 9).unwrap();
        let report = a.report(Some(READER), 10, 9, 9).unwrap();
        let disabled = Administrative {
            action: Action::Disable,
            resource: Resource::User,
            succeeded: true,
        };
        assert_eq!(report.total(|k| *k == disabled), Total::Exact(2));
        assert_eq!(report.total(|k| !k.succeeded), Total::Exact(1));
        assert_eq!(
            report.total(|k| k.action == Action::Delete),
            Total::Exact(0)
        );
        // Neither projection crosses classes, and none exposes an identifier.
        assert!(login(1, DAY).administrative_projection().is_none());
        assert!(admin(1, DAY).projection().is_none());
        let text = format!("{report:?}");
        for hidden in [ACTOR.user, TARGET, READER.user, CONSUMER.user] {
            assert!(!text.contains(&hidden.to_string()));
        }
        let foreign_target = EventV1 {
            realm: WEST,
            ..admin(1, DAY)
        };
        assert!(foreign_target.administrative_projection().is_none());
    }

    #[test]
    fn concurrent_redelivery_counts_each_event_once() {
        let a = Mutex::new(logins(10));
        thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    for n in 0..50 {
                        a.lock()
                            .unwrap()
                            .record(Some(CONSUMER), 10, failed(n, 9))
                            .unwrap();
                    }
                });
            }
        });
        let mut a = a.into_inner().unwrap();
        a.confirm(Some(CONSUMER), 10, 9).unwrap();
        assert_eq!(
            a.report(Some(READER), 10, 9, 9).unwrap().total(|_| true),
            Total::Exact(50)
        );
    }
}
