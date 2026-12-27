//! Versioned retention and legal holds for one audit journal (#230).
//! Only the custodian changes either. Changes take effect before returning.
use super::*;

pub(super) const MAX_DAYS: u16 = 90;
const MAX_HOLDS: usize = 64;

/// Preserve events in a half-open time range, optionally for one actor, agent or target.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Hold {
    pub from: u64,
    pub until: u64,
    pub subject: Option<Uuid>,
}

impl Hold {
    pub(super) fn covers(&self, event: &EventV1) -> bool {
        let subjects = match event.details {
            Details::Login { subject } => [subject.map(|s| s.user), None, None],
            Details::Administrator { actor, target, .. } => {
                [Some(actor.user), Some(target.id), None]
            }
            Details::Agent(activity) => [
                Some(activity.delegator.user),
                Some(activity.permission.resource),
                Some(activity.agent.id),
            ],
        };
        (self.from..self.until).contains(&event.at)
            && (self.subject.is_none() || subjects.contains(&self.subject))
    }
}

impl Journal {
    /// Provision once. The custodian may neither write nor search ordinary records.
    pub fn with_custodian(mut self, custodian: RealmUser) -> Result<Self, Error> {
        if self.custodian.is_some()
            || custodian.realm != self.writer.realm
            || custodian.user.is_nil()
            || custodian == self.writer
            || custodian == self.reader
        {
            return Err(Error::Invalid);
        }
        self.custodian = Some(custodian);
        Ok(self)
    }

    /// Version of the retention period and holds together.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    fn custody(&mut self, caller: Option<RealmUser>, now: u64) -> Result<(), Error> {
        if caller.is_none() || caller != self.custodian {
            return Err(Error::Denied);
        }
        self.advance(now)
    }

    fn next_revision(&self, expected: u64) -> Result<u64, Error> {
        if expected != self.revision {
            return Err(Error::Conflict);
        }
        expected.checked_add(1).ok_or(Error::Unavailable)
    }

    /// Shortening erases newly expired records immediately, except held ones.
    /// Lengthening never makes an expired record visible again.
    pub fn set_retention(
        &mut self,
        caller: Option<RealmUser>,
        now: u64,
        expected: u64,
        days: u16,
    ) -> Result<u64, Error> {
        self.custody(caller, now)?;
        if !(1..=MAX_DAYS).contains(&days) {
            return Err(Error::Invalid);
        }
        let next = self.next_revision(expected)?;
        self.retention = u64::from(days) * DAY;
        self.revision = next;
        self.advance(now)?;
        Ok(next)
    }

    /// A hold cannot recover records that expired before it was placed.
    pub fn place_hold(
        &mut self,
        caller: Option<RealmUser>,
        now: u64,
        expected: u64,
        id: Uuid,
        hold: Hold,
    ) -> Result<u64, Error> {
        self.custody(caller, now)?;
        if id.is_nil() || hold.from >= hold.until || hold.subject.is_some_and(|s| s.is_nil()) {
            return Err(Error::Invalid);
        }
        let next = self.next_revision(expected)?;
        if self.holds.contains_key(&id) {
            return Err(Error::Conflict);
        }
        if self.holds.len() >= MAX_HOLDS {
            return Err(Error::Unavailable);
        }
        self.holds.insert(id, hold);
        self.revision = next;
        Ok(next)
    }

    /// Expired records are erased now unless another hold still covers them.
    pub fn release_hold(
        &mut self,
        caller: Option<RealmUser>,
        now: u64,
        expected: u64,
        id: Uuid,
    ) -> Result<u64, Error> {
        self.custody(caller, now)?;
        let next = self.next_revision(expected)?;
        self.holds.remove(&id).ok_or(Error::Invalid)?;
        self.revision = next;
        self.advance(now)?;
        Ok(next)
    }

    /// The only way to read held records after they expire. Bounded by capacity.
    pub fn held(
        &mut self,
        caller: Option<RealmUser>,
        now: u64,
        id: Uuid,
    ) -> Result<Vec<EventV1>, Error> {
        self.custody(caller, now)?;
        let hold = self.holds.get(&id).ok_or(Error::Invalid)?;
        Ok(self
            .entries
            .values()
            .filter(|event| hold.covers(event))
            .copied()
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::super::testing::*;
    use super::*;
    use std::{sync::Mutex, thread};

    const HOLD: Uuid = Uuid::from_u128(50);
    fn scope(from: u64, until: u64) -> Hold {
        Hold {
            from,
            until,
            subject: None,
        }
    }
    fn visible(j: &mut Journal, now: u64) -> usize {
        j.search(Some(READER), now, Filter::default(), 100, None)
            .unwrap()
            .events
            .len()
    }

    #[test]
    fn shortening_erases_now_and_lengthening_never_restores() {
        let mut j = journal(10);
        fill(&mut j, 5 * DAY, &[login(1, DAY), login(2, 5 * DAY)]);
        assert_eq!(j.set_retention(Some(CUSTODIAN), 5 * DAY, 0, 2), Ok(1));
        assert_eq!(j.entries.len(), 1);
        assert_eq!(j.set_retention(Some(CUSTODIAN), 5 * DAY, 1, 90), Ok(2));
        assert_eq!(visible(&mut j, 5 * DAY), 1);
        // The deadline is exclusive.
        assert_eq!(j.set_retention(Some(CUSTODIAN), 5 * DAY, 2, 2), Ok(3));
        assert_eq!(visible(&mut j, 7 * DAY - 1), 1);
        assert_eq!(visible(&mut j, 7 * DAY), 0);
        assert!(j.entries.is_empty());
    }

    #[test]
    fn held_records_outlive_expiry_but_leave_ordinary_search() {
        let mut j = journal(1);
        fill(&mut j, DAY, &[login(1, DAY), login(2, DAY)]);
        j.place_hold(Some(CUSTODIAN), DAY, 0, HOLD, scope(DAY, DAY + 1))
            .unwrap();
        assert_eq!(visible(&mut j, 3 * DAY), 0);
        assert_eq!(j.held(Some(CUSTODIAN), 3 * DAY, HOLD).unwrap().len(), 2);
        for caller in [None, Some(READER), Some(WRITER), Some(foreign(CUSTODIAN))] {
            assert!(matches!(j.held(caller, 3 * DAY, HOLD), Err(Error::Denied)));
        }
        assert_eq!(j.release_hold(Some(CUSTODIAN), 3 * DAY, 1, HOLD), Ok(2));
        assert!(j.entries.is_empty());
        assert!(matches!(
            j.held(Some(CUSTODIAN), 3 * DAY, HOLD),
            Err(Error::Invalid)
        ));
    }

    #[test]
    fn hold_covers_only_its_subject_and_overlapping_holds_both_count() {
        let mut j = journal(1);
        let anonymous = EventV1 {
            outcome: Outcome::Failure,
            details: Details::Login { subject: None },
            ..login(2, DAY)
        };
        fill(&mut j, DAY, &[admin(1, DAY), anonymous]);
        let by_target = Hold {
            subject: Some(TARGET),
            ..scope(0, 9 * DAY)
        };
        let by_actor = Hold {
            subject: Some(ACTOR.user),
            ..by_target
        };
        let second = Uuid::from_u128(51);
        j.place_hold(Some(CUSTODIAN), DAY, 0, HOLD, by_target)
            .unwrap();
        j.place_hold(Some(CUSTODIAN), DAY, 1, second, by_actor)
            .unwrap();
        j.advance(4 * DAY).unwrap();
        assert_eq!(j.entries.len(), 1);
        j.release_hold(Some(CUSTODIAN), 4 * DAY, 2, HOLD).unwrap();
        assert_eq!(j.held(Some(CUSTODIAN), 4 * DAY, second).unwrap().len(), 1);
    }

    #[test]
    fn hold_finds_agent_activity_by_agent_person_or_resource() {
        let hold = |subject| Hold {
            subject: Some(subject),
            ..scope(0, 9 * DAY)
        };
        for subject in [AGENT, ACTOR.user, TARGET] {
            assert!(hold(subject).covers(&agent(1, DAY)));
        }
        for subject in [AUDIENCE, READER.user] {
            assert!(!hold(subject).covers(&agent(1, DAY)));
        }
    }

    #[test]
    fn rejects_unauthorized_stale_and_malformed_changes_without_effect() {
        let mut j = journal(1);
        fill(&mut j, DAY, &[login(1, DAY)]);
        for caller in [None, Some(READER), Some(WRITER), Some(foreign(CUSTODIAN))] {
            assert_eq!(j.set_retention(caller, DAY, 0, 2), Err(Error::Denied));
            assert_eq!(
                j.place_hold(caller, DAY, 0, HOLD, scope(0, 1)),
                Err(Error::Denied)
            );
            assert_eq!(j.release_hold(caller, DAY, 0, HOLD), Err(Error::Denied));
        }
        for days in [0, 91] {
            assert_eq!(
                j.set_retention(Some(CUSTODIAN), DAY, 0, days),
                Err(Error::Invalid)
            );
        }
        for (id, hold) in [
            (Uuid::nil(), scope(0, 1)),
            (HOLD, scope(1, 1)),
            (
                HOLD,
                Hold {
                    subject: Some(Uuid::nil()),
                    ..scope(0, 1)
                },
            ),
        ] {
            assert_eq!(
                j.place_hold(Some(CUSTODIAN), DAY, 0, id, hold),
                Err(Error::Invalid)
            );
        }
        assert_eq!(
            j.set_retention(Some(CUSTODIAN), DAY, 7, 2),
            Err(Error::Conflict)
        );
        assert_eq!(j.revision(), 0);
        j.place_hold(Some(CUSTODIAN), DAY, 0, HOLD, scope(0, 1))
            .unwrap();
        assert_eq!(
            j.place_hold(Some(CUSTODIAN), DAY, 1, HOLD, scope(0, 9)),
            Err(Error::Conflict)
        );
        // A journal without a custodian cannot change policy at all.
        let mut plain = Journal::new(WRITER, READER, 1).unwrap();
        assert_eq!(
            plain.set_retention(Some(CUSTODIAN), DAY, 0, 2),
            Err(Error::Denied)
        );
        for bad in [WRITER, READER, foreign(CUSTODIAN)] {
            assert!(Journal::new(WRITER, READER, 1)
                .unwrap()
                .with_custodian(bad)
                .is_err());
        }
    }

    #[test]
    fn held_records_still_deduplicate_and_consume_capacity() {
        let mut j = journal(1);
        let event = login(1, DAY);
        fill(&mut j, DAY, &[event]);
        j.place_hold(Some(CUSTODIAN), DAY, 0, HOLD, scope(0, 2 * DAY))
            .unwrap();
        let reused = EventV1 {
            at: 3 * DAY,
            ..event
        };
        assert_eq!(
            j.record(Some(WRITER), 3 * DAY, reused, |_| panic!()),
            Err(Error::Conflict)
        );
        for n in 2..=CAPACITY as u128 {
            j.record(Some(WRITER), 3 * DAY, login(n, 3 * DAY), |_| true)
                .unwrap();
        }
        assert_eq!(
            j.record(Some(WRITER), 3 * DAY, login(9999, 3 * DAY), |_| panic!()),
            Err(Error::Unavailable)
        );
    }

    #[test]
    fn concurrent_policy_changes_have_one_winner() {
        let j = Mutex::new(journal(1));
        let wins = thread::scope(|s| {
            [2, 3, 4]
                .map(|days| {
                    let j = &j;
                    s.spawn(move || {
                        j.lock()
                            .unwrap()
                            .set_retention(Some(CUSTODIAN), DAY, 0, days)
                            .is_ok()
                    })
                })
                .into_iter()
                .map(|t| t.join().unwrap())
                .filter(|won| *won)
                .count()
        });
        assert_eq!((wins, j.lock().unwrap().revision()), (1, 1));
    }
}
