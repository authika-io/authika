//! Bounded single-writer audit rehearsal. All timestamps are trusted Unix seconds.
//! The application resolves current principals, event IDs and resource ownership.
use crate::{
    agents::{
        activity::{Activity, Phase},
        authorization,
    },
    analytics,
    organization::RealmUser,
};
use std::collections::BTreeMap;
use uuid::Uuid;

pub mod export;
pub mod integrity;
pub mod retention;
pub mod siem;
#[cfg(test)]
pub(crate) mod testing;

pub(crate) const DAY: u64 = 86400;
const CAPACITY: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Success,
    Failure,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Action {
    Create,
    Update,
    Disable,
    Delete,
    Grant,
    Revoke,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Resource {
    Realm,
    User,
    Client,
    Role,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Target {
    pub realm: Uuid,
    pub kind: Resource,
    pub id: Uuid,
}

/// Fixed fields only. Failed authentication need not identify a user.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Details {
    Login {
        subject: Option<RealmUser>,
    },
    Administrator {
        actor: RealmUser,
        target: Target,
        action: Action,
    },
    Agent(Activity),
}

/// No free text, credentials, addresses, tokens, Debug or wire deserialization.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct EventV1 {
    pub realm: Uuid,
    pub id: Uuid,
    pub at: u64,
    pub outcome: Outcome,
    pub details: Details,
}

impl EventV1 {
    pub const SCHEMA_VERSION: u8 = 1;
    pub(crate) fn valid(&self) -> bool {
        let local = |actor: RealmUser| {
            actor.realm == self.realm && !actor.user.is_nil() && actor.user != self.id
        };
        !self.realm.is_nil()
            && !self.id.is_nil()
            && u32::try_from(self.at / DAY).is_ok()
            && match self.details {
                Details::Login { subject } => {
                    subject.map_or(self.outcome == Outcome::Failure, local)
                }
                Details::Administrator { actor, target, .. } => {
                    local(actor)
                        && target.realm == self.realm
                        && !target.id.is_nil()
                        && target.id != self.id
                        && (target.kind != Resource::Realm || target.id == self.realm)
                }
                Details::Agent(activity) => {
                    local(activity.delegator)
                        && activity.agent.id != self.id
                        && activity.valid(self.realm)
                }
            }
    }

    /// The analytics consumer receives no principal or target identifier.
    pub fn projection(&self) -> Option<analytics::Event> {
        if !self.valid() || !matches!(self.details, Details::Login { .. }) {
            return None;
        }
        Some(analytics::Event {
            realm: self.realm,
            id: self.id,
            day: (self.at / DAY) as u32,
            kind: match self.outcome {
                Outcome::Success => analytics::EventKind::LoginSucceeded,
                Outcome::Failure => analytics::EventKind::LoginFailed,
            },
        })
    }

    /// Administrative analytics receive the operation without its participants.
    pub fn administrative_projection(
        &self,
    ) -> Option<analytics::Event<analytics::activity::Administrative>> {
        let Details::Administrator { target, action, .. } = self.details else {
            return None;
        };
        self.valid().then(|| analytics::Event {
            realm: self.realm,
            id: self.id,
            day: (self.at / DAY) as u32,
            kind: analytics::activity::Administrative {
                action,
                resource: target.kind,
                succeeded: self.outcome == Outcome::Success,
            },
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Authentication,
    Administration,
    Agent,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct Filter {
    pub class: Option<Class>,
    pub outcome: Option<Outcome>,
    pub action: Option<Action>,
    pub actor: Option<Uuid>,
    pub target: Option<Uuid>,
}

impl Filter {
    fn matches(self, event: EventV1) -> bool {
        let (class, actor, action, target) = match event.details {
            Details::Login { subject } => {
                (Class::Authentication, subject.map(|s| s.user), None, None)
            }
            Details::Administrator {
                actor,
                target,
                action,
            } => (
                Class::Administration,
                Some(actor.user),
                Some(action),
                Some(target.id),
            ),
            Details::Agent(activity) => (
                Class::Agent,
                Some(activity.delegator.user),
                None,
                Some(activity.permission.resource),
            ),
        };
        // Agent activity is attributable to both the agent and its delegator.
        let agent = match event.details {
            Details::Agent(activity) => Some(activity.agent.id),
            _ => None,
        };
        self.class.is_none_or(|value| value == class)
            && self.outcome.is_none_or(|value| value == event.outcome)
            && self
                .actor
                .is_none_or(|value| Some(value) == actor || Some(value) == agent)
            && self.action.is_none_or(|value| Some(value) == action)
            && self.target.is_none_or(|value| Some(value) == target)
    }
}

/// Process-private keyset cursor. Always reauthorize before use.
pub struct Cursor {
    instance: Uuid,
    filter: Filter,
    after: u64,
    through: u64,
}

pub struct Page {
    pub events: Vec<EventV1>,
    pub next: Option<Cursor>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Denied,
    Invalid,
    Conflict,
    Unavailable,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Delivery {
    Recorded,
    Duplicate,
}

pub struct Journal {
    writer: RealmUser,
    reader: RealmUser,
    instance: Uuid,
    custodian: Option<RealmUser>,
    retention: u64,
    /// Oldest second that has never expired. Never moves back.
    floor: u64,
    holds: BTreeMap<Uuid, retention::Hold>,
    revision: u64,
    observed: u64,
    sequence: u64,
    entries: BTreeMap<u64, EventV1>,
}

impl Journal {
    pub fn new(writer: RealmUser, reader: RealmUser, days: u16) -> Result<Self, Error> {
        if writer.realm.is_nil()
            || writer.realm != reader.realm
            || writer.user.is_nil()
            || reader.user.is_nil()
            || writer == reader
            || !(1..=retention::MAX_DAYS).contains(&days)
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            writer,
            reader,
            instance: Uuid::new_v4(),
            custodian: None,
            retention: u64::from(days) * DAY,
            floor: 0,
            holds: BTreeMap::new(),
            revision: 0,
            observed: 0,
            sequence: 0,
            entries: BTreeMap::new(),
        })
    }

    /// Call from a trusted scheduler even for idle realms.
    pub fn advance(&mut self, now: u64) -> Result<(), Error> {
        if now < self.observed || u32::try_from(now / DAY).is_err() {
            return Err(Error::Invalid);
        }
        self.observed = now;
        self.floor = self.floor.max((now + 1).saturating_sub(self.retention));
        let (floor, holds) = (self.floor, &self.holds);
        self.entries
            .retain(|_, event| event.at >= floor || holds.values().any(|h| h.covers(event)));
        Ok(())
    }

    /// Publish only after acceptance by the trusted, idempotent audit sink.
    pub fn record(
        &mut self,
        writer: Option<RealmUser>,
        now: u64,
        event: EventV1,
        accept: impl FnOnce(&EventV1) -> bool,
    ) -> Result<Delivery, Error> {
        if writer != Some(self.writer) || event.realm != self.writer.realm {
            return Err(Error::Denied);
        }
        self.advance(now)?;
        if !event.valid() || event.at > now || event.at < self.floor {
            return Err(Error::Invalid);
        }
        if let Some(old) = self.entries.values().find(|row| row.id == event.id) {
            return if *old == event {
                Ok(Delivery::Duplicate)
            } else {
                Err(Error::Conflict)
            };
        }
        let sequence = self.sequence.checked_add(1).ok_or(Error::Unavailable)?;
        if self.entries.len() >= CAPACITY || !accept(&event) {
            return Err(Error::Unavailable);
        }
        self.entries.insert(sequence, event);
        self.sequence = sequence;
        Ok(Delivery::Recorded)
    }

    pub fn search(
        &mut self,
        reader: Option<RealmUser>,
        now: u64,
        filter: Filter,
        limit: usize,
        cursor: Option<&Cursor>,
    ) -> Result<Page, Error> {
        if reader != Some(self.reader) {
            return Err(Error::Denied);
        }
        self.advance(now)?;
        if !(1..=100).contains(&limit)
            || filter.actor.is_some_and(|id| id.is_nil())
            || filter.target.is_some_and(|id| id.is_nil())
        {
            return Err(Error::Invalid);
        }
        let (after, through) = match cursor {
            Some(c) if c.instance == self.instance && c.filter == filter => (c.after, c.through),
            None => (0, self.sequence),
            _ => return Err(Error::Invalid),
        };
        let mut rows = self
            .entries
            .range((
                std::ops::Bound::Excluded(after),
                std::ops::Bound::Included(through),
            ))
            .filter(|(_, event)| event.at >= self.floor && filter.matches(**event));
        let mut events = Vec::with_capacity(limit);
        let mut last = after;
        for (&position, &row) in rows.by_ref().take(limit) {
            events.push(row);
            last = position;
        }
        let next = rows.next().map(|_| Cursor {
            instance: self.instance,
            filter,
            after: last,
            through,
        });
        Ok(Page { events, next })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::Mutex, thread};
    const REALM: Uuid = Uuid::from_u128(1);
    const WRITER: RealmUser = RealmUser {
        realm: REALM,
        user: Uuid::from_u128(2),
    };
    const READER: RealmUser = RealmUser {
        realm: REALM,
        user: Uuid::from_u128(3),
    };
    const ACTOR: RealmUser = RealmUser {
        realm: REALM,
        user: Uuid::from_u128(4),
    };
    const TARGET: Target = Target {
        realm: REALM,
        id: Uuid::from_u128(5),
        kind: Resource::User,
    };
    const OTHER: Uuid = Uuid::from_u128(6);
    fn login() -> EventV1 {
        EventV1 {
            realm: REALM,
            id: Uuid::new_v4(),
            at: DAY,
            outcome: Outcome::Success,
            details: Details::Login {
                subject: Some(ACTOR),
            },
        }
    }
    fn admin() -> EventV1 {
        EventV1 {
            details: Details::Administrator {
                actor: ACTOR,
                target: TARGET,
                action: Action::Disable,
            },
            ..login()
        }
    }
    fn journal() -> Journal {
        Journal::new(WRITER, READER, 1).unwrap()
    }

    #[test]
    fn authentication_minimization_and_outage() {
        let mut j = journal();
        let event = login();
        assert_eq!(EventV1::SCHEMA_VERSION, 1);
        assert!(matches!(
            event.projection().unwrap().kind,
            analytics::EventKind::LoginSucceeded
        ));
        assert!(admin().projection().is_none());
        let failure = EventV1 {
            outcome: Outcome::Failure,
            details: Details::Login { subject: None },
            ..login()
        };
        assert!(matches!(
            failure.projection().unwrap().kind,
            analytics::EventKind::LoginFailed
        ));
        assert!(EventV1 {
            id: ACTOR.user,
            ..event
        }
        .projection()
        .is_none());
        assert_eq!(
            j.record(Some(WRITER), DAY, event, |_| false),
            Err(Error::Unavailable)
        );
        assert!(j.entries.is_empty());
        assert_eq!(
            j.record(Some(WRITER), DAY, event, |_| true),
            Ok(Delivery::Recorded)
        );
        assert_eq!(
            j.record(Some(WRITER), DAY, failure, |_| true),
            Ok(Delivery::Recorded)
        );
        for row in [
            EventV1 {
                at: DAY + 1,
                ..event
            },
            EventV1 {
                outcome: Outcome::Success,
                ..failure
            },
            EventV1 {
                id: Uuid::nil(),
                ..event
            },
            EventV1 {
                details: Details::Login {
                    subject: Some(RealmUser {
                        realm: OTHER,
                        ..ACTOR
                    }),
                },
                ..event
            },
        ] {
            assert_eq!(
                j.record(Some(WRITER), DAY, row, |_| panic!()),
                Err(Error::Invalid)
            );
        }
    }

    #[test]
    fn permissions_and_cross_realm_admin_data() {
        let mut j = journal();
        for principal in [
            None,
            Some(READER),
            Some(RealmUser {
                realm: OTHER,
                ..WRITER
            }),
        ] {
            assert_eq!(
                j.record(principal, DAY, admin(), |_| panic!()),
                Err(Error::Denied)
            );
        }
        let other = RealmUser {
            realm: OTHER,
            ..ACTOR
        };
        for (actor, target) in [
            (other, TARGET),
            (
                ACTOR,
                Target {
                    realm: OTHER,
                    ..TARGET
                },
            ),
            (
                ACTOR,
                Target {
                    kind: Resource::Realm,
                    ..TARGET
                },
            ),
        ] {
            let row = EventV1 {
                details: Details::Administrator {
                    actor,
                    target,
                    action: Action::Delete,
                },
                ..admin()
            };
            assert_eq!(
                j.record(Some(WRITER), DAY, row, |_| panic!()),
                Err(Error::Invalid)
            );
        }
        let row = EventV1 {
            outcome: Outcome::Failure,
            ..admin()
        };
        j.record(Some(WRITER), DAY, row, |_| true).unwrap();
        j.record(Some(WRITER), DAY, login(), |_| true).unwrap();
        let filter = Filter {
            class: Some(Class::Administration),
            actor: Some(ACTOR.user),
            target: Some(TARGET.id),
            action: Some(Action::Disable),
            outcome: Some(Outcome::Failure),
        };
        for principal in [
            None,
            Some(WRITER),
            Some(RealmUser {
                realm: OTHER,
                ..READER
            }),
        ] {
            assert!(matches!(
                j.search(principal, DAY, filter, 10, None),
                Err(Error::Denied)
            ));
        }
        let page = j.search(Some(READER), DAY, filter, 10, None).unwrap();
        assert!(page.events == [row] && page.next.is_none());
    }

    #[test]
    fn pagination_pins_sequence_but_never_extends_retention() {
        let mut j = journal();
        let all = Filter::default();
        for limit in [0, 101] {
            assert!(j.search(Some(READER), DAY, all, limit, None).is_err());
        }
        let a = login();
        let b = admin();
        for event in [a, b] {
            j.record(Some(WRITER), DAY, event, |_| true).unwrap();
        }
        let page = j.search(Some(READER), DAY, all, 1, None).unwrap();
        assert!(page.events == [a] && page.next.is_some());
        let cursor = page.next.as_ref();
        let changed = Filter {
            class: Some(Class::Authentication),
            ..all
        };
        assert!(j.search(Some(READER), DAY, changed, 1, cursor).is_err());
        let mut west = Journal::new(
            RealmUser {
                realm: OTHER,
                ..WRITER
            },
            RealmUser {
                realm: OTHER,
                ..READER
            },
            1,
        )
        .unwrap();
        assert!(west.search(Some(west.reader), DAY, all, 1, cursor).is_err());
        j.record(Some(WRITER), DAY, login(), |_| true).unwrap();
        let last = j.search(Some(READER), DAY, all, 1, cursor).unwrap();
        assert!(last.events == [b] && last.next.is_none());
        assert!(j
            .search(Some(READER), 2 * DAY, all, 1, cursor)
            .unwrap()
            .events
            .is_empty());
        assert!(j.entries.is_empty());
        assert!(j.advance(DAY).is_err());
        assert!(j.record(Some(WRITER), 2 * DAY, b, |_| panic!()).is_err());
    }

    #[test]
    fn concurrent_replay_and_conflicting_reuse() {
        let j = Mutex::new(journal());
        let event = admin();
        thread::scope(|s| {
            let workers = [(); 4].map(|_| {
                s.spawn(|| {
                    j.lock()
                        .unwrap()
                        .record(Some(WRITER), DAY, event, |_| true)
                        .unwrap()
                })
            });
            assert_eq!(
                workers
                    .into_iter()
                    .map(|worker| worker.join().unwrap())
                    .filter(|r| *r == Delivery::Recorded)
                    .count(),
                1
            );
        });
        let mut j = j.into_inner().unwrap();
        assert_eq!(j.entries.len(), 1);
        let altered = EventV1 {
            outcome: Outcome::Failure,
            ..event
        };
        assert_eq!(
            j.record(Some(WRITER), DAY, altered, |_| panic!()),
            Err(Error::Conflict)
        );
    }
}
