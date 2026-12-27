//! Synthetic principals and events shared by the audit tests.
use super::*;
use crate::agents::{authorization::Permission, machine::Machine};

pub const REALM: Uuid = Uuid::from_u128(1);
pub const WEST: Uuid = Uuid::from_u128(99);
pub const fn person(id: u128) -> RealmUser {
    RealmUser {
        realm: REALM,
        user: Uuid::from_u128(id),
    }
}
pub const fn foreign(user: RealmUser) -> RealmUser {
    RealmUser {
        realm: WEST,
        user: user.user,
    }
}
pub const WRITER: RealmUser = person(2);
pub const READER: RealmUser = person(3);
pub const ACTOR: RealmUser = person(4);
pub const CUSTODIAN: RealmUser = person(5);
pub const TARGET: Uuid = Uuid::from_u128(6);
pub const AGENT: Uuid = Uuid::from_u128(10);
pub const AUDIENCE: Uuid = Uuid::from_u128(11);

pub fn login(id: u128, at: u64) -> EventV1 {
    EventV1 {
        realm: REALM,
        id: Uuid::from_u128(1000 + id),
        at,
        outcome: Outcome::Success,
        details: Details::Login {
            subject: Some(ACTOR),
        },
    }
}

pub fn admin(id: u128, at: u64) -> EventV1 {
    EventV1 {
        details: Details::Administrator {
            actor: ACTOR,
            target: Target {
                realm: REALM,
                kind: Resource::User,
                id: TARGET,
            },
            action: Action::Disable,
        },
        ..login(id, at)
    }
}

pub fn agent(id: u128, at: u64) -> EventV1 {
    EventV1 {
        details: Details::Agent(Activity {
            agent: Machine {
                realm: REALM,
                id: AGENT,
            },
            delegator: ACTOR,
            permission: Permission {
                audience: AUDIENCE,
                action: authorization::Action::Write,
                resource: TARGET,
            },
            phase: Phase::Executed,
        }),
        ..login(id, at)
    }
}

pub fn journal(days: u16) -> Journal {
    Journal::new(WRITER, READER, days)
        .and_then(|j| j.with_custodian(CUSTODIAN))
        .unwrap()
}

pub fn fill(journal: &mut Journal, now: u64, events: &[EventV1]) {
    for event in events {
        assert_eq!(
            journal.record(Some(WRITER), now, *event, |_| true),
            Ok(Delivery::Recorded)
        );
    }
}
