//! Explainable, bounded risk signals for one realm's logins (#233).
//!
//! The result is advice, for example to request step-up authentication. It must
//! never be the sole reason to lock an account or allow a login. Inputs are audit
//! events and a yes or no device answer. No address, location or user agent.
use crate::{
    audit_events::{Details, Error, EventV1, Outcome},
    organization::RealmUser,
};
use std::collections::VecDeque;
use uuid::Uuid;

/// Seconds of history considered.
pub const WINDOW: u64 = 900;
/// Oldest acceptable feed confirmation in seconds.
pub const MAX_LAG: u64 = 60;
pub const REPEATED: u32 = 5;
pub const BROAD: u32 = 10;
const LIMIT: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signal {
    /// Failed logins for this account within the window.
    RepeatedFailures {
        count: u32,
    },
    /// The account then signed in, which may be a guessed password.
    SuccessAfterFailures,
    /// Failures spread over many accounts in the realm.
    BroadFailures {
        accounts: u32,
    },
    UnfamiliarDevice,
}

impl Signal {
    /// Fixed weights that sum to 100.
    pub fn weight(self) -> u8 {
        match self {
            Self::RepeatedFailures { .. } => 40,
            Self::SuccessAfterFailures | Self::BroadFailures { .. } | Self::UnfamiliarDevice => 20,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Input {
    History,
    Device,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Low,
    Elevated,
    High,
    /// Too little evidence to call the login low risk.
    Inconclusive,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Assessment {
    pub level: Level,
    pub score: u8,
    /// The score is exactly the sum of these weights.
    pub reasons: Vec<Signal>,
    pub missing: Vec<Input>,
}

#[derive(Clone, Copy)]
pub struct Context {
    /// None when the device check is unavailable or the user declined it.
    pub familiar_device: Option<bool>,
}

struct Login {
    at: u64,
    id: Uuid,
    subject: Option<Uuid>,
    succeeded: bool,
}

pub struct Detector {
    feed: RealmUser,
    analyst: RealmUser,
    history: VecDeque<Login>,
    /// History is complete from here on.
    since: u64,
    confirmed: Option<u64>,
    observed: u64,
}

impl Detector {
    pub fn new(feed: RealmUser, analyst: RealmUser, now: u64) -> Result<Self, Error> {
        if feed.realm.is_nil()
            || feed.realm != analyst.realm
            || feed.user.is_nil()
            || analyst.user.is_nil()
            || feed == analyst
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            feed,
            analyst,
            history: VecDeque::new(),
            since: now,
            confirmed: None,
            observed: now,
        })
    }

    /// Call from a trusted scheduler to erase old history on idle realms.
    pub fn advance(&mut self, now: u64) -> Result<(), Error> {
        if now < self.observed {
            return Err(Error::Invalid);
        }
        self.observed = now;
        self.history.retain(|login| now - login.at < WINDOW);
        Ok(())
    }

    /// The feed has delivered every event up to now.
    pub fn caught_up(&mut self, caller: Option<RealmUser>, now: u64) -> Result<(), Error> {
        if caller != Some(self.feed) {
            return Err(Error::Denied);
        }
        self.advance(now)?;
        self.confirmed = Some(now);
        Ok(())
    }

    pub fn observe(
        &mut self,
        caller: Option<RealmUser>,
        now: u64,
        event: EventV1,
    ) -> Result<(), Error> {
        if caller != Some(self.feed) || event.realm != self.feed.realm {
            return Err(Error::Denied);
        }
        self.advance(now)?;
        let Details::Login { subject } = event.details else {
            return Err(Error::Invalid);
        };
        if !event.valid() || event.at > now {
            return Err(Error::Invalid);
        }
        if now - event.at >= WINDOW || self.history.iter().any(|login| login.id == event.id) {
            return Ok(());
        }
        if self.history.len() >= LIMIT {
            self.since = now;
            return Err(Error::Unavailable);
        }
        self.history.push_back(Login {
            at: event.at,
            id: event.id,
            subject: subject.map(|s| s.user),
            succeeded: event.outcome == Outcome::Success,
        });
        Ok(())
    }

    /// The caller resolves the subject from the current login, never from input.
    pub fn assess(
        &mut self,
        caller: Option<RealmUser>,
        now: u64,
        subject: RealmUser,
        context: Context,
    ) -> Result<Assessment, Error> {
        if caller != Some(self.analyst) || subject.realm != self.analyst.realm {
            return Err(Error::Denied);
        }
        self.advance(now)?;
        let (mut reasons, mut missing) = (Vec::new(), Vec::new());
        if now - self.since < WINDOW || self.confirmed.is_none_or(|at| now - at > MAX_LAG) {
            missing.push(Input::History);
        }
        let mine = |login: &&Login| login.subject == Some(subject.user);
        let failures = || self.history.iter().filter(|login| !login.succeeded);
        let count = failures().filter(mine).count() as u32;
        if count >= REPEATED {
            reasons.push(Signal::RepeatedFailures { count });
            let last = failures().filter(mine).map(|login| login.at).max();
            if self
                .history
                .iter()
                .filter(mine)
                .any(|login| login.succeeded && Some(login.at) >= last)
            {
                reasons.push(Signal::SuccessAfterFailures);
            }
        }
        let mut accounts: Vec<_> = failures().filter_map(|login| login.subject).collect();
        accounts.sort_unstable();
        accounts.dedup();
        let accounts = accounts.len() as u32;
        if accounts >= BROAD {
            reasons.push(Signal::BroadFailures { accounts });
        }
        match context.familiar_device {
            Some(false) => reasons.push(Signal::UnfamiliarDevice),
            Some(true) => (),
            None => missing.push(Input::Device),
        }
        let score = reasons.iter().map(|signal| signal.weight()).sum();
        let level = match score {
            70.. => Level::High,
            40.. => Level::Elevated,
            _ if !missing.is_empty() => Level::Inconclusive,
            _ => Level::Low,
        };
        Ok(Assessment {
            level,
            score,
            reasons,
            missing,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit_events::{testing::*, Outcome};
    use std::{sync::Mutex, thread};

    const NOW: u64 = 100_000;
    const FEED: RealmUser = WRITER;
    const ANALYST: RealmUser = READER;
    const KNOWN: Context = Context {
        familiar_device: Some(true),
    };
    const NEW: Context = Context {
        familiar_device: Some(false),
    };
    fn ready() -> Detector {
        let mut d = Detector::new(FEED, ANALYST, NOW - WINDOW).unwrap();
        d.caught_up(Some(FEED), NOW).unwrap();
        d
    }
    fn failure(id: u128, at: u64, subject: Option<RealmUser>) -> EventV1 {
        EventV1 {
            outcome: Outcome::Failure,
            details: Details::Login { subject },
            ..login(id, at)
        }
    }
    fn feed(d: &mut Detector, events: impl IntoIterator<Item = EventV1>) {
        for event in events {
            d.observe(Some(FEED), NOW, event).unwrap();
        }
    }
    fn assess(d: &mut Detector, context: Context) -> Assessment {
        d.assess(Some(ANALYST), NOW, ACTOR, context).unwrap()
    }

    #[test]
    fn ordinary_mistakes_and_a_new_device_stay_low() {
        let mut d = ready();
        assert_eq!(assess(&mut d, KNOWN).level, Level::Low);
        feed(
            &mut d,
            (0..u128::from(REPEATED) - 1).map(|n| failure(n, NOW, Some(ACTOR))),
        );
        feed(&mut d, [login(50, NOW)]);
        let result = assess(&mut d, KNOWN);
        assert_eq!((result.level, result.score), (Level::Low, 0));
        assert!(result.reasons.is_empty());
        let result = assess(&mut d, NEW);
        assert_eq!((result.level, result.score), (Level::Low, 20));
        assert_eq!(result.reasons, [Signal::UnfamiliarDevice]);
    }

    #[test]
    fn scores_are_the_sum_of_the_listed_reasons() {
        let mut d = ready();
        feed(
            &mut d,
            (0..u128::from(REPEATED)).map(|n| failure(n, NOW - 9, Some(ACTOR))),
        );
        let repeated = Signal::RepeatedFailures { count: REPEATED };
        let result = assess(&mut d, KNOWN);
        assert_eq!((result.level, result.score), (Level::Elevated, 40));
        assert_eq!(result.reasons, [repeated]);
        feed(&mut d, [login(50, NOW)]);
        let result = assess(&mut d, NEW);
        assert_eq!((result.level, result.score), (Level::High, 80));
        assert_eq!(
            result.reasons,
            [
                repeated,
                Signal::SuccessAfterFailures,
                Signal::UnfamiliarDevice
            ]
        );
        // Another account in the realm is unaffected.
        let other = d.assess(Some(ANALYST), NOW, person(70), KNOWN).unwrap();
        assert_eq!(other.level, Level::Low);
    }

    #[test]
    fn broad_failures_alone_never_flag_every_account() {
        let mut d = ready();
        feed(
            &mut d,
            (0..u128::from(BROAD)).map(|n| failure(n, NOW, Some(person(100 + n)))),
        );
        let result = assess(&mut d, KNOWN);
        assert_eq!((result.level, result.score), (Level::Low, 20));
        assert_eq!(result.reasons, [Signal::BroadFailures { accounts: BROAD }]);
        assert_eq!(assess(&mut d, NEW).level, Level::Elevated);
        // Attempts without a resolved account cannot be attributed.
        let mut d = ready();
        feed(&mut d, (0..90).map(|n| failure(n, NOW, None)));
        assert_eq!(assess(&mut d, KNOWN).score, 0);
    }

    #[test]
    fn missing_inputs_are_reported_and_never_look_safe() {
        let unknown = Context {
            familiar_device: None,
        };
        let result = assess(&mut ready(), unknown);
        assert_eq!(result.level, Level::Inconclusive);
        assert_eq!(result.missing, [Input::Device]);
        // The feed started inside the window, so history is incomplete.
        let mut d = Detector::new(FEED, ANALYST, NOW - 5).unwrap();
        d.caught_up(Some(FEED), NOW).unwrap();
        assert_eq!(assess(&mut d, KNOWN).missing, [Input::History]);
        // The feed stopped, then recovered.
        let mut d = ready();
        let later = NOW + MAX_LAG + 1;
        let stale = d.assess(Some(ANALYST), later, ACTOR, KNOWN).unwrap();
        assert_eq!(stale.level, Level::Inconclusive);
        d.caught_up(Some(FEED), later).unwrap();
        let fresh = d.assess(Some(ANALYST), later, ACTOR, KNOWN).unwrap();
        assert_eq!(fresh.level, Level::Low);
        // Evidence still counts when other inputs are missing.
        let mut d = ready();
        feed(
            &mut d,
            (0..u128::from(REPEATED)).map(|n| failure(n, NOW, Some(ACTOR))),
        );
        assert_eq!(assess(&mut d, unknown).level, Level::Elevated);
    }

    #[test]
    fn history_is_bounded_in_time_and_size() {
        let mut d = ready();
        feed(
            &mut d,
            (0..u128::from(REPEATED)).map(|n| failure(n, NOW, Some(ACTOR))),
        );
        let later = NOW + WINDOW;
        d.caught_up(Some(FEED), later).unwrap();
        let result = d.assess(Some(ANALYST), later, ACTOR, KNOWN).unwrap();
        assert_eq!((result.score, d.history.len()), (0, 0));

        let mut d = ready();
        feed(
            &mut d,
            (0..LIMIT as u128).map(|n| failure(n, NOW, Some(person(500 + n)))),
        );
        assert_eq!(
            d.observe(Some(FEED), NOW, failure(9999, NOW, None)),
            Err(Error::Unavailable)
        );
        assert_eq!(assess(&mut d, KNOWN).missing, [Input::History]);
        // Dropped history stays missing until it would have expired.
        let later = NOW + WINDOW;
        d.caught_up(Some(FEED), later).unwrap();
        let result = d.assess(Some(ANALYST), later, ACTOR, KNOWN).unwrap();
        assert!(result.missing.is_empty());
    }

    #[test]
    fn refuses_other_principals_realms_and_malformed_events() {
        let mut d = ready();
        for caller in [None, Some(ANALYST), Some(foreign(FEED))] {
            assert_eq!(d.observe(caller, NOW, login(1, NOW)), Err(Error::Denied));
            assert_eq!(d.caught_up(caller, NOW), Err(Error::Denied));
        }
        for (caller, subject) in [
            (None, ACTOR),
            (Some(FEED), ACTOR),
            (Some(foreign(ANALYST)), ACTOR),
            (Some(ANALYST), foreign(ACTOR)),
        ] {
            assert_eq!(
                d.assess(caller, NOW, subject, KNOWN).err(),
                Some(Error::Denied)
            );
        }
        for bad in [
            admin(1, NOW),
            login(1, NOW + 1),
            EventV1 {
                id: Uuid::nil(),
                ..login(1, NOW)
            },
        ] {
            assert_eq!(d.observe(Some(FEED), NOW, bad), Err(Error::Invalid));
        }
        let west = EventV1 {
            realm: WEST,
            ..login(1, NOW)
        };
        assert_eq!(d.observe(Some(FEED), NOW, west), Err(Error::Denied));
        assert_eq!(d.caught_up(Some(FEED), NOW - 1), Err(Error::Invalid));
        assert!(Detector::new(FEED, FEED, NOW).is_err());
        let text = format!("{:?}", assess(&mut d, NEW));
        assert!(!text.contains(&ACTOR.user.to_string()));
    }

    #[test]
    fn concurrent_redelivery_does_not_inflate_a_score() {
        let d = Mutex::new(ready());
        thread::scope(|s| {
            for _ in 0..REPEATED {
                s.spawn(|| {
                    d.lock()
                        .unwrap()
                        .observe(Some(FEED), NOW, failure(1, NOW, Some(ACTOR)))
                        .unwrap();
                });
            }
        });
        assert_eq!(assess(&mut d.into_inner().unwrap(), KNOWN).score, 0);
    }
}
