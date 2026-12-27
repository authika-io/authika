//! Redacted, versioned event forwarding to one SIEM (#232).
//!
//! Delivery is at least once and in order. The receiver must deduplicate on the
//! event ID. Nothing is dropped: a full queue refuses events so that the
//! upstream outbox keeps them.
use super::*;
use std::collections::VecDeque;

pub const VERSION: u8 = 1;
pub const BATCH: usize = 100;
const MAX_WAIT: u64 = 300;

#[derive(Clone, PartialEq, Eq)]
pub struct Record {
    pub id: Uuid,
    /// JSON without actor, agent, subject, audience or target identifiers.
    pub body: String,
}

/// What the sink reported for the whole batch.
pub enum Ack {
    Accepted,
    /// Timeout, lost response, throttling or a server failure.
    Retry,
    /// The sink refused the content or credentials. Retrying cannot help.
    Rejected,
}

fn redact(event: &EventV1) -> Record {
    let (class, extra) = match event.details {
        Details::Login { .. } => ("authentication", String::new()),
        Details::Administrator { action, target, .. } => (
            "administration",
            format!(
                ",\"action\":\"{}\",\"target_kind\":\"{}\"",
                export::action(action),
                export::resource(target.kind)
            ),
        ),
        Details::Agent(activity) => (
            "agent",
            format!(
                ",\"action\":\"{}\",\"target_kind\":\"resource\",\"phase\":\"{}\"",
                export::agent_action(activity.permission.action),
                export::phase(activity.phase)
            ),
        ),
    };
    Record {
        id: event.id,
        body: format!(
            "{{\"schema\":\"authika.audit.siem/{VERSION}\",\"realm\":\"{}\",\"id\":\"{}\",\
             \"at\":{},\"class\":\"{class}\",\"outcome\":\"{}\"{extra}}}",
            event.realm,
            event.id,
            event.at,
            export::outcome(event.outcome)
        ),
    }
}

pub struct Forwarder {
    writer: RealmUser,
    worker: RealmUser,
    queue: VecDeque<Record>,
    failures: u32,
    due: u64,
    halted: bool,
}

impl Forwarder {
    /// Version is the schema the receiver was configured for.
    pub fn new(writer: RealmUser, worker: RealmUser, version: u8) -> Result<Self, Error> {
        if version != VERSION
            || writer.realm.is_nil()
            || writer.realm != worker.realm
            || writer.user.is_nil()
            || worker.user.is_nil()
            || writer == worker
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            writer,
            worker,
            queue: VecDeque::new(),
            failures: 0,
            due: 0,
            halted: false,
        })
    }

    /// Records waiting for acknowledgement. Alert when this keeps growing.
    pub fn backlog(&self) -> usize {
        self.queue.len()
    }

    /// Earliest time of the next attempt.
    pub fn due(&self) -> u64 {
        self.due
    }

    pub fn enqueue(
        &mut self,
        caller: Option<RealmUser>,
        event: EventV1,
    ) -> Result<Delivery, Error> {
        if caller != Some(self.writer) || event.realm != self.writer.realm {
            return Err(Error::Denied);
        }
        if !event.valid() {
            return Err(Error::Invalid);
        }
        let record = redact(&event);
        if let Some(old) = self.queue.iter().find(|r| r.id == record.id) {
            return if *old == record {
                Ok(Delivery::Duplicate)
            } else {
                Err(Error::Conflict)
            };
        }
        if self.queue.len() >= CAPACITY {
            return Err(Error::Unavailable);
        }
        self.queue.push_back(record);
        Ok(Delivery::Recorded)
    }

    /// Send one batch and return how many records were acknowledged.
    pub fn flush(
        &mut self,
        caller: Option<RealmUser>,
        now: u64,
        send: impl FnOnce(&[Record]) -> Ack,
    ) -> Result<usize, Error> {
        if caller != Some(self.worker) {
            return Err(Error::Denied);
        }
        if self.halted {
            return Err(Error::Conflict);
        }
        if self.queue.is_empty() {
            return Ok(0);
        }
        if now < self.due {
            return Err(Error::Unavailable);
        }
        let count = self.queue.len().min(BATCH);
        match send(&self.queue.make_contiguous()[..count]) {
            Ack::Accepted => {
                self.queue.drain(..count);
                self.failures = 0;
                self.due = now;
                Ok(count)
            }
            Ack::Retry => {
                let wait = 1 << self.failures.min(9);
                self.due = now.saturating_add(MAX_WAIT.min(wait));
                self.failures = self.failures.saturating_add(1);
                Err(Error::Unavailable)
            }
            Ack::Rejected => {
                self.halted = true;
                Err(Error::Conflict)
            }
        }
    }

    /// Continue after an operator has corrected the receiver. Keeps every record.
    pub fn resume(&mut self, caller: Option<RealmUser>) -> Result<(), Error> {
        if caller != Some(self.worker) {
            return Err(Error::Denied);
        }
        self.halted = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::testing::*;
    use super::*;
    use std::{collections::HashMap, sync::Mutex, thread};

    const WORKER: RealmUser = person(8);
    fn forwarder() -> Forwarder {
        Forwarder::new(WRITER, WORKER, 1).unwrap()
    }
    /// A receiver that keeps one copy per event ID.
    #[derive(Default)]
    struct Receiver(HashMap<Uuid, String>, usize);
    impl Receiver {
        fn take(&mut self, batch: &[Record]) {
            for record in batch {
                self.1 += 1;
                self.0.insert(record.id, record.body.clone());
            }
        }
    }

    #[test]
    fn versioned_records_are_redacted() {
        let mut f = forwarder();
        f.enqueue(Some(WRITER), admin(1, DAY)).unwrap();
        f.enqueue(Some(WRITER), login(2, DAY)).unwrap();
        f.enqueue(Some(WRITER), agent(3, DAY)).unwrap();
        let mut bodies = Vec::new();
        f.flush(Some(WORKER), DAY, |batch| {
            bodies.extend(batch.iter().map(|r| r.body.clone()));
            Ack::Accepted
        })
        .unwrap();
        assert_eq!(
            bodies[0],
            "{\"schema\":\"authika.audit.siem/1\",\
             \"realm\":\"00000000-0000-0000-0000-000000000001\",\
             \"id\":\"00000000-0000-0000-0000-0000000003e9\",\"at\":86400,\
             \"class\":\"administration\",\"outcome\":\"success\",\
             \"action\":\"disable\",\"target_kind\":\"user\"}"
        );
        assert!(bodies[2].ends_with(
            "\"class\":\"agent\",\"outcome\":\"success\",\
             \"action\":\"write\",\"target_kind\":\"resource\",\"phase\":\"executed\"}"
        ));
        for body in bodies {
            for hidden in [
                ACTOR.user,
                TARGET,
                WRITER.user,
                WORKER.user,
                AGENT,
                AUDIENCE,
            ] {
                assert!(!body.contains(&hidden.to_string()));
            }
        }
        for version in [0, 2] {
            assert!(Forwarder::new(WRITER, WORKER, version).is_err());
        }
    }

    #[test]
    fn lost_ack_redelivers_the_same_ids_and_the_receiver_deduplicates() {
        let mut f = forwarder();
        for n in 1..=3 {
            f.enqueue(Some(WRITER), login(n, DAY)).unwrap();
        }
        let mut receiver = Receiver::default();
        assert_eq!(
            f.flush(Some(WORKER), DAY, |batch| {
                receiver.take(batch);
                Ack::Retry
            }),
            Err(Error::Unavailable)
        );
        assert_eq!(
            f.flush(Some(WORKER), DAY + 1, |batch| {
                receiver.take(batch);
                Ack::Accepted
            }),
            Ok(3)
        );
        assert_eq!((receiver.0.len(), receiver.1), (3, 6));
        assert_eq!(f.backlog(), 0);
        assert_eq!(f.flush(Some(WORKER), DAY + 1, |_| panic!()), Ok(0));
    }

    #[test]
    fn unavailable_sink_backs_off_without_dropping_records() {
        let mut f = forwarder();
        f.enqueue(Some(WRITER), login(1, DAY)).unwrap();
        let (mut now, mut waits) = (DAY, Vec::new());
        for _ in 0..11 {
            let start = now;
            assert!(f.flush(Some(WORKER), now, |_| Ack::Retry).is_err());
            // No call reaches the sink before the deadline.
            while f.due() > now {
                assert!(f.flush(Some(WORKER), now, |_| panic!()).is_err());
                now = f.due();
            }
            waits.push(now - start);
        }
        assert_eq!(waits, [1, 2, 4, 8, 16, 32, 64, 128, 256, 300, 300]);
        assert_eq!(f.flush(Some(WORKER), now, |_| Ack::Accepted), Ok(1));
        f.enqueue(Some(WRITER), login(2, DAY)).unwrap();
        assert!(f.flush(Some(WORKER), now, |_| Ack::Retry).is_err());
        assert_eq!(f.due(), now + 1);
    }

    #[test]
    fn rejection_halts_until_an_operator_resumes() {
        let mut f = forwarder();
        f.enqueue(Some(WRITER), login(1, DAY)).unwrap();
        assert_eq!(
            f.flush(Some(WORKER), DAY, |_| Ack::Rejected),
            Err(Error::Conflict)
        );
        assert_eq!(
            f.flush(Some(WORKER), 2 * DAY, |_| panic!()),
            Err(Error::Conflict)
        );
        assert_eq!(f.resume(Some(WRITER)), Err(Error::Denied));
        assert_eq!(f.backlog(), 1);
        f.resume(Some(WORKER)).unwrap();
        assert_eq!(f.flush(Some(WORKER), 2 * DAY, |_| Ack::Accepted), Ok(1));
    }

    #[test]
    fn rejects_foreign_malformed_conflicting_and_excess_records() {
        let mut f = forwarder();
        for caller in [None, Some(WORKER), Some(foreign(WRITER))] {
            assert_eq!(f.enqueue(caller, login(1, DAY)), Err(Error::Denied));
        }
        for caller in [None, Some(WRITER), Some(foreign(WORKER))] {
            assert_eq!(f.flush(caller, DAY, |_| panic!()), Err(Error::Denied));
        }
        let west = EventV1 {
            realm: WEST,
            ..login(1, DAY)
        };
        assert_eq!(f.enqueue(Some(WRITER), west), Err(Error::Denied));
        let bad = EventV1 {
            id: Uuid::nil(),
            ..login(1, DAY)
        };
        assert_eq!(f.enqueue(Some(WRITER), bad), Err(Error::Invalid));
        for n in 1..=CAPACITY as u128 {
            f.enqueue(Some(WRITER), login(n, DAY)).unwrap();
        }
        assert_eq!(
            f.enqueue(Some(WRITER), login(1, DAY)),
            Ok(Delivery::Duplicate)
        );
        assert_eq!(f.enqueue(Some(WRITER), admin(1, DAY)), Err(Error::Conflict));
        assert_eq!(
            f.enqueue(Some(WRITER), login(9999, DAY)),
            Err(Error::Unavailable)
        );
        assert_eq!(
            f.flush(Some(WORKER), DAY, |batch| {
                assert_eq!(batch.len(), BATCH);
                Ack::Accepted
            }),
            Ok(BATCH)
        );
        // Capacity recovers after delivery.
        f.enqueue(Some(WRITER), login(9999, DAY)).unwrap();
    }

    #[test]
    fn concurrent_workers_never_split_a_batch() {
        let f = Mutex::new(forwarder());
        for n in 1..=250 {
            f.lock()
                .unwrap()
                .enqueue(Some(WRITER), login(n, DAY))
                .unwrap();
        }
        let receiver = Mutex::new(Receiver::default());
        thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    f.lock()
                        .unwrap()
                        .flush(Some(WORKER), DAY, |batch| {
                            receiver.lock().unwrap().take(batch);
                            Ack::Accepted
                        })
                        .unwrap()
                });
            }
        });
        let receiver = receiver.into_inner().unwrap();
        assert_eq!((receiver.0.len(), receiver.1), (250, 250));
    }
}
