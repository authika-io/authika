//! Hash-chained audit records with externally anchored checkpoints (#231).
//!
//! The chain only makes changes evident. Anyone able to rewrite every record can
//! also recompute it, so keep checkpoints where the record store cannot write.
//! Uses SHA-256 from the existing `sha2` dependency. Needs human review.
use super::*;
use sha2::{Digest, Sha256};

const GENESIS: &[u8] = b"authika.audit.chain/1/genesis";
const LINK: &[u8] = b"authika.audit.chain/1/link";

/// Everything up to and including `sequence`. Zero means an empty chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub realm: Uuid,
    pub sequence: u64,
    pub digest: [u8; 32],
}

#[derive(Clone, Copy)]
pub struct Sealed {
    pub sequence: u64,
    pub event: EventV1,
    pub digest: [u8; 32],
}

/// The first position that cannot be trusted. Never contains record content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Checkpoints from another realm or in the wrong order.
    Scope,
    Missing(u64),
    Altered(u64),
    Reordered(u64),
    Unexpected(u64),
}

/// Fixed-width, tagged fields. Changing this layout needs a new chain version.
/// A new event kind takes an unused tag and leaves existing digests unchanged.
fn link(previous: &[u8; 32], sequence: u64, event: &EventV1) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(LINK);
    hash.update(previous);
    hash.update(sequence.to_be_bytes());
    hash.update([EventV1::SCHEMA_VERSION]);
    hash.update(event.realm.as_bytes());
    hash.update(event.id.as_bytes());
    hash.update(event.at.to_be_bytes());
    hash.update([match event.outcome {
        Outcome::Success => 1,
        Outcome::Failure => 2,
    }]);
    match event.details {
        Details::Login { subject: None } => hash.update([1]),
        Details::Login {
            subject: Some(subject),
        } => {
            hash.update([2]);
            hash.update(subject.realm.as_bytes());
            hash.update(subject.user.as_bytes());
        }
        Details::Administrator {
            actor,
            target,
            action,
        } => {
            hash.update([3]);
            hash.update(actor.realm.as_bytes());
            hash.update(actor.user.as_bytes());
            hash.update(target.realm.as_bytes());
            hash.update([match target.kind {
                Resource::Realm => 1,
                Resource::User => 2,
                Resource::Client => 3,
                Resource::Role => 4,
            }]);
            hash.update(target.id.as_bytes());
            hash.update([match action {
                Action::Create => 1,
                Action::Update => 2,
                Action::Disable => 3,
                Action::Delete => 4,
                Action::Grant => 5,
                Action::Revoke => 6,
            }]);
        }
        Details::Agent(activity) => {
            hash.update([4]);
            hash.update(activity.agent.realm.as_bytes());
            hash.update(activity.agent.id.as_bytes());
            hash.update(activity.delegator.realm.as_bytes());
            hash.update(activity.delegator.user.as_bytes());
            hash.update(activity.permission.audience.as_bytes());
            hash.update([match activity.permission.action {
                authorization::Action::Read => 1,
                authorization::Action::Write => 2,
                authorization::Action::Delete => 3,
                authorization::Action::Invoke => 4,
            }]);
            hash.update(activity.permission.resource.as_bytes());
            hash.update([match activity.phase {
                Phase::Decided => 1,
                Phase::Executed => 2,
            }]);
        }
    }
    hash.finalize().into()
}

/// Walk contiguous records from a trusted checkpoint and return the last position.
fn walk(base: &Checkpoint, records: &[Sealed]) -> Result<Checkpoint, Fault> {
    let mut at = *base;
    for (index, record) in records.iter().enumerate() {
        let expected = at.sequence.checked_add(1).ok_or(Fault::Scope)?;
        if record.sequence != expected {
            let later = records[index..].iter().any(|r| r.sequence == expected);
            return Err(if later {
                Fault::Reordered(expected)
            } else if record.sequence < expected {
                Fault::Unexpected(expected)
            } else {
                Fault::Missing(expected)
            });
        }
        let digest = link(&at.digest, expected, &record.event);
        if record.event.realm != base.realm || digest != record.digest {
            return Err(Fault::Altered(expected));
        }
        at = Checkpoint {
            sequence: expected,
            digest,
            ..at
        };
    }
    Ok(at)
}

/// Both checkpoints must come from the trusted anchor, not from the record store.
pub fn verify(start: &Checkpoint, records: &[Sealed], end: &Checkpoint) -> Result<(), Fault> {
    if start.realm != end.realm || start.sequence > end.sequence {
        return Err(Fault::Scope);
    }
    let reached = walk(start, records)?;
    if reached.sequence < end.sequence {
        return Err(Fault::Missing(reached.sequence + 1));
    }
    if reached.sequence > end.sequence {
        return Err(Fault::Unexpected(end.sequence + 1));
    }
    if reached.digest != end.digest {
        return Err(Fault::Altered(end.sequence));
    }
    Ok(())
}

/// The single writer for one realm.
pub struct Chain {
    head: Checkpoint,
}

impl Chain {
    pub fn genesis(realm: Uuid) -> Result<Self, Error> {
        if realm.is_nil() {
            return Err(Error::Invalid);
        }
        let digest = Sha256::new()
            .chain_update(GENESIS)
            .chain_update(realm.as_bytes())
            .finalize()
            .into();
        Ok(Self {
            head: Checkpoint {
                realm,
                sequence: 0,
                digest,
            },
        })
    }

    /// Reload every record stored after a trusted checkpoint, including one whose
    /// acknowledgement was lost. A failed check must stop ingestion.
    pub fn resume(trusted: &Checkpoint, records: &[Sealed]) -> Result<Self, Fault> {
        Ok(Self {
            head: walk(trusted, records)?,
        })
    }

    /// Send this to separately controlled storage on a schedule.
    pub fn checkpoint(&self) -> Checkpoint {
        self.head
    }

    /// Persist must insert atomically and refuse an existing realm and sequence.
    /// After a failure, resume from storage before appending again.
    pub fn append(
        &mut self,
        event: EventV1,
        persist: impl FnOnce(&Sealed) -> bool,
    ) -> Result<(), Error> {
        if !event.valid() || event.realm != self.head.realm {
            return Err(Error::Invalid);
        }
        let sequence = self
            .head
            .sequence
            .checked_add(1)
            .ok_or(Error::Unavailable)?;
        let digest = link(&self.head.digest, sequence, &event);
        if !persist(&Sealed {
            sequence,
            event,
            digest,
        }) {
            return Err(Error::Unavailable);
        }
        self.head.sequence = sequence;
        self.head.digest = digest;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::testing::*;
    use super::*;
    use std::{sync::Mutex, thread};

    fn chain(count: u128) -> (Checkpoint, Vec<Sealed>, Checkpoint) {
        let mut chain = Chain::genesis(REALM).unwrap();
        let start = chain.checkpoint();
        let mut rows = Vec::new();
        for n in 1..=count {
            chain
                .append(login(n, DAY), |row| {
                    rows.push(*row);
                    true
                })
                .unwrap();
        }
        (start, rows, chain.checkpoint())
    }

    #[test]
    fn intact_records_verify_from_any_trusted_checkpoint() {
        let (start, rows, end) = chain(4);
        assert_eq!(verify(&start, &rows, &end), Ok(()));
        // Retention may erase a prefix once a later checkpoint is trusted.
        let middle = Checkpoint {
            realm: REALM,
            sequence: 2,
            digest: rows[1].digest,
        };
        assert_eq!(verify(&middle, &rows[2..], &end), Ok(()));
        assert_eq!(verify(&end, &[], &end), Ok(()));
    }

    #[test]
    fn detects_missing_altered_and_reordered_records() {
        let (start, rows, end) = chain(4);
        for gap in 0..4 {
            let mut missing = rows.clone();
            missing.remove(gap);
            assert_eq!(
                verify(&start, &missing, &end),
                Err(Fault::Missing(gap as u64 + 1))
            );
        }
        for changed in [
            EventV1 {
                outcome: Outcome::Failure,
                ..rows[1].event
            },
            EventV1 {
                at: DAY + 1,
                ..rows[1].event
            },
            EventV1 {
                id: Uuid::from_u128(77),
                ..rows[1].event
            },
            EventV1 {
                details: Details::Login {
                    subject: Some(READER),
                },
                ..rows[1].event
            },
            admin(2, DAY),
        ] {
            let mut altered = rows.clone();
            altered[1].event = changed;
            assert_eq!(verify(&start, &altered, &end), Err(Fault::Altered(2)));
        }
        let mut swapped = rows.clone();
        swapped.swap(1, 2);
        assert_eq!(verify(&start, &swapped, &end), Err(Fault::Reordered(2)));
        // Renumbering the swapped rows does not hide the change.
        swapped[1].sequence = 2;
        swapped[2].sequence = 3;
        assert_eq!(verify(&start, &swapped, &end), Err(Fault::Altered(2)));
        let mut extra = rows.clone();
        extra.push(rows[3]);
        assert_eq!(verify(&start, &extra, &end), Err(Fault::Unexpected(5)));
    }

    #[test]
    fn rewritten_history_fails_against_the_external_checkpoint() {
        let (start, _, end) = chain(3);
        let mut forged = Chain::genesis(REALM).unwrap();
        let mut rows = Vec::new();
        for event in [login(1, DAY), login(8, DAY), login(3, DAY)] {
            forged
                .append(event, |row| {
                    rows.push(*row);
                    true
                })
                .unwrap();
        }
        assert_eq!(verify(&start, &rows, &forged.checkpoint()), Ok(()));
        assert_eq!(verify(&start, &rows, &end), Err(Fault::Altered(3)));
    }

    #[test]
    fn every_administrative_field_is_bound() {
        let mut seen = std::collections::HashSet::new();
        for kind in [
            Resource::Realm,
            Resource::User,
            Resource::Client,
            Resource::Role,
        ] {
            for action in [
                Action::Create,
                Action::Update,
                Action::Disable,
                Action::Delete,
                Action::Grant,
                Action::Revoke,
            ] {
                let event = EventV1 {
                    details: Details::Administrator {
                        actor: ACTOR,
                        action,
                        target: Target {
                            realm: REALM,
                            kind,
                            id: if kind == Resource::Realm {
                                REALM
                            } else {
                                TARGET
                            },
                        },
                    },
                    ..login(1, DAY)
                };
                let mut chain = Chain::genesis(REALM).unwrap();
                chain.append(event, |_| true).unwrap();
                assert!(seen.insert(chain.checkpoint().digest));
            }
        }
    }

    #[test]
    fn every_agent_field_is_bound() {
        let Details::Agent(base) = agent(1, DAY).details else {
            panic!()
        };
        let other = Uuid::from_u128(500);
        let mut changed = vec![base; 5];
        changed[1].agent.id = other;
        changed[2].delegator.user = other;
        changed[3].permission.audience = other;
        changed[4].permission.resource = other;
        for action in [
            authorization::Action::Read,
            authorization::Action::Delete,
            authorization::Action::Invoke,
        ] {
            let mut activity = base;
            activity.permission.action = action;
            changed.push(activity);
        }
        let mut decided = base;
        decided.phase = Phase::Decided;
        changed.push(decided);
        let total = changed.len();
        let digests: std::collections::HashSet<_> = changed
            .into_iter()
            .map(|activity| {
                let mut chain = Chain::genesis(REALM).unwrap();
                let event = EventV1 {
                    details: Details::Agent(activity),
                    ..login(1, DAY)
                };
                chain.append(event, |_| true).unwrap();
                chain.checkpoint().digest
            })
            .collect();
        assert_eq!(digests.len(), total);
    }

    #[test]
    fn scope_and_malformed_input_are_refused() {
        assert!(Chain::genesis(Uuid::nil()).is_err());
        let (start, rows, end) = chain(2);
        let west = Chain::genesis(WEST).unwrap().checkpoint();
        assert_ne!(west.digest, start.digest);
        assert_eq!(verify(&west, &rows, &end), Err(Fault::Scope));
        assert_eq!(verify(&end, &rows, &start), Err(Fault::Scope));
        let mut chain = Chain::genesis(REALM).unwrap();
        for bad in [
            EventV1 {
                realm: WEST,
                ..login(1, DAY)
            },
            EventV1 {
                id: Uuid::nil(),
                ..login(1, DAY)
            },
        ] {
            assert_eq!(chain.append(bad, |_| panic!()), Err(Error::Invalid));
        }
    }

    #[test]
    fn outage_leaves_the_head_and_restart_resumes_after_a_lost_ack() {
        let mut chain = Chain::genesis(REALM).unwrap();
        let start = chain.checkpoint();
        let mut stored = Vec::new();
        // The store committed but its acknowledgement was lost.
        assert_eq!(
            chain.append(login(1, DAY), |row| {
                stored.push(*row);
                false
            }),
            Err(Error::Unavailable)
        );
        assert_eq!(chain.checkpoint(), start);
        let mut resumed = Chain::resume(&start, &stored).unwrap();
        resumed
            .append(login(2, DAY), |row| {
                stored.push(*row);
                true
            })
            .unwrap();
        assert_eq!(verify(&start, &stored, &resumed.checkpoint()), Ok(()));
        stored[0].event.at += 1;
        assert!(matches!(
            Chain::resume(&start, &stored),
            Err(Fault::Altered(1))
        ));
    }

    #[test]
    fn journal_and_chain_accept_concurrent_events_together() {
        let state = Mutex::new((journal(1), Chain::genesis(REALM).unwrap(), Vec::new()));
        thread::scope(|s| {
            for n in 0..8 {
                let state = &state;
                s.spawn(move || {
                    let mut guard = state.lock().unwrap();
                    let (journal, chain, rows) = &mut *guard;
                    // Each event is delivered twice.
                    journal
                        .record(Some(WRITER), DAY, login(n / 2, DAY), |event| {
                            chain
                                .append(*event, |row| {
                                    rows.push(*row);
                                    true
                                })
                                .is_ok()
                        })
                        .unwrap();
                });
            }
        });
        let (_, chain, rows) = state.into_inner().unwrap();
        assert_eq!(rows.len(), 4);
        let start = Chain::genesis(REALM).unwrap().checkpoint();
        assert_eq!(verify(&start, &rows, &chain.checkpoint()), Ok(()));
    }
}
