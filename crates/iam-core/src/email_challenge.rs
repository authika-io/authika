//! Synthetic email proofs for a single authorized server-side transaction.
//! Do not treat possession of a mailbox as phishing-resistant authentication.
use crate::{
    activation::{Binding as Recipient, Challenge, Delivery},
    flow::Binding,
    password_policy::history::Denied,
    realm::RealmState,
};
use std::time::{Duration, Instant};

const LIFE: Duration = Duration::from_secs(300);
const GUESSES: u8 = 3;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    EmailOtp,
    Passwordless,
}

/// Server-selected immutable interaction and purpose, never supplied by mail.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Transaction {
    pub flow: Binding,
    pub purpose: Purpose,
}

struct Pending {
    verifier: Challenge,
    delivery: Option<Delivery>,
    recipient: Option<Recipient>,
    remaining: u8,
}

pub struct EmailChallenge {
    transaction: Transaction,
    started: Instant,
    pending: Option<Pending>,
}

impl EmailChallenge {
    /// Start before looking up an account, for every admitted interaction.
    /// The caller stores one authoritative instance per transaction and always
    /// returns the same generic acknowledgement before resolving a recipient.
    pub fn begin(
        transaction: Transaction,
        state: RealmState,
        now: Instant,
    ) -> Result<Self, Denied> {
        let flow = transaction.flow;
        if flow.realm.is_nil()
            || flow.client.is_nil()
            || flow.interaction.is_nil()
            || state.require_active().is_err()
        {
            return Err(Denied);
        }
        let (verifier, delivery) = Challenge::issue(now)?;
        Ok(Self {
            transaction,
            started: now,
            pending: Some(Pending {
                verifier,
                delivery: Some(delivery),
                recipient: None,
                remaining: GUESSES,
            }),
        })
    }

    fn live(&mut self, now: Instant) -> Result<&mut Pending, Denied> {
        if now
            .checked_duration_since(self.started)
            .is_none_or(|age| age >= LIFE)
        {
            self.pending = None;
        }
        self.pending.as_mut().ok_or(Denied)
    }

    /// Asynchronous trusted worker. None covers absent, unauthorized, disabled
    /// or unverified recipients and directory outages. Never use a caller's
    /// destination. A failed or ambiguous enqueue cannot authorize a sign-in.
    pub fn dispatch(
        &mut self,
        transaction: Transaction,
        state: RealmState,
        recipient: Option<Recipient>,
        now: Instant,
        queue: impl FnOnce(Recipient, Delivery) -> Result<(), Denied>,
    ) {
        if transaction != self.transaction {
            return;
        }
        let Ok(pending) = self.live(now) else {
            return;
        };
        let Some(delivery) = pending.delivery.take() else {
            return;
        };
        let Some(target) = recipient else {
            return;
        };
        if target.account.realm == transaction.flow.realm
            && target.validate(state).is_ok()
            && queue(target, delivery).is_ok()
        {
            pending.recipient = Some(target);
        }
    }

    /// Re-resolve the verified account, address and lifecycle revisions on every
    /// attempt. Consume proof and apply the result in one serialized transaction.
    pub fn redeem(
        &mut self,
        transaction: Transaction,
        state: RealmState,
        current: Option<Recipient>,
        proof: &[u8],
        now: Instant,
    ) -> Result<(), Denied> {
        if transaction != self.transaction || state.require_active().is_err() {
            return Err(Denied);
        }
        let pending = self.live(now)?;
        pending.remaining -= 1;
        // Check the proof even for a missing account. Errors never contain
        // directory information, the supplied value or the expected digest.
        let valid = pending.verifier.check(proof, now).is_ok()
            && pending.recipient.is_some()
            && pending.recipient == current;
        if valid || pending.remaining == 0 {
            self.pending = None;
        }
        valid.then_some(()).ok_or(Denied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::password_policy::history::Account;
    use std::{sync::Mutex, thread};
    use uuid::Uuid;
    use Purpose::{EmailOtp, Passwordless};
    use RealmState::{Active, Disabled};

    fn transaction(purpose: Purpose) -> Transaction {
        Transaction {
            flow: Binding {
                realm: Uuid::new_v4(),
                client: Uuid::new_v4(),
                interaction: Uuid::new_v4(),
            },
            purpose,
        }
    }
    fn target(tx: Transaction) -> Recipient {
        Recipient {
            account: Account {
                realm: tx.flow.realm,
                user: Uuid::new_v4(),
            },
            address_revision: 1,
            lifecycle_revision: 7,
        }
    }
    fn issued(tx: Transaction, user: Recipient, now: Instant) -> (EmailChallenge, [u8; 32]) {
        let mut challenge = EmailChallenge::begin(tx, Active, now).unwrap();
        let mut code = None;
        challenge.dispatch(tx, Active, Some(user), now, |to, delivery| {
            assert!(to == user);
            code = Some(delivery.into_bytes());
            Ok(())
        });
        challenge.dispatch(tx, Active, Some(user), now, |_, _| unreachable!());
        (challenge, code.unwrap())
    }

    #[test]
    fn exact_scope_and_purpose_with_single_concurrent_winner() {
        let now = Instant::now();
        for purpose in [EmailOtp, Passwordless] {
            let tx = transaction(purpose);
            let recipient = target(tx);
            let user = Some(recipient);
            let (mut challenge, code) = issued(tx, recipient, now);
            let other = if purpose == EmailOtp {
                Passwordless
            } else {
                EmailOtp
            };
            let flow = tx.flow;
            for wrong in [
                Transaction {
                    purpose: other,
                    ..tx
                },
                Transaction {
                    flow: Binding {
                        realm: Uuid::new_v4(),
                        ..flow
                    },
                    ..tx
                },
                Transaction {
                    flow: Binding {
                        client: Uuid::new_v4(),
                        ..flow
                    },
                    ..tx
                },
                Transaction {
                    flow: Binding {
                        interaction: Uuid::new_v4(),
                        ..flow
                    },
                    ..tx
                },
            ] {
                assert_eq!(
                    challenge.redeem(wrong, Active, user, &code, now),
                    Err(Denied)
                );
            }
            assert_eq!(
                challenge.redeem(tx, Disabled, user, &code, now),
                Err(Denied)
            );
            let shared = Mutex::new(challenge);
            thread::scope(|s| {
                let attempt = || shared.lock().unwrap().redeem(tx, Active, user, &code, now);
                let a = s.spawn(attempt);
                let b = s.spawn(attempt);
                assert_ne!(a.join().unwrap().is_ok(), b.join().unwrap().is_ok());
            });
        }
    }

    #[test]
    fn retries_expiry_and_stale_identity() {
        let now = Instant::now();
        let tx = transaction(Passwordless);
        let user = target(tx);
        let (mut challenge, code) = issued(tx, user, now);
        for wrong in [
            None,
            Some(target(tx)),
            Some(Recipient {
                address_revision: 2,
                ..user
            }),
        ] {
            assert_eq!(challenge.redeem(tx, Active, wrong, &code, now), Err(Denied));
        }
        assert_eq!(
            challenge.redeem(tx, Active, Some(user), &code, now),
            Err(Denied)
        );
        for time in [now + LIFE, now - Duration::from_nanos(1)] {
            let (mut challenge, code) = issued(tx, user, now);
            assert_eq!(
                challenge.redeem(tx, Active, Some(user), &code, time),
                Err(Denied)
            );
            assert_eq!(
                challenge.redeem(tx, Active, Some(user), &code, now),
                Err(Denied)
            );
        }
        let (mut challenge, code) = issued(tx, user, now);
        let stale = Recipient {
            lifecycle_revision: 8,
            ..user
        };
        assert_eq!(
            challenge.redeem(tx, Active, Some(stale), &code, now),
            Err(Denied)
        );
        assert_eq!(
            challenge.redeem(tx, Active, Some(user), &code[..31], now),
            Err(Denied)
        );
        assert_eq!(
            challenge.redeem(
                tx,
                Active,
                Some(user),
                &code,
                now + LIFE - Duration::from_nanos(1)
            ),
            Ok(())
        );
    }

    #[test]
    fn delivery_failure_never_authenticates_or_reissues() {
        let now = Instant::now();
        let tx = transaction(EmailOtp);
        let user = target(tx);
        assert!(EmailChallenge::begin(tx, Disabled, now).is_err());
        let bad = Transaction {
            flow: Binding {
                client: Uuid::nil(),
                ..tx.flow
            },
            ..tx
        };
        assert!(EmailChallenge::begin(bad, Active, now).is_err());
        for recipient in [None, Some(target(transaction(EmailOtp))), Some(user)] {
            let mut challenge = EmailChallenge::begin(tx, Active, now).unwrap();
            let mut code = [0; 32];
            challenge.dispatch(tx, Active, recipient, now, |to, delivery| {
                assert!(to == user);
                code = delivery.into_bytes();
                Err(Denied)
            });
            challenge.dispatch(tx, Active, Some(user), now, |_, _| unreachable!());
            let result = challenge.redeem(tx, Active, Some(user), &code, now);
            assert_eq!(format!("{result:?}"), "Err(Denied)");
        }
    }
}
