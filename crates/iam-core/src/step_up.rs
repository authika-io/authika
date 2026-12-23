//! A single operation requires fresh evidence for its own challenge.
use crate::{
    mfa_recovery::Session,
    password_policy::history::{Account, Denied},
};
use std::time::{Duration, Instant};
use uuid::Uuid;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Assurance {
    Primary,
    MultiFactor,
}

/// The operation ID must identify immutable, authorized arguments in the store.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Operation {
    pub client: Uuid,
    pub action: Uuid,
    pub required: Assurance,
}

pub struct StepUp {
    account: Account,
    session: Uuid,
    revision: u64,
    operation: Operation,
    challenge: Option<Uuid>,
    requested: Instant,
}

impl StepUp {
    pub fn request(
        session: Session,
        operation: Operation,
        now: Instant,
    ) -> Result<(Self, Uuid), Denied> {
        if session.realm_state.require_active().is_err()
            || session.account.realm.is_nil()
            || session.account.user.is_nil()
            || session.id.is_nil()
            || operation.client.is_nil()
            || operation.action.is_nil()
        {
            return Err(Denied);
        }
        let id = Uuid::new_v4();
        Ok((
            Self {
                account: session.account,
                session: session.id,
                revision: session.revision,
                operation,
                challenge: Some(id),
                requested: now,
            },
            id,
        ))
    }

    /// The verifier binds the challenge to a fresh authentication ceremony.
    /// The ID alone never suffices. Serialize redemption with the protected action.
    pub fn redeem(
        &mut self,
        operation: Operation,
        verified: Option<(Uuid, Session)>,
        now: Instant,
    ) -> Result<(), Denied> {
        let (id, proof) = verified.ok_or(Denied)?;
        let at = proof.reauthenticated.ok_or(Denied)?;
        if Some(id) != self.challenge
            || operation != self.operation
            || proof.account != self.account
            || proof.realm_state.require_active().is_err()
            || proof.id != self.session
            || proof.revision != self.revision
            || at < self.requested
            || at > now
            || now.checked_duration_since(self.requested).ok_or(Denied)? >= Duration::from_secs(300)
            || (operation.required == Assurance::MultiFactor
                && proof.proven_factor.is_none_or(|f| f.is_nil()))
        {
            return Err(Denied);
        }
        self.challenge = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::realm::RealmState;
    use std::{sync::Mutex, thread};
    #[test]
    fn exact_binding_freshness_and_single_use() {
        let now = Instant::now();
        let id = Uuid::new_v4;
        let s = Session {
            account: Account {
                realm: id(),
                user: id(),
            },
            realm_state: RealmState::Active,
            id: id(),
            revision: 0,
            reauthenticated: Some(now),
            proven_factor: Some(id()),
        };
        let op = Operation {
            client: id(),
            action: id(),
            required: Assurance::MultiFactor,
        };
        let (mut challenge, nonce) = StepUp::request(s, op, now).unwrap();
        let valid = Some((nonce, s));
        for other in [
            Operation { action: id(), ..op },
            Operation { client: id(), ..op },
            Operation {
                required: Assurance::Primary,
                ..op
            },
        ] {
            assert_eq!(challenge.redeem(other, valid, now), Err(Denied));
        }
        for other in [
            Session {
                account: Account {
                    realm: id(),
                    ..s.account
                },
                ..s
            },
            Session { id: id(), ..s },
            Session { revision: 1, ..s },
            Session {
                proven_factor: None,
                ..s
            },
            Session {
                realm_state: RealmState::Disabled,
                ..s
            },
            Session {
                reauthenticated: Some(now + Duration::from_secs(1)),
                ..s
            },
        ] {
            assert_eq!(challenge.redeem(op, Some((nonce, other)), now), Err(Denied));
        }
        assert_eq!(challenge.redeem(op, None, now), Err(Denied));
        assert_eq!(challenge.redeem(op, Some((id(), s)), now), Err(Denied));
        let shared = Mutex::new(challenge);
        thread::scope(|scope| {
            let attempt = || shared.lock().unwrap().redeem(op, valid, now);
            let one = scope.spawn(attempt);
            let two = scope.spawn(attempt);
            assert_ne!(one.join().unwrap().is_ok(), two.join().unwrap().is_ok());
        });
        let (mut expired, nonce) = StepUp::request(s, op, now).unwrap();
        assert_eq!(
            expired.redeem(op, Some((nonce, s)), now + Duration::from_secs(300)),
            Err(Denied)
        );
    }
}
