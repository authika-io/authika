//! Synthetic single-writer account lifecycle. Trusted routing and risk inputs only.
use crate::{
    activation::{Activation, Binding, Challenge, Delivery},
    password_policy::{
        credential::Credential,
        history::{Account, Denied},
        PasswordPolicy, Screening,
    },
    rate_limit::{Limiter, Risk},
    realm::RealmState,
};
use std::{collections::HashMap, time::Instant};
use uuid::Uuid;

#[derive(Clone, Copy)]
pub struct Request {
    pub realm: Uuid,
    pub state: RealmState,
    pub client: Uuid,
    pub risk: Option<Risk>,
}

struct Record {
    binding: Binding,
    activation: Activation,
    credential: Credential,
    revision: u64,
    recovery: Option<Challenge>,
}

/// A sign-in reference for an authenticated session store, never a bearer token.
pub struct SessionRevision {
    binding: Binding,
    revision: u64,
}

pub struct Directory {
    realm: Uuid,
    limiter: Limiter,
    accounts: HashMap<String, Record>,
    // Retain identifier reservations only. There is deliberately no purge API.
    holds: HashMap<String, (Account, Closure)>,
}

impl Directory {
    pub fn new(realm: Uuid, limiter: Limiter) -> Result<Self, Denied> {
        if realm.is_nil() {
            return Err(Denied);
        }
        Ok(Self {
            realm,
            limiter,
            accounts: HashMap::new(),
            holds: HashMap::new(),
        })
    }

    fn admit(&self, request: Request) -> Result<(), Denied> {
        if request.realm != self.realm {
            return Err(Denied);
        }
        self.limiter
            .admit(request.realm, request.state, request.client, request.risk)
            .map_err(|_| Denied)
    }

    /// The caller resolves the verified registration policy and delivery address.
    /// The returned binding and delivery material are for internal use only.
    pub fn register(
        &mut self,
        request: Request,
        registration_open: bool,
        login: &str,
        policy: &PasswordPolicy,
        password: &str,
        screen: impl FnOnce(&str) -> Screening,
    ) -> Result<(Binding, Delivery), Denied> {
        self.admit(request)?;
        if !registration_open
            || !(1..=63).contains(&login.len())
            || !login.as_bytes()[0].is_ascii_alphanumeric()
            || !login
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(&c))
            || self.accounts.contains_key(login)
            || self.holds.contains_key(login)
            || self.accounts.len() + self.holds.len() >= 10000
        {
            return Err(Denied);
        }
        let account = Account {
            realm: self.realm,
            user: Uuid::new_v4(),
        };
        let binding = Binding {
            account,
            address_revision: 0,
            lifecycle_revision: 0,
        };
        let credential = Credential::enroll(account, request.state, policy, 3, password, screen)?;
        let mut activation = Activation::pending(binding, request.state)?;
        let delivery = activation.issue(binding, request.state, Instant::now())?;
        self.accounts.insert(
            login.to_owned(),
            Record {
                binding,
                activation,
                credential,
                revision: 0,
                recovery: None,
            },
        );
        Ok((binding, delivery))
    }

    pub fn confirm(
        &mut self,
        request: Request,
        login: &str,
        current: Binding,
        proof: &[u8],
    ) -> Result<(), Denied> {
        self.admit(request)?;
        let record = self.accounts.get_mut(login).ok_or(Denied)?;
        record
            .activation
            .confirm(current, request.state, proof, Instant::now())
    }

    pub fn authenticate(
        &mut self,
        request: Request,
        login: &str,
        password: &str,
    ) -> Result<SessionRevision, Denied> {
        self.admit(request)?;
        let record = self.accounts.get_mut(login).ok_or(Denied)?;
        if !record.activation.verified(record.binding, request.state) {
            return Err(Denied);
        }
        record
            .credential
            .verify(record.binding.account, request.state, password)?;
        Ok(SessionRevision {
            binding: record.binding,
            revision: record.revision,
        })
    }

    pub fn current(&self, login: &str, state: RealmState, session: &SessionRevision) -> bool {
        self.accounts.get(login).is_some_and(|r| {
            r.binding == session.binding
                && r.revision == session.revision
                && r.activation.verified(r.binding, state)
        })
    }

    fn reauthenticate(
        &mut self,
        request: Request,
        login: &str,
        session: &SessionRevision,
        password: &str,
    ) -> Result<&mut Record, Denied> {
        self.admit(request)?;
        if !self.current(login, request.state, session) {
            return Err(Denied);
        }
        let record = self.accounts.get_mut(login).ok_or(Denied)?;
        record
            .credential
            .verify(record.binding.account, request.state, password)?;
        Ok(record)
    }

    /// Require both the existing session and the current password. Resolve the
    /// effective policy across all client assignments on the trusted side.
    pub fn change_password(
        &mut self,
        request: Request,
        login: &str,
        session: &SessionRevision,
        current: &str,
        replacement: Replacement<'_>,
        screen: impl FnOnce(&str) -> Screening,
    ) -> Result<(), Denied> {
        let record = self.reauthenticate(request, login, session, current)?;
        record.replace(request.state, replacement, screen)
    }

    /// The caller commits the new delivery address and challenge together.
    /// No session or pending reset from the old address remains usable.
    pub fn change_address(
        &mut self,
        request: Request,
        login: &str,
        session: &SessionRevision,
        password: &str,
    ) -> Result<(Binding, Delivery), Denied> {
        let record = self.reauthenticate(request, login, session, password)?;
        let binding = Binding {
            address_revision: record
                .binding
                .address_revision
                .checked_add(1)
                .ok_or(Denied)?,
            ..record.binding
        };
        let mut activation = Activation::pending(binding, request.state)?;
        let delivery = activation.issue(binding, request.state, Instant::now())?;
        record.binding = binding;
        record.activation = activation;
        record.recovery = None;
        Ok((binding, delivery))
    }

    /// Logical closure only. Retain the login and scoped ID until a reviewed
    /// retention policy permits erasure. No password or proof remains usable.
    pub fn close(
        &mut self,
        request: Request,
        login: &str,
        session: &SessionRevision,
        password: &str,
        reason: Closure,
    ) -> Result<(), Denied> {
        let account = self
            .reauthenticate(request, login, session, password)?
            .binding
            .account;
        let (login, _) = self.accounts.remove_entry(login).ok_or(Denied)?;
        self.holds.insert(login, (account, reason));
        Ok(())
    }

    /// Call asynchronously after returning a uniform response to every requester.
    /// Never accept delivery destinations from an unauthenticated request.
    pub fn request_reset(
        &mut self,
        request: Request,
        login: &str,
        queue: impl FnOnce(Binding, Delivery) -> Result<(), Denied>,
    ) {
        if self.admit(request).is_err() {
            return;
        }
        let Some(record) = self.accounts.get_mut(login) else {
            return;
        };
        if !record.activation.verified(record.binding, request.state) {
            return;
        }
        let Ok((challenge, delivery)) = Challenge::issue(Instant::now()) else {
            return;
        };
        if queue(record.binding, delivery).is_ok() {
            record.recovery = Some(challenge);
        }
    }

    pub fn reset(
        &mut self,
        request: Request,
        login: &str,
        current: Binding,
        proof: &[u8],
        replacement: Replacement<'_>,
        screen: impl FnOnce(&str) -> Screening,
    ) -> Result<(), Denied> {
        self.admit(request)?;
        let record = self.accounts.get_mut(login).ok_or(Denied)?;
        if !record.activation.verified(current, request.state) {
            return Err(Denied);
        }
        record
            .recovery
            .as_ref()
            .ok_or(Denied)?
            .check(proof, Instant::now())?;
        // A valid challenge buys one attempt, even if screening subsequently fails.
        record.recovery = None;
        record.replace(request.state, replacement, screen)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Closure {
    Disable,
    RequestDeletion,
}

impl Record {
    fn replace(
        &mut self,
        state: RealmState,
        replacement: Replacement<'_>,
        screen: impl FnOnce(&str) -> Screening,
    ) -> Result<(), Denied> {
        self.revision = self.credential.replace(
            self.binding.account,
            state,
            self.revision,
            replacement.policy,
            replacement.password,
            screen,
        )?;
        self.recovery = None;
        Ok(())
    }
}

pub struct Replacement<'a> {
    pub policy: &'a PasswordPolicy,
    pub password: &'a str,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rate_limit::Limits;
    use std::time::Duration;
    const OLD: &str = "synthetic credential alpha";
    const NEW: &str = "synthetic credential beta";
    fn setup(budget: u32) -> (Directory, Request, PasswordPolicy) {
        let realm = Uuid::from_u128(1);
        let client = Uuid::from_u128(2);
        let limits = Limits {
            realm: budget,
            client: budget,
            elevated: 1,
            window: Duration::from_secs(60),
        };
        let d = Directory::new(realm, Limiter::new(realm, limits, &[client]).unwrap()).unwrap();
        (
            d,
            Request {
                realm,
                client,
                state: RealmState::Active,
                risk: Some(Risk::Normal),
            },
            PasswordPolicy::new(realm, 15).unwrap(),
        )
    }
    fn clear(_: &str) -> Screening {
        Screening::Clear
    }

    fn enrolled() -> (Directory, Request, PasswordPolicy, Binding, SessionRevision) {
        let (mut d, r, p) = setup(50);
        let (binding, delivery) = d.register(r, true, "alice", &p, OLD, clear).unwrap();
        d.confirm(r, "alice", binding, &delivery.into_bytes())
            .unwrap();
        let session = d.authenticate(r, "alice", OLD).unwrap();
        (d, r, p, binding, session)
    }

    fn recovery(d: &mut Directory, r: Request) -> [u8; 32] {
        let mut code = None;
        d.request_reset(r, "alice", |_, secret| {
            code = Some(secret.into_bytes());
            Ok(())
        });
        code.unwrap()
    }

    #[test]
    fn changes_and_reset_share_policy_history_and_session_revocation() {
        let (mut d, r, p, binding, session) = enrolled();
        let strict = PasswordPolicy::new(r.realm, 20).unwrap();
        let replacement = || Replacement {
            policy: &strict,
            password: NEW,
        };
        let stale = recovery(&mut d, r);
        assert!(d
            .change_password(r, "alice", &session, NEW, replacement(), |_| unreachable!())
            .is_err());
        assert!(d.current("alice", r.state, &session));
        d.change_password(r, "alice", &session, OLD, replacement(), clear)
            .unwrap();
        assert!(!d.current("alice", r.state, &session));
        assert!(d
            .change_password(r, "alice", &session, NEW, replacement(), |_| unreachable!())
            .is_err());
        assert!(d
            .reset(
                r,
                "alice",
                binding,
                &stale,
                replacement(),
                |_| unreachable!()
            )
            .is_err());
        let next = d.authenticate(r, "alice", NEW).unwrap();
        let code = recovery(&mut d, r);
        let weak = Replacement {
            policy: &p,
            password: "synthetic credential gamma",
        };
        assert!(d
            .reset(r, "alice", binding, &code, weak, |_| unreachable!())
            .is_err());
        let used = || Replacement {
            policy: &strict,
            password: OLD,
        };
        assert!(d
            .reset(r, "alice", binding, &code, used(), |_| unreachable!())
            .is_err());
        let code = recovery(&mut d, r);
        assert!(d.reset(r, "alice", binding, &code, used(), clear).is_err());
        assert!(d.current("alice", r.state, &next));
    }

    #[test]
    fn changing_address_requires_fresh_verification_and_cancels_reset() {
        let (mut d, r, p, binding, session) = enrolled();
        let code = recovery(&mut d, r);
        let (changed, delivery) = d.change_address(r, "alice", &session, OLD).unwrap();
        assert_eq!(changed.address_revision, 1);
        assert!(!d.current("alice", r.state, &session));
        assert!(d.authenticate(r, "alice", OLD).is_err());
        let proof = delivery.into_bytes();
        assert!(d.confirm(r, "alice", binding, &proof).is_err());
        d.confirm(r, "alice", changed, &proof).unwrap();
        assert!(!d.current("alice", r.state, &session));
        assert!(d
            .reset(
                r,
                "alice",
                changed,
                &code,
                Replacement {
                    policy: &p,
                    password: NEW
                },
                |_| unreachable!()
            )
            .is_err());
        assert!(d.authenticate(r, "alice", OLD).is_ok());
    }

    #[test]
    fn closure_rejects_retries_and_reserves_identity() {
        for reason in [Closure::Disable, Closure::RequestDeletion] {
            let (mut d, r, p, binding, session) = enrolled();
            let code = recovery(&mut d, r);
            let other = d.authenticate(r, "alice", OLD).unwrap();
            let foreign = Request {
                realm: r.client,
                ..r
            };
            assert!(d.close(foreign, "alice", &session, OLD, reason).is_err());
            assert!(d.close(r, "alice", &session, NEW, reason).is_err());
            assert!(d.current("alice", r.state, &session));
            d.close(r, "alice", &session, OLD, reason).unwrap();
            assert!(d.close(r, "alice", &session, OLD, reason).is_err());
            assert!(d.holds["alice"] == (binding.account, reason));
            assert!(!d.current("alice", r.state, &session));
            assert!(!d.current("alice", r.state, &other));
            assert!(d.authenticate(r, "alice", OLD).is_err());
            d.request_reset(r, "alice", |_, _| unreachable!());
            assert!(d
                .reset(
                    r,
                    "alice",
                    binding,
                    &code,
                    Replacement {
                        policy: &p,
                        password: NEW
                    },
                    |_| unreachable!()
                )
                .is_err());
            assert!(d
                .register(r, true, "alice", &p, OLD, |_| unreachable!())
                .is_err());
        }
    }

    #[test]
    fn policy_and_abuse_checks_precede_hashing() {
        let (mut d, r, p) = setup(2);
        for bad in [
            Request {
                state: RealmState::Disabled,
                ..r
            },
            Request {
                realm: r.client,
                ..r
            },
            Request { risk: None, ..r },
        ] {
            assert!(d
                .register(bad, true, "alice", &p, OLD, |_| unreachable!())
                .is_err());
        }
        for (open, name) in [(false, "alice"), (true, "Alice"), (true, "alice")] {
            assert!(d
                .register(r, open, name, &p, OLD, |_| unreachable!())
                .is_err());
        }
        assert!(d.accounts.is_empty());
    }

    #[test]
    fn registration_to_recovery_revokes_prior_sign_ins() {
        let (mut d, r, p) = setup(40);
        let (binding, delivery) = d.register(r, true, "alice", &p, OLD, clear).unwrap();
        assert!(d
            .register(r, true, "alice", &p, OLD, |_| unreachable!())
            .is_err());
        assert!(d.authenticate(r, "alice", OLD).is_err());
        d.request_reset(r, "alice", |_, _| unreachable!());
        let code = delivery.into_bytes();
        d.confirm(r, "alice", binding, &code).unwrap();
        assert_eq!(d.confirm(r, "alice", binding, &code), Err(Denied));
        let session = d.authenticate(r, "alice", OLD).unwrap();
        d.request_reset(r, "unknown", |_, _| unreachable!());
        d.request_reset(r, "alice", |_, _| Err(Denied));
        let get_code = |d: &mut Directory| {
            let mut proof = None;
            d.request_reset(r, "alice", |target, secret| {
                assert!(target == binding);
                proof = Some(secret.into_bytes());
                Ok(())
            });
            proof.unwrap()
        };
        let replace = || Replacement {
            policy: &p,
            password: NEW,
        };
        let first = get_code(&mut d);
        let second = get_code(&mut d);
        for invalid in [&first, &code] {
            assert_eq!(
                d.reset(r, "alice", binding, invalid, replace(), |_| unreachable!()),
                Err(Denied)
            );
        }
        let changed = Binding {
            address_revision: 1,
            ..binding
        };
        assert_eq!(
            d.reset(r, "alice", changed, &second, replace(), |_| unreachable!()),
            Err(Denied)
        );
        assert!(d.current("alice", r.state, &session));
        d.reset(r, "alice", binding, &second, replace(), clear)
            .unwrap();
        assert!(!d.current("alice", r.state, &session));
        assert_eq!(
            d.reset(r, "alice", binding, &second, replace(), |_| unreachable!()),
            Err(Denied)
        );
        assert!(d.authenticate(r, "alice", OLD).is_err());
        assert!(d.authenticate(r, "alice", NEW).is_ok());
    }
}
