//! Single-writer broker rehearsal. The adapter, directory and flow binding are trusted.
//! No external provider connections, account provisioning or session issuance.
use crate::{
    flow::{authentication::Provider, Binding},
    mfa_recovery::Session,
    password_policy::history::{Account, Denied},
    realm::{RealmSlug, RealmState},
    step_up::{Assurance, Operation, StepUp},
};
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
use uuid::Uuid;

pub struct Metadata {
    provider: Provider,
    issuer: String,
    audience: Uuid,
    secret_reference: Uuid,
}

impl Metadata {
    /// Synthetic issuer namespace only. No URLs or secret bytes from callers.
    pub fn synthetic(
        provider: Provider,
        tenant: &str,
        audience: Uuid,
        secret_reference: Uuid,
    ) -> Result<Self, Denied> {
        if !provider.enabled
            || provider.id.is_nil()
            || provider.realm.is_nil()
            || audience.is_nil()
            || secret_reference.is_nil()
        {
            return Err(Denied);
        }
        let slug = RealmSlug::parse(tenant).map_err(|_| Denied)?;
        Ok(Self {
            provider,
            issuer: format!("https://{}.example.invalid", slug.as_str()),
            audience,
            secret_reference,
        })
    }

    pub fn provider(&self) -> Provider {
        self.provider
    }
    pub fn issuer(&self) -> &str {
        &self.issuer
    }
    pub fn audience(&self) -> Uuid {
        self.audience
    }
    /// An opaque handle for the provider's realm-scoped secret resolver.
    pub fn secret_reference(&self) -> Uuid {
        self.secret_reference
    }
}

pub struct Verified {
    pub issuer: String,
    pub audience: Uuid,
    pub nonce: Uuid,
    pub subject: String,
    /// Realm-local contact reference resolved by the trusted adapter.
    pub contact: Uuid,
    pub email_verified: bool,
    pub profile_complete: bool,
}

/// Verify signature, expiration, state and authorization response before returning evidence.
/// A failed exchange, invalid signature or provider outage must return Denied.
pub trait Adapter {
    fn verify(
        &mut self,
        metadata: &Metadata,
        flow: Binding,
        nonce: Uuid,
    ) -> Result<Verified, Denied>;
}

pub struct Policy {
    pub allow_registration: bool,
    pub allow_linking: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Existing(Account),
    Linked(Account),
    RegistrationRequired,
    ProfileRequired,
}

/// Current authoritative account checks, never derived from submitted profile fields.
pub trait Directory {
    fn active(&self, account: Account) -> Result<bool, Denied>;
    /// Detect collisions using verified, canonical identifiers in this realm.
    fn conflicts(&self, realm: Uuid, identity: &Verified) -> Result<bool, Denied>;
}

struct Link {
    account: Account,
    operation: Operation,
    step: StepUp,
}

struct Attempt {
    binding: Binding,
    started: Instant,
    link: Option<Link>,
}

pub struct Broker {
    metadata: Metadata,
    policy: Policy,
    attempts: HashMap<Uuid, Attempt>,
    links: HashMap<String, Account>,
}

impl Broker {
    /// Trusted provisioning. Maintain one authoritative instance per immutable provider.
    pub fn new(metadata: Metadata, policy: Policy) -> Self {
        Self {
            metadata,
            policy,
            attempts: HashMap::new(),
            links: HashMap::new(),
        }
    }

    /// The caller resolves the provider from the pinned flow policy.
    pub fn begin(
        &mut self,
        binding: Binding,
        provider: Provider,
        state: RealmState,
        link_to: Option<Session>,
        now: Instant,
    ) -> Result<Uuid, Denied> {
        if state != RealmState::Active
            || binding.realm != self.metadata.provider.realm
            || binding.client.is_nil()
            || binding.interaction.is_nil()
            || provider.realm != binding.realm
            || provider.id != self.metadata.provider.id
            || !provider.enabled
        {
            return Err(Denied);
        }
        self.attempts
            .retain(|_, a| now.saturating_duration_since(a.started) < Duration::from_secs(300));
        if self.attempts.len() >= 256 || self.attempts.values().any(|a| a.binding == binding) {
            return Err(Denied);
        }
        let (nonce, link) = if let Some(session) = link_to {
            if !self.policy.allow_linking || session.account.realm != binding.realm {
                return Err(Denied);
            }
            let operation = Operation {
                client: binding.client,
                action: binding.interaction,
                required: Assurance::MultiFactor,
            };
            let (step, nonce) = StepUp::request(session, operation, now)?;
            (
                nonce,
                Some(Link {
                    account: session.account,
                    operation,
                    step,
                }),
            )
        } else {
            (Uuid::new_v4(), None)
        };
        self.attempts.insert(
            nonce,
            Attempt {
                binding,
                started: now,
                link,
            },
        );
        Ok(nonce)
    }

    /// Consume the attempt even on an outage. Resolve provider state again on callback.
    pub fn finish(
        &mut self,
        callback: Callback,
        adapter: &mut impl Adapter,
        directory: &impl Directory,
    ) -> Result<Decision, Denied> {
        let Callback {
            binding,
            provider,
            state,
            nonce,
            local_proof,
            now,
        } = callback;
        let attempt = self.attempts.remove(&nonce).ok_or(Denied)?;
        if binding != attempt.binding
            || provider.id != self.metadata.provider.id
            || provider.realm != binding.realm
            || !provider.enabled
            || state != RealmState::Active
            || now.checked_duration_since(attempt.started).ok_or(Denied)?
                >= Duration::from_secs(300)
        {
            return Err(Denied);
        }
        let identity = adapter.verify(&self.metadata, binding, nonce)?;
        if identity.issuer != self.metadata.issuer
            || identity.audience != self.metadata.audience
            || identity.nonce != nonce
            || identity.contact.is_nil()
            || !(1..=255).contains(&identity.subject.len())
            || !identity.subject.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(Denied);
        }
        if let Some(mut link) = attempt.link {
            if !self.policy.allow_linking
                || !identity.email_verified
                || self.links.contains_key(&identity.subject)
                || self.links.values().any(|a| *a == link.account)
                || !directory.active(link.account)?
            {
                return Err(Denied);
            }
            link.step.redeem(link.operation, local_proof, now)?;
            self.links.insert(identity.subject, link.account);
            return Ok(Decision::Linked(link.account));
        }
        if local_proof.is_some() {
            return Err(Denied);
        }
        if let Some(&account) = self.links.get(&identity.subject) {
            if !directory.active(account)? {
                return Err(Denied);
            }
            return Ok(Decision::Existing(account));
        }
        if !self.policy.allow_registration
            || !identity.email_verified
            || directory.conflicts(binding.realm, &identity)?
        {
            return Err(Denied);
        }
        Ok(if identity.profile_complete {
            Decision::RegistrationRequired
        } else {
            Decision::ProfileRequired
        })
    }
}

/// Supplied by trusted flow and reauthentication services, never browser fields.
#[derive(Clone, Copy)]
pub struct Callback {
    pub binding: Binding,
    pub provider: Provider,
    pub state: RealmState,
    pub nonce: Uuid,
    pub local_proof: Option<(Uuid, Session)>,
    pub now: Instant,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::Mutex, thread};
    use RealmState::Active;
    const REALM: Uuid = Uuid::from_u128(1);
    const ID: Uuid = Uuid::from_u128(2);
    const PROVIDER: Provider = Provider {
        realm: REALM,
        id: ID,
        enabled: true,
    };
    const ACCOUNT: Account = Account {
        realm: REALM,
        user: Uuid::from_u128(3),
    };

    fn new() -> Broker {
        Broker::new(
            Metadata::synthetic(PROVIDER, "east", Uuid::new_v4(), Uuid::new_v4()).unwrap(),
            Policy {
                allow_registration: true,
                allow_linking: true,
            },
        )
    }

    fn start(b: &mut Broker, link: bool) -> Callback {
        let now = Instant::now();
        let binding = Binding {
            realm: REALM,
            client: Uuid::new_v4(),
            interaction: Uuid::new_v4(),
        };
        let session = Session {
            account: ACCOUNT,
            realm_state: Active,
            id: Uuid::new_v4(),
            revision: 1,
            reauthenticated: Some(now),
            proven_factor: Some(Uuid::new_v4()),
        };
        let nonce = b
            .begin(binding, PROVIDER, Active, link.then_some(session), now)
            .unwrap();
        Callback {
            binding,
            nonce,
            provider: PROVIDER,
            state: Active,
            now,
            local_proof: link.then_some((nonce, session)),
        }
    }

    enum Idp {
        Valid,
        Unverified,
        WrongIssuer,
        WrongAudience,
        WrongNonce,
        Incomplete,
        Unavailable,
    }
    impl Adapter for Idp {
        fn verify(
            &mut self,
            metadata: &Metadata,
            _: Binding,
            nonce: Uuid,
        ) -> Result<Verified, Denied> {
            if matches!(self, Self::Unavailable) {
                return Err(Denied);
            }
            Ok(Verified {
                issuer: if matches!(self, Self::WrongIssuer) {
                    "https://foreign.invalid"
                } else {
                    metadata.issuer()
                }
                .into(),
                audience: if matches!(self, Self::WrongAudience) {
                    Uuid::new_v4()
                } else {
                    metadata.audience()
                },
                nonce: if matches!(self, Self::WrongNonce) {
                    Uuid::new_v4()
                } else {
                    nonce
                },
                subject: "external".into(),
                contact: Uuid::from_u128(4),
                email_verified: !matches!(self, Self::Unverified),
                profile_complete: !matches!(self, Self::Incomplete),
            })
        }
    }

    enum Local {
        Clear,
        Conflict,
        Unavailable,
    }
    impl Directory for Local {
        fn active(&self, account: Account) -> Result<bool, Denied> {
            if matches!(self, Self::Unavailable) {
                return Err(Denied);
            }
            Ok(account == ACCOUNT)
        }
        fn conflicts(&self, realm: Uuid, _: &Verified) -> Result<bool, Denied> {
            if matches!(self, Self::Unavailable) {
                return Err(Denied);
            }
            Ok(realm != REALM || matches!(self, Self::Conflict))
        }
    }

    #[test]
    fn metadata_and_first_login() {
        for slug in [
            "",
            "../east",
            "https://secret@east",
            "east.test",
            "user:credential",
        ] {
            assert!(Metadata::synthetic(PROVIDER, slug, ID, ID).is_err());
        }
        assert!(Metadata::synthetic(PROVIDER, "east", ID, Uuid::nil()).is_err());
        let mut b = new();
        let callback = start(&mut b, false);
        assert!(matches!(
            b.finish(callback, &mut Idp::Incomplete, &Local::Clear),
            Ok(Decision::ProfileRequired)
        ));
        assert!(b.finish(callback, &mut Idp::Valid, &Local::Clear).is_err());
        let callback = start(&mut b, false);
        assert!(matches!(
            b.finish(callback, &mut Idp::Valid, &Local::Clear),
            Ok(Decision::RegistrationRequired)
        ));
        for directory in [Local::Conflict, Local::Unavailable] {
            let callback = start(&mut b, false);
            assert!(b.finish(callback, &mut Idp::Valid, &directory).is_err());
        }
        b.policy.allow_registration = false;
        let callback = start(&mut b, false);
        assert!(b.finish(callback, &mut Idp::Valid, &Local::Clear).is_err());
        assert!(b.links.is_empty());
    }

    #[test]
    fn explicit_link_policy_fresh_proof_and_realm_binding() {
        let mut b = new();
        for mut adapter in [
            Idp::Unverified,
            Idp::WrongIssuer,
            Idp::WrongNonce,
            Idp::WrongAudience,
            Idp::Unavailable,
        ] {
            let callback = start(&mut b, true);
            let error = b
                .finish(callback, &mut adapter, &Local::Clear)
                .err()
                .unwrap();
            assert_eq!(format!("{error:?}"), "Denied");
            assert!(b.finish(callback, &mut Idp::Valid, &Local::Clear).is_err());
        }
        for scenario in 0..7 {
            let mut callback = start(&mut b, true);
            match scenario {
                0 => callback.binding.realm = Uuid::new_v4(),
                1 => callback.provider.enabled = false,
                2 => callback.state = RealmState::Disabled,
                3 => callback.local_proof = None,
                4 => callback.local_proof.as_mut().unwrap().1.proven_factor = None,
                5 => callback.now += Duration::from_secs(300),
                _ => callback.local_proof.as_mut().unwrap().1.account.realm = Uuid::new_v4(),
            }
            assert!(b.finish(callback, &mut Idp::Valid, &Local::Clear).is_err());
        }
        let callback = start(&mut b, true);
        b.policy.allow_linking = false;
        assert!(b.finish(callback, &mut Idp::Valid, &Local::Clear).is_err());
        assert!(b.links.is_empty());
    }

    #[test]
    fn competing_links_and_current_account_checks() {
        let mut b = new();
        let attempts = [start(&mut b, true), start(&mut b, true)];
        let broker = Mutex::new(b);
        thread::scope(|s| {
            let broker = &broker;
            let workers = attempts.map(|attempt| {
                s.spawn(move || {
                    broker
                        .lock()
                        .unwrap()
                        .finish(attempt, &mut Idp::Valid, &Local::Clear)
                })
            });
            assert_eq!(
                workers
                    .into_iter()
                    .map(|w| w.join().unwrap())
                    .filter(Result::is_ok)
                    .count(),
                1
            );
        });
        let mut b = broker.into_inner().unwrap();
        let callback = start(&mut b, false);
        assert!(matches!(
            b.finish(callback, &mut Idp::Valid, &Local::Clear),
            Ok(Decision::Existing(ACCOUNT))
        ));
        let callback = start(&mut b, false);
        assert!(b
            .finish(callback, &mut Idp::Valid, &Local::Unavailable)
            .is_err());
    }
}
