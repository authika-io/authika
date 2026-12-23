//! Isolated, single-writer confidential client credentials. No public client support.
use crate::realm::RealmState;
use argon2::password_hash::{
    rand_core::{OsRng, RngCore},
    Output,
};
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};
use uuid::Uuid;

pub const MAX_OVERLAP: Duration = Duration::from_secs(300);

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Scope {
    realm: Uuid,
    client: Uuid,
}

impl Scope {
    pub(crate) fn target(self, realm: Uuid) -> Result<Uuid, Denied> {
        (self.realm == realm).then_some(self.client).ok_or(Denied)
    }

    /// Resolve from a trusted active confidential registration, never from request fields.
    pub fn confidential(realm: Uuid, client: Uuid, kind: &str) -> Result<Self, Denied> {
        if realm.is_nil() || client.is_nil() || kind != "confidential" {
            return Err(Denied);
        }
        Ok(Self { realm, client })
    }
}

/// The service must verify this actor's management authority for the exact target.
#[derive(Clone, Copy)]
pub struct Management {
    pub scope: Scope,
    pub actor: Uuid,
    pub state: RealmState,
    pub expected_revision: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Rotate { overlap: Duration },
    RevokeAll,
}

/// Send only to a protected audit sink, never a public log.
pub struct Event {
    pub realm: Uuid,
    pub client: Uuid,
    pub actor: Uuid,
    pub revision: u64,
    pub action: Action,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Denied;

/// No Debug, Clone, Display or serialization. Deliver once over a protected channel.
pub struct Issued([u8; 32]);

impl Issued {
    pub(crate) fn generate() -> Result<(Self, Output), Denied> {
        let mut issued = Issued([0; 32]);
        OsRng.try_fill_bytes(&mut issued.0).map_err(|_| Denied)?;
        let verifier = digest(&issued.0)?;
        Ok((issued, verifier))
    }

    pub fn into_bytes(self) -> [u8; 32] {
        self.0
    }
}

fn digest(bytes: &[u8]) -> Result<Output, Denied> {
    if bytes.len() != 32 {
        return Err(Denied);
    }
    Output::new(&Sha256::digest(bytes)).map_err(|_| Denied)
}

pub struct Credentials {
    scope: Scope,
    revision: u64,
    current: Option<Output>,
    previous: Option<(Output, Instant)>,
    observed: Instant,
}

impl Credentials {
    /// Provision exactly once. Never construct a fresh record on lookup failure.
    pub fn new(scope: Scope, now: Instant) -> Self {
        Self {
            scope,
            revision: 0,
            current: None,
            previous: None,
            observed: now,
        }
    }

    fn observe(&mut self, now: Instant) -> Result<(), Denied> {
        if now < self.observed {
            return Err(Denied);
        }
        self.observed = now;
        if self
            .previous
            .as_ref()
            .is_some_and(|(_, until)| now >= *until)
        {
            self.previous = None;
        }
        Ok(())
    }

    /// Require synchronous audit acceptance before publishing any change.
    pub fn change(
        &mut self,
        admin: Management,
        action: Action,
        now: Instant,
        audit: impl FnOnce(Event) -> Result<(), Denied>,
    ) -> Result<Option<Issued>, Denied> {
        if admin.scope != self.scope
            || admin.actor.is_nil()
            || admin.state != RealmState::Active
            || self.revision != admin.expected_revision
        {
            return Err(Denied);
        }
        self.observe(now)?;
        let revision = self.revision.checked_add(1).ok_or(Denied)?;
        let (issued, next, until) = match action {
            Action::Rotate { overlap } => {
                if overlap > MAX_OVERLAP || (!overlap.is_zero() && self.current.is_none()) {
                    return Err(Denied);
                }
                let until = now.checked_add(overlap).ok_or(Denied)?;
                let (issued, verifier) = Issued::generate()?;
                (Some(issued), Some(verifier), until)
            }
            Action::RevokeAll => (None, None, now),
        };
        audit(Event {
            realm: self.scope.realm,
            client: self.scope.client,
            actor: admin.actor,
            revision,
            action,
        })?;
        self.previous = if until > now {
            self.current.take().map(|old| (old, until))
        } else {
            None
        };
        self.current = next;
        self.revision = revision;
        Ok(issued)
    }

    pub fn verify(
        &mut self,
        scope: Scope,
        state: RealmState,
        now: Instant,
        supplied: &[u8],
    ) -> Result<(), Denied> {
        if self.scope != scope || state != RealmState::Active {
            return Err(Denied);
        }
        self.observe(now)?;
        verify_digests(
            self.current.as_ref(),
            self.previous.as_ref().map(|(hash, _)| hash),
            supplied,
        )
    }
}

pub(crate) fn verify_digests(
    current: Option<&Output>,
    previous: Option<&Output>,
    supplied: &[u8],
) -> Result<(), Denied> {
    let candidate = digest(supplied)?;
    // Compare both live slots using RustCrypto's equal-length digest comparison.
    let first = current.is_some_and(|hash| hash == &candidate);
    let second = previous.is_some_and(|hash| hash == &candidate);
    (first | second).then_some(()).ok_or(Denied)
}

#[cfg(test)]
mod tests {
    use super::*;
    use RealmState::{Active, Disabled};

    const ISSUE: Action = Action::Rotate {
        overlap: Duration::ZERO,
    };
    const ROTATE: Action = Action::Rotate {
        overlap: MAX_OVERLAP,
    };

    fn fixture() -> (Credentials, Management, Instant) {
        let now = Instant::now();
        let scope =
            Scope::confidential(Uuid::from_u128(1), Uuid::from_u128(2), "confidential").unwrap();
        (
            Credentials::new(scope, now),
            Management {
                scope,
                actor: Uuid::from_u128(3),
                state: Active,
                expected_revision: 0,
            },
            now,
        )
    }

    #[test]
    fn exclusive_expiration_and_revocation() {
        let (mut store, mut admin, now) = fixture();
        let mut events = Vec::new();
        let mut sink = |e| {
            events.push(e);
            Ok(())
        };
        let first = store
            .change(admin, ISSUE, now, &mut sink)
            .unwrap()
            .unwrap()
            .into_bytes();
        admin.expected_revision = 1;
        let next = store
            .change(admin, ROTATE, now, &mut sink)
            .unwrap()
            .unwrap()
            .into_bytes();
        assert!(first != next);
        let end = now + MAX_OVERLAP;
        let before = end - Duration::from_nanos(1);
        for bytes in [&first, &next] {
            store.verify(admin.scope, Active, before, bytes).unwrap();
        }
        assert_eq!(store.verify(admin.scope, Active, end, &first), Err(Denied));
        assert_eq!(
            store.verify(admin.scope, Active, before, &first),
            Err(Denied)
        );
        store.verify(admin.scope, Active, end, &next).unwrap();
        admin.expected_revision = 2;
        let last = store
            .change(admin, ROTATE, end, &mut sink)
            .unwrap()
            .unwrap()
            .into_bytes();
        admin.expected_revision = 3;
        assert!(store
            .change(admin, Action::RevokeAll, end, &mut sink)
            .unwrap()
            .is_none());
        for bytes in [&first, &next, &last] {
            assert_eq!(store.verify(admin.scope, Active, end, bytes), Err(Denied));
        }
        assert_eq!(events.len(), 4);
        assert!(events[3].action == Action::RevokeAll && events[3].revision == 4);
        assert!(events.iter().all(|e| e.actor == admin.actor
            && e.realm == admin.scope.realm
            && e.client == admin.scope.client));
    }

    #[test]
    fn failure_preserves_current_and_denies_foreign_scope() {
        let (mut store, mut admin, now) = fixture();
        assert!(Scope::confidential(admin.scope.realm, admin.scope.client, "public").is_err());
        let bytes = store
            .change(admin, ISSUE, now, |_| Ok(()))
            .unwrap()
            .unwrap()
            .into_bytes();
        admin.expected_revision = 1;
        let foreign = Uuid::from_u128(8);
        for scope in [
            Scope {
                realm: foreign,
                ..admin.scope
            },
            Scope {
                client: foreign,
                ..admin.scope
            },
        ] {
            assert!(store
                .change(
                    Management { scope, ..admin },
                    ISSUE,
                    now,
                    |_| unreachable!()
                )
                .is_err());
            assert_eq!(store.verify(scope, Active, now, &bytes), Err(Denied));
        }
        assert!(store
            .change(
                Management {
                    actor: Uuid::nil(),
                    ..admin
                },
                ISSUE,
                now,
                |_| unreachable!()
            )
            .is_err());
        assert!(store
            .change(
                admin,
                Action::Rotate {
                    overlap: MAX_OVERLAP + Duration::from_secs(1)
                },
                now,
                |_| unreachable!()
            )
            .is_err());
        assert!(store
            .change(admin, Action::RevokeAll, now, |_| Err(Denied))
            .is_err());
        assert!(store.change(admin, ROTATE, now, |_| Err(Denied)).is_err());
        assert_eq!(
            store.verify(admin.scope, Disabled, now, &bytes),
            Err(Denied)
        );
        for wrong in [b"private".as_slice(), &[0; 32]] {
            assert_eq!(
                format!("{:?}", store.verify(admin.scope, Active, now, wrong)),
                "Err(Denied)"
            );
        }
        store.verify(admin.scope, Active, now, &bytes).unwrap();
        store.change(admin, ISSUE, now, |_| Ok(())).unwrap();
        assert_eq!(store.verify(admin.scope, Active, now, &bytes), Err(Denied));
    }

    #[test]
    fn competing_writers_publish_once() {
        let (store, admin, now) = fixture();
        let store = std::sync::Mutex::new(store);
        let publish = || {
            store
                .lock()
                .unwrap()
                .change(admin, ISSUE, now, |_| Ok(()))
                .is_ok()
        };
        std::thread::scope(|s| {
            let a = s.spawn(publish);
            let b = s.spawn(publish);
            assert_ne!(a.join().unwrap(), b.join().unwrap());
        });
    }
}
