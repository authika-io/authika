//! Check a submitted password with one pinned legacy service during migration.
//! The transport is trusted and must verify TLS, refuse redirects and never log.
//! Success yields single-use evidence for account creation, never a session.
use crate::{
    postgres::migration::{canonical, source_id, synthetic_issuer},
    rate_limit::{Limiter, Risk},
    realm::RealmState,
};
use std::{
    future::Future,
    ops::Deref,
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;
use uuid::Uuid;

pub mod keycloak;

/// Evidence older than this cannot create or select an account.
pub const FRESHNESS: Duration = Duration::from_secs(30);

/// No Debug, Clone, Display or serialization. Overwritten on drop where the
/// optimizer allows. Copies made by the caller or transport are out of reach.
pub struct Password(String);

impl Password {
    pub fn new(value: String) -> Self {
        Self(value)
    }

    /// For the transport's request body only.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl Drop for Password {
    fn drop(&mut self) {
        let mut bytes = std::mem::take(&mut self.0).into_bytes();
        bytes.fill(0);
        std::hint::black_box(&bytes);
    }
}

/// Trusted configuration. The verifier ID is what a realm reviewer approves,
/// so any change to this endpoint needs a new ID and a new approval.
pub struct Endpoint {
    realm: Uuid,
    verifier: Uuid,
    issuer: String,
    url: String,
}

impl Endpoint {
    /// One fixed path on the issuer's own origin. Reserved test names only.
    pub fn pinned(realm: Uuid, verifier: Uuid, issuer: &str, path: &str) -> Result<Self, Refused> {
        if realm.is_nil()
            || verifier.is_nil()
            || !synthetic_issuer(issuer)
            || path.len() > 256
            || !path.strip_prefix('/').is_some_and(|rest| {
                rest.split('/').all(|part| {
                    !part.is_empty()
                        && part
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
                })
            })
        {
            return Err(Refused::Invalid);
        }
        Ok(Self {
            realm,
            verifier,
            issuer: issuer.into(),
            url: format!("{issuer}{path}"),
        })
    }

    /// A real Keycloak realm. The realm's administrator names it in
    /// `legacy_sources`, which also turns it off. Any HTTPS host is possible,
    /// so call this only with the operator's own configuration.
    pub fn keycloak(realm: Uuid, verifier: Uuid, issuer: &str) -> Result<Self, Refused> {
        if realm.is_nil() || verifier.is_nil() || keycloak::split(issuer).is_none() {
            return Err(Refused::Invalid);
        }
        Ok(Self {
            realm,
            verifier,
            issuer: issuer.into(),
            url: format!("{issuer}/protocol/openid-connect/token"),
        })
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }
}

/// Deliberately omit Debug. Send only in the body of one POST request.
pub struct Attempt<'a> {
    pub id: Uuid,
    pub login: &'a str,
    pub password: &'a Password,
}

pub struct Answer {
    /// Echo of the attempt ID and issuer, so a reply cannot serve another request.
    pub attempt: Uuid,
    pub issuer: String,
    pub decision: Decision,
}

pub enum Decision {
    Accepted {
        /// Immutable source subject, never the login.
        subject: String,
        login: String,
        enabled: bool,
        /// The source account has another factor that this check did not prove.
        second_factor: bool,
    },
    Rejected,
}

/// Covers connection failure, throttling, redirects and unreadable replies.
pub struct Outage;

pub trait Transport: Sync {
    /// Dropping the future must abandon the request. Never retry internally,
    /// because repeated checks can lock the source account.
    fn check(
        &self,
        endpoint: &Endpoint,
        attempt: Attempt<'_>,
    ) -> impl Future<Output = Result<Answer, Outage>> + Send;
}

/// For internal alerts. Show the person one identical message for every case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    Invalid,
    Limited,
    Unavailable,
}

/// Proof that the pinned service accepted a password moments ago.
/// Not constructible outside this module, and consumed by value.
pub struct Evidence {
    pub(crate) realm: Uuid,
    pub(crate) verifier: Uuid,
    pub(crate) issuer: String,
    pub(crate) subject: String,
    pub(crate) login: String,
    started: Instant,
}

impl Evidence {
    pub(crate) fn fresh(&self) -> bool {
        self.started.elapsed() < FRESHNESS
    }

    #[cfg(test)]
    pub(crate) fn fixture(endpoint: &Endpoint, subject: &str, login: &str, age: Duration) -> Self {
        Self {
            realm: endpoint.realm,
            verifier: endpoint.verifier,
            issuer: endpoint.issuer.clone(),
            subject: subject.into(),
            login: login.into(),
            started: Instant::now().checked_sub(age).unwrap(),
        }
    }
}

pub struct Validator<L, T> {
    endpoint: Endpoint,
    transport: T,
    limiter: L,
    client: Uuid,
    timeout: Duration,
    slots: Semaphore,
}

impl<L: Deref<Target = Limiter>, T: Transport> Validator<L, T> {
    /// Share the realm's own limiter. Keep one instance per process and realm.
    pub fn new(
        endpoint: Endpoint,
        transport: T,
        limiter: L,
        client: Uuid,
        timeout: Duration,
        concurrency: usize,
    ) -> Result<Self, Refused> {
        if client.is_nil()
            || timeout.is_zero()
            || timeout > Duration::from_secs(10)
            || !(1..=64).contains(&concurrency)
        {
            return Err(Refused::Invalid);
        }
        Ok(Self {
            endpoint,
            transport,
            limiter,
            client,
            timeout,
            slots: Semaphore::new(concurrency),
        })
    }

    pub fn issuer(&self) -> &str {
        &self.endpoint.issuer
    }

    /// One attempt, one request, one deadline. The password is dropped on return.
    pub async fn verify(
        &self,
        state: RealmState,
        login: &str,
        password: Password,
    ) -> Result<Evidence, Refused> {
        self.limiter
            .admit(
                self.endpoint.realm,
                state,
                self.client,
                Some(Risk::Elevated),
            )
            .map_err(|_| Refused::Limited)?;
        if !canonical(self.endpoint.realm, login) || !(1..=1024).contains(&password.0.len()) {
            return Err(Refused::Invalid);
        }
        let _slot = self.slots.try_acquire().map_err(|_| Refused::Limited)?;
        let id = Uuid::new_v4();
        let started = Instant::now();
        let attempt = Attempt {
            id,
            login,
            password: &password,
        };
        let answer =
            tokio::time::timeout(self.timeout, self.transport.check(&self.endpoint, attempt))
                .await
                .map_err(|_| Refused::Unavailable)?
                .map_err(|_| Refused::Unavailable)?;
        // A transport can finish a long poll without yielding to Tokio's timer.
        // Never issue evidence from a reply that missed the deadline.
        if started.elapsed() >= self.timeout
            || answer.attempt != id
            || answer.issuer != self.endpoint.issuer
        {
            return Err(Refused::Unavailable);
        }
        match answer.decision {
            Decision::Accepted {
                subject,
                login: name,
                enabled: true,
                second_factor: false,
            } if source_id(&subject) && name == login => Ok(Evidence {
                realm: self.endpoint.realm,
                verifier: self.endpoint.verifier,
                issuer: self.endpoint.issuer.clone(),
                subject,
                login: name,
                started,
            }),
            _ => Err(Refused::Invalid),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rate_limit::Limits;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Mutex,
    };
    use tokio::sync::Notify;

    const REALM: Uuid = Uuid::from_u128(1);
    const CLIENT: Uuid = Uuid::from_u128(2);
    const VERIFIER: Uuid = Uuid::from_u128(3);
    const ISSUER: &str = "https://legacy.example.test";
    const PASSWORD: &str = "synthetic source password";
    const LIMITS: Limits = Limits {
        window: Duration::from_secs(300),
        realm: 64,
        client: 64,
        elevated: 64,
    };

    enum Mode {
        Normal,
        Edit(fn(&mut Answer)),
        Down,
        Hang,
        Wait,
    }

    struct Fake {
        mode: Mutex<Mode>,
        calls: AtomicUsize,
        entered: Notify,
        release: Notify,
    }

    impl Transport for &Fake {
        async fn check(&self, endpoint: &Endpoint, attempt: Attempt<'_>) -> Result<Answer, Outage> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            assert_eq!(endpoint.url(), "https://legacy.example.test/v1/check");
            let mut answer = Answer {
                attempt: attempt.id,
                issuer: ISSUER.into(),
                decision: if attempt.password.expose() == PASSWORD {
                    Decision::Accepted {
                        subject: format!("subject-{}", attempt.login),
                        login: attempt.login.into(),
                        enabled: true,
                        second_factor: false,
                    }
                } else {
                    Decision::Rejected
                },
            };
            let (hang, wait) = match &*self.mode.lock().unwrap() {
                Mode::Normal => (false, false),
                Mode::Edit(edit) => {
                    edit(&mut answer);
                    (false, false)
                }
                Mode::Down => return Err(Outage),
                Mode::Hang => (true, false),
                Mode::Wait => (false, true),
            };
            if hang {
                std::future::pending::<()>().await;
            }
            if wait {
                self.entered.notify_one();
                self.release.notified().await;
            }
            Ok(answer)
        }
    }

    fn fake(mode: Mode) -> Fake {
        Fake {
            mode: Mutex::new(mode),
            calls: AtomicUsize::new(0),
            entered: Notify::new(),
            release: Notify::new(),
        }
    }

    fn limiter(elevated: u32) -> Limiter {
        Limiter::new(REALM, Limits { elevated, ..LIMITS }, &[CLIENT]).unwrap()
    }

    fn endpoint() -> Endpoint {
        Endpoint::pinned(REALM, VERIFIER, ISSUER, "/v1/check").unwrap()
    }

    fn validator<'a>(
        fake: &'a Fake,
        limiter: &'a Limiter,
        slots: usize,
    ) -> Validator<&'a Limiter, &'a Fake> {
        let timeout = Duration::from_millis(50);
        Validator::new(endpoint(), fake, limiter, CLIENT, timeout, slots)
            .ok()
            .unwrap()
    }

    async fn check(v: &Validator<&Limiter, &Fake>, login: &str, password: &str) -> Option<Refused> {
        v.verify(RealmState::Active, login, Password::new(password.into()))
            .await
            .err()
    }

    #[test]
    fn endpoint_stays_on_the_reviewed_origin() {
        for issuer in [
            "http://legacy.example.test",
            "https://legacy.example.com",
            "https://legacy.example.test:8443",
            "https://user@legacy.example.test",
            "https://127.0.0.1",
            "https://.test",
            "",
        ] {
            assert!(Endpoint::pinned(REALM, VERIFIER, issuer, "/v1/check").is_err());
        }
        for path in [
            "",
            "v1",
            "/",
            "//other.test/a",
            "/../a",
            "/a?b",
            "/a#b",
            "/@x",
        ] {
            assert!(Endpoint::pinned(REALM, VERIFIER, ISSUER, path).is_err());
        }
        assert!(Endpoint::pinned(Uuid::nil(), VERIFIER, ISSUER, "/a").is_err());
        assert!(Endpoint::pinned(REALM, Uuid::nil(), ISSUER, "/a").is_err());
    }

    #[tokio::test]
    async fn accepts_only_a_bound_complete_answer() {
        let (fake, limiter) = (fake(Mode::Normal), limiter(64));
        let v = validator(&fake, &limiter, 1);
        let evidence = v
            .verify(RealmState::Active, "alice", Password::new(PASSWORD.into()))
            .await
            .ok()
            .unwrap();
        assert_eq!(evidence.subject, "subject-alice");
        assert_eq!((evidence.realm, evidence.verifier), (REALM, VERIFIER));
        assert!(evidence.fresh());
        assert_eq!(check(&v, "alice", "wrong").await, Some(Refused::Invalid));
        type Edit = fn(&mut Answer);
        let edits: [(Edit, Refused); 7] = [
            (|a| a.attempt = Uuid::new_v4(), Refused::Unavailable),
            (
                |a| a.issuer = "https://other.example.test".into(),
                Refused::Unavailable,
            ),
            (|a| set(a, "", "alice", true, false), Refused::Invalid),
            (|a| set(a, "a b", "alice", true, false), Refused::Invalid),
            (|a| set(a, "s", "mallory", true, false), Refused::Invalid),
            (|a| set(a, "s", "alice", false, false), Refused::Invalid),
            (|a| set(a, "s", "alice", true, true), Refused::Invalid),
        ];
        for (edit, expected) in edits {
            *fake.mode.lock().unwrap() = Mode::Edit(edit);
            assert_eq!(check(&v, "alice", PASSWORD).await, Some(expected));
        }
    }

    fn set(answer: &mut Answer, subject: &str, login: &str, enabled: bool, second_factor: bool) {
        answer.decision = Decision::Accepted {
            subject: subject.into(),
            login: login.into(),
            enabled,
            second_factor,
        };
    }

    #[tokio::test]
    async fn outage_and_timeout_fail_closed_without_retry() {
        let (fake, limiter) = (fake(Mode::Down), limiter(64));
        let v = validator(&fake, &limiter, 1);
        assert_eq!(
            check(&v, "alice", PASSWORD).await,
            Some(Refused::Unavailable)
        );
        *fake.mode.lock().unwrap() = Mode::Hang;
        assert_eq!(
            check(&v, "alice", PASSWORD).await,
            Some(Refused::Unavailable)
        );
        // Simulate synchronous processing that outlasts the timeout in one poll.
        *fake.mode.lock().unwrap() = Mode::Edit(|_| {
            std::thread::sleep(Duration::from_millis(60));
        });
        assert_eq!(
            check(&v, "alice", PASSWORD).await,
            Some(Refused::Unavailable)
        );
        assert_eq!(fake.calls.load(Ordering::SeqCst), 3);
        *fake.mode.lock().unwrap() = Mode::Normal;
        assert_eq!(check(&v, "alice", PASSWORD).await, None);
    }

    #[tokio::test]
    async fn invalid_or_limited_input_never_reaches_the_source() {
        let (fake, budget) = (fake(Mode::Normal), limiter(6));
        let v = validator(&fake, &budget, 1);
        for (login, password) in [("Alice", PASSWORD), ("a b", PASSWORD), ("alice", "")] {
            assert_eq!(check(&v, login, password).await, Some(Refused::Invalid));
        }
        assert_eq!(
            check(&v, "alice", &"x".repeat(1025)).await,
            Some(Refused::Invalid)
        );
        assert_eq!(
            v.verify(
                RealmState::Disabled,
                "alice",
                Password::new(PASSWORD.into())
            )
            .await
            .err(),
            Some(Refused::Limited)
        );
        assert_eq!(fake.calls.load(Ordering::SeqCst), 0);
        for _ in 0..2 {
            check(&v, "alice", "wrong").await;
        }
        assert_eq!(check(&v, "alice", PASSWORD).await, Some(Refused::Limited));
        assert_eq!(fake.calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn concurrency_is_bounded_and_recovers() {
        let (fake, limiter) = (fake(Mode::Wait), limiter(64));
        let v = Validator::new(
            endpoint(),
            &fake,
            &limiter,
            CLIENT,
            Duration::from_secs(5),
            1,
        )
        .ok()
        .unwrap();
        let (first, second) = tokio::join!(check(&v, "alice", PASSWORD), async {
            fake.entered.notified().await;
            let second = check(&v, "bob", PASSWORD).await;
            fake.release.notify_one();
            second
        });
        assert_eq!((first, second), (None, Some(Refused::Limited)));
        *fake.mode.lock().unwrap() = Mode::Normal;
        assert_eq!(check(&v, "bob", PASSWORD).await, None);
    }
}
