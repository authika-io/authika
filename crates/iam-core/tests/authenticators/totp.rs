//! Synthetic RFC 6238 factor. The service must authorize provisioning and
//! resolve the current active factor from trusted state before each check.
use iam_core::{
    password_policy::history::{Account, Denied},
    realm::RealmState,
};
use std::sync::Mutex;
use totp_rs::{Algorithm, Builder, Secret, Totp};
use uuid::Uuid;

const STEP: u64 = 30;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Binding {
    pub account: Account,
    pub factor: Uuid,
}

impl Binding {
    fn validate(self, state: RealmState) -> Result<(), Denied> {
        if self.account.realm.is_nil()
            || self.account.user.is_nil()
            || self.factor.is_nil()
            || state.require_active().is_err()
        {
            return Err(Denied);
        }
        Ok(())
    }
}

#[derive(Default)]
struct Replay {
    observed: u64,
    consumed: Option<u64>,
}

/// Retain only the library's zeroizing verifier and the replay counters.
/// No formatting, serialization, seed accessor or clone implementation.
pub(crate) struct Authenticator {
    binding: Binding,
    verifier: Totp,
    replay: Mutex<Replay>,
}

impl Authenticator {
    /// Provide a private one-time pairing callback. Abort on delivery failure.
    pub(crate) fn provision(
        binding: Binding,
        state: RealmState,
        pair: impl FnOnce(&Secret) -> Result<(), Denied>,
    ) -> Result<Self, Denied> {
        binding.validate(state)?;
        let seed = Secret::generate();
        pair(&seed)?;
        Self::from_seed(binding, seed)
    }

    fn from_seed(binding: Binding, seed: Secret) -> Result<Self, Denied> {
        let verifier = Builder::new()
            .with_algorithm(Algorithm::SHA256)
            .with_digits(8)
            .with_step_duration(STEP)
            .with_skew(1)
            .with_secret(seed)
            .build()
            .map_err(|_| Denied)?;
        Ok(Self {
            binding,
            verifier,
            replay: Mutex::default(),
        })
    }

    /// The caller supplies authoritative Unix seconds. A missing account,
    /// factor lookup failure, clock outage or poisoned lock denies access.
    pub(crate) fn verify(
        &self,
        current: Option<Binding>,
        state: RealmState,
        seconds: Option<u64>,
        code: &str,
    ) -> Result<(), Denied> {
        let binding = current.ok_or(Denied)?;
        binding.validate(state)?;
        if binding != self.binding {
            return Err(Denied);
        }
        let now = seconds.ok_or(Denied)?;
        // Leave room for the library to evaluate the next step.
        now.checked_add(STEP).ok_or(Denied)?;
        let mut replay = self.replay.lock().map_err(|_| Denied)?;
        if now < replay.observed {
            return Err(Denied);
        }
        replay.observed = now;
        let matched = self.verifier.check(code, now).ok_or(Denied)?;
        if replay.consumed.is_some_and(|last| matched <= last) {
            return Err(Denied);
        }
        replay.consumed = Some(matched);
        Ok(())
    }
}

fn binding() -> Binding {
    Binding {
        account: Account {
            realm: Uuid::new_v4(),
            user: Uuid::new_v4(),
        },
        factor: Uuid::new_v4(),
    }
}

use RealmState::{Active, Disabled};

#[test]
fn rfc6238_sha256_and_redacted_failures() {
    // Public interoperability vector from RFC 6238 Appendix B.
    let scope = binding();
    let seed = Secret::from(&b"12345678901234567890123456789012"[..]);
    let factor = Authenticator::from_seed(scope, seed).unwrap();
    for invalid in [
        "",
        "4611924",
        "+6119246",
        "46119246 ",
        "notacode",
        "00000000",
    ] {
        let result = factor.verify(Some(scope), Active, Some(59), invalid);
        assert_eq!(format!("{result:?}"), "Err(Denied)");
    }
    assert!(factor
        .verify(Some(scope), Active, Some(59), "46119246")
        .is_ok());
    assert!(factor
        .verify(Some(scope), Active, Some(60), "46119246")
        .is_err());
    assert!(factor
        .verify(Some(scope), Active, Some(1_111_111_109), "68084774")
        .is_ok());
}

#[test]
fn pairing_authority_and_failure_are_closed() {
    let scope = binding();
    for (candidate, state) in [
        (scope, Disabled),
        (
            Binding {
                factor: Uuid::nil(),
                ..scope
            },
            Active,
        ),
    ] {
        assert!(Authenticator::provision(candidate, state, |_| unreachable!()).is_err());
    }
    assert!(Authenticator::provision(scope, Active, |_| Err(Denied)).is_err());
    let now = 1_800_000_000;
    let mut paired = None;
    let factor = Authenticator::provision(scope, Active, |seed| {
        let device = Builder::new()
            .with_algorithm(Algorithm::SHA256)
            .with_digits(8)
            .with_step_duration(STEP)
            .with_secret(seed.as_bytes())
            .build()
            .map_err(|_| Denied)?;
        paired = Some(device.generate(now));
        Ok(())
    })
    .unwrap();
    let code = paired.unwrap().to_string();
    let other = binding();
    for current in [
        None,
        Some(Binding {
            factor: other.factor,
            ..scope
        }),
        Some(Binding {
            account: Account {
                realm: other.account.realm,
                ..scope.account
            },
            ..scope
        }),
        Some(Binding {
            account: Account {
                user: other.account.user,
                ..scope.account
            },
            ..scope
        }),
    ] {
        assert!(factor.verify(current, Active, Some(now), &code).is_err());
    }
    for time in [None, Some(u64::MAX)] {
        assert!(factor.verify(Some(scope), Active, time, &code).is_err());
    }
    assert!(factor
        .verify(Some(scope), Disabled, Some(now), &code)
        .is_err());
    assert!(factor.verify(Some(scope), Active, Some(now), &code).is_ok());
}

#[test]
fn adjacent_steps_only_and_consumption_never_regresses() {
    let scope = binding();
    let now = 1_800_000_000;
    // Fixed public vector keeps the boundary assertions deterministic.
    let factor = Authenticator::from_seed(
        scope,
        Secret::from(&b"12345678901234567890123456789012"[..]),
    )
    .unwrap();
    let attempt = |at, sampled| {
        let code = factor.verifier.generate(sampled).to_string();
        factor.verify(Some(scope), Active, Some(at), &code)
    };
    assert!(attempt(now, now - 2 * STEP).is_err());
    assert!(attempt(now, now + 2 * STEP).is_err());
    assert!(attempt(now, now - STEP).is_ok());
    assert!(attempt(now, now + STEP).is_ok());
    assert!(attempt(now, now).is_err());
    assert!(attempt(now + STEP, now + STEP).is_err());
    assert!(attempt(now + 2 * STEP - 1, now + 2 * STEP).is_ok());
    assert!(attempt(now + STEP, now + 2 * STEP).is_err());
}

#[test]
fn one_concurrent_winner_per_enrolled_factor() {
    let scope = binding();
    let factor = Authenticator::provision(scope, Active, |_| Ok(())).unwrap();
    let now = 1_800_000_000;
    let code = factor.verifier.generate(now).to_string();
    let gate = std::sync::Barrier::new(4);
    std::thread::scope(|s| {
        let attempt = || {
            gate.wait();
            factor.verify(Some(scope), Active, Some(now), &code).is_ok()
        };
        let jobs: Vec<_> = (0..4).map(|_| s.spawn(attempt)).collect();
        let wins = jobs
            .into_iter()
            .map(|job| job.join().unwrap())
            .filter(|won| *won)
            .count();
        assert_eq!(wins, 1);
    });
}
