//! Loopback-free passkey fixture. Only the test peer simulates user verification.
use iam_core::{flow::Binding, realm::RealmState};
use std::time::{Duration, Instant};
use webauthn_authenticator_rs::{prelude::WebauthnAuthenticator, softpasskey::SoftPasskey};
use webauthn_rs::prelude::*;

const ORIGIN: &str = "https://east.example.invalid";
const RP: &str = "east.example.invalid";

#[derive(Debug)]
struct Denied;

struct Pending<T> {
    binding: Binding,
    started: Instant,
    state: T,
}

impl<T> Pending<T> {
    fn consume(self, binding: Binding, now: Instant) -> Result<T, Denied> {
        if binding != self.binding
            || now.checked_duration_since(self.started).ok_or(Denied)? >= Duration::from_secs(60)
        {
            return Err(Denied);
        }
        Ok(self.state)
    }
}

// One authorized account for this synthetic RP. Never deserialize pending state.
struct Account {
    server: Webauthn,
    realm: Uuid,
    client: Uuid,
    user: Uuid,
    key: Option<Passkey>,
    registration: Option<Pending<PasskeyRegistration>>,
    authentication: Option<Pending<PasskeyAuthentication>>,
}

impl Account {
    fn fixture() -> Self {
        let origin = Url::parse(ORIGIN).unwrap();
        Self {
            server: WebauthnBuilder::new(RP, &origin).unwrap().build().unwrap(),
            realm: Uuid::new_v4(),
            client: Uuid::new_v4(),
            user: Uuid::new_v4(),
            key: None,
            registration: None,
            authentication: None,
        }
    }

    fn interaction(&self) -> Binding {
        Binding {
            realm: self.realm,
            client: self.client,
            interaction: Uuid::new_v4(),
        }
    }

    fn authorize(&self, b: Binding, state: RealmState) -> Result<(), Denied> {
        if b.realm != self.realm
            || b.client != self.client
            || b.interaction.is_nil()
            || state != RealmState::Active
        {
            return Err(Denied);
        }
        Ok(())
    }

    fn register(
        &mut self,
        b: Binding,
        status: RealmState,
        now: Instant,
    ) -> Result<CreationChallengeResponse, Denied> {
        self.authorize(b, status)?;
        if self.key.is_some() {
            return Err(Denied);
        }
        let (request, state) = self
            .server
            .start_passkey_registration(self.user, "synthetic", "Synthetic account", None)
            .map_err(|_| Denied)?;
        self.registration = Some(Pending {
            binding: b,
            started: now,
            state,
        });
        Ok(request)
    }

    fn enroll(
        &mut self,
        b: Binding,
        status: RealmState,
        now: Instant,
        reply: &RegisterPublicKeyCredential,
    ) -> Result<(), Denied> {
        let state = self.registration.take().ok_or(Denied)?.consume(b, now)?;
        self.authorize(b, status)?;
        let key = self
            .server
            .finish_passkey_registration(reply, &state)
            .map_err(|_| Denied)?;
        self.key = Some(key);
        Ok(())
    }

    fn challenge(
        &mut self,
        b: Binding,
        status: RealmState,
        now: Instant,
    ) -> Result<RequestChallengeResponse, Denied> {
        self.authorize(b, status)?;
        let key = self.key.as_ref().ok_or(Denied)?;
        let (request, state) = self
            .server
            .start_passkey_authentication(std::slice::from_ref(key))
            .map_err(|_| Denied)?;
        self.authentication = Some(Pending {
            binding: b,
            started: now,
            state,
        });
        Ok(request)
    }

    fn verify(
        &mut self,
        b: Binding,
        status: RealmState,
        now: Instant,
        reply: &PublicKeyCredential,
    ) -> Result<(), Denied> {
        let state = self.authentication.take().ok_or(Denied)?.consume(b, now)?;
        self.authorize(b, status)?;
        if reply
            .response
            .user_handle
            .as_deref()
            .is_some_and(|handle| handle != self.user.as_bytes())
        {
            return Err(Denied);
        }
        let verified = self
            .server
            .finish_passkey_authentication(reply, &state)
            .map_err(|_| Denied)?;
        if !verified.user_verified() {
            return Err(Denied);
        }
        self.key
            .as_mut()
            .ok_or(Denied)?
            .update_credential(&verified)
            .ok_or(Denied)?;
        Ok(())
    }
}

use RealmState::{Active, Disabled};

fn enrolled() -> (Account, SoftPasskey) {
    let mut account = Account::fixture();
    let mut peer = SoftPasskey::new(true);
    let b = account.interaction();
    let now = Instant::now();
    let request = account.register(b, Active, now).unwrap();
    let reply = peer
        .do_registration(Url::parse(ORIGIN).unwrap(), request)
        .unwrap();
    account.enroll(b, Active, now, &reply).unwrap();
    assert!(account.enroll(b, Active, now, &reply).is_err());
    assert!(account.register(b, Active, now).is_err());
    (account, peer)
}

#[test]
fn signed_assertion_has_one_winner() {
    use std::{sync::Mutex, thread};
    let (mut a, mut peer) = enrolled();
    let b = a.interaction();
    let now = Instant::now();
    let request = a.challenge(b, Active, now).unwrap();
    let reply = peer
        .do_authentication(Url::parse(ORIGIN).unwrap(), request)
        .unwrap();
    let shared = Mutex::new(a);
    thread::scope(|s| {
        let attempt = || {
            shared
                .lock()
                .unwrap()
                .verify(b, Active, now, &reply)
                .is_ok()
        };
        let other = s.spawn(attempt);
        assert_ne!(attempt(), other.join().unwrap());
    });
}

#[test]
fn assertion_is_bound_to_origin_rp_challenge_user_and_lifetime() {
    let (mut a, mut peer) = enrolled();
    let now = Instant::now();
    let origin = Url::parse(ORIGIN).unwrap();
    for case in [
        "origin",
        "realm",
        "interaction",
        "signature",
        "expired",
        "disabled",
        "handle",
        "replaced",
        "rp",
    ] {
        let mut b = a.interaction();
        let mut request = a.challenge(b, Active, now).unwrap();
        let mut host = origin.clone();
        if case == "origin" {
            host.set_port(Some(8443)).unwrap();
        }
        if case == "rp" {
            request.public_key.rp_id = "example.invalid".into();
        }
        let response = peer.do_authentication(host, request);
        if response.is_err() && case == "rp" {
            continue;
        }
        let mut reply = response.unwrap();
        let mut time = now;
        let mut state = Active;
        match case {
            "realm" => b.realm = Uuid::new_v4(),
            "interaction" => b.interaction = Uuid::new_v4(),
            "signature" => reply.response.signature.clear(),
            "expired" => time += Duration::from_secs(60),
            "disabled" => state = Disabled,
            "handle" => reply.response.user_handle = Some(vec![0; 16]),
            "replaced" => {
                a.challenge(b, Active, now).unwrap();
            }
            _ => {}
        }
        assert!(
            a.verify(b, state, time, &reply).is_err(),
            "unexpected acceptance in {case}"
        );
        assert!(a.verify(b, Active, now, &reply).is_err());
    }
}

#[test]
fn registration_requires_user_verification_and_bound_origin() {
    let mut account = Account::fixture();
    let b = account.interaction();
    let now = Instant::now();
    let request = account.register(b, Active, now).unwrap();
    let mut unavailable = SoftPasskey::new(false);
    assert!(unavailable
        .do_registration(Url::parse(ORIGIN).unwrap(), request)
        .is_err());
    let request = account.register(b, Active, now).unwrap();
    let mut peer = SoftPasskey::new(true);
    let response = peer
        .do_registration(
            Url::parse("https://east.example.invalid:8443").unwrap(),
            request,
        )
        .unwrap();
    assert!(account.enroll(b, Active, now, &response).is_err());
    assert!(account.challenge(b, Active, now).is_err());
}
