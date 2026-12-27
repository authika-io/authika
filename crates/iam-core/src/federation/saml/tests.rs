use super::*;
use crate::{
    broker::{Broker, Callback, Decision, Directory, Policy},
    flow::authentication::Provider,
    mfa_recovery::Session,
    password_policy::history::Account,
    realm::RealmState::Active,
};
use std::{sync::Mutex, thread, time::Instant};

const REALM: Uuid = Uuid::from_u128(1);
const AUDIENCE: Uuid = Uuid::from_u128(2);
const KEY: Uuid = Uuid::from_u128(3);
const NEXT_KEY: Uuid = Uuid::from_u128(4);
const NOW: u64 = 1_800_000_000;
const ISSUER: &str = "https://east.example.invalid";
const ACS: &str = "https://login.example.invalid/saml/acs";
const PROVIDER: Provider = Provider {
    realm: REALM,
    id: Uuid::from_u128(5),
    enabled: true,
};
const ACCOUNT: Account = Account {
    realm: REALM,
    user: Uuid::from_u128(6),
};
const LINKING: Policy = Policy {
    allow_registration: false,
    allow_linking: true,
};

fn metadata() -> Metadata {
    Metadata::synthetic(PROVIDER, "east", AUDIENCE, Uuid::from_u128(7)).unwrap()
}
fn registration() -> Registration {
    Registration::new(&metadata(), ACS.into(), vec![KEY, NEXT_KEY]).unwrap()
}

/// Stands in for the reviewed XML signature library. No XML is parsed here.
struct Library(Option<Verdict>);
impl SignatureLibrary for Library {
    fn verify(&mut self, trust: &Trust<'_>, response: &[u8]) -> Result<Verdict, Denied> {
        assert!(trust.issuer == ISSUER && trust.keys == [KEY, NEXT_KEY]);
        assert_eq!(response, b"<synthetic/>");
        self.0.take().ok_or(Denied)
    }
}

struct Known {
    verified: bool,
    outage: bool,
}
impl Contacts for Known {
    fn resolve(&self, realm: Uuid, subject: &str) -> Result<Contact, Denied> {
        if self.outage || realm != REALM || subject != "opaque-subject" {
            return Err(Denied);
        }
        Ok(Contact {
            reference: Uuid::from_u128(8),
            verified: self.verified,
            profile_complete: true,
        })
    }
}
const KNOWN: Known = Known {
    verified: true,
    outage: false,
};

struct Local;
impl Directory for Local {
    fn active(&self, account: Account) -> Result<bool, Denied> {
        Ok(account == ACCOUNT)
    }
    fn conflicts(&self, _: Uuid, _: &Verified) -> Result<bool, Denied> {
        Ok(true)
    }
}

fn verdict(nonce: Uuid) -> Verdict {
    Verdict {
        key: KEY,
        algorithm: Algorithm::RsaSha256,
        response: Response {
            id: "_response".into(),
            issuer: Some(ISSUER.into()),
            destination: Some(ACS.into()),
            in_response_to: Some(request_id(nonce)),
            success: true,
        },
        signed: vec!["_assertion".into()],
        assertions: vec![Assertion {
            id: "_assertion".into(),
            issuer: ISSUER.into(),
            audiences: vec![format!("urn:uuid:{AUDIENCE}")],
            not_before: NOW - 5,
            not_on_or_after: NOW + 120,
            authenticated_at: NOW - 5,
            subject: "opaque-subject".into(),
            format: NameFormat::Persistent,
            confirmation: Confirmation {
                bearer: true,
                recipient: Some(ACS.into()),
                in_response_to: Some(request_id(nonce)),
                not_on_or_after: Some(NOW + 120),
            },
        }],
    }
}

fn begin(broker: &mut Broker) -> Callback {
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
    let nonce = broker
        .begin(binding, PROVIDER, Active, Some(session), now)
        .unwrap();
    Callback {
        binding,
        provider: PROVIDER,
        state: Active,
        nonce,
        local_proof: Some((nonce, session)),
        now,
    }
}

fn binding() -> Binding {
    Binding {
        realm: REALM,
        client: Uuid::from_u128(20),
        interaction: Uuid::from_u128(21),
    }
}

fn check(registration: &mut Registration, nonce: Uuid, edit: impl FnOnce(&mut Verdict)) -> bool {
    let mut verdict = verdict(nonce);
    edit(&mut verdict);
    let mut library = Library(Some(verdict));
    let mut exchange = registration.exchange(&mut library, &KNOWN, b"<synthetic/>", NOW);
    match exchange.verify(&metadata(), binding(), nonce) {
        Ok(found) => {
            assert!(found.subject == "opaque-subject" && found.nonce == nonce);
            true
        }
        Err(error) => {
            assert_eq!(format!("{error:?}"), "Denied");
            false
        }
    }
}

#[test]
fn signed_assertion_links_once_through_the_broker() {
    let mut broker = Broker::new(metadata(), LINKING);
    let mut registration = registration();
    let callback = begin(&mut broker);
    let request = registration.request(callback.nonce);
    assert_eq!(request.id, format!("_{}", callback.nonce.simple()));
    assert_eq!(request.entity_id, format!("urn:uuid:{AUDIENCE}"));
    assert!(request.issuer == ISSUER && request.acs == ACS);
    let mut library = Library(Some(verdict(callback.nonce)));
    let mut exchange = registration.exchange(&mut library, &KNOWN, b"<synthetic/>", NOW);
    assert!(matches!(
        broker.finish(callback, &mut exchange, &Local),
        Ok(Decision::Linked(ACCOUNT))
    ));
    // Replaying the browser post finds no pending interaction.
    let mut library = Library(Some(verdict(callback.nonce)));
    let mut exchange = registration.exchange(&mut library, &KNOWN, b"<synthetic/>", NOW);
    assert!(broker.finish(callback, &mut exchange, &Local).is_err());
}

#[test]
fn each_security_check_rejects_independently() {
    let edits: &[fn(&mut Verdict)] = &[
        // Signature coverage, key and algorithm
        |v| v.key = Uuid::from_u128(99),
        |v| v.algorithm = Algorithm::Other,
        |v| v.signed.clear(),
        |v| v.signed = vec!["_other".into()],
        |v| v.signed = vec!["_assertion".into(), "_wrapped".into()],
        |v| v.response.id = "_assertion".into(),
        |v| v.assertions.clear(),
        |v| {
            let mut second = verdict(Uuid::nil()).assertions.remove(0);
            second.id = "_second".into();
            v.assertions.push(second);
        },
        // Response envelope
        |v| v.response.success = false,
        |v| v.response.issuer = Some("https://west.example.invalid".into()),
        |v| v.response.destination = None,
        |v| v.response.destination = Some("https://login.example.invalid/other".into()),
        |v| v.response.in_response_to = None,
        |v| v.response.in_response_to = Some(request_id(Uuid::new_v4())),
        // Assertion conditions
        |v| v.assertions[0].issuer = "https://west.example.invalid".into(),
        |v| v.assertions[0].audiences.clear(),
        |v| v.assertions[0].audiences = vec![format!("urn:uuid:{}", Uuid::new_v4())],
        |v| v.assertions[0].not_before = NOW + SKEW + 1,
        |v| v.assertions[0].not_on_or_after = NOW - SKEW,
        |v| v.assertions[0].not_on_or_after = NOW + MAX_VALIDITY + 1,
        |v| {
            v.assertions[0].not_before = NOW + 1;
            v.assertions[0].not_on_or_after = NOW + 1;
        },
        |v| v.assertions[0].authenticated_at = NOW + SKEW + 1,
        |v| v.assertions[0].id = "".into(),
        // Subject confirmation
        |v| v.assertions[0].confirmation.bearer = false,
        |v| v.assertions[0].confirmation.recipient = None,
        |v| v.assertions[0].confirmation.recipient = Some(format!("{ACS}/")),
        |v| v.assertions[0].confirmation.in_response_to = None,
        |v| v.assertions[0].confirmation.in_response_to = Some(request_id(Uuid::new_v4())),
        |v| v.assertions[0].confirmation.not_on_or_after = None,
        |v| v.assertions[0].confirmation.not_on_or_after = Some(NOW - SKEW),
        // Subject
        |v| v.assertions[0].format = NameFormat::Other,
        |v| v.assertions[0].subject = "unknown".into(),
        |v| v.assertions[0].subject = "".into(),
    ];
    for (index, edit) in edits.iter().enumerate() {
        assert!(
            !check(&mut registration(), Uuid::new_v4(), edit),
            "case {index}"
        );
    }
    assert!(check(&mut registration(), Uuid::new_v4(), |_| ()));
    // Bounds, a rotated key, response signing and an absent response issuer.
    assert!(check(&mut registration(), Uuid::new_v4(), |v| {
        v.key = NEXT_KEY;
        v.signed.push("_response".into());
        v.response.issuer = None;
        v.assertions[0].not_before = NOW + SKEW;
    }));
    assert!(check(&mut registration(), Uuid::new_v4(), |v| {
        v.assertions[0].not_before = NOW - MAX_VALIDITY;
        v.assertions[0].not_on_or_after = NOW - SKEW + 1;
    }));
}

#[test]
fn assertion_id_is_single_use_even_for_a_new_request() {
    let mut registration = registration();
    assert!(check(&mut registration, Uuid::new_v4(), |_| ()));
    assert!(!check(&mut registration, Uuid::new_v4(), |_| ()));
    let fresh = |v: &mut Verdict| {
        v.assertions[0].id = "_fresh".into();
        v.signed = vec!["_fresh".into()];
    };
    assert!(check(&mut registration, Uuid::new_v4(), fresh));
}

#[test]
fn foreign_realm_or_provider_never_reaches_the_library() {
    let mut registration = registration();
    let nonce = Uuid::new_v4();
    let mut foreign = PROVIDER;
    foreign.realm = Uuid::from_u128(9);
    let mut other = PROVIDER;
    other.id = Uuid::from_u128(9);
    let west = |p, slug| Metadata::synthetic(p, slug, AUDIENCE, KEY).unwrap();
    let mut wrong = binding();
    wrong.realm = foreign.realm;
    for (metadata, flow) in [
        (west(foreign, "east"), binding()),
        (west(other, "east"), binding()),
        (west(PROVIDER, "west"), binding()),
        (metadata(), wrong),
    ] {
        let mut library = Library(Some(verdict(nonce)));
        let mut exchange = registration.exchange(&mut library, &KNOWN, b"<synthetic/>", NOW);
        assert!(exchange.verify(&metadata, flow, nonce).is_err());
        assert!(library.0.is_some());
    }
}

#[test]
fn malformed_input_and_registration_are_rejected() {
    let mut registration = registration();
    let nonce = Uuid::new_v4();
    let large = vec![b'x'; MAX_RESPONSE + 1];
    for response in [&b""[..], &large] {
        let mut library = Library(Some(verdict(nonce)));
        let mut exchange = registration.exchange(&mut library, &KNOWN, response, NOW);
        assert!(exchange.verify(&metadata(), binding(), nonce).is_err());
        assert!(library.0.is_some());
    }
    for acs in [
        "",
        "http://login.example.invalid/acs",
        "https://login.example.invalid",
        "https://login.example.invalid/acs?x=1",
        "https://login.example.invalid/acs#x",
        "https://a@login.example.invalid/acs",
        "https://127.0.0.1/acs",
    ] {
        assert!(Registration::new(&metadata(), acs.into(), vec![KEY]).is_err());
    }
    for keys in [vec![], vec![Uuid::nil()], vec![KEY, KEY], vec![KEY; 3]] {
        assert!(Registration::new(&metadata(), ACS.into(), keys).is_err());
    }
}

#[test]
fn outages_and_unverified_contacts_consume_the_interaction() {
    for (contacts, library_up) in [
        (
            Known {
                verified: true,
                outage: true,
            },
            true,
        ),
        (
            Known {
                verified: false,
                outage: false,
            },
            true,
        ),
        (KNOWN, false),
    ] {
        let mut broker = Broker::new(metadata(), LINKING);
        let mut registration = registration();
        let callback = begin(&mut broker);
        let mut library = Library(library_up.then(|| verdict(callback.nonce)));
        let mut exchange = registration.exchange(&mut library, &contacts, b"<synthetic/>", NOW);
        assert!(broker.finish(callback, &mut exchange, &Local).is_err());
        let mut library = Library(Some(verdict(callback.nonce)));
        let mut exchange = registration.exchange(&mut library, &KNOWN, b"<synthetic/>", NOW);
        assert!(broker.finish(callback, &mut exchange, &Local).is_err());
    }
}

#[test]
fn competing_posts_have_one_winner() {
    let mut broker = Broker::new(metadata(), LINKING);
    let callback = begin(&mut broker);
    let shared = Mutex::new((broker, registration()));
    let post = || {
        let mut guard = shared.lock().unwrap();
        let (broker, registration) = &mut *guard;
        let mut library = Library(Some(verdict(callback.nonce)));
        let mut exchange = registration.exchange(&mut library, &KNOWN, b"<synthetic/>", NOW);
        broker.finish(callback, &mut exchange, &Local).is_ok()
    };
    thread::scope(|s| {
        let a = s.spawn(post);
        let b = s.spawn(post);
        assert_ne!(a.join().unwrap(), b.join().unwrap());
    });
}
