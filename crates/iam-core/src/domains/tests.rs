use super::*;
use std::{sync::Mutex, thread};

const EAST: Uuid = Uuid::from_u128(1);
const WEST: Uuid = Uuid::from_u128(2);
const HOST: &str = "login.example.test";
const ISSUER: &str = "https://id.authika.test/realms/east";
const DAY: u64 = 86_400;
const NOW: u64 = 1_000 * DAY;

fn registry() -> Domains {
    let mut d = Domains::new("authika.test").unwrap();
    d.register_realm(EAST, ISSUER).unwrap();
    d.register_realm(WEST, "https://id.authika.test/realms/west")
        .unwrap();
    d
}
fn certificate() -> Certificate {
    Certificate {
        names: vec![HOST.into()],
        not_before: NOW - DAY,
        not_after: NOW + 90 * DAY,
    }
}
fn verified() -> Domains {
    let mut d = registry();
    let record = d.claim(EAST, HOST, NOW).unwrap();
    d.verify(EAST, HOST, NOW, |_| Ok(vec![record.value.clone()]))
        .unwrap();
    d
}
fn live() -> Domains {
    let mut d = verified();
    d.install(EAST, HOST, certificate(), NOW).unwrap();
    d
}

#[test]
fn ambiguous_or_platform_owned_hosts_are_rejected() {
    let mut d = registry();
    for host in [
        "",
        "localhost",
        "example",
        "Login.example.test",
        "login.example.test.",
        "*.example.test",
        "127.0.0.1",
        "login..example.test",
        "-a.example.test",
        "a_b.example.test",
        "login.example.test:443",
        "exámple.test",
        "authika.test",
        "evil.authika.test",
        &format!("{}.example.test", "a".repeat(64)),
        &format!("{}test", "abcdefgh.".repeat(30)),
    ] {
        assert_eq!(d.claim(EAST, host, NOW).err(), Some(Denied), "{host}");
    }
    assert!(d.claim(EAST, "notauthika.test", NOW).is_ok());
    assert!(d.claim(Uuid::from_u128(9), HOST, NOW).is_err());
}

#[test]
fn ownership_requires_the_exact_record_for_this_realm() {
    let mut d = registry();
    let east = d.claim(EAST, HOST, NOW).unwrap();
    let west = d.claim(WEST, HOST, NOW).unwrap();
    assert_eq!(east.name, "_authika.login.example.test");
    assert_ne!(east.value, west.value);
    for answer in [
        Err(Denied),
        Ok(vec![]),
        Ok(vec![west.value.clone()]),
        Ok(vec![format!("{} ", east.value)]),
    ] {
        assert_eq!(d.verify(EAST, HOST, NOW, |_| answer.clone()), Err(Denied));
    }
    let all = vec!["v=spf1 -all".into(), east.value, west.value];
    d.verify(EAST, HOST, NOW, |name| {
        assert_eq!(name, "_authika.login.example.test");
        Ok(all.clone())
    })
    .unwrap();
    // A second realm cannot take a held domain, even with a valid record.
    assert_eq!(d.verify(WEST, HOST, NOW, |_| Ok(all.clone())), Err(Denied));
}

#[test]
fn an_unverified_claim_expires() {
    let mut d = registry();
    let record = d.claim(EAST, HOST, NOW).unwrap();
    let answer = |_: &str| Ok(vec![record.value.clone()]);
    assert_eq!(d.verify(EAST, HOST, NOW + CLAIM, answer), Err(Denied));
    let again = d.claim(EAST, HOST, NOW + CLAIM).unwrap();
    assert_ne!(again.value, record.value);
    assert_eq!(d.verify(EAST, HOST, NOW + CLAIM, answer), Err(Denied));
}

#[test]
fn traffic_needs_both_verified_ownership_and_a_valid_certificate() {
    let mut d = registry();
    assert_eq!(d.install(EAST, HOST, certificate(), NOW), Err(Denied));
    d = verified();
    assert_eq!(d.route(HOST, NOW).err(), Some(Denied));
    for bad in [
        Certificate {
            names: vec!["other.example.test".into()],
            ..certificate()
        },
        Certificate {
            names: vec!["*.example.test".into()],
            ..certificate()
        },
        Certificate {
            not_after: NOW,
            ..certificate()
        },
        Certificate {
            not_before: NOW + 1,
            ..certificate()
        },
    ] {
        assert_eq!(d.install(EAST, HOST, bad, NOW), Err(Denied));
    }
    assert_eq!(d.install(WEST, HOST, certificate(), NOW), Err(Denied));
    d.install(EAST, HOST, certificate(), NOW).unwrap();
    let route = d.route(HOST, NOW).unwrap();
    assert_eq!((route.realm, route.issuer), (EAST, ISSUER));
    assert_eq!(d.route("other.example.test", NOW).err(), Some(Denied));
}

#[test]
fn certificates_renew_early_and_stop_serving_at_expiry() {
    let mut d = live();
    let expiry = certificate().not_after;
    // A shorter certificate cannot replace the current certificate.
    let shorter = Certificate {
        not_after: expiry - 1,
        ..certificate()
    };
    assert_eq!(d.install(EAST, HOST, shorter, NOW), Err(Denied));
    keep_ownership(&mut d, expiry);
    assert_eq!(d.renewal_due(EAST, HOST, NOW), Ok(false));
    assert_eq!(d.renewal_due(EAST, HOST, expiry - RENEWAL), Ok(true));
    assert!(d.route(HOST, expiry - 1).is_ok());
    assert!(d.route(HOST, expiry).is_err());
    let renewed = Certificate {
        not_after: expiry + 90 * DAY,
        ..certificate()
    };
    d.install(EAST, HOST, renewed, expiry - 1).unwrap();
    assert!(d.route(HOST, expiry).is_ok());
}

fn keep_ownership(d: &mut Domains, until: u64) {
    let value = d.record(EAST, HOST).unwrap().value;
    d.verify(EAST, HOST, until - 1, |_| Ok(vec![value.clone()]))
        .unwrap();
}

#[test]
fn lost_ownership_stops_routing_but_a_resolver_outage_does_not() {
    let mut d = live();
    assert_eq!(
        d.verify(EAST, HOST, NOW + DAY, |_| Err(Denied)),
        Err(Denied)
    );
    assert!(d.route(HOST, NOW + DAY).is_ok());
    // The outage never extends the last successful check.
    assert!(d.route(HOST, NOW + OWNERSHIP - 1).is_ok());
    assert!(d.route(HOST, NOW + OWNERSHIP).is_err());
    let mut d = live();
    assert_eq!(d.verify(EAST, HOST, NOW + DAY, |_| Ok(vec![])), Err(Denied));
    assert!(d.route(HOST, NOW + DAY).is_err());
    // The name is free for a new verified owner.
    let record = d.claim(WEST, HOST, NOW + DAY).unwrap();
    d.verify(WEST, HOST, NOW + DAY, |_| Ok(vec![record.value.clone()]))
        .unwrap();
    // The previous owner's certificate is not inherited.
    assert!(d.route(HOST, NOW + DAY).is_err());
}

#[test]
fn login_continuations_stay_on_the_issuer_or_the_realms_live_domain() {
    let d = live();
    for url in [
        "https://login.example.test/login/continue",
        "https://id.authika.test/login/continue",
    ] {
        assert_eq!(d.check_continuation(EAST, ISSUER, url, NOW), Ok(()));
    }
    for url in [
        "http://login.example.test/login/continue",
        "https://login.example.test.evil.test/login/continue",
        "https://login.example.test@evil.test/login/continue",
        "https://login.example.test:8443/login/continue",
        "https://login.example.test/login/../admin",
        "https://login.example.test/login/%2e%2e/admin",
        "https://login.example.test/login/a?next=https://evil.test",
        "https://login.example.test/other",
        "https://evil.test/login/continue",
        "//login.example.test/login/continue",
        "https://login.example.test\\@evil.test/login/",
    ] {
        assert_eq!(
            d.check_continuation(EAST, ISSUER, url, NOW),
            Err(Denied),
            "{url}"
        );
    }
    let url = "https://login.example.test/login/continue";
    let west = "https://id.authika.test/realms/west";
    assert_eq!(d.check_continuation(WEST, west, url, NOW), Err(Denied));
    // The custom domain never becomes an issuer.
    for issuer in ["https://login.example.test", west, ""] {
        assert_eq!(d.check_continuation(EAST, issuer, url, NOW), Err(Denied));
    }
}

#[test]
fn removal_and_concurrent_verification() {
    let mut d = live();
    assert_eq!(d.remove(WEST, HOST), Err(Denied));
    d.remove(EAST, HOST).unwrap();
    assert!(d.route(HOST, NOW).is_err());
    let east = d.claim(EAST, HOST, NOW).unwrap().value;
    let west = d.claim(WEST, HOST, NOW).unwrap().value;
    let shared = Mutex::new(d);
    thread::scope(|s| {
        let attempt = |realm| {
            let all = vec![east.clone(), west.clone()];
            shared.lock().unwrap().verify(realm, HOST, NOW, |_| Ok(all))
        };
        let one = s.spawn(move || attempt(EAST));
        let two = s.spawn(move || attempt(WEST));
        assert_ne!(one.join().unwrap().is_ok(), two.join().unwrap().is_ok());
    });
}
