use super::*;
use std::{sync::Mutex, thread};

const REALM: Uuid = Uuid::from_u128(1);
const MANAGER: RealmUser = RealmUser {
    realm: REALM,
    user: Uuid::from_u128(2),
};
const WEB: Scope = Scope::Client(Uuid::from_u128(3));
const GOOD: [(&str, &str); 5] = [
    ("text", "#1a1a1a"),
    ("background", "#ffffff"),
    ("accent", "#0b5cad"),
    ("on_accent", "#ffffff"),
    ("font", "serif"),
];

fn chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut out = (data.len() as u32).to_be_bytes().to_vec();
    out.extend(kind);
    out.extend(data);
    out.extend([0; 4]);
    out
}
fn png(width: u32, height: u32) -> Vec<u8> {
    let mut header = [width.to_be_bytes(), height.to_be_bytes()].concat();
    header.extend([8, 6, 0, 0, 0]);
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    out.extend(chunk(b"IHDR", &header));
    out.extend(chunk(b"IDAT", &[1, 2, 3]));
    out.extend(chunk(b"IEND", &[]));
    out
}
fn with(key: &'static str, value: &'static str) -> Vec<(&'static str, &'static str)> {
    let mut settings: Vec<_> = GOOD.into_iter().filter(|(k, _)| *k != key).collect();
    settings.push((key, value));
    settings
}

#[test]
fn unknown_settings_cannot_smuggle_policy_or_markup() {
    assert!(Theme::parse(&GOOD).is_ok());
    for (key, value) in [
        ("mfa", "optional"),
        ("minimum", "primary"),
        ("html", "<b>hi</b>"),
        ("css", "main{display:none}"),
        ("Text", "#000000"),
        ("", ""),
    ] {
        assert_eq!(Theme::parse(&with(key, value)).err(), Some(Denied));
    }
    let mut twice = GOOD.to_vec();
    twice.push(GOOD[0]);
    assert_eq!(Theme::parse(&twice).err(), Some(Denied));
    assert_eq!(Theme::parse(&GOOD[1..]).err(), Some(Denied));
}

#[test]
fn values_cannot_escape_the_generated_style() {
    for value in [
        "#fff",
        "#1a1a1g",
        "red",
        "#1a1a1a;}</style>",
        "url(https://example.test)",
        "#1a1a1a ",
        "#é1a1a",
    ] {
        assert_eq!(Theme::parse(&with("text", value)).err(), Some(Denied));
    }
    for value in ["Comic Sans", "serif;x:y", "SERIF"] {
        assert_eq!(Theme::parse(&with("font", value)).err(), Some(Denied));
    }
}

#[test]
fn unreadable_colors_are_rejected() {
    // 4.5 to 1 is the WCAG 2 AA threshold. #767676 on white passes, #777777 fails.
    assert!(Theme::parse(&with("text", "#767676")).is_ok());
    assert_eq!(Theme::parse(&with("text", "#777777")).err(), Some(Denied));
    assert_eq!(Theme::parse(&with("text", "#ffffff")).err(), Some(Denied));
    assert_eq!(Theme::parse(&with("accent", "#ffff00")).err(), Some(Denied));
}

#[test]
fn only_bounded_complete_png_files_are_admitted() {
    let mut store = Branding::new(MANAGER).unwrap();
    let logo = png(64, 64);
    let id = store.admit_logo(MANAGER, &logo).unwrap();
    assert_eq!(store.logo(REALM, id), Ok(&logo[..]));
    assert_eq!(store.logo(Uuid::from_u128(9), id), Err(Denied));
    let svg = b"<svg xmlns='http://www.w3.org/2000/svg'><script/></svg>".to_vec();
    let trailing = [logo.clone(), b"<script>".to_vec()].concat();
    let truncated = logo[..logo.len() - 1].to_vec();
    let mut huge_chunk = logo.clone();
    huge_chunk[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
    let oversized = [png(1, 1), vec![0; MAX_LOGO]].concat();
    for bytes in [
        svg,
        trailing,
        truncated,
        huge_chunk,
        oversized,
        png(0, 1),
        png(1025, 1),
        vec![],
    ] {
        assert_eq!(store.admit_logo(MANAGER, &bytes), Err(Denied));
    }
    let foreign = RealmUser {
        realm: Uuid::from_u128(9),
        ..MANAGER
    };
    assert_eq!(store.admit_logo(foreign, &logo), Err(Denied));
}

#[test]
fn client_branding_overrides_the_realm_without_leaking_to_other_clients() {
    let mut store = Branding::new(MANAGER).unwrap();
    assert_eq!(store.resolve(REALM, None).unwrap().theme, Theme::default());
    let realm = Theme::parse(&GOOD).unwrap();
    let client = Theme::parse(&with("accent", "#5a2ca0")).unwrap();
    store
        .publish(MANAGER, Scope::Realm, 0, realm, None)
        .unwrap();
    store.publish(MANAGER, WEB, 0, client, None).unwrap();
    let web = Some(Uuid::from_u128(3));
    let other = Some(Uuid::from_u128(4));
    assert_eq!(store.resolve(REALM, web).unwrap().theme, client);
    assert_eq!(store.resolve(REALM, other).unwrap().theme, realm);
    assert_eq!(store.resolve(REALM, None).unwrap().theme, realm);
    assert_eq!(store.resolve(Uuid::from_u128(9), web).err(), Some(Denied));
}

#[test]
fn rejected_publication_keeps_the_last_valid_theme() {
    let mut store = Branding::new(MANAGER).unwrap();
    let theme = Theme::parse(&GOOD).unwrap();
    store
        .publish(MANAGER, Scope::Realm, 0, theme, None)
        .unwrap();
    let mut other = Branding::new(RealmUser {
        realm: Uuid::from_u128(9),
        ..MANAGER
    })
    .unwrap();
    let foreign = other
        .admit_logo(
            RealmUser {
                realm: Uuid::from_u128(9),
                ..MANAGER
            },
            &png(8, 8),
        )
        .unwrap();
    let stranger = RealmUser {
        user: Uuid::from_u128(5),
        ..MANAGER
    };
    let next = Theme::default();
    for result in [
        store.publish(MANAGER, Scope::Realm, 1, next, Some(foreign)),
        store.publish(MANAGER, Scope::Realm, 0, next, None),
        store.publish(stranger, Scope::Realm, 1, next, None),
        store.publish(MANAGER, Scope::Client(Uuid::nil()), 0, next, None),
    ] {
        assert_eq!(result, Err(Denied));
    }
    assert_eq!(store.resolve(REALM, None).unwrap().theme, theme);
}

#[test]
fn rollback_publishes_an_earlier_version_as_a_new_revision() {
    let mut store = Branding::new(MANAGER).unwrap();
    let first = Theme::parse(&GOOD).unwrap();
    let second = Theme::parse(&with("font", "system")).unwrap();
    store
        .publish(MANAGER, Scope::Realm, 0, first, None)
        .unwrap();
    store
        .publish(MANAGER, Scope::Realm, 1, second, None)
        .unwrap();
    assert_eq!(store.rollback(MANAGER, Scope::Realm, 1, 1), Err(Denied));
    assert_eq!(store.rollback(MANAGER, Scope::Realm, 2, 3), Err(Denied));
    assert_eq!(store.rollback(MANAGER, WEB, 0, 1), Err(Denied));
    assert_eq!(store.rollback(MANAGER, Scope::Realm, 2, 1), Ok(3));
    assert_eq!(store.resolve(REALM, None).unwrap().theme, first);
}

#[test]
fn concurrent_publications_have_one_winner() {
    let shared = Mutex::new(Branding::new(MANAGER).unwrap());
    let theme = Theme::parse(&GOOD).unwrap();
    thread::scope(|s| {
        let publish = || shared.lock().unwrap().publish(MANAGER, WEB, 0, theme, None);
        let one = s.spawn(publish);
        let two = s.spawn(publish);
        assert_ne!(one.join().unwrap().is_ok(), two.join().unwrap().is_ok());
    });
}
