use super::*;
use std::{sync::Mutex, thread};
use uuid::Uuid;

const MANAGER: RealmUser = RealmUser {
    realm: Uuid::from_u128(1),
    user: Uuid::from_u128(2),
};

fn base() -> Vec<(&'static str, &'static str)> {
    vec![
        ("welcome", "Welcome {name} to {client}"),
        ("mfa_required", "Multi-factor authentication required"),
    ]
}
fn translations() -> Translations {
    Translations::new(MANAGER, "en", &base()).unwrap()
}
const ARGS: [(&str, &str); 2] = [("name", "Ada"), ("client", "Portal")];

#[test]
fn missing_messages_fall_back_through_the_parent_locale_to_the_base() {
    let mut t = translations();
    t.publish(
        MANAGER,
        "fr",
        0,
        &[("welcome", "Bienvenue {name} sur {client}")],
    )
    .unwrap();
    let missing = t
        .publish(
            MANAGER,
            "fr-ca",
            0,
            &[("mfa_required", "Deuxième facteur requis")],
        )
        .unwrap();
    assert_eq!(missing, ["welcome"]);
    assert_eq!(
        t.render("fr-ca", "mfa_required", &[]).unwrap(),
        "Deuxième facteur requis"
    );
    assert_eq!(
        t.render("fr-ca", "welcome", &ARGS).unwrap(),
        "Bienvenue Ada sur Portal"
    );
    assert_eq!(
        t.render("fr", "mfa_required", &[]).unwrap(),
        "Multi-factor authentication required"
    );
    assert_eq!(
        t.render("de", "welcome", &ARGS).unwrap(),
        "Welcome Ada to Portal"
    );
    assert_eq!(t.render("fr", "unknown", &[]), Err(Denied));
    for locale in ["", "FR", "fr_ca", "../fr", "fr-", "francais-xx", "f"] {
        assert_eq!(t.render(locale, "mfa_required", &[]), Err(Denied));
    }
}

#[test]
fn translations_must_keep_the_base_placeholders() {
    let mut t = translations();
    for text in [
        "Bienvenue",
        "Bienvenue {name}",
        "Bienvenue {name} {client} {token}",
        "Bienvenue {name} {client",
        "Bienvenue {name} {client}}",
        "Bienvenue {name} {client} {}",
        "Bienvenue {{name}} {client}",
        "Bienvenue {name} {client}\u{202e}",
        "Bienvenue {name} {client}\0",
        "",
    ] {
        assert_eq!(
            t.publish(MANAGER, "fr", 0, &[("welcome", text)]),
            Err(Denied),
            "{text:?}"
        );
    }
    let long = "x".repeat(MAX_TEXT + 1);
    for messages in [
        vec![("extra", "x")],
        vec![("mfa_required", "a"), ("mfa_required", "b")],
        vec![("mfa_required", long.as_str())],
        vec![],
    ] {
        assert_eq!(t.publish(MANAGER, "fr", 0, &messages), Err(Denied));
    }
    // Reordering is a normal part of translation.
    t.publish(MANAGER, "fr", 0, &[("welcome", "{client} : {name}")])
        .unwrap();
    assert_eq!(t.render("fr", "welcome", &ARGS).unwrap(), "Portal : Ada");
}

#[test]
fn interpolation_escapes_markup_and_never_expands_twice() {
    let mut t = translations();
    t.publish(MANAGER, "fr", 0, &[("welcome", "<b>{name}</b> & {client}")])
        .unwrap();
    let hostile = [
        ("name", "{client}"),
        ("client", "<img src=x onerror='a\"'>"),
    ];
    assert_eq!(
        t.render("fr", "welcome", &hostile).unwrap(),
        "&lt;b&gt;{client}&lt;/b&gt; &amp; &lt;img src=x onerror=&#39;a&quot;&#39;&gt;"
    );
    for args in [
        vec![],
        vec![("name", "Ada")],
        vec![("name", "Ada"), ("client", "a"), ("token", "secret")],
        vec![("name", "Ada"), ("name", "Bob")],
        vec![("name", "a\u{202e}b"), ("client", "x")],
        vec![("name", "a\nb"), ("client", "x")],
    ] {
        assert_eq!(t.render("en", "welcome", &args), Err(Denied));
    }
}

#[test]
fn versions_are_authorized_retained_and_reversible() {
    let mut t = translations();
    let first = [("mfa_required", "un")];
    let second = [("mfa_required", "deux")];
    t.publish(MANAGER, "fr", 0, &first).unwrap();
    assert_eq!(t.publish(MANAGER, "fr", 0, &second), Err(Denied));
    let foreign = RealmUser {
        realm: Uuid::from_u128(9),
        ..MANAGER
    };
    assert_eq!(t.publish(foreign, "fr", 1, &second), Err(Denied));
    t.publish(MANAGER, "fr", 1, &second).unwrap();
    assert_eq!(t.render("fr", "mfa_required", &[]).unwrap(), "deux");
    assert_eq!(t.rollback(MANAGER, "fr", 1, 1), Err(Denied));
    assert_eq!(t.rollback(MANAGER, "fr", 2, 3), Err(Denied));
    assert_eq!(t.rollback(foreign, "fr", 2, 1), Err(Denied));
    assert_eq!(t.rollback(MANAGER, "de", 0, 1), Err(Denied));
    assert_eq!(t.rollback(MANAGER, "fr", 2, 1), Ok(3));
    assert_eq!(t.render("fr", "mfa_required", &[]).unwrap(), "un");
    // The base catalog is fixed, so every key always resolves.
    assert_eq!(t.publish(MANAGER, "en", 0, &first), Err(Denied));
}

#[test]
fn invalid_base_catalogs_are_rejected() {
    for messages in [
        vec![],
        vec![("Bad-Key", "x")],
        vec![("a", "x"), ("a", "y")],
        vec![("a", "{Bad}")],
    ] {
        assert_eq!(
            Translations::new(MANAGER, "en", &messages).err(),
            Some(Denied)
        );
    }
}

#[test]
fn concurrent_publications_have_one_winner() {
    let shared = Mutex::new(translations());
    thread::scope(|s| {
        let publish = || {
            shared
                .lock()
                .unwrap()
                .publish(MANAGER, "fr", 0, &[("mfa_required", "x")])
        };
        let one = s.spawn(publish);
        let two = s.spawn(publish);
        assert_ne!(one.join().unwrap().is_ok(), two.join().unwrap().is_ok());
    });
}
