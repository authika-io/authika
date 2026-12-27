use iam_core::{
    branding::{Applied, Theme},
    flow::{
        authentication::{Minimum, Policy, Provider, RealmAuthentication},
        login::{Branding, Login},
        Binding, Catalog, Outcome, Publisher, Rule, Signals, State, Step,
    },
    realm::RealmState::{Active, Disabled},
};
use std::time::{Duration, Instant};
use uuid::Uuid;

#[test]
fn broker_login_keeps_required_mfa_and_rejects_replayed_steps() {
    let owner = Publisher {
        realm: Uuid::new_v4(),
        client: Uuid::new_v4(),
        principal: Uuid::new_v4(),
    };
    let binding = Binding {
        realm: owner.realm,
        client: owner.client,
        interaction: Uuid::new_v4(),
    };
    let mut catalog = Catalog::new(owner).unwrap();
    let draft = catalog
        .draft(
            owner,
            vec![Rule::Required(Step::Broker), Rule::Required(Step::Mfa)],
        )
        .unwrap();
    catalog.publish(owner, draft).unwrap();
    let provider = Provider {
        realm: owner.realm,
        id: Uuid::new_v4(),
        enabled: true,
    };
    let mut auth = RealmAuthentication::new(owner.realm, owner.principal).unwrap();
    auth.publish(
        owner.realm,
        Active,
        owner.principal,
        0,
        Policy {
            minimum: Minimum::MultiFactor,
            providers: vec![provider],
        },
        &[(&catalog, 1)],
    )
    .unwrap();
    let begin = |name: &str, locale: &str, p: Provider| {
        Login::begin(
            &auth,
            Active,
            &catalog,
            Signals {
                binding,
                new_device: false,
                elevated_risk: false,
            },
            Instant::now() + Duration::from_secs(60),
            Branding {
                client_name: name,
                locale,
                provider: Some((p, "B & C")),
            },
        )
    };
    for name in ["", "<script>", "x\" onclick", "x\nother"] {
        assert!(begin(name, "fr", provider).is_err());
    }
    assert!(begin("Demo", "<fr>", provider).is_err());
    assert!(begin(
        "Demo",
        "fr",
        Provider {
            realm: Uuid::new_v4(),
            ..provider
        }
    )
    .is_err());
    let mut login = begin("O'Neil", "fr-CA", provider).unwrap();
    assert!(login.render(&auth, Disabled, &catalog, binding).is_err());
    assert!(login
        .render(
            &auth,
            Active,
            &catalog,
            Binding {
                realm: Uuid::new_v4(),
                ..binding
            }
        )
        .is_err());
    let html = login.render(&auth, Active, &catalog, binding).unwrap();
    // A theme changes appearance only. The required security notice stays.
    let settings = [
        ("text", "#1a1a1a"),
        ("background", "#fafafa"),
        ("accent", "#0b5cad"),
        ("on_accent", "#ffffff"),
        ("font", "serif"),
    ];
    let applied = Applied {
        theme: Theme::parse(&settings).unwrap(),
        logo: None,
    };
    let themed = login
        .render_branded(&auth, Active, &catalog, binding, applied)
        .unwrap();
    let (start, end) = (
        themed.find("<style>").unwrap(),
        themed.find("</style>").unwrap() + "</style>".len(),
    );
    assert!(themed[start..end].contains("#fafafa"));
    assert_eq!(format!("{}{}", &themed[..start], &themed[end..]), html);
    assert!(login
        .render_branded(&auth, Disabled, &catalog, binding, applied)
        .is_err());
    for text in [
        "O&#39;Neil",
        "Continuer avec B &amp; C",
        "multifacteur",
        "lang=\"fr\"",
    ] {
        assert!(html.contains(text));
    }
    assert!(!html.contains(&binding.interaction.to_string()));
    let State::Ready(ticket) = login.state(binding).unwrap() else {
        panic!()
    };
    let State::Ready(mfa) = login
        .apply(&auth, Active, &catalog, binding, ticket, Outcome::Success)
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(mfa.step(), Step::Mfa);
    assert!(login
        .apply(&auth, Active, &catalog, binding, ticket, Outcome::Success)
        .is_err());
    let page = login.render(&auth, Active, &catalog, binding).unwrap();
    assert!(page.contains("autre facteur") && !page.contains("B &amp; C"));
    assert_eq!(
        login
            .apply(&auth, Active, &catalog, binding, mfa, Outcome::Failure)
            .unwrap(),
        State::Failed
    );
    assert!(login.render(&auth, Active, &catalog, binding).is_err());
    let mut stale = begin("Demo", "es", provider).unwrap();
    assert!(stale
        .render(&auth, Active, &catalog, binding)
        .unwrap()
        .contains("Sign in"));
    catalog.retire(owner, 1).unwrap();
    assert!(stale.render(&auth, Active, &catalog, binding).is_err());
}
