use super::{
    server::{pki, Quirk, Row, Script, Server},
    *,
};
use crate::{
    federation::{
        active_directory,
        ldap::{Attempt, Change, Federation, Settings, SyncPlan, Writer},
    },
    password_policy::history::Account,
    realm::RealmState::Active,
};

const ANCHOR: Uuid = Uuid::from_u128(3);
const SECRET: Uuid = Uuid::from_u128(6);
const READER: &str = "cn=reader,dc=example,dc=invalid";
const AD_READER: &str = "CN=Reader,OU=Service,DC=corp,DC=example,DC=invalid";
const LIMIT: Duration = Duration::from_secs(5);
const NOW: u64 = 1_800_000_000;

fn settings() -> Settings {
    Settings {
        realm: Uuid::from_u128(1),
        id: Uuid::from_u128(2),
        host: "ldap.example.invalid".into(),
        port: 636,
        transport: Transport::Ldaps,
        trust_anchor: ANCHOR,
        bind_dn: READER.into(),
        bind_secret: SECRET,
        base_dn: "ou=people,dc=example,dc=invalid".into(),
        groups: vec![(
            "cn=staff,ou=groups,dc=example,dc=invalid".into(),
            Uuid::from_u128(4),
        )],
    }
}

fn text(value: &str) -> Vec<Vec<u8>> {
    vec![value.as_bytes().to_vec()]
}

fn person(login: &str) -> Row {
    let id = Uuid::new_v4().to_string();
    (
        format!("uid={login},ou=people,dc=example,dc=invalid"),
        vec![
            ("entryUUID", text(&id)),
            ("uid", text(login)),
            ("memberOf", text("cn=staff,ou=groups,dc=example,dc=invalid")),
        ],
    )
}

fn script(rows: Vec<Row>) -> Script {
    let mut logins: Vec<_> = rows.iter().map(|r| (r.0.clone(), "synthetic")).collect();
    logins.extend([
        (READER.into(), "reader-pw"),
        (AD_READER.into(), "reader-pw"),
    ]);
    Script {
        certificate: "good",
        start_tls: false,
        tls12: false,
        quirk: Quirk::None,
        rows,
        logins,
    }
}

fn material(root: &str) -> Material {
    Material {
        realm: Uuid::from_u128(1),
        directory: Uuid::from_u128(2),
        trust_anchor: ANCHOR,
        roots_pem: pki().pem(root),
        bind_secret: SECRET,
        password: "reader-pw".into(),
    }
}

fn connector(server: &Server) -> Connector {
    Connector::new(material("root"), LIMIT)
        .unwrap()
        .pinned(server.address)
}

#[derive(Default)]
struct Store(Vec<Change>);
impl Writer for Store {
    fn apply(&mut self, changes: &[Change]) -> Result<(), Denied> {
        self.0.extend(changes.iter().cloned());
        Ok(())
    }
}

fn plan(expected_revision: u64) -> SyncPlan {
    SyncPlan {
        state: Active,
        expected_revision,
        max_deactivations: 0,
        now: NOW,
    }
}

fn sign_in(
    federation: &Federation,
    client: &mut Connector,
    login: &str,
    password: &str,
) -> Result<Account, Denied> {
    let attempt = Attempt {
        state: Active,
        login,
        password,
        now: NOW,
    };
    federation.authenticate(attempt, client)
}

fn standard(edit: impl FnOnce(&mut Settings)) -> Federation {
    let mut settings = settings();
    edit(&mut settings);
    Federation::new(Config::standard(settings).unwrap())
}

#[test]
fn paged_sync_and_password_check_over_ldaps() {
    let rows = ["alice", "bob", "carol", "dave", "erin"].map(person);
    let server = Server::start(script(rows.to_vec()));
    for tls12 in [false, true] {
        server.script.lock().unwrap().tls12 = tls12;
        let mut client = connector(&server);
        let mut federation = standard(|_| ());
        let mut store = Store::default();
        let report = federation.sync(plan(0), &mut client, &mut store).unwrap();
        assert_eq!(report.provisioned, 5);
        assert!(store.0.iter().all(|c| c.groups.len() == 1));
        // One connection binds the reader, then reads three pages.
        let seen = server.drain();
        assert_eq!(seen.len(), 4);
        assert!(seen[0].ends_with(&format!("tls bind {READER}")));
        assert!(seen[1..].iter().all(|l| l.contains("tls search ou=people")));

        let bob = store.0.iter().find(|c| c.login == "bob").unwrap().account;
        assert!(sign_in(&federation, &mut client, "bob", "synthetic").unwrap() == bob);
        let seen = server.drain();
        let number = |line: &str| line.split(' ').next().unwrap().to_owned();
        assert!(seen[2].contains("bind uid=bob"));
        assert_eq!(number(&seen[0]), number(&seen[1]));
        assert_ne!(number(&seen[1]), number(&seen[2]));

        let error = sign_in(&federation, &mut client, "bob", "wrong").err();
        assert_eq!(format!("{error:?}"), "Some(Denied)");
        for login in ["nobody", "*", "bob)(uid=*"] {
            assert!(sign_in(&federation, &mut client, login, "synthetic").is_err());
        }
        server.drain();
    }
}

#[test]
fn start_tls_protects_everything_after_the_upgrade() {
    let server = Server::start(script(vec![person("alice")]));
    server.script.lock().unwrap().start_tls = true;
    let mut federation = standard(|s| (s.transport, s.port) = (Transport::StartTls, 389));
    let mut client = connector(&server);
    federation
        .sync(plan(0), &mut client, &mut Store::default())
        .unwrap();
    assert!(sign_in(&federation, &mut client, "alice", "synthetic").is_ok());
    let seen = server.drain();
    let plain: Vec<_> = seen.iter().filter(|l| l.contains(" plain ")).collect();
    assert_eq!(plain.len(), 3);
    assert!(plain.iter().all(|l| l.ends_with("plain starttls")));
    assert_eq!(seen.len(), 8);
}

#[test]
fn refused_or_tampered_start_tls_never_releases_a_password() {
    let server = Server::start(script(vec![person("alice")]));
    {
        let mut script = server.script.lock().unwrap();
        (script.start_tls, script.quirk) = (true, Quirk::RefuseTls);
    }
    let mut federation = standard(|s| (s.transport, s.port) = (Transport::StartTls, 389));
    let mut store = Store::default();
    let mut client = connector(&server);
    assert!(federation.sync(plan(0), &mut client, &mut store).is_err());
    thread::sleep(Duration::from_millis(100));
    let seen = server.drain();
    assert!(seen.len() == 1 && seen[0].ends_with("plain starttls"));

    // A forged bind success sent before the handshake must not count.
    server.script.lock().unwrap().quirk = Quirk::InjectBind;
    let wrong = Material {
        password: "wrong".into(),
        ..material("root")
    };
    let mut client = Connector::new(wrong, LIMIT).unwrap().pinned(server.address);
    assert!(federation.sync(plan(0), &mut client, &mut store).is_err());
    assert!(!server.drain().iter().any(|l| l.contains("search")));
}

#[test]
fn untrusted_certificates_end_the_exchange_before_any_bind() {
    let server = Server::start(script(vec![person("alice")]));
    let mut client = connector(&server);
    let mut federation = standard(|_| ());
    federation
        .sync(plan(0), &mut client, &mut Store::default())
        .unwrap();
    server.drain();
    for start_tls in [false, true] {
        for certificate in ["other", "foreign-leaf", "expired"] {
            {
                let mut script = server.script.lock().unwrap();
                (script.start_tls, script.certificate) = (start_tls, certificate);
            }
            let transport = [Transport::Ldaps, Transport::StartTls][usize::from(start_tls)];
            let config = Config::standard(Settings {
                transport,
                ..settings()
            })
            .unwrap();
            assert!(client.connect(&config).is_err(), "{certificate}");
            let dn = "uid=alice,ou=people,dc=example,dc=invalid";
            let direct = client.verify_password(&config, dn, "synthetic");
            assert!(direct.is_err(), "{certificate}");
            assert!(!server.drain().iter().any(|l| l.contains(" tls ")));
        }
    }
    server.script.lock().unwrap().start_tls = false;
    server.script.lock().unwrap().certificate = "good";
    // The right certificate for a root that this connection does not trust.
    let mut foreign = Connector::new(material("foreign"), LIMIT)
        .unwrap()
        .pinned(server.address);
    assert!(sign_in(&federation, &mut foreign, "alice", "synthetic").is_err());
    assert!(server.drain().is_empty());
    assert!(sign_in(&federation, &mut client, "alice", "synthetic").is_ok());
}

#[test]
fn evidence_reports_the_negotiated_session() {
    let server = Server::start(script(vec![]));
    let config = Config::standard(settings()).unwrap();
    for (tls12, protocol) in [(true, Protocol::Tls12), (false, Protocol::Tls13)] {
        server.script.lock().unwrap().tls12 = tls12;
        let peer = connector(&server).connect(&config).unwrap();
        assert!(peer.protocol == protocol && peer.trust_anchor == ANCHOR);
        assert_eq!(peer.host, "ldap.example.invalid");
    }
}

#[test]
fn incomplete_or_malformed_results_change_nothing() {
    let server = Server::start(script(["alice", "bob", "carol"].map(person).to_vec()));
    let mut client = Connector::new(material("root"), Duration::from_secs(1))
        .unwrap()
        .pinned(server.address);
    let mut federation = standard(|_| ());
    let mut store = Store::default();
    federation.sync(plan(0), &mut client, &mut store).unwrap();
    for quirk in [
        Quirk::Referral,
        Quirk::Truncated,
        Quirk::Endless,
        Quirk::Unpaged,
        Quirk::Garbage,
        Quirk::Malformed,
    ] {
        server.script.lock().unwrap().quirk = quirk;
        assert!(federation.sync(plan(1), &mut client, &mut store).is_err());
        assert!(sign_in(&federation, &mut client, "alice", "synthetic").is_err());
        assert!(store.0.len() == 3 && federation.revision() == 1);
    }
    server.script.lock().unwrap().quirk = Quirk::None;
    federation.sync(plan(1), &mut client, &mut store).unwrap();
    assert!(sign_in(&federation, &mut client, "alice", "synthetic").is_ok());
}

#[test]
fn silence_and_refused_connections_end_within_the_time_limit() {
    let server = Server::start(script(vec![person("alice")]));
    server.script.lock().unwrap().quirk = Quirk::Silent;
    let limit = Duration::from_millis(300);
    let config = Config::standard(settings()).unwrap();
    let mut client = Connector::new(material("root"), limit)
        .unwrap()
        .pinned(server.address);
    let started = std::time::Instant::now();
    assert!(client.connect(&config).is_err());
    assert!(started.elapsed() < Duration::from_secs(2));
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = closed.local_addr().unwrap();
    drop(closed);
    assert!(client.pinned(address).connect(&config).is_err());
}

#[test]
fn material_must_be_valid_and_match_the_configuration() {
    let other = Uuid::from_u128(99);
    for bad in [
        // An empty password would bind anonymously and appear to succeed.
        Material {
            password: String::new(),
            ..material("root")
        },
        Material {
            password: "unsafe\0".into(),
            ..material("root")
        },
        Material {
            roots_pem: vec![],
            ..material("root")
        },
        Material {
            roots_pem: b"not a certificate".to_vec(),
            ..material("root")
        },
    ] {
        assert!(Connector::new(bad, LIMIT).is_err());
    }
    assert!(Connector::new(material("root"), Duration::ZERO).is_err());
    let server = Server::start(script(vec![]));
    let config = Config::standard(settings()).unwrap();
    for bad in [
        Material {
            trust_anchor: other,
            ..material("root")
        },
        Material {
            bind_secret: other,
            ..material("root")
        },
    ] {
        let mut client = Connector::new(bad, LIMIT).unwrap().pinned(server.address);
        assert!(client.connect(&config).is_err());
        assert!(client
            .verify_password(&config, READER, "reader-pw")
            .is_err());
    }
    let mut client = connector(&server);
    assert!(client.verify_password(&config, READER, "").is_err());
    // A search needs the connection that was just checked.
    let query = Query {
        base: "ou=people,dc=example,dc=invalid",
        filter: "(uid=x)".into(),
        attributes: &["uid"],
        limit: 2,
    };
    assert!(client.search(&config, &query).is_err());
    client.connect(&config).unwrap();
    assert!(client.search(&config, &query).is_ok());
    assert!(client.search(&config, &query).is_err());
}

#[tokio::test]
async fn works_when_called_from_an_async_runtime() {
    let server = Server::start(script(vec![]));
    let config = Config::standard(settings()).unwrap();
    let mut client = connector(&server);
    assert!(client.connect(&config).is_ok());
}

#[test]
fn active_directory_attributes_survive_the_wire() {
    const NEVER: &str = "9223372036854775807";
    let account = |name: &str, guid: Vec<u8>, control: &str| -> Row {
        (
            format!("CN={name}\\, Test,OU=People,DC=corp,DC=example,DC=invalid"),
            vec![
                ("objectGUID", vec![guid]),
                ("sAMAccountName", text(name)),
                (
                    "memberOf",
                    text("CN=Staff,OU=Groups,DC=corp,DC=example,DC=invalid"),
                ),
                ("userAccountControl", text(control)),
                ("accountExpires", text(NEVER)),
            ],
        )
    };
    // One GUID is valid UTF-8 and one is not. The library sorts them apart.
    let rows = vec![
        account("alice", (1..17).collect(), "512"),
        account("bob", (240..=255).collect(), "512"),
        account("carol", (33..49).collect(), "514"),
    ];
    let server = Server::start(script(rows));
    let settings = Settings {
        host: "dc1.corp.example.invalid".into(),
        bind_dn: AD_READER.into(),
        base_dn: "OU=People,DC=corp,DC=example,DC=invalid".into(),
        groups: vec![(
            "CN=Staff,OU=Groups,DC=corp,DC=example,DC=invalid".into(),
            Uuid::from_u128(4),
        )],
        ..settings()
    };
    let config = active_directory::config(settings, "corp.example.invalid").unwrap();
    let mut federation = Federation::new(config);
    let mut client = connector(&server);
    let mut store = Store::default();
    let report = federation.sync(plan(0), &mut client, &mut store).unwrap();
    assert_eq!(report.provisioned, 2);
    assert!(store.0.iter().all(|c| c.groups.len() == 1));
    for login in ["alice", "bob"] {
        assert!(sign_in(&federation, &mut client, login, "synthetic").is_ok());
        assert!(sign_in(&federation, &mut client, login, "wrong").is_err());
    }
    server.drain();
    // The disabled account never reaches a password check.
    assert!(sign_in(&federation, &mut client, "carol", "synthetic").is_err());
    assert!(!server.drain().iter().any(|l| l.contains("bind CN=carol")));
}

#[test]
fn matching_secret_handles_do_not_authorize_another_directory_or_realm() {
    let server = Server::start(script(vec![person("alice")]));
    let mut client = connector(&server);
    let config = Config::standard(settings()).unwrap();
    let dn = "uid=alice,ou=people,dc=example,dc=invalid";
    let query = Query {
        base: &config.settings.base_dn,
        filter: "(uid=alice)".into(),
        attributes: &["uid"],
        limit: 2,
    };
    let other = Uuid::from_u128(99);
    for changed in [
        Settings {
            realm: other,
            ..settings()
        },
        Settings {
            id: other,
            ..settings()
        },
    ] {
        let wrong = Config::standard(changed).unwrap();
        assert!(client.connect(&wrong).is_err());
        assert!(client.verify_password(&wrong, dn, "synthetic").is_err());
        client.connect(&config).unwrap();
        assert!(client.search(&wrong, &query).is_err());
        assert!(client.search(&config, &query).is_err());
    }
    let renamed = Config::standard(Settings {
        bind_dn: "cn=other,dc=example,dc=invalid".into(),
        ..settings()
    })
    .unwrap();
    client.connect(&config).unwrap();
    assert!(client.search(&renamed, &query).is_err());
    client.connect(&config).unwrap();
    let outside = Query {
        base: "dc=example,dc=invalid",
        filter: query.filter.clone(),
        ..query
    };
    assert!(client.search(&config, &outside).is_err());
    assert!(client
        .verify_password(&config, READER, "reader-pw")
        .is_err());
    assert!(server.drain().is_empty());
    client.connect(&config).unwrap();
    assert!(client.search(&config, &query).is_ok());
}
