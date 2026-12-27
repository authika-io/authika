//! Real servers, started by tests/ldap/live.sh with synthetic users. A control
//! script changes the directory between steps.
use super::*;
use crate::{
    federation::{
        active_directory,
        ldap::{Attempt, Change, Federation, Report, Settings, SyncPlan, Writer},
    },
    password_policy::history::Account,
    realm::RealmState::Active,
};
use std::{collections::HashMap, path::PathBuf, process::Command, time::SystemTime};

const REALM: Uuid = Uuid::from_u128(1);
const DIRECTORY: Uuid = Uuid::from_u128(2);
const ANCHOR: Uuid = Uuid::from_u128(3);
const STAFF: Uuid = Uuid::from_u128(4);
const SECRET: Uuid = Uuid::from_u128(5);

fn control(step: &str) {
    let script = std::env::var("AUTHIKA_DIRECTORY_CONTROL").expect("run tests/ldap/live.sh");
    let status = Command::new(script).arg(step).status().unwrap();
    assert!(status.success(), "{step}");
}

fn now() -> u64 {
    let elapsed = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    elapsed.unwrap().as_secs()
}

/// The connections for one directory. Each has its own root and password.
struct Site {
    port: u16,
    password: &'static str,
}

impl Site {
    fn connector(&self, root: &str, password: &str) -> Connector {
        let roots = PathBuf::from(std::env::var("AUTHIKA_DIRECTORY_ROOTS").unwrap());
        let material = Material {
            realm: REALM,
            directory: DIRECTORY,
            trust_anchor: ANCHOR,
            roots_pem: std::fs::read(roots.join(format!("{root}.pem"))).unwrap(),
            bind_secret: SECRET,
            password: password.into(),
        };
        Connector::new(material, Duration::from_secs(20))
            .unwrap()
            .pinned(([127, 0, 0, 1], self.port).into())
    }
    fn trusted(&self) -> Connector {
        self.connector("root", self.password)
    }
}

/// Holds the latest state of every account, as the database would.
#[derive(Default)]
struct Store(HashMap<Uuid, Change>);

impl Writer for Store {
    fn apply(&mut self, changes: &[Change]) -> Result<(), Denied> {
        self.0
            .extend(changes.iter().map(|c| (c.account.user, c.clone())));
        Ok(())
    }
}

impl Store {
    fn person(&self, login: &str) -> &Change {
        self.0.values().find(|c| c.login == login).unwrap()
    }
}

fn sync(
    federation: &mut Federation,
    client: &mut Connector,
    store: &mut Store,
) -> Result<Report, Denied> {
    let plan = SyncPlan {
        state: Active,
        expected_revision: federation.revision(),
        max_deactivations: 1,
        now: now(),
    };
    federation.sync(plan, client, store)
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
        now: now(),
    };
    federation.authenticate(attempt, client)
}

fn report(provisioned: usize, updated: usize, deactivated: usize) -> Report {
    Report {
        provisioned,
        updated,
        deactivated,
    }
}

/// No account may change, and the client must recover afterwards.
fn rejects(federation: &mut Federation, store: &mut Store, client: &mut Connector) {
    let revision = federation.revision();
    assert!(sync(federation, client, store).is_err());
    assert_eq!(federation.revision(), revision);
}

fn openldap(edit: impl FnOnce(&mut Settings)) -> Config {
    let mut settings = Settings {
        realm: REALM,
        id: DIRECTORY,
        host: "ldap.example.invalid".into(),
        port: 3636,
        transport: Transport::Ldaps,
        trust_anchor: ANCHOR,
        bind_dn: "cn=reader,dc=example,dc=invalid".into(),
        bind_secret: SECRET,
        base_dn: "ou=people,dc=example,dc=invalid".into(),
        groups: vec![("cn=staff,ou=groups,dc=example,dc=invalid".into(), STAFF)],
    };
    edit(&mut settings);
    Config::standard(settings).unwrap()
}

#[test]
#[ignore = "requires the OpenLDAP server from tests/ldap/live.sh"]
fn slapd() {
    let site = Site {
        port: 3636,
        password: "reader-pw",
    };
    let mut federation = Federation::new(openldap(|_| ()));
    let mut store = Store::default();
    let mut client = site.trusted();
    control("join");

    // OpenLDAP stops after 500 entries by default. That must not look complete.
    rejects(&mut federation, &mut store, &mut client);
    assert!(store.0.is_empty());
    control("raise-limit");
    let first = sync(&mut federation, &mut client, &mut store).unwrap();
    assert_eq!(first, report(1100, 0, 0));
    assert!(store.person("alice").groups.contains(&STAFF));
    assert!(store.person("user1").groups.is_empty());

    let alice = store.person("alice").account;
    assert!(sign_in(&federation, &mut client, "alice", "synthetic").unwrap() == alice);
    assert!(sign_in(&federation, &mut client, "alice", "wrong").is_err());
    assert!(sign_in(&federation, &mut client, "nobody", "synthetic").is_err());
    assert!(sign_in(&federation, &mut client, "*", "synthetic").is_err());

    // StartTLS reaches the same directory through the plaintext port.
    let plain = Site { port: 3389, ..site };
    let config = openldap(|s| (s.transport, s.port) = (Transport::StartTls, 3389));
    let mut upgraded = Federation::new(config);
    let started = sync(&mut upgraded, &mut plain.trusted(), &mut Store::default()).unwrap();
    assert_eq!(started, report(1100, 0, 0));
    assert!(sign_in(&upgraded, &mut plain.trusted(), "alice", "synthetic").is_ok());

    // Wrong root, wrong service password and a name the certificate lacks.
    rejects(
        &mut federation,
        &mut store,
        &mut site.connector("foreign", "reader-pw"),
    );
    rejects(
        &mut federation,
        &mut store,
        &mut site.connector("root", "wrong"),
    );
    let config = openldap(|s| s.host = "other.example.invalid".into());
    rejects(&mut Federation::new(config), &mut store, &mut client);

    control("leave");
    let next = sync(&mut federation, &mut client, &mut store).unwrap();
    assert_eq!(next, report(0, 1, 0));
    assert!(store.person("alice").groups.is_empty() && store.person("alice").end_sessions);
    control("delete");
    let next = sync(&mut federation, &mut client, &mut store).unwrap();
    assert_eq!(next, report(0, 0, 1));
    assert!(!store.person("bob").active);
    assert!(sign_in(&federation, &mut client, "bob", "synthetic").is_err());

    control("stop");
    rejects(&mut federation, &mut store, &mut client);
    assert!(sign_in(&federation, &mut client, "alice", "synthetic").is_err());
    control("start");
    let next = sync(&mut federation, &mut client, &mut store).unwrap();
    assert_eq!(next, report(0, 0, 0));
    assert!(sign_in(&federation, &mut client, "alice", "synthetic").unwrap() == alice);
}

fn domain(edit: impl FnOnce(&mut Settings)) -> Config {
    let mut settings = Settings {
        realm: REALM,
        id: DIRECTORY,
        host: "dc1.corp.example.invalid".into(),
        port: 636,
        transport: Transport::Ldaps,
        trust_anchor: ANCHOR,
        bind_dn: "CN=reader,OU=Service,DC=corp,DC=example,DC=invalid".into(),
        bind_secret: SECRET,
        base_dn: "OU=People,DC=corp,DC=example,DC=invalid".into(),
        groups: vec![(
            "CN=Staff,OU=Groups,DC=corp,DC=example,DC=invalid".into(),
            STAFF,
        )],
    };
    edit(&mut settings);
    active_directory::config(settings, "corp.example.invalid").unwrap()
}

#[test]
#[ignore = "requires the domain controller from tests/ldap/live.sh"]
fn samba() {
    const PASSWORD: &str = "Synthetic-pw-1";
    let site = Site {
        port: 636,
        password: "Reader-pw-1",
    };
    let mut federation = Federation::new(domain(|_| ()));
    let mut store = Store::default();
    let mut client = site.trusted();
    let first = sync(&mut federation, &mut client, &mut store).unwrap();
    assert_eq!(first, report(4, 0, 0));
    assert!(store.person("carol").groups.contains(&STAFF));
    assert!(store.person("dave").groups.is_empty());
    let alice = store.person("alice").account;
    assert!(sign_in(&federation, &mut client, "alice", PASSWORD).unwrap() == alice);
    assert!(sign_in(&federation, &mut client, "alice", "wrong").is_err());
    assert!(sign_in(&federation, &mut client, "reader", "Reader-pw-1").is_err());

    let plain = Site { port: 389, ..site };
    let config = domain(|s| (s.transport, s.port) = (Transport::StartTls, 389));
    let mut upgraded = Federation::new(config);
    let started = sync(&mut upgraded, &mut plain.trusted(), &mut Store::default()).unwrap();
    assert_eq!(started, report(4, 0, 0));
    assert!(sign_in(&upgraded, &mut plain.trusted(), "alice", PASSWORD).is_ok());

    rejects(
        &mut federation,
        &mut store,
        &mut site.connector("foreign", "Reader-pw-1"),
    );
    rejects(
        &mut federation,
        &mut store,
        &mut site.connector("root", "wrong"),
    );
    // A search from the domain root answers with referrals.
    let config = domain(|s| s.base_dn = "DC=corp,DC=example,DC=invalid".into());
    rejects(&mut Federation::new(config), &mut store, &mut client);

    // Disabled and expired accounts are refused at once, before the next sync.
    for (step, login) in [("disable", "carol"), ("expire", "dave")] {
        assert!(sign_in(&federation, &mut client, login, PASSWORD).is_ok());
        control(step);
        assert!(sign_in(&federation, &mut client, login, PASSWORD).is_err());
        let next = sync(&mut federation, &mut client, &mut store).unwrap();
        assert_eq!(next, report(0, 0, 1));
        let closed = store.person(login);
        assert!(!closed.active && closed.groups.is_empty() && closed.end_sessions);
    }
    control("leave");
    let next = sync(&mut federation, &mut client, &mut store).unwrap();
    assert_eq!(next, report(0, 1, 0));
    assert!(store.person("alice").groups.is_empty());
    control("delete");
    let next = sync(&mut federation, &mut client, &mut store).unwrap();
    assert_eq!(next, report(0, 0, 1));
    assert!(!store.person("bob").active);

    control("stop");
    rejects(&mut federation, &mut store, &mut client);
    control("start");
    assert_eq!(
        sync(&mut federation, &mut client, &mut store).unwrap(),
        report(0, 0, 0)
    );
    assert!(sign_in(&federation, &mut client, "alice", PASSWORD).unwrap() == alice);
}
