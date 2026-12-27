use super::*;
use crate::{
    federation::ldap::{
        Attempt, Change, Client, Federation, Peer, Protocol, Query, Snapshot, SyncPlan, Transport,
        Writer,
    },
    realm::RealmState::Active,
};
use uuid::Uuid;

const DOMAIN: &str = "corp.example.invalid";
const DC: &str = "dc1.corp.example.invalid";
const ANCHOR: Uuid = Uuid::from_u128(3);
const STAFF: Uuid = Uuid::from_u128(4);
const NOW: u64 = 1_800_000_000;
const NEVER: &str = "9223372036854775807";

fn settings() -> Settings {
    Settings {
        realm: Uuid::from_u128(1),
        id: Uuid::from_u128(2),
        host: DC.into(),
        port: 636,
        transport: Transport::Ldaps,
        trust_anchor: ANCHOR,
        bind_dn: "CN=Reader,OU=Service,DC=corp,DC=example,DC=invalid".into(),
        bind_secret: Uuid::from_u128(6),
        base_dn: "OU=People,DC=corp,DC=example,DC=invalid".into(),
        groups: vec![(
            "CN=Staff,OU=Groups,DC=corp,DC=example,DC=invalid".into(),
            STAFF,
        )],
    }
}

fn person(login: &str, control: &str, expires: &str) -> Entry {
    let text = |v: &str| vec![v.as_bytes().to_vec()];
    Entry {
        dn: "CN=Doe\\, Alice,OU=People,DC=corp,DC=example,DC=invalid".into(),
        attributes: vec![
            ("objectGUID".into(), vec![(0..16).collect()]),
            ("sAMAccountName".into(), text(login)),
            (
                "memberOf".into(),
                text("CN=Staff,OU=Groups,DC=corp,DC=example,DC=invalid"),
            ),
            ("userAccountControl".into(), text(control)),
            ("accountExpires".into(), text(expires)),
        ],
    }
}

struct Server {
    entries: Vec<Entry>,
    filters: Vec<String>,
    binds: usize,
}
impl Client for Server {
    fn connect(&mut self, config: &Config) -> Result<Peer, Denied> {
        Ok(Peer {
            host: config.host().into(),
            trust_anchor: ANCHOR,
            protocol: Protocol::Tls12,
        })
    }
    fn search(&mut self, _: &Config, query: &Query<'_>) -> Result<Snapshot, Denied> {
        assert!(query.attributes.contains(&"userAccountControl"));
        self.filters.push(query.filter.clone());
        Ok(Snapshot {
            entries: self.entries.clone(),
            complete: true,
        })
    }
    fn verify_password(&mut self, _: &Config, dn: &str, password: &str) -> Result<(), Denied> {
        assert_eq!(dn, self.entries[0].dn);
        self.binds += 1;
        (password == "synthetic").then_some(()).ok_or(Denied)
    }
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
        max_deactivations: 1,
        now: NOW,
    }
}

const SIGN_IN: Attempt<'static> = Attempt {
    state: Active,
    login: "alice",
    password: "synthetic",
    now: NOW,
};

fn synced() -> (Federation, Server, Store) {
    let mut federation = Federation::new(config(settings(), DOMAIN).unwrap());
    let mut server = Server {
        entries: vec![person("Alice", "512", NEVER)],
        filters: vec![],
        binds: 0,
    };
    let mut store = Store::default();
    federation.sync(plan(0), &mut server, &mut store).unwrap();
    (federation, server, store)
}

#[test]
fn only_one_directly_addressed_domain_is_supported() {
    assert!(config(settings(), DOMAIN).is_ok());
    let edits: [fn(&mut Settings); 11] = [
        |s| s.transport = Transport::Plain,
        // The global catalog holds partial attributes from other domains.
        |s| s.port = 3268,
        |s| s.port = 3269,
        |s| s.base_dn = "OU=People,DC=corp.example,DC=invalid".into(),
        |s| s.bind_dn = "CN=Reader,DC=corp,OU=X,DC=example,DC=invalid".into(),
        |s| s.host = "corp.example.invalid".into(),
        |s| s.host = "dc1.evilcorp.example.invalid".into(),
        |s| s.host = "dc1.child.corp.example.invalid".into(),
        |s| s.base_dn = "OU=People,DC=other,DC=example,DC=invalid".into(),
        |s| s.bind_dn = "CN=Reader,DC=other,DC=example,DC=invalid".into(),
        |s| s.groups[0].0 = "CN=Staff,DC=other,DC=example,DC=invalid".into(),
    ];
    for (index, edit) in edits.into_iter().enumerate() {
        let mut s = settings();
        edit(&mut s);
        assert!(config(s, DOMAIN).is_err(), "case {index}");
    }
    for domain in ["", "corp", "example.invalid", "CORP.example.invalid"] {
        assert!(config(settings(), domain).is_err());
    }
}

#[test]
fn guid_login_and_groups_are_mapped_and_bind_is_searched_by_account_name() {
    let (federation, mut server, store) = synced();
    assert_eq!(store.0.len(), 1);
    assert!(store.0[0].login == "alice" && store.0[0].groups.iter().eq([&STAFF]));
    // The mixed-endian GUID layout must match the documented text form.
    assert_eq!(
        guid(&(0..16).collect::<Vec<_>>()).unwrap().to_string(),
        "03020100-0504-0706-0809-0a0b0c0d0e0f"
    );
    assert!(guid(&[0; 16]).is_err() && guid(&[1; 15]).is_err());
    let account = federation.authenticate(SIGN_IN, &mut server).unwrap();
    assert!(account == store.0[0].account && server.binds == 1);
    assert_eq!(
        server.filters.last().unwrap(),
        "(&(objectCategory=person)(objectClass=user)(sAMAccountName=alice))"
    );
}

#[test]
fn disabled_expired_or_special_accounts_cannot_sign_in_or_be_provisioned() {
    // 2027-01-15T08:00:00Z equals NOW. Expiry is exclusive.
    let at_now = ((NOW + 11_644_473_600) * 10_000_000).to_string();
    for (control, expires) in [
        ("514", NEVER),
        ("66050", NEVER),
        ("4096", NEVER),
        // A contradictory normal + special account must also fail closed.
        ("4608", NEVER),
        ("2560", NEVER),
        ("8704", NEVER),
        ("768", NEVER),
        ("512", at_now.as_str()),
        ("512", "1"),
    ] {
        let (mut federation, mut server, mut store) = synced();
        server.entries = vec![person("alice", control, expires)];
        assert!(federation.authenticate(SIGN_IN, &mut server).is_err());
        assert_eq!(server.binds, 0);
        let report = federation.sync(plan(1), &mut server, &mut store).unwrap();
        assert_eq!(report.deactivated, 1);
        let last = store.0.last().unwrap();
        assert!(!last.active && last.end_sessions && last.groups.is_empty());

        let mut fresh = Federation::new(config(settings(), DOMAIN).unwrap());
        let mut none = Store::default();
        fresh.sync(plan(0), &mut server, &mut none).unwrap();
        assert!(none.0.is_empty());
    }
    let later = ((NOW + 1 + 11_644_473_600) * 10_000_000).to_string();
    for (control, expires) in [("512", "0"), ("66048", NEVER), ("512", later.as_str())] {
        let (federation, mut server, _) = synced();
        server.entries = vec![person("alice", control, expires)];
        assert!(federation.authenticate(SIGN_IN, &mut server).is_ok());
    }
}

#[test]
fn unreadable_status_fails_closed_without_deprovisioning() {
    for (index, value) in [
        (3, "x"),
        (3, "-1"),
        (3, "+512"),
        (4, ""),
        (4, "-5"),
        (4, "9223372036854775808"),
    ] {
        let (mut federation, mut server, mut store) = synced();
        server.entries[0].attributes[index].1 = vec![value.as_bytes().to_vec()];
        assert!(federation.authenticate(SIGN_IN, &mut server).is_err());
        assert!(federation.sync(plan(1), &mut server, &mut store).is_err());
        // A bind account without read permission sees no attribute at all.
        server.entries[0].attributes.remove(index);
        assert!(federation.authenticate(SIGN_IN, &mut server).is_err());
        assert!(federation.sync(plan(1), &mut server, &mut store).is_err());
        assert!(store.0.len() == 1 && server.binds == 0);
    }
}
