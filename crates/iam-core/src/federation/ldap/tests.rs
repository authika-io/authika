use super::*;
use std::{sync::Mutex, thread};
use RealmState::{Active, Disabled};

const REALM: Uuid = Uuid::from_u128(1);
const ANCHOR: Uuid = Uuid::from_u128(3);
const STAFF: Uuid = Uuid::from_u128(4);
const ADMINS: Uuid = Uuid::from_u128(5);
const STAFF_DN: &str = "cn=staff,ou=groups,dc=example,dc=invalid";
const HOST: &str = "ldap.example.invalid";

fn settings() -> Settings {
    Settings {
        realm: REALM,
        id: Uuid::from_u128(2),
        host: HOST.into(),
        port: 636,
        transport: Transport::Ldaps,
        trust_anchor: ANCHOR,
        bind_dn: "cn=reader,dc=example,dc=invalid".into(),
        bind_secret: Uuid::from_u128(6),
        base_dn: "ou=people,dc=example,dc=invalid".into(),
        groups: vec![
            (STAFF_DN.into(), STAFF),
            ("cn=admins,ou=groups,dc=example,dc=invalid".into(), ADMINS),
        ],
    }
}

fn person(id: u128, login: &str) -> Entry {
    let text = |v: &str| vec![v.as_bytes().to_vec()];
    Entry {
        dn: format!("uid={login},ou=people,dc=example,dc=invalid"),
        attributes: vec![
            ("entryUUID".into(), text(&Uuid::from_u128(id).to_string())),
            ("uid".into(), text(login)),
            // Case and spacing differ from the configured group on purpose.
            (
                "memberOf".into(),
                text("CN=Staff, OU=groups,DC=example,DC=invalid"),
            ),
        ],
    }
}

/// An in-memory directory. It records how far each exchange got.
struct Server {
    entries: Vec<Entry>,
    peer: Peer,
    complete: bool,
    down: bool,
    password: &'static str,
    searches: Vec<String>,
    binds: Vec<String>,
}

impl Server {
    fn new(entries: Vec<Entry>) -> Self {
        Self {
            entries,
            peer: Peer {
                host: HOST.into(),
                trust_anchor: ANCHOR,
                protocol: Protocol::Tls13,
            },
            complete: true,
            down: false,
            password: "synthetic",
            searches: vec![],
            binds: vec![],
        }
    }
}

impl Client for Server {
    fn connect(&mut self, _: &Config) -> Result<Peer, Denied> {
        if self.down {
            return Err(Denied);
        }
        Ok(self.peer.clone())
    }
    fn search(&mut self, _: &Config, query: &Query<'_>) -> Result<Snapshot, Denied> {
        self.searches.push(query.filter.clone());
        let wanted = query.filter.split_once("(uid=").map(|(_, v)| v);
        Ok(Snapshot {
            entries: self
                .entries
                .iter()
                .filter(|e| {
                    let login = String::from_utf8_lossy(&e.attributes[1].1[0]);
                    wanted.is_none_or(|w| w.eq_ignore_ascii_case(&format!("{login}))")))
                })
                .cloned()
                .collect(),
            complete: self.complete,
        })
    }
    fn verify_password(&mut self, _: &Config, dn: &str, password: &str) -> Result<(), Denied> {
        self.binds.push(dn.into());
        (password == self.password).then_some(()).ok_or(Denied)
    }
}

#[derive(Default)]
struct Store {
    log: Vec<Change>,
    down: bool,
}
impl Writer for Store {
    fn apply(&mut self, changes: &[Change]) -> Result<(), Denied> {
        if self.down {
            return Err(Denied);
        }
        assert!(changes.iter().all(|c| c.account.realm == REALM));
        self.log.extend(changes.iter().cloned());
        Ok(())
    }
}

fn plan(expected_revision: u64) -> SyncPlan {
    SyncPlan {
        state: Active,
        expected_revision,
        max_deactivations: 1,
        now: 1_800_000_000,
    }
}

fn attempt<'a>(login: &'a str, password: &'a str) -> Attempt<'a> {
    Attempt {
        state: Active,
        login,
        password,
        now: 1_800_000_000,
    }
}

fn synced(entries: Vec<Entry>) -> (Federation, Server, Store) {
    let mut federation = Federation::new(Config::standard(settings()).unwrap());
    let mut server = Server::new(entries);
    let mut store = Store::default();
    federation.sync(plan(0), &mut server, &mut store).unwrap();
    (federation, server, store)
}

#[test]
fn configuration_requires_tls_names_and_bound_secrets() {
    assert!(Config::standard(settings()).is_ok());
    let edits: [fn(&mut Settings); 18] = [
        |s| s.transport = Transport::Plain,
        |s| s.port = 0,
        |s| s.host = "127.0.0.1".into(),
        |s| s.host = "localhost".into(),
        |s| s.host = "ldap.example.invalid:636".into(),
        |s| s.host = "LDAP.example.invalid".into(),
        |s| s.host = "user@ldap.example.invalid".into(),
        |s| s.trust_anchor = Uuid::nil(),
        |s| s.bind_secret = Uuid::nil(),
        |s| s.realm = Uuid::nil(),
        |s| s.id = Uuid::nil(),
        |s| s.bind_dn = "".into(),
        |s| s.bind_dn = "reader".into(),
        |s| s.base_dn = "".into(),
        |s| s.base_dn = "ou=a+ou=b,dc=x".into(),
        |s| s.groups[0].1 = Uuid::nil(),
        |s| s.groups[0].0 = "staff".into(),
        |s| s.groups[1].0 = STAFF_DN.to_uppercase(),
    ];
    for (index, edit) in edits.into_iter().enumerate() {
        let mut s = settings();
        edit(&mut s);
        assert!(Config::standard(s).is_err(), "case {index}");
    }
    let mut upgrade = settings();
    (upgrade.transport, upgrade.port) = (Transport::StartTls, 389);
    assert!(Config::standard(upgrade).is_ok());
}

#[test]
fn distinguished_names_compare_by_component() {
    let base = Dn::parse("ou=people,dc=example,dc=invalid").unwrap();
    for inside in [
        "uid=a,ou=people,dc=example,dc=invalid",
        "UID=a, OU=People, DC=Example, DC=invalid",
        "cn=Doe\\, John,ou=people,dc=example,dc=invalid",
        "cn=caf\\c3\\a9,ou=people,dc=example,dc=invalid",
    ] {
        assert!(Dn::parse(inside).unwrap().beneath(&base), "{inside}");
    }
    for outside in [
        "ou=people,dc=example,dc=invalid",
        "uid=a,ou=nopeople,dc=example,dc=invalid",
        "uid=a\\,ou=people,dc=example,dc=invalid",
        "uid=a,dc=example,dc=invalid",
    ] {
        assert!(!Dn::parse(outside).unwrap().beneath(&base), "{outside}");
    }
    assert!(
        Dn::parse("cn=\\41,dc=x").unwrap() == Dn::parse("CN=a,DC=X").unwrap(),
        "hex escapes decode"
    );
    for bad in [
        "", ",", "a", "=a", "a=", "a=b,", "a=b,,c=d", "a=b+c=d", "a=\"b\"", "a=b\\", "a=\\zz",
        "a=\\ff", "a=b;c=d", "a=#0401", "1a=b", "a=b\0",
    ] {
        assert!(Dn::parse(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn first_sync_provisions_mapped_groups_then_sign_in_resolves_them() {
    let (mut federation, mut server, store) = synced(vec![person(10, "Alice"), person(11, "bob")]);
    assert_eq!(store.log.len(), 2);
    let alice = store.log.iter().find(|c| c.login == "alice").unwrap();
    assert!(alice.active && !alice.end_sessions);
    assert!(alice.groups.iter().eq([&STAFF]));
    assert_ne!(alice.account.user, Uuid::from_u128(10));
    let account = federation
        .authenticate(attempt("ALICE", "synthetic"), &mut server)
        .unwrap();
    assert!(account == alice.account);
    assert_eq!(server.binds, ["uid=Alice,ou=people,dc=example,dc=invalid"]);
    // Nothing changed upstream, so nothing is written.
    let mut quiet = Store::default();
    let report = federation.sync(plan(1), &mut server, &mut quiet).unwrap();
    assert!(quiet.log.is_empty() && report == Report::default());
}

#[test]
fn unverified_transport_stops_before_any_credential_is_used() {
    let (mut federation, mut server, mut store) = synced(vec![person(10, "alice")]);
    server.searches.clear();
    let good = server.peer.clone();
    for peer in [
        Peer {
            host: "other.example.invalid".into(),
            ..good.clone()
        },
        Peer {
            trust_anchor: Uuid::from_u128(99),
            ..good.clone()
        },
        Peer {
            protocol: Protocol::Older,
            ..good.clone()
        },
    ] {
        server.peer = peer;
        assert!(federation
            .authenticate(attempt("alice", "synthetic"), &mut server)
            .is_err());
        assert!(federation.sync(plan(1), &mut server, &mut store).is_err());
    }
    assert!(server.searches.is_empty() && server.binds.is_empty());
    server.peer = Peer {
        protocol: Protocol::Tls12,
        ..good
    };
    assert!(federation
        .authenticate(attempt("alice", "synthetic"), &mut server)
        .is_ok());
}

#[test]
fn invalid_sign_in_attempts_are_denied_uniformly() {
    let (federation, mut server, _) = synced(vec![person(10, "alice")]);
    let long = "x".repeat(1025);
    for (login, password) in [
        ("alice", "wrong"),
        // An empty password would be an anonymous bind, which servers accept.
        ("alice", ""),
        ("alice", "nul\0"),
        ("alice", &long),
        ("nobody", "synthetic"),
        ("", "synthetic"),
        ("caf\u{e9}", "synthetic"),
        ("a b", "synthetic"),
    ] {
        let error = federation
            .authenticate(attempt(login, password), &mut server)
            .err()
            .unwrap();
        assert_eq!(format!("{error:?}"), "Denied");
    }
    // Only the wrong password for a real entry reached a bind.
    assert_eq!(server.binds.len(), 1);
    let closed = Attempt {
        state: Disabled,
        ..attempt("alice", "synthetic")
    };
    assert!(federation.authenticate(closed, &mut server).is_err());
}

#[test]
fn login_is_escaped_in_the_search_filter() {
    let (federation, mut server, _) = synced(vec![person(10, "alice")]);
    server.searches.clear();
    for login in ["*", "alice)(uid=*", "a\\2a"] {
        assert!(federation
            .authenticate(attempt(login, "synthetic"), &mut server)
            .is_err());
    }
    let prefix = "(&(objectClass=inetOrgPerson)(uid=";
    assert_eq!(
        server.searches,
        ["\\2a", "alice\\29\\28uid=\\2a", "a\\5c2a"].map(|v| format!("{prefix}{v}))"))
    );
}

#[test]
fn ambiguous_misplaced_or_unlinked_entries_cannot_sign_in() {
    let (federation, mut server, _) = synced(vec![person(10, "alice")]);
    let mut outside = person(10, "alice");
    outside.dn = "uid=alice,ou=former,dc=example,dc=invalid".into();
    for entries in [
        vec![person(10, "alice"), person(11, "alice")],
        vec![outside],
        // Same login, different immutable subject.
        vec![person(12, "alice")],
    ] {
        server.entries = entries;
        assert!(federation
            .authenticate(attempt("alice", "synthetic"), &mut server)
            .is_err());
    }
    server.entries = vec![person(10, "alice")];
    server.complete = false;
    assert!(federation
        .authenticate(attempt("alice", "synthetic"), &mut server)
        .is_err());
    assert!(server.binds.is_empty());
}

#[test]
fn removal_deactivates_and_return_restores_the_same_account() {
    let (mut federation, mut server, mut store) =
        synced(vec![person(10, "alice"), person(11, "bob")]);
    let alice = store
        .log
        .iter()
        .find(|c| c.login == "alice")
        .unwrap()
        .account;
    store.log.clear();
    server.entries.remove(0);
    let report = federation.sync(plan(1), &mut server, &mut store).unwrap();
    assert_eq!(report.deactivated, 1);
    let change = &store.log[0];
    assert!(change.account == alice && !change.active && change.end_sessions);
    assert!(change.groups.is_empty());
    // The local link stays closed even if the entry is still searchable.
    server.entries.push(person(10, "alice"));
    assert!(federation
        .authenticate(attempt("alice", "synthetic"), &mut server)
        .is_err());
    federation.sync(plan(2), &mut server, &mut store).unwrap();
    let account = federation
        .authenticate(attempt("alice", "synthetic"), &mut server)
        .unwrap();
    assert!(account == alice);
}

#[test]
fn recycled_login_never_inherits_the_previous_account() {
    let (mut federation, mut server, mut store) = synced(vec![person(10, "alice")]);
    let old = store.log[0].account;
    server.entries = vec![person(20, "alice")];
    federation.sync(plan(1), &mut server, &mut store).unwrap();
    let new = federation
        .authenticate(attempt("alice", "synthetic"), &mut server)
        .unwrap();
    assert!(new != old);
}

#[test]
fn rename_and_group_changes_keep_the_account() {
    let (mut federation, mut server, mut store) = synced(vec![person(10, "alice")]);
    let account = store.log[0].account;
    let mut renamed = person(10, "alicia");
    renamed.attributes[2].1 = vec![
        b"cn=admins,ou=groups,dc=example,dc=invalid".to_vec(),
        b"cn=unmapped,ou=groups,dc=example,dc=invalid".to_vec(),
    ];
    server.entries = vec![renamed];
    let report = federation.sync(plan(1), &mut server, &mut store).unwrap();
    assert_eq!(report.updated, 1);
    let change = store.log.last().unwrap();
    assert!(change.account == account && change.login == "alicia");
    assert!(change.groups.iter().eq([&ADMINS]));
}

#[test]
fn unavailable_partial_or_shrunken_results_deprovision_nobody() {
    let (mut federation, mut server, mut store) =
        synced(vec![person(10, "alice"), person(11, "bob")]);
    store.log.clear();
    server.down = true;
    assert!(federation.sync(plan(1), &mut server, &mut store).is_err());
    assert!(federation
        .authenticate(attempt("alice", "synthetic"), &mut server)
        .is_err());
    server.down = false;
    server.complete = false;
    server.entries.pop();
    assert!(federation.sync(plan(1), &mut server, &mut store).is_err());
    server.complete = true;
    server.entries.clear();
    assert!(federation.sync(plan(1), &mut server, &mut store).is_err());
    let closed = SyncPlan {
        state: Disabled,
        max_deactivations: 2,
        ..plan(1)
    };
    assert!(federation.sync(closed, &mut server, &mut store).is_err());
    assert!(store.log.is_empty() && federation.revision() == 1);
    // An operator can raise the limit after checking the directory.
    let checked = SyncPlan {
        max_deactivations: 2,
        ..plan(1)
    };
    let report = federation.sync(checked, &mut server, &mut store).unwrap();
    assert_eq!(report.deactivated, 2);
}

#[test]
fn malformed_entries_reject_the_whole_snapshot() {
    let edits: [fn(&mut Entry); 12] = [
        |e| e.dn = "garbage".into(),
        |e| e.dn = "uid=x,ou=other,dc=example,dc=invalid".into(),
        |e| e.attributes[0].1 = vec![b"not-a-uuid".to_vec()],
        |e| e.attributes[0].1 = vec![Uuid::nil().to_string().into_bytes()],
        |e| e.attributes[0].1.clear(),
        |e| e.attributes[1].1 = vec![vec![0xff]],
        |e| e.attributes[1].1 = vec![b"two words".to_vec()],
        |e| e.attributes[1].1.push(b"second".to_vec()),
        |e| e.attributes[2].1 = vec![b"garbage".to_vec()],
        |e| e.attributes[2].0 = "memberOf;range=0-1499".into(),
        // Duplicate login, then duplicate subject.
        |e| *e = person(12, "ALICE"),
        |e| *e = person(10, "other"),
    ];
    for (index, edit) in edits.into_iter().enumerate() {
        let (mut federation, mut server, mut store) = synced(vec![person(10, "alice")]);
        let mut bad = person(11, "bob");
        edit(&mut bad);
        server.entries.push(bad);
        assert!(
            federation.sync(plan(1), &mut server, &mut store).is_err(),
            "case {index}"
        );
        assert!(store.log.len() == 1 && federation.revision() == 1);
    }
}

#[test]
fn rejected_write_is_retried_and_competing_syncs_have_one_winner() {
    let (mut federation, mut server, mut store) = synced(vec![person(10, "alice")]);
    server.entries.push(person(11, "bob"));
    store.down = true;
    assert!(federation.sync(plan(1), &mut server, &mut store).is_err());
    assert!(federation
        .authenticate(attempt("bob", "synthetic"), &mut server)
        .is_err());
    store.down = false;
    let shared = Mutex::new((federation, server, store));
    let run = || {
        let mut guard = shared.lock().unwrap();
        let (federation, server, store) = &mut *guard;
        federation.sync(plan(1), server, store).is_ok()
    };
    thread::scope(|s| {
        let a = s.spawn(run);
        let b = s.spawn(run);
        assert_ne!(a.join().unwrap(), b.join().unwrap());
    });
    assert_eq!(shared.into_inner().unwrap().2.log.len(), 2);
}

#[test]
fn group_removal_denies_stale_sign_in_until_revocation_commits() {
    let (mut federation, mut server, mut store) = synced(vec![person(10, "alice")]);
    let account = store.log[0].account;
    server.entries[0].attributes.pop();
    let login = attempt("alice", "synthetic");
    assert!(federation.authenticate(login, &mut server).is_err());
    store.down = true;
    assert!(federation.sync(plan(1), &mut server, &mut store).is_err());
    assert!(federation.authenticate(login, &mut server).is_err());
    assert!(server.binds.is_empty());
    store.down = false;
    let report = federation
        .sync(
            SyncPlan {
                max_deactivations: 0,
                ..plan(1)
            },
            &mut server,
            &mut store,
        )
        .unwrap();
    assert_eq!((report.updated, report.deactivated), (1, 0));
    let change = store.log.last().unwrap();
    assert!(change.active && change.groups.is_empty() && change.end_sessions);
    assert!(federation.authenticate(login, &mut server).unwrap() == account);
    server.entries = vec![person(10, "renamed")];
    let renamed = attempt("renamed", "synthetic");
    assert!(federation.authenticate(renamed, &mut server).is_err());
    federation.sync(plan(2), &mut server, &mut store).unwrap();
    assert!(federation.authenticate(renamed, &mut server).unwrap() == account);
}
