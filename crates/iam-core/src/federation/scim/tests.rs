use super::*;
use std::{sync::Mutex, thread};
use Value::{Flag, Null, Text};

const REALM: Uuid = Uuid::from_u128(1);
const CONNECTION: Uuid = Uuid::from_u128(2);
const MANAGER: RealmUser = RealmUser {
    realm: REALM,
    user: Uuid::from_u128(3),
};
const HOUR: Duration = Duration::from_secs(3600);
const ALICE: &[(&str, Value)] = &[
    ("schemas", Null),
    ("userName", Text("Alice@example.invalid")),
    ("externalId", Text("hr-1")),
    ("displayName", Text("Alice Example")),
    (
        "emails[type eq \"work\"].value",
        Text("alice@example.invalid"),
    ),
    ("active", Flag(true)),
];
const BOB: &[(&str, Value)] = &[("userName", Text("bob"))];

/// Records every accepted change. Stands in for the account store.
#[derive(Default)]
struct Store {
    log: Vec<(Uuid, Kind, bool)>,
    fail: Option<CommitError>,
}
impl Directory for Store {
    fn commit(&mut self, change: Change<'_>) -> Result<(), CommitError> {
        assert!(change.account.realm == REALM && !change.account.user.is_nil());
        if let Some(error) = self.fail {
            return Err(error);
        }
        self.log
            .push((change.account.user, change.kind, change.end_sessions));
        Ok(())
    }
}

struct Fixture {
    service: Service,
    store: Store,
    token: [u8; 32],
    now: Instant,
}

impl Fixture {
    fn new() -> Self {
        let now = Instant::now();
        let mut service = Service::new(MANAGER, CONNECTION).unwrap();
        let (_, token) = service.issue(MANAGER, Access::Write, HOUR, now).unwrap();
        Self {
            service,
            store: Store::default(),
            token: token.into_bytes(),
            now,
        }
    }
    fn request(&self) -> Request<'static> {
        Request {
            realm: REALM,
            connection: CONNECTION,
            state: RealmState::Active,
            token: Box::leak(Box::new(self.token)),
            now: self.now,
        }
    }
    fn create(&mut self, attributes: &[(&str, Value)]) -> Result<Resource, Error> {
        let request = self.request();
        self.service.create(request, attributes, &mut self.store)
    }
    fn patch(
        &mut self,
        id: Uuid,
        version: Option<u64>,
        operations: &[Operation],
    ) -> Result<Resource, Error> {
        let request = self.request();
        self.service
            .patch(request, id, version, operations, &mut self.store)
    }
    fn find(&mut self, filter: &str) -> Result<Vec<Uuid>, Error> {
        let request = self.request();
        let page = self.service.list(request, Some(filter), 1, 100)?;
        assert_eq!(page.total, page.resources.len());
        Ok(page.resources.iter().map(|r| r.id).collect())
    }
}

fn op<'a>(action: Action, path: &'a str, value: Option<Value<'a>>) -> Operation<'a> {
    Operation {
        action,
        path,
        value,
    }
}

#[test]
fn create_maps_supported_attributes_and_get_returns_them() {
    let mut f = Fixture::new();
    let made = f.create(ALICE).unwrap();
    assert_eq!(made.version, 1);
    let request = f.request();
    let read = f.service.get(request, made.id).unwrap();
    let user = &read.user;
    assert_eq!(user.user_name(), "Alice@example.invalid");
    assert_eq!(user.external_id(), Some("hr-1"));
    assert_eq!(user.display_name(), Some("Alice Example"));
    assert_eq!(user.email(), Some("alice@example.invalid"));
    assert!(user.active());
    assert!(f.store.log == [(made.id, Kind::Create, false)]);
    let request = f.request();
    assert_eq!(
        f.service.get(request, Uuid::new_v4()).err(),
        Some(Error::NotFound)
    );
}

#[test]
fn malformed_resources_never_reach_the_store() {
    let mut f = Fixture::new();
    let long = "x".repeat(256);
    let cases: &[&[(&str, Value)]] = &[
        &[],
        &[("displayName", Text("No login"))],
        &[("userName", Null)],
        &[("userName", Text(""))],
        &[("userName", Text("two words"))],
        &[("userName", Text("caf\u{e9}"))],
        &[("userName", Text(&long))],
        &[("userName", Flag(true))],
        &[("userName", Text("a")), ("USERNAME", Text("b"))],
        &[("userName", Text("a")), ("password", Text("sensitive"))],
        &[("userName", Text("a")), ("roles", Text("admin"))],
        &[("userName", Text("a")), ("active", Text("False"))],
        &[("userName", Text("a")), ("displayName", Text("a\nb"))],
        &[("userName", Text("a")), ("displayName", Text(" a"))],
        &[("userName", Text("a")), ("emails.value", Text("nobody"))],
        &[("userName", Text("a")), ("emails.value", Text("a@b@c"))],
    ];
    for case in cases {
        let error = f.create(case).err().unwrap();
        assert_eq!(format!("{error:?}"), "InvalidValue");
    }
    assert!(f.store.log.is_empty());
}

#[test]
fn duplicate_login_or_external_id_conflicts() {
    let mut f = Fixture::new();
    f.create(ALICE).unwrap();
    for case in [
        &[("userName", Text("ALICE@EXAMPLE.INVALID"))][..],
        &[("userName", Text("other")), ("externalId", Text("hr-1"))],
    ] {
        assert_eq!(f.create(case).err(), Some(Error::Uniqueness));
    }
    // External IDs are case-sensitive.
    let near = [("userName", Text("other")), ("externalId", Text("HR-1"))];
    f.create(&near).unwrap();
    // An account outside this connection may own the login.
    f.store.fail = Some(CommitError::Conflict);
    assert_eq!(f.create(BOB).err(), Some(Error::Uniqueness));
    f.store.fail = None;
    f.create(BOB).unwrap();
}

#[test]
fn patch_is_atomic_and_detects_conflicts() {
    let mut f = Fixture::new();
    let alice = f.create(ALICE).unwrap().id;
    let bob = f.create(BOB).unwrap().id;
    let rename = op(Action::Replace, "displayName", Some(Text("New")));
    let bad = op(
        Action::Replace,
        "userName",
        Some(Text("alice@example.invalid")),
    );
    assert_eq!(
        f.patch(bob, None, &[rename, bad]).err(),
        Some(Error::Uniqueness)
    );
    let request = f.request();
    let read = f.service.get(request, bob).unwrap();
    assert!(read.version == 1 && read.user.display_name().is_none());

    assert_eq!(f.patch(bob, Some(1), &[rename]).unwrap().version, 2);
    assert_eq!(
        f.patch(bob, Some(1), &[op(Action::Remove, "displayName", None)])
            .err(),
        Some(Error::PreconditionFailed)
    );
    // An identical value is not a change and must not notify the store.
    let writes = f.store.log.len();
    assert_eq!(f.patch(bob, Some(2), &[rename]).unwrap().version, 2);
    assert_eq!(f.store.log.len(), writes);
    let cleared = f
        .patch(alice, None, &[op(Action::Remove, "externalId", None)])
        .unwrap();
    assert!(cleared.user.external_id().is_none());
    let claim = op(Action::Add, "externalId", Some(Text("hr-1")));
    f.patch(bob, None, &[claim]).unwrap();
}

#[test]
fn malformed_patches_are_rejected_with_specific_errors() {
    let mut f = Fixture::new();
    let id = f.create(ALICE).unwrap().id;
    let name = op(Action::Replace, "displayName", Some(Text("x")));
    for (operations, want) in [
        (vec![], Error::InvalidValue),
        (vec![name; 17], Error::InvalidValue),
        (
            vec![op(Action::Replace, "id", Some(Text("x")))],
            Error::Mutability,
        ),
        (
            vec![op(Action::Remove, "meta.version", None)],
            Error::Mutability,
        ),
        (
            vec![op(Action::Replace, "groups", Some(Text("x")))],
            Error::InvalidPath,
        ),
        (
            vec![op(Action::Replace, "", Some(Text("x")))],
            Error::InvalidPath,
        ),
        (
            vec![op(Action::Replace, "displayName", None)],
            Error::InvalidValue,
        ),
        (
            vec![op(Action::Remove, "displayName", Some(Null))],
            Error::InvalidValue,
        ),
        (
            vec![op(Action::Remove, "userName", None)],
            Error::Mutability,
        ),
        (vec![op(Action::Remove, "active", None)], Error::Mutability),
        (
            vec![name, op(Action::Replace, "password", Some(Text("p")))],
            Error::InvalidPath,
        ),
    ] {
        assert_eq!(f.patch(id, None, &operations).err(), Some(want));
    }
    assert_eq!(f.store.log.len(), 1);
}

#[test]
fn replace_clears_omitted_values_but_never_reactivates_silently() {
    let mut f = Fixture::new();
    let id = f.create(ALICE).unwrap().id;
    let off = op(Action::Replace, "active", Some(Flag(false)));
    f.patch(id, None, &[off]).unwrap();
    let request = f.request();
    let replaced = f
        .service
        .replace(request, id, Some(2), BOB, &mut f.store)
        .unwrap();
    assert_eq!(replaced.user.user_name(), "bob");
    assert!(replaced.user.email().is_none() && !replaced.user.active());
    let request = f.request();
    assert_eq!(
        f.service
            .replace(request, id, Some(2), BOB, &mut f.store)
            .err(),
        Some(Error::PreconditionFailed)
    );
}

#[test]
fn deactivation_and_deletion_end_sessions() {
    let mut f = Fixture::new();
    let id = f.create(ALICE).unwrap().id;
    let set = |on| [op(Action::Replace, "active", Some(Flag(on)))];
    f.patch(id, None, &set(false)).unwrap();
    f.patch(id, None, &set(true)).unwrap();
    let request = f.request();
    f.service.delete(request, id, None, &mut f.store).unwrap();
    assert!(
        f.store.log
            == [
                (id, Kind::Create, false),
                (id, Kind::Update, true),
                (id, Kind::Update, false),
                (id, Kind::Delete, true),
            ]
    );
    let request = f.request();
    assert_eq!(f.service.get(request, id).err(), Some(Error::NotFound));
    assert_eq!(f.patch(id, None, &set(true)).err(), Some(Error::NotFound));
    // A later resource with the same login is a different account.
    assert!(f.create(ALICE).unwrap().id != id);
}

#[test]
fn filters_follow_attribute_case_rules() {
    let mut f = Fixture::new();
    let alice = f.create(ALICE).unwrap().id;
    let bob = f.create(BOB).unwrap().id;
    let quoted = [
        ("userName", Text("q")),
        ("displayName", Text("say \"hi\" \\o/")),
    ];
    let quoted = f.create(&quoted).unwrap().id;
    let by_id = format!("id eq \"{alice}\"");
    for (filter, want) in [
        ("userName eq \"alice@EXAMPLE.invalid\"", vec![alice]),
        ("USERNAME EQ \"bob\"", vec![bob]),
        ("userName sw \"ali\"", vec![alice]),
        ("userName co \"example\"", vec![alice]),
        ("externalId eq \"hr-1\"", vec![alice]),
        ("externalId eq \"HR-1\"", vec![]),
        ("externalId pr", vec![alice]),
        ("emails.value eq \"ALICE@example.invalid\"", vec![alice]),
        ("active eq false", vec![]),
        ("active eq true and userName eq \"bob\"", vec![bob]),
        ("userName eq \"bob\" and externalId pr", vec![]),
        ("displayName eq \"say \\\"hi\\\" \\\\o/\"", vec![quoted]),
        (&by_id, vec![alice]),
    ] {
        assert!(f.find(filter).unwrap() == want, "{filter}");
    }
}

#[test]
fn unsupported_or_malformed_filters_are_rejected() {
    let mut f = Fixture::new();
    f.create(ALICE).unwrap();
    let long = format!("userName eq \"{}\"", "x".repeat(600));
    let many = ["active eq true"; 5].join(" and ");
    for filter in [
        "",
        " ",
        "userName",
        "userName eq",
        "userName eq bob",
        "userName eq \"bob",
        "userName eq \"bob\" ",
        "userName eq \"bob\"and active eq true",
        "userName eq \"bob\" and ",
        "userName eq \"b\\u0041\"",
        "userName eq \"bob\" or userName eq \"alice\"",
        "not (userName eq \"bob\")",
        "(userName eq \"bob\")",
        "userName ne \"bob\"",
        "userName gt \"bob\"",
        "userName eq true",
        "active eq \"true\"",
        "active co true",
        "password eq \"x\"",
        "id co \"0\"",
        "id eq \"not-a-uuid\"",
        "userName  eq \"bob\"",
        &long,
        &many,
    ] {
        assert_eq!(f.find(filter).err(), Some(Error::InvalidFilter), "{filter}");
    }
}

#[test]
fn listing_is_stable_and_bounded() {
    let mut f = Fixture::new();
    for n in 0..105 {
        let name = format!("user-{n}");
        f.create(&[("userName", Text(&name))]).unwrap();
    }
    let request = f.request();
    let first = f.service.list(request, None, 0, 1000).unwrap();
    assert!(first.total == 105 && first.start_index == 1);
    assert_eq!(first.resources.len(), MAX_PAGE);
    let rest = f.service.list(request, None, 101, 1000).unwrap();
    assert_eq!(rest.resources.len(), 5);
    let ids: std::collections::HashSet<_> = first
        .resources
        .iter()
        .chain(&rest.resources)
        .map(|r| r.id)
        .collect();
    assert_eq!(ids.len(), 105);
    for (start, count) in [(usize::MAX, 10), (1, 0)] {
        let page = f.service.list(request, None, start, count).unwrap();
        assert!(page.resources.is_empty() && page.total == 105);
    }
}

#[test]
fn credentials_are_scoped_expiring_and_revocable() {
    let mut f = Fixture::new();
    let id = f.create(ALICE).unwrap().id;
    let (reader, token) = f.service.issue(MANAGER, Access::Read, HOUR, f.now).unwrap();
    let token = token.into_bytes();
    let read = Request {
        token: &token,
        ..f.request()
    };
    assert!(f.service.get(read, id).is_ok());
    assert!(f.service.list(read, None, 1, 1).is_ok());
    let store = &mut f.store;
    let remove = [op(Action::Remove, "displayName", None)];
    for denied in [
        f.service.create(read, BOB, store).err(),
        f.service.replace(read, id, None, BOB, store).err(),
        f.service.patch(read, id, None, &remove, store).err(),
        f.service.delete(read, id, None, store).err(),
    ] {
        assert_eq!(denied, Some(Error::Forbidden));
    }
    // Two live credentials allow rotation. A third needs a revocation.
    assert!(f.service.issue(MANAGER, Access::Read, HOUR, f.now).is_err());
    let late = Request {
        now: f.now + HOUR,
        ..read
    };
    assert_eq!(f.service.get(late, id).err(), Some(Error::Unauthorized));
    f.service.revoke(MANAGER, reader).unwrap();
    assert_eq!(f.service.get(read, id).err(), Some(Error::Unauthorized));
    assert!(f.service.revoke(MANAGER, reader).is_err());
    let request = f.request();
    assert!(f.service.get(request, id).is_ok());
}

#[test]
fn foreign_scope_and_wrong_credentials_are_uniform() {
    let mut f = Fixture::new();
    let id = f.create(ALICE).unwrap().id;
    let good = f.request();
    let other = Uuid::from_u128(9);
    for bad in [
        Request {
            realm: other,
            ..good
        },
        Request {
            connection: other,
            ..good
        },
        Request {
            state: RealmState::Disabled,
            ..good
        },
        Request {
            token: &[0; 32],
            ..good
        },
        Request {
            token: b"sensitive",
            ..good
        },
        Request { token: &[], ..good },
    ] {
        for target in [id, other] {
            assert_eq!(f.service.get(bad, target).err(), Some(Error::Unauthorized));
        }
        let error = f.service.create(bad, BOB, &mut f.store).err();
        assert_eq!(error, Some(Error::Unauthorized));
    }
    // A sibling connection in the same realm shares neither tokens nor users.
    let mut sibling = Service::new(MANAGER, other).unwrap();
    let there = Request {
        connection: other,
        ..good
    };
    assert_eq!(sibling.get(there, id).err(), Some(Error::Unauthorized));
    let (_, token) = sibling.issue(MANAGER, Access::Write, HOUR, f.now).unwrap();
    let token = token.into_bytes();
    let there = Request {
        token: &token,
        ..there
    };
    assert_eq!(sibling.get(there, id).err(), Some(Error::NotFound));
    let outsider = RealmUser {
        realm: other,
        ..MANAGER
    };
    assert!(f
        .service
        .issue(outsider, Access::Read, HOUR, f.now)
        .is_err());
    for lifetime in [Duration::ZERO, MAX_CREDENTIAL_LIFETIME + HOUR] {
        assert!(sibling
            .issue(MANAGER, Access::Read, lifetime, f.now)
            .is_err());
    }
    assert!(Service::new(MANAGER, Uuid::nil()).is_err());
}

#[test]
fn outage_changes_nothing_and_the_retry_succeeds() {
    let mut f = Fixture::new();
    let id = f.create(ALICE).unwrap().id;
    f.store.fail = Some(CommitError::Unavailable);
    let off = [op(Action::Replace, "active", Some(Flag(false)))];
    assert_eq!(f.create(BOB).err(), Some(Error::Unavailable));
    assert_eq!(f.patch(id, None, &off).err(), Some(Error::Unavailable));
    let request = f.request();
    let gone = f.service.delete(request, id, None, &mut f.store);
    assert_eq!(gone.err(), Some(Error::Unavailable));
    let read = f.service.get(request, id).unwrap();
    assert!(read.version == 1 && read.user.active());
    f.store.fail = None;
    f.create(BOB).unwrap();
    assert!(!f.patch(id, Some(1), &off).unwrap().user.active());
}

#[test]
fn competing_creates_and_updates_have_one_winner() {
    let shared = Mutex::new(Fixture::new());
    let race = |f: &(dyn Fn(&str) -> bool + Sync)| {
        thread::scope(|s| {
            let a = s.spawn(|| f("left"));
            let b = s.spawn(|| f("right"));
            assert_ne!(a.join().unwrap(), b.join().unwrap());
        });
    };
    race(&|_| shared.lock().unwrap().create(ALICE).is_ok());
    let id = shared.lock().unwrap().store.log[0].0;
    race(&|label| {
        let edit = [op(Action::Replace, "displayName", Some(Text(label)))];
        shared.lock().unwrap().patch(id, Some(1), &edit).is_ok()
    });
}
