use iam_core::{
    organization::RealmUser,
    plugin_catalog::{Administration, Binding, Capability, Catalog, Manifest},
};
use plugin_contract::{Event, Kind, Transform, MAX_EVENT};
use plugin_host::{
    registry::{Approval, Change, Publisher, Registry, SignedManifest},
    Failure, Host, Limits, Loaded,
};
use ring::signature::{Ed25519KeyPair, KeyPair};
use sha2::{Digest, Sha256};
use std::{sync::Mutex, thread, time::Duration};
use uuid::Uuid;

const EAST: Uuid = Uuid::from_u128(1);
const WEST: Uuid = Uuid::from_u128(2);
const PLUGIN: Uuid = Uuid::from_u128(3);
const PUBLISHER: Uuid = Uuid::from_u128(4);
const BUILDER: Uuid = Uuid::from_u128(5);
const EVENT: Uuid = Uuid::from_u128(6);
const fn manager(realm: Uuid) -> RealmUser {
    RealmUser {
        realm,
        user: Uuid::from_u128(7),
    }
}

fn key() -> Ed25519KeyPair {
    // Fixed synthetic seed. Never use it outside this test.
    Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap()
}

fn event() -> Event {
    Event::new(Kind::LoginFailed, &[("client", "web")]).unwrap()
}

/// A guest with fixed buffers and the given transform body.
fn guest(body: &str) -> Vec<u8> {
    module(
        r#"(memory (export "memory") 1)"#,
        "(i32.const 0)",
        "(i32.const 4096)",
        "",
        body,
    )
}

fn module(memory: &str, input: &str, output: &str, extra: &str, body: &str) -> Vec<u8> {
    wat::parse_str(format!(
        r#"(module {memory}
            (func (export "authika_api") (result i32) (i32.const 1))
            (func (export "authika_input") (result i32) {input})
            (func (export "authika_output") (result i32) {output})
            (func $run (export "authika_transform") (param $n i32) (result i32) {body})
            {extra})"#
    ))
    .unwrap()
}

const ECHO: &str = "(memory.copy (i32.const 4096) (i32.const 0) (local.get $n)) (local.get $n)";
const LOOP: &str = "(loop $l (br $l)) (unreachable)";

fn signed(realm: Uuid, version: u64, bytes: &[u8]) -> SignedManifest {
    let mut signed = SignedManifest {
        manifest: Manifest {
            realm,
            plugin: PLUGIN,
            version,
            digest: Sha256::digest(bytes).into(),
            host_api: 1,
            event_schema: 1,
        },
        capabilities: vec![Capability::TransformEvent],
        publisher: PUBLISHER,
        builder: BUILDER,
        source: [9; 32],
        signature: [0; 64],
    };
    sign(&mut signed, &key());
    signed
}
fn sign(signed: &mut SignedManifest, key: &Ed25519KeyPair) {
    signed.signature = key.sign(&signed.message()).as_ref().try_into().unwrap();
}
fn publisher() -> Publisher {
    Publisher {
        key: key().public_key().as_ref().try_into().unwrap(),
        plugins: vec![PLUGIN],
        builders: vec![BUILDER],
    }
}
fn registry(realm: Uuid) -> Registry {
    let mut r = Registry::new(manager(realm)).unwrap();
    r.change(manager(realm), 0, Change::Trust(PUBLISHER, publisher()))
        .unwrap();
    r
}
fn limits() -> Limits {
    Limits {
        memory: 2 << 20,
        fuel: 5_000_000,
        deadline: Duration::from_secs(5),
        per_realm: 2,
        total: 3,
    }
}

struct Fixture {
    registry: Mutex<Registry>,
    catalog: Mutex<Catalog>,
    loaded: Loaded,
    realm: Uuid,
}
impl Fixture {
    fn new(host: &Host, realm: Uuid, bytes: &[u8]) -> Self {
        Self::load(host, realm, bytes).unwrap()
    }
    fn load(host: &Host, realm: Uuid, bytes: &[u8]) -> Result<Self, Failure> {
        let registry = registry(realm);
        let approval = registry.approve(&signed(realm, 1, bytes), bytes)?;
        let mut catalog = Catalog::new(manager(realm), PLUGIN).unwrap();
        catalog
            .publish(admin(realm, 0), Some(approval.manifest()))
            .unwrap();
        Ok(Self {
            loaded: host.load(&approval, bytes)?,
            registry: Mutex::new(registry),
            catalog: Mutex::new(catalog),
            realm,
        })
    }
    fn grant(&self) -> u64 {
        let mut c = self.catalog.lock().unwrap();
        let admin = admin(self.realm, c.revision());
        c.set_grant(
            admin,
            Some(Binding {
                realm: self.realm,
                plugin: PLUGIN,
                manifest: self.loaded.manifest(),
                event: EVENT,
            }),
        )
        .unwrap();
        c.revision()
    }
    fn redeem(&self, host: &Host, revision: u64) -> Result<Event, Failure> {
        host.redeem(
            &self.registry,
            &self.catalog,
            &self.loaded,
            revision,
            EVENT,
            &event(),
        )
    }
    fn run(&self, host: &Host) -> Result<Event, Failure> {
        self.redeem(host, self.grant())
    }
}
fn admin(realm: Uuid, expected_revision: u64) -> Administration {
    Administration {
        actor: manager(realm),
        plugin: PLUGIN,
        expected_revision,
    }
}

// #264 runtime

#[test]
fn approved_guest_transforms_one_granted_event_once() {
    let host = Host::new(limits()).unwrap();
    let f = Fixture::new(&host, EAST, &guest(ECHO));
    assert_eq!(f.redeem(&host, 1), Err(Failure::Denied));
    let revision = f.grant();
    assert_eq!(f.redeem(&host, revision), Ok(event()));
    assert_eq!(f.redeem(&host, revision), Err(Failure::Denied));
    assert_eq!(f.redeem(&host, revision + 1), Err(Failure::Denied));
}

#[test]
fn guests_cannot_import_any_host_capability() {
    let host = Host::new(limits()).unwrap();
    for import in [
        r#"(import "wasi_snapshot_preview1" "path_open" (func))"#,
        r#"(import "wasi_snapshot_preview1" "sock_send" (func))"#,
        r#"(import "wasi_snapshot_preview1" "clock_time_get" (func))"#,
        r#"(import "wasi_snapshot_preview1" "random_get" (func))"#,
        r#"(import "authika" "secret" (func))"#,
        r#"(import "authika" "sign" (func))"#,
        r#"(import "env" "state" (global i32))"#,
    ] {
        let bytes = module(
            &format!(r#"{import} (memory (export "memory") 1)"#),
            "(i32.const 0)",
            "(i32.const 0)",
            "",
            "(i32.const 3)",
        );
        assert_eq!(
            Fixture::load(&host, EAST, &bytes).err(),
            Some(Failure::Denied),
            "{import}"
        );
    }
}

#[test]
fn malformed_modules_never_load() {
    let host = Host::new(limits()).unwrap();
    let no_memory = module("", "(i32.const 0)", "(i32.const 0)", "", "(i32.const 3)");
    let wrong_type = wat::parse_str(
        r#"(module (memory (export "memory") 1)
            (func (export "authika_api") (result i64) (i64.const 1)))"#,
    )
    .unwrap();
    let mut huge = guest(ECHO);
    huge.resize(plugin_host::MAX_MODULE + 1, 0);
    for bytes in [
        b"private".to_vec(),
        b"\0asm\x01\0\0\0".to_vec(),
        no_memory,
        wrong_type,
        huge,
    ] {
        assert_eq!(
            Fixture::load(&host, EAST, &bytes).err(),
            Some(Failure::Denied)
        );
    }
    // The approval is bound to the reviewed bytes.
    let bytes = guest(ECHO);
    let approval = registry(EAST)
        .approve(&signed(EAST, 1, &bytes), &bytes)
        .unwrap();
    assert_eq!(
        host.load(&approval, &guest(LOOP)).err(),
        Some(Failure::Denied)
    );
}

#[test]
fn guest_faults_and_lies_yield_no_output() {
    let host = Host::new(limits()).unwrap();
    let store = |offset: u32, byte: u32| {
        format!("{ECHO} (i32.store8 (i32.const {offset}) (i32.const {byte}))")
    };
    for body in [
        "(unreachable)".to_owned(),
        "(i32.const -1)".to_owned(),
        "(i32.const 0)".to_owned(),
        format!("(i32.const {})", MAX_EVENT + 1),
        "(i32.const 0x7fffffff)".to_owned(),
        // Load far outside linear memory.
        "(i32.load (i32.const 0x7ffffff0))".to_owned(),
        // Uninitialized output, changed kind and changed attribute name.
        "(local.get $n)".to_owned(),
        store(4097, 1),
        store(4100, 120),
        // Trailing byte.
        format!("{ECHO} (drop) (i32.add (local.get $n) (i32.const 1))"),
    ] {
        let f = Fixture::new(&host, EAST, &guest(&body));
        assert_eq!(f.run(&host), Err(Failure::Guest), "{body}");
    }
    for (input, output) in [
        ("(i32.const -1)", "(i32.const 4096)"),
        ("(i32.const 65535)", "(i32.const 4096)"),
        ("(i32.const 0)", "(i32.const 65535)"),
        ("(i32.const 0)", "(i32.const -4)"),
    ] {
        let bytes = module(
            r#"(memory (export "memory") 1)"#,
            input,
            output,
            "",
            "(local.get $n)",
        );
        let f = Fixture::new(&host, EAST, &bytes);
        assert_eq!(f.run(&host), Err(Failure::Guest));
    }
    let bad_api = String::from_utf8(wasm_text(ECHO).into_bytes())
        .unwrap()
        .replace("(result i32) (i32.const 1))", "(result i32) (i32.const 2))");
    let f = Fixture::new(&host, EAST, &wat::parse_str(bad_api).unwrap());
    assert_eq!(f.run(&host), Err(Failure::Guest));
    // The host keeps serving healthy guests.
    let healthy = Fixture::new(&host, EAST, &guest(ECHO));
    assert_eq!(healthy.run(&host), Ok(event()));
}
fn wasm_text(body: &str) -> String {
    format!(
        r#"(module (memory (export "memory") 1)
            (func (export "authika_api") (result i32) (i32.const 1))
            (func (export "authika_input") (result i32) (i32.const 0))
            (func (export "authika_output") (result i32) (i32.const 4096))
            (func (export "authika_transform") (param $n i32) (result i32) {body}))"#
    )
}

#[test]
fn instances_never_share_state() {
    let host = Host::new(limits()).unwrap();
    // The second call in one instance would trap on the marker.
    let body = format!(
        "(if (i32.load (i32.const 9000)) (then (unreachable)))
         (i32.store (i32.const 9000) (i32.const 1)) {ECHO}"
    );
    let f = Fixture::new(&host, EAST, &guest(&body));
    for _ in 0..3 {
        assert_eq!(f.run(&host), Ok(event()));
    }
}

#[test]
fn revocation_during_execution_discards_the_result() {
    let host = Host::new(Limits {
        fuel: u64::MAX,
        deadline: Duration::from_secs(20),
        ..limits()
    })
    .unwrap();
    let slow = format!(
        "(local $i i32) (local.set $i (i32.const 300000000))
         (loop $l (br_if $l (local.tee $i (i32.sub (local.get $i) (i32.const 1))))) {ECHO}"
    );
    let bytes = guest(&slow);
    for revoke_publisher in [false, true] {
        let f = Fixture::new(&host, EAST, &bytes);
        let revision = f.grant();
        thread::scope(|s| {
            let run = s.spawn(|| f.redeem(&host, revision));
            while f.catalog.lock().unwrap().revision() == revision {
                thread::yield_now();
            }
            if revoke_publisher {
                f.registry
                    .lock()
                    .unwrap()
                    .change(manager(EAST), 1, Change::RevokePublisher(PUBLISHER))
                    .unwrap();
            } else {
                f.catalog
                    .lock()
                    .unwrap()
                    .revoke(admin(EAST, revision + 1), 1)
                    .unwrap();
            }
            assert_eq!(run.join().unwrap(), Err(Failure::Denied));
        });
    }
}

// #266 limits

#[test]
fn fuel_memory_and_stack_budgets_stop_runaway_guests() {
    let host = Host::new(limits()).unwrap();
    let grow =
        "(loop $l (br_if $l (i32.ne (memory.grow (i32.const 1)) (i32.const -1)))) (i32.const -1)";
    let start = module(
        r#"(memory (export "memory") 1)"#,
        "(i32.const 0)",
        "(i32.const 4096)",
        "(func $spin (loop $l (br $l))) (start $spin)",
        ECHO,
    );
    let large = module(
        r#"(memory (export "memory") 33)"#,
        "(i32.const 0)",
        "(i32.const 4096)",
        "",
        ECHO,
    );
    for (bytes, failure) in [
        (guest(LOOP), Failure::Exhausted),
        (start, Failure::Exhausted),
        (guest("(call $run (local.get $n))"), Failure::Exhausted),
        (guest(grow), Failure::Exhausted),
        (large, Failure::Exhausted),
    ] {
        let f = Fixture::new(&host, EAST, &bytes);
        assert_eq!(f.run(&host), Err(failure));
    }
    let healthy = Fixture::new(&host, EAST, &guest(ECHO));
    assert_eq!(healthy.run(&host), Ok(event()));
}

#[test]
fn deadline_and_realm_quota_contain_a_runaway_realm() {
    let host = Host::new(Limits {
        fuel: u64::MAX,
        deadline: Duration::from_millis(400),
        ..limits()
    })
    .unwrap();
    let runaway: Vec<_> = (0..2)
        .map(|_| Fixture::new(&host, EAST, &guest(LOOP)))
        .collect();
    let east = Fixture::new(&host, EAST, &guest(ECHO));
    let west = Fixture::new(&host, WEST, &guest(ECHO));
    let revision = east.grant();
    thread::scope(|s| {
        let running: Vec<_> = runaway.iter().map(|f| s.spawn(|| f.run(&host))).collect();
        while host.active(EAST) < 2 {
            thread::yield_now();
        }
        // East used its own quota. West still has a slot.
        assert_eq!(east.redeem(&host, revision), Err(Failure::Busy));
        assert_eq!(west.run(&host), Ok(event()));
        for run in running {
            assert_eq!(run.join().unwrap(), Err(Failure::Exhausted));
        }
    });
    // A busy refusal did not spend the grant and all slots return.
    assert_eq!(host.active(EAST), 0);
    assert_eq!(east.redeem(&host, revision), Ok(event()));
}

#[test]
fn unsafe_limits_are_rejected() {
    for bad in [
        Limits {
            memory: 0,
            ..limits()
        },
        Limits {
            memory: (16 << 20) + 1,
            ..limits()
        },
        Limits {
            fuel: 0,
            ..limits()
        },
        Limits {
            deadline: Duration::ZERO,
            ..limits()
        },
        Limits {
            deadline: Duration::from_secs(31),
            ..limits()
        },
        Limits {
            per_realm: 0,
            ..limits()
        },
        Limits {
            per_realm: 4,
            ..limits()
        },
        Limits {
            total: 65,
            ..limits()
        },
    ] {
        assert_eq!(Host::new(bad).err(), Some(Failure::Denied));
    }
}

// #268 contract compatibility

#[test]
#[ignore = "build examples/plugins/redact for wasm32-unknown-unknown first"]
fn example_guest_matches_its_native_result() {
    struct Native;
    impl Transform for Native {
        fn transform(mut event: Event) -> Result<Event, plugin_contract::Rejected> {
            event.remove("address");
            event.set("country", "ZZ")?;
            Ok(event)
        }
    }
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/plugins/redact/target/wasm32-unknown-unknown/release/redact.wasm"
    );
    let host = Host::new(limits()).unwrap();
    let f = Fixture::new(&host, EAST, &std::fs::read(path).unwrap());
    let input = Event::new(
        Kind::LoginFailed,
        &[
            ("address", "192.0.2.1"),
            ("client", "web"),
            ("country", "Synthetic"),
        ],
    )
    .unwrap();
    let revision = f.grant();
    let output = host
        .redeem(&f.registry, &f.catalog, &f.loaded, revision, EVENT, &input)
        .unwrap();
    assert_eq!(
        output.encode(),
        plugin_contract::run::<Native>(&input.encode()).unwrap()
    );
}

// #269 registry

fn approve(r: &Registry, signed: &SignedManifest, bytes: &[u8]) -> Result<Approval, Failure> {
    r.approve(signed, bytes)
}

#[test]
fn registry_requires_exact_signature_provenance_and_permissions() {
    let r = registry(EAST);
    let bytes = guest(ECHO);
    let good = signed(EAST, 1, &bytes);
    assert!(approve(&r, &good, &bytes).unwrap().manifest() == good.manifest);
    let mutate: [fn(&mut SignedManifest); 9] = [
        |s| s.manifest.version = 2,
        |s| s.manifest.realm = WEST,
        |s| s.manifest.plugin = Uuid::from_u128(99),
        |s| s.manifest.host_api = 2,
        |s| s.manifest.event_schema = 2,
        |s| s.builder = Uuid::from_u128(99),
        |s| s.source = [8; 32],
        |s| s.publisher = Uuid::from_u128(99),
        |s| s.capabilities.push(Capability::Network),
    ];
    for change in mutate {
        let mut bad = signed(EAST, 1, &bytes);
        change(&mut bad);
        assert_eq!(approve(&r, &bad, &bytes).err(), Some(Failure::Denied));
    }
    // Valid signatures still fail when policy does not allow the content.
    let resigned: [fn(&mut SignedManifest); 9] = [
        |s| s.manifest.realm = WEST,
        |s| s.manifest.plugin = Uuid::from_u128(99),
        |s| s.manifest.host_api = 2,
        |s| s.manifest.event_schema = 2,
        |s| s.builder = Uuid::from_u128(99),
        |s| s.source = [0; 32],
        |s| s.capabilities.push(Capability::Network),
        |s| s.capabilities = vec![Capability::Secrets],
        |s| s.capabilities.clear(),
    ];
    for change in resigned {
        let mut bad = signed(EAST, 1, &bytes);
        change(&mut bad);
        sign(&mut bad, &key());
        assert_eq!(approve(&r, &bad, &bytes).err(), Some(Failure::Denied));
    }
    let mut foreign_key = signed(EAST, 1, &bytes);
    sign(
        &mut foreign_key,
        &Ed25519KeyPair::from_seed_unchecked(&[8; 32]).unwrap(),
    );
    assert!(approve(&r, &foreign_key, &bytes).is_err());
    assert!(approve(&r, &good, &guest(LOOP)).is_err());
    assert!(approve(&registry(WEST), &good, &bytes).is_err());
}

#[test]
fn revoked_publishers_and_modules_stop_existing_approvals() {
    let host = Host::new(limits()).unwrap();
    let bytes = guest(ECHO);
    let digest = Sha256::digest(&bytes).into();
    for change in [
        Change::RevokePublisher(PUBLISHER),
        Change::RevokeModule(digest),
    ] {
        let f = Fixture::new(&host, EAST, &bytes);
        let revision = f.grant();
        f.registry
            .lock()
            .unwrap()
            .change(manager(EAST), 1, change)
            .unwrap();
        assert_eq!(f.redeem(&host, revision), Err(Failure::Denied));
        let r = f.registry.lock().unwrap();
        assert!(r.approve(&signed(EAST, 2, &bytes), &bytes).is_err());
    }
    // A revoked publisher identifier never returns.
    let mut r = registry(EAST);
    r.change(manager(EAST), 1, Change::RevokePublisher(PUBLISHER))
        .unwrap();
    assert!(r
        .change(manager(EAST), 2, Change::Trust(PUBLISHER, publisher()))
        .is_err());
    // Approvals are scoped to the registry that issued them.
    let approval = registry(EAST)
        .approve(&signed(EAST, 1, &bytes), &bytes)
        .unwrap();
    assert!(!registry(WEST).allows(&approval));
}

#[test]
fn registry_administration_is_scoped_and_serialized() {
    let mut r = registry(EAST);
    let foreign = manager(WEST);
    let stranger = RealmUser {
        user: Uuid::from_u128(50),
        ..manager(EAST)
    };
    for actor in [foreign, stranger] {
        assert!(r
            .change(actor, 1, Change::RevokePublisher(PUBLISHER))
            .is_err());
    }
    let second = Uuid::from_u128(60);
    for bad in [
        Publisher {
            plugins: vec![],
            ..publisher()
        },
        Publisher {
            builders: vec![],
            ..publisher()
        },
        Publisher {
            key: [0; 32],
            ..publisher()
        },
    ] {
        assert!(r
            .change(manager(EAST), 1, Change::Trust(second, bad))
            .is_err());
    }
    let shared = Mutex::new(r);
    let trust = |id| {
        shared
            .lock()
            .unwrap()
            .change(manager(EAST), 1, Change::Trust(id, publisher()))
            .is_ok()
    };
    thread::scope(|s| {
        let a = s.spawn(|| trust(second));
        let b = s.spawn(|| trust(Uuid::from_u128(61)));
        assert_ne!(a.join().unwrap(), b.join().unwrap());
    });
    assert_eq!(format!("{:?}", Failure::Denied), "Denied");
}
