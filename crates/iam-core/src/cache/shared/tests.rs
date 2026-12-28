use super::*;
use crate::cache::{
    invalidation::{after_commit, checked_read},
    lookup,
};
use std::{
    fs,
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
};
use uuid::Uuid;

const PASSWORD: &str = "synthetic-fixture-password";

/// A disposable TLS server with one restricted account per namespace.
struct Server {
    dir: PathBuf,
    port: u16,
    child: Child,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn openssl(dir: &PathBuf, args: &str) {
    let output = Command::new("openssl")
        .args(args.split(' '))
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(output.status.success(), "openssl {args}");
}

/// A CA plus a leaf for `localhost`. Reused by nothing outside this test.
fn certificates(dir: &PathBuf) {
    fs::create_dir_all(dir).unwrap();
    fs::write(dir.join("leaf.ext"), "subjectAltName=DNS:localhost\n").unwrap();
    let key = "-newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes";
    openssl(
        dir,
        &format!("req -x509 {key} -keyout ca.key -out ca.pem -days 2 -subj /CN=synthetic-ca"),
    );
    openssl(
        dir,
        &format!("req {key} -keyout leaf.key -out leaf.csr -subj /CN=localhost"),
    );
    openssl(
        dir,
        "x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -out leaf.pem -days 2 -extfile leaf.ext",
    );
}

impl Server {
    fn start() -> Self {
        let dir = std::env::temp_dir().join(format!("authika-cache-{}", Uuid::new_v4()));
        certificates(&dir);
        // Another process may take the free port before the server binds it.
        for _ in 0..5 {
            let port = TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let mut child = Self::spawn(&dir, port);
            if Self::ready(&dir, &mut child) {
                return Self { child, dir, port };
            }
        }
        panic!("redis-server did not start");
    }

    fn spawn(dir: &PathBuf, port: u16) -> Child {
        let rules = "on resetkeys resetchannels -@all +auth +eval +get +set +del +pttl +time";
        let mut acl = String::from("user default off\n");
        for name in ["blue", "green"] {
            acl += &format!("user {name} {rules} ~authika:{name}:* >{PASSWORD}\n");
        }
        fs::write(dir.join("users.acl"), acl).unwrap();
        let port = port.to_string();
        Command::new("redis-server")
            .args(["--port", "0", "--tls-port", &port, "--bind", "127.0.0.1"])
            .args(["--tls-cert-file", "leaf.pem", "--tls-key-file", "leaf.key"])
            .args(["--tls-ca-cert-file", "ca.pem", "--tls-auth-clients", "no"])
            .args(["--aclfile", "users.acl", "--save", "", "--appendonly", "no"])
            .current_dir(dir)
            .stdout(fs::File::create(dir.join("log")).unwrap())
            .stderr(Stdio::null())
            .spawn()
            .expect("redis-server must be installed")
    }

    /// Reads the server's own log. A connection proves nothing, because a test
    /// that forks at the wrong moment keeps the listener above open for a while.
    fn ready(dir: &Path, child: &mut Child) -> bool {
        for _ in 0..200 {
            let log = fs::read_to_string(dir.join("log")).unwrap();
            if log.contains("Ready to accept connections") {
                return true;
            }
            if child.try_wait().unwrap().is_some() {
                return false;
            }
            thread::sleep(Duration::from_millis(25));
        }
        let _ = child.kill();
        let _ = child.wait();
        false
    }

    fn stop(&mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
    }

    fn restart(&mut self) {
        self.child = Self::spawn(&self.dir, self.port);
        assert!(Self::ready(&self.dir, &mut self.child));
    }

    fn settings(&self, host: &str, user: &str, password: &str, namespace: &str) -> Settings {
        let ca = fs::read(self.dir.join("ca.pem")).unwrap();
        Settings::new((host, self.port), &ca, (user, password), namespace).unwrap()
    }

    fn node(&self, name: &str) -> Shared {
        Shared::new(self.settings("localhost", name, PASSWORD, name))
    }
}

fn key(realm: u128, version: u64) -> Key {
    let scope = Scope::new(Uuid::from_u128(realm), Uuid::from_u128(2)).unwrap();
    Key { scope, version }
}

fn entry(key: Key, minimum: Option<usize>, ttl: Duration) -> Entry {
    let (realm, client) = key.scope.ids();
    let rule = ClientConstraint {
        realm,
        client,
        minimum,
    };
    Entry::new(key, rule, Instant::now(), ttl).unwrap()
}

const TTL: Duration = Duration::from_secs(30);

fn put(node: &Shared, key: Key, minimum: usize) -> Result<(), Error> {
    node.insert(entry(key, Some(minimum), TTL), Instant::now())
}

fn seen(node: &Shared, key: Key) -> Result<Option<usize>, Error> {
    let found = node.get(key, Instant::now())?;
    Ok(found.and_then(|e| e.minimum))
}

#[test]
fn settings_reject_weak_or_ambiguous_input() {
    let ca = b"-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n";
    for (host, port, authority, user, password, namespace) in [
        ("localhost", 1, &b""[..], "blue", PASSWORD, "blue"),
        ("localhost", 1, ca, "blue", PASSWORD, "blue"),
        ("localhost", 0, ca, "blue", PASSWORD, "blue"),
        ("local host", 1, ca, "blue", PASSWORD, "blue"),
        ("localhost", 1, ca, "default", PASSWORD, "blue"),
        ("localhost", 1, ca, "blue", "short", "blue"),
        ("localhost", 1, ca, "blue", PASSWORD, "blue:*"),
        ("localhost", 1, ca, "blue", PASSWORD, ""),
    ] {
        let result = Settings::new((host, port), authority, (user, password), namespace);
        assert_eq!(result.err(), Some(Error::Invalid));
    }
}

#[test]
fn a_dead_address_does_not_hide_the_next_one() {
    // Nothing listens on this reserved port. A just closed listener is no
    // substitute, because a forking test can keep it open.
    let dead = SocketAddr::from(([127, 0, 0, 1], 1));
    let open = TcpListener::bind("127.0.0.1:0").unwrap();
    let live = open.local_addr().unwrap();
    let until = Instant::now() + DEADLINE;
    let socket = dial(&[dead, live], until).ok().unwrap();
    assert_eq!(socket.peer_addr().unwrap(), live);
    assert!(dial(&[dead], until).is_err());
    assert!(dial(&[], until).is_err());
}

#[test]
#[ignore = "requires redis-server and openssl"]
fn nodes_agree_on_versions_and_expiry() {
    let server = Server::start();
    let (a, b) = (server.node("blue"), server.node("blue"));
    let (v1, v2, max) = (key(1, 1), key(1, 2), key(1, u64::MAX));
    assert_eq!(seen(&b, v1), Ok(None));
    put(&a, v1, 18).unwrap();
    assert_eq!(seen(&b, v1), Ok(Some(18)));
    assert_eq!(seen(&b, v2), Ok(None));
    assert_eq!(seen(&b, key(3, 1)), Ok(None));
    // A replay is idempotent. A different value for one version is an error.
    put(&b, v1, 18).unwrap();
    assert_eq!(put(&b, v1, 19), Err(Error::Conflict));
    // Losing the race to an older version must not displace a newer one.
    put(&b, v2, 20).unwrap();
    put(&a, v1, 18).unwrap();
    assert_eq!((seen(&a, v2), seen(&a, v1)), (Ok(Some(20)), Ok(None)));
    // A lost invalidation still cannot return the superseded version.
    let current = checked_read(&a, v2.scope, |_| Ok(max), Instant::now());
    assert!(current.unwrap().is_none());
    after_commit(&a, v2, max, |_| Ok(max)).unwrap();
    assert_eq!(seen(&b, v2), Ok(None));
    // Versions above 2^53 must not collapse into each other.
    put(&a, max, 21).unwrap();
    b.invalidate_through(key(1, u64::MAX - 1)).unwrap();
    assert_eq!(seen(&b, max), Ok(Some(21)));

    // Inheritance is a value, distinct from a miss.
    let none = key(4, 1);
    a.insert(entry(none, None, TTL), Instant::now()).unwrap();
    assert!(b
        .get(none, Instant::now())
        .unwrap()
        .unwrap()
        .minimum
        .is_none());

    // The deadline belongs to the authoritative load and is never renewed.
    let brief = key(5, 1);
    let short = entry(brief, Some(18), Duration::from_millis(400));
    a.insert(short, Instant::now()).unwrap();
    b.insert(entry(brief, Some(18), TTL), Instant::now())
        .unwrap();
    let copy = b.get(brief, Instant::now()).unwrap().unwrap();
    assert!(!copy.valid_at(short.expires));
    thread::sleep(Duration::from_millis(450));
    assert_eq!(seen(&b, brief), Ok(None));
    assert_eq!(a.insert(short, Instant::now()), Err(Error::Invalid));

    // Racing publishers agree on one value.
    let race = key(6, 1);
    let results: Vec<_> = thread::scope(|s| {
        let jobs = [(&a, 18), (&b, 19)].map(|(n, m)| s.spawn(move || put(n, race, m)));
        jobs.map(|j| j.join().unwrap()).to_vec()
    });
    assert!(results.contains(&Ok(())) && results.contains(&Err(Error::Conflict)));
    assert_eq!(seen(&a, race), seen(&b, race));
    let denied = lookup(&a, race.scope, |_| Err(Error::Denied), Instant::now());
    assert_eq!(denied.err(), Some(Error::Denied));
}

#[test]
#[ignore = "requires redis-server and openssl"]
fn transport_and_namespace_are_enforced() {
    let server = Server::start();
    let node = server.node("blue");
    let item = key(1, 1);
    put(&node, item, 18).unwrap();
    let other = Server::start();
    let foreign = fs::read(other.dir.join("ca.pem")).unwrap();
    let account = ("blue", PASSWORD);
    let wrong_ca = Settings::new(("localhost", server.port), &foreign, account, "blue");
    for (settings, why) in [
        (wrong_ca.unwrap(), "untrusted issuer"),
        (
            server.settings("127.0.0.1", "blue", PASSWORD, "blue"),
            "name mismatch",
        ),
        (
            server.settings("localhost", "blue", "incorrect-password", "blue"),
            "bad password",
        ),
        (
            server.settings("localhost", "green", PASSWORD, "blue"),
            "foreign namespace",
        ),
    ] {
        assert!(!format!("{settings:?}").contains("password"));
        let denied = Shared::new(settings);
        assert_eq!(seen(&denied, item), Err(Error::Unavailable), "{why}");
    }
    assert_eq!(seen(&server.node("green"), item), Ok(None));
    assert_eq!(seen(&node, item), Ok(Some(18)));
}

#[test]
#[ignore = "requires redis-server and openssl"]
fn outage_fails_closed_then_recovers_empty() {
    let mut server = Server::start();
    let node = server.node("blue");
    let item = key(1, 1);
    put(&node, item, 18).unwrap();
    server.stop();
    assert_eq!(seen(&node, item), Err(Error::Unavailable));
    // During the cooldown callers are refused without dialing.
    let start = Instant::now();
    for _ in 0..1000 {
        assert_eq!(node.invalidate_through(item), Err(Error::Unavailable));
    }
    assert!(start.elapsed() < Duration::from_millis(200));
    server.restart();
    thread::sleep(COOLDOWN);
    assert_eq!(seen(&node, item), Ok(None));
    put(&node, item, 18).unwrap();
    // A restart between calls closes the idle connection. Dial again at once.
    server.stop();
    server.restart();
    assert_eq!(seen(&node, item), Ok(None));
}

#[test]
fn stalled_peer_cannot_hold_a_caller() {
    let dir = std::env::temp_dir().join(format!("authika-stall-{}", Uuid::new_v4()));
    certificates(&dir);
    let ca = fs::read(dir.join("ca.pem")).unwrap();
    fs::remove_dir_all(&dir).unwrap();
    // Accept in the backlog and never answer the handshake.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let account = ("blue", PASSWORD);
    let settings = Settings::new(("localhost", port), &ca, account, "blue").unwrap();
    let node = Shared::new(settings);
    let start = Instant::now();
    assert_eq!(seen(&node, key(1, 1)), Err(Error::Unavailable));
    assert!(start.elapsed() < Duration::from_secs(2));
}
