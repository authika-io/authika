use super::*;
use crate::{
    notifications::{delivery::*, Intent, Language, Mailbox, Status, Template},
    realm::RealmState::Active,
};
use std::{
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    sync::Barrier,
    thread::{self, JoinHandle},
    time::Duration,
};
use uuid::Uuid;

const EAST: Uuid = Uuid::from_u128(1);
const WEST: Uuid = Uuid::from_u128(2);
const TIMEOUT: Duration = Duration::from_secs(5);
const READY: &str = "220 mail.example.test ready\r\n";
const HELLO: &str = "250-mail.example.test\r\n250 SIZE 1000000\r\n";

struct Book(Result<&'static str, fn() -> Unresolved>);

impl Directory for Book {
    fn resolve(&self, realm: Uuid, _: Uuid, _: Instant) -> Result<Address, Unresolved> {
        assert_eq!(realm, EAST);
        self.0
            .map(|address| Address::new(address).ok().unwrap())
            .map_err(|error| error())
    }
}

/// Serve one connection. Send the greeting, then one reply per command. The
/// message body counts as one command. An empty reply closes the connection.
fn serve(replies: &'static [&'static str]) -> (u16, JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let worker = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(socket.try_clone().unwrap());
        let mut seen = Vec::new();
        socket.write_all(replies[0].as_bytes()).unwrap();
        let mut body = false;
        for reply in &replies[1..] {
            let mut command = String::new();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    return seen;
                }
                command += &line;
                if !body || line == ".\r\n" {
                    break;
                }
            }
            seen.push(command);
            body = reply.starts_with("354");
            if reply.is_empty() {
                return seen;
            }
            socket.write_all(reply.as_bytes()).unwrap();
        }
        let mut rest = String::new();
        while reader.read_line(&mut rest).unwrap_or(0) > 0 {}
        if !rest.is_empty() {
            seen.push(rest);
        }
        seen
    });
    (port, worker)
}

fn plain(port: u16) -> Server {
    Server {
        host: "localhost".into(),
        port,
        security: Security::LoopbackPlaintext,
        login: None,
    }
}

fn mailbox(server: Server, book: Book) -> Mailbox<Smtp<Book>> {
    let sender = Address::new("notices@example.test").ok().unwrap();
    let route = Route::new(EAST, sender, book).ok().unwrap();
    let smtp = Smtp::new(route, server).ok().unwrap();
    Mailbox::new(EAST, "East", TIMEOUT, smtp).ok().unwrap()
}

fn user() -> Book {
    Book(Ok("user@example.test"))
}

fn intent() -> Intent {
    Intent {
        key: Key {
            realm: EAST,
            intent: Uuid::new_v4(),
        },
        destination: Uuid::new_v4(),
        template: Template::PasswordChanged,
        language: Language::French,
        expires: Instant::now() + Duration::from_secs(60),
    }
}

#[test]
fn accepted_message_is_encoded_once_and_replay_is_silent() {
    let (port, server) = serve(&[
        READY,
        HELLO,
        "250 ok\r\n",
        "250 ok\r\n",
        "354 go\r\n",
        "250 queued\r\n",
    ]);
    let m = mailbox(plain(port), user());
    let a = intent();
    let gate = Barrier::new(4);
    thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                gate.wait();
                let status = m.send(Active, a);
                assert!(matches!(status, Ok(Status::Accepted | Status::Busy)));
            });
        }
    });
    assert_eq!(m.send(Active, a), Ok(Status::Accepted));
    drop(m);
    let seen = server.join().unwrap();
    assert_eq!(seen[0], "EHLO example.test\r\n");
    assert_eq!(seen[1], "MAIL FROM:<notices@example.test>\r\n");
    assert_eq!(seen[2], "RCPT TO:<user@example.test>\r\n");
    assert_eq!(seen[3], "DATA\r\n");
    let reference = reference(a.key);
    let message = &seen[4];
    for header in [
        "From: <notices@example.test>\r\n",
        "To: <user@example.test>\r\n",
        // The subject contains an accent, so it needs an encoded word.
        "Subject: =?utf-8?B?Vm90cmUgbW90IGRlIHBhc3NlIGEgw6l0w6kgbW9kaWZpw6k=?=\r\n",
        "Content-Type: text/html; charset=utf-8\r\n",
        "Content-Transfer-Encoding: base64\r\n",
        "Auto-Submitted: auto-generated\r\n",
        &format!("Message-ID: <{reference}@example.test>\r\n"),
    ] {
        assert!(message.contains(header), "{header}");
    }
    assert!(!message.contains(&a.key.intent.to_string()));
    assert!(message.split("\r\n").all(|line| line.len() <= 78));
    assert_eq!(seen[5], "QUIT\r\n");
}

#[test]
fn replies_are_classified_at_every_step() {
    use Status::*;
    let cases: [(&'static [&'static str], Status); 12] = [
        (&["421 busy\r\n"], Ready),
        (&["554 no\r\n"], Permanent),
        (&[READY, "502 no\r\n"], Permanent),
        (&[READY, HELLO, "451 later\r\n"], Ready),
        (&[READY, HELLO, "250 ok\r\n", "450 greylisted\r\n"], Ready),
        (&[READY, HELLO, "250 ok\r\n", "550 no user\r\n"], Permanent),
        (
            &[READY, HELLO, "250 ok\r\n", "250 ok\r\n", "451 later\r\n"],
            Ready,
        ),
        (
            &[
                READY,
                HELLO,
                "250 ok\r\n",
                "250 ok\r\n",
                "354 go\r\n",
                "452 full\r\n",
            ],
            Ready,
        ),
        (
            &[
                READY,
                HELLO,
                "250 ok\r\n",
                "250 ok\r\n",
                "354 go\r\n",
                "554 spam\r\n",
            ],
            Permanent,
        ),
        // The connection is lost before the message, then after it.
        (&[READY, HELLO, ""], Ready),
        (
            &[READY, HELLO, "250 ok\r\n", "250 ok\r\n", "354 go\r\n", ""],
            Unknown,
        ),
        (
            &[
                READY,
                HELLO,
                "250 ok\r\n",
                "250 ok\r\n",
                "354 go\r\n",
                "garbage\r\n",
            ],
            Unknown,
        ),
    ];
    for (replies, expected) in cases {
        let (port, server) = serve(replies);
        let m = mailbox(plain(port), user());
        let a = intent();
        assert_eq!(m.send(Active, a), Ok(expected), "{replies:?}");
        if expected == Unknown {
            assert_eq!(m.send(Active, a), Ok(Unknown));
            assert_eq!(m.reconcile(Active, a), Ok(Unknown));
        }
        drop(m);
        server.join().unwrap();
    }
}

#[test]
fn malformed_and_oversized_replies_never_count_as_success() {
    let long: &'static str = Box::leak(format!("250 {}\r\n", "a".repeat(5000)).into_boxed_str());
    let many: &'static str = Box::leak("250-x\r\n".repeat(1000).into_boxed_str());
    for hello in [
        long,
        many,
        "250-a\r\n500 b\r\n",
        "25\r\n",
        "\u{e9}50 x\r\n",
        "250_x\r\n",
    ] {
        let replies: &'static [&'static str] = Box::leak(vec![READY, hello].into_boxed_slice());
        let (port, server) = serve(replies);
        let m = mailbox(plain(port), user());
        assert_eq!(m.send(Active, intent()), Ok(Status::Ready));
        drop(m);
        assert_eq!(server.join().unwrap().len(), 1);
    }
}

#[test]
fn outage_and_silence_are_bounded() {
    let closed = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let m = mailbox(plain(port), user());
    let a = intent();
    for expected in [Status::Ready, Status::Ready, Status::Exhausted] {
        assert_eq!(m.send(Active, a), Ok(expected));
    }

    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let sender = Address::new("notices@example.test").ok().unwrap();
    let route = Route::new(EAST, sender, user()).ok().unwrap();
    let smtp = Smtp::new(route, plain(silent.local_addr().unwrap().port()));
    let limit = Duration::from_millis(200);
    let m = Mailbox::new(EAST, "East", limit, smtp.ok().unwrap()).unwrap();
    let started = Instant::now();
    assert_eq!(m.send(Active, intent()), Ok(Status::Unknown));
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[test]
fn encryption_cannot_be_stripped_or_injected() {
    let authority = || Trust::system().ok().unwrap();
    for (replies, expected) in [
        // STARTTLS is not offered, refused, or followed by injected plaintext.
        (&[READY, HELLO][..], Status::Permanent),
        (
            &[READY, "250-mail\r\n250 STARTTLS\r\n", "454 later\r\n"],
            Status::Ready,
        ),
        (
            &[
                READY,
                "250-mail\r\n250 STARTTLS\r\n",
                "220 go\r\n250 injected\r\n",
            ],
            Status::Permanent,
        ),
        // The peer does not speak TLS after accepting the upgrade.
        (
            &[READY, "250-mail\r\n250 STARTTLS\r\n", "220 go\r\n", ""],
            Status::Ready,
        ),
    ] {
        let replies: &'static [&'static str] = Box::leak(replies.to_vec().into_boxed_slice());
        let (port, server) = serve(replies);
        let m = mailbox(
            Server {
                host: "localhost".into(),
                port,
                security: Security::StartTls(authority()),
                login: Some(Login {
                    username: Secret::new("synthetic-user").unwrap(),
                    password: Secret::new("synthetic-password").unwrap(),
                }),
            },
            user(),
        );
        assert_eq!(m.send(Active, intent()), Ok(expected), "{replies:?}");
        drop(m);
        let seen = server.join().unwrap().concat();
        assert!(!seen.contains("AUTH") && !seen.contains("MAIL"), "{seen}");
    }
}

#[test]
fn unsafe_configuration_is_rejected() {
    let build = |host: &str, port, security, login| {
        let sender = Address::new("notices@example.test").ok().unwrap();
        let route = Route::new(EAST, sender, user()).ok().unwrap();
        let host = host.into();
        Smtp::new(
            route,
            Server {
                host,
                port,
                security,
                login,
            },
        )
        .is_ok()
    };
    let login = || {
        Some(Login {
            username: Secret::new("synthetic-user").unwrap(),
            password: Secret::new("synthetic-password").unwrap(),
        })
    };
    let tls = || Security::StartTls(Trust::system().ok().unwrap());
    assert!(build("mail.example.test", 587, tls(), login()));
    assert!(!build("mail.example.test", 0, tls(), login()));
    assert!(!build("mail example.test", 587, tls(), login()));
    assert!(!build(
        "localhost",
        1025,
        Security::LoopbackPlaintext,
        login()
    ));
    assert!(!build(
        "mail.example.test",
        25,
        Security::LoopbackPlaintext,
        None
    ));
    assert!(Trust::only(vec![b"not a certificate".to_vec()]).is_err());
}

#[test]
fn realm_and_directory_failures_stop_before_the_network() {
    // Port 1 is closed, so any attempt to connect would return Transient.
    let book = |error: fn() -> Unresolved| Book(Err(error));
    let m = mailbox(plain(1), book(|| Unresolved::Missing));
    assert_eq!(m.send(Active, intent()), Ok(Status::Permanent));
    let m = mailbox(plain(1), book(|| Unresolved::Unavailable));
    assert_eq!(m.send(Active, intent()), Ok(Status::Ready));

    let sender = Address::new("notices@example.test").ok().unwrap();
    let route = Route::new(EAST, sender, user()).ok().unwrap();
    let smtp = Smtp::new(route, plain(1)).ok().unwrap();
    let other = Intent {
        key: Key {
            realm: WEST,
            ..intent().key
        },
        ..intent()
    };
    let west = Mailbox::new(WEST, "West", TIMEOUT, smtp).unwrap();
    assert_eq!(west.send(Active, other), Ok(Status::Permanent));
}

#[test]
fn long_subjects_are_folded_between_characters() {
    let subject = "é".repeat(50);
    let encoded = encoded_words(&subject);
    let mut decoded = Vec::new();
    for word in encoded.split("\r\n ") {
        assert!(word.len() <= 75);
        let word = word.strip_prefix("=?utf-8?B?").unwrap();
        let part = STANDARD.decode(word.strip_suffix("?=").unwrap()).unwrap();
        decoded.push(String::from_utf8(part).unwrap());
    }
    assert_eq!(decoded.concat(), subject);
}

/// Run by tests/mailpit.sh against disposable local servers.
#[test]
#[ignore = "requires the Mailpit servers from tests/mailpit.sh"]
fn mailpit_verifies_tls_and_authentication() {
    use Status::*;
    let read = |name: &str| std::fs::read(std::env::var(name).unwrap()).unwrap();
    let port = |name: &str| std::env::var(name).unwrap().parse::<u16>().unwrap();
    let (authority, stranger) = (read("MAILPIT_CA"), read("MAILPIT_OTHER_CA"));
    let trust = |der: &Vec<u8>| Trust::only(vec![der.clone()]).ok().unwrap();
    let attempt = |host: &str, port, security, password: Option<&str>| {
        let login = password.map(|password| Login {
            username: Secret::new("synthetic-user").unwrap(),
            password: Secret::new(password).unwrap(),
        });
        let host = host.into();
        let server = Server {
            host,
            port,
            security,
            login,
        };
        let m = mailbox(server, user());
        let a = intent();
        let status = m.send(Active, a).unwrap();
        if status == Accepted {
            assert_eq!(m.send(Active, a), Ok(Accepted));
        }
        status
    };
    let good = Some("synthetic-password");
    let start = |der| Security::StartTls(trust(der));
    let implicit = |der| Security::Implicit(trust(der));
    let (starttls, tls) = (port("MAILPIT_STARTTLS"), port("MAILPIT_TLS"));
    // The test script checks that exactly these three messages arrived.
    assert_eq!(
        attempt("localhost", starttls, start(&authority), good),
        Accepted
    );
    assert_eq!(
        attempt("localhost", tls, implicit(&authority), good),
        Accepted
    );
    let local = port("MAILPIT_PLAIN");
    assert_eq!(
        attempt("localhost", local, Security::LoopbackPlaintext, None),
        Accepted
    );
    // Untrusted authority, public authorities only, and a certificate for
    // another name.
    assert_eq!(
        attempt("localhost", starttls, start(&stranger), good),
        Ready
    );
    assert_eq!(attempt("localhost", tls, implicit(&stranger), good), Ready);
    let public = Security::StartTls(Trust::system().ok().unwrap());
    assert_eq!(attempt("localhost", starttls, public, good), Ready);
    let other = port("MAILPIT_WRONG_NAME");
    assert_eq!(
        attempt("localhost", other, implicit(&authority), None),
        Ready
    );
    // Wrong and missing credentials, and TLS modes that do not match.
    let wrong = Some("synthetic-wrong");
    assert_eq!(
        attempt("localhost", starttls, start(&authority), wrong),
        Permanent
    );
    assert_eq!(
        attempt("localhost", starttls, start(&authority), None),
        Permanent
    );
    assert_eq!(
        attempt("localhost", local, start(&authority), good),
        Permanent
    );
}
