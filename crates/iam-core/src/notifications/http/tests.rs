use super::*;
use std::io::{self, Cursor};

/// In-memory peer that returns a few bytes at a time.
struct Peer {
    sent: Vec<u8>,
    reply: Cursor<Vec<u8>>,
    broken: bool,
}

impl Peer {
    fn new(reply: impl Into<Vec<u8>>) -> Self {
        Self {
            sent: Vec::new(),
            reply: Cursor::new(reply.into()),
            broken: false,
        }
    }
}

impl Read for Peer {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let limit = buffer.len().min(7);
        self.reply.read(&mut buffer[..limit])
    }
}

impl Write for Peer {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if self.broken {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.sent.extend_from_slice(buffer);
        Ok(buffer.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn request() -> Request {
    Request {
        host: "api.example.test".into(),
        path: "/v1/send".into(),
        headers: vec![("Authorization", "Bearer synthetic".into())],
        body: b"{}".to_vec(),
    }
}

fn read(reply: impl Into<Vec<u8>>) -> Result<(u16, Vec<u8>), Failure> {
    exchange(&mut Peer::new(reply), &request()).map(|r| (r.status, r.body))
}

#[test]
fn request_is_framed_once() {
    let mut peer =
        Peer::new("HTTP/1.1 202 Accepted\r\nX-Message-Id: abc\r\nContent-Length: 0\r\n\r\n");
    let response = exchange(&mut peer, &request()).unwrap();
    assert_eq!(response.status, 202);
    assert!(response
        .headers
        .contains(&("x-message-id".into(), "abc".into())));
    assert_eq!(
        String::from_utf8(peer.sent).unwrap(),
        "POST /v1/send HTTP/1.1\r\nHost: api.example.test\r\nUser-Agent: authika\r\n\
         Accept: application/json\r\nConnection: close\r\nContent-Length: 2\r\n\
         Authorization: Bearer synthetic\r\n\r\n{}"
    );
}

#[test]
fn header_injection_is_refused_before_writing() {
    let mut bad = request();
    bad.headers[0].1 = "x\r\nHost: other".into();
    let mut path = request();
    path.path = "/v1 /send".into();
    let mut host = request();
    host.host = "a\r\nb".into();
    for request in [bad, path, host] {
        let mut peer = Peer::new("");
        assert_eq!(exchange(&mut peer, &request).err(), Some(Failure::Unsent));
        assert!(peer.sent.is_empty());
    }
}

#[test]
fn response_framing_variants() {
    let body = b"hello".to_vec();
    for reply in [
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
        "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhe\r\n3;x=y\r\nllo\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\n\r\nhello",
    ] {
        assert_eq!(read(reply), Ok((200, body.clone())), "{reply}");
    }
}

#[test]
fn truncated_invalid_and_oversized_responses_are_ambiguous() {
    let large = format!("HTTP/1.1 200 OK\r\n\r\n{}", "a".repeat(MAX_RESPONSE));
    for reply in [
        "",
        "HTTP/1.1 200",
        "SMTP ready\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nhello",
        "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\nhello",
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 4\r\n\r\nhello",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\nhello",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloXX0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nhello",
        "HTTP/1.1 101 Switching\r\n\r\n",
        &large,
    ] {
        assert_eq!(read(reply), Err(Failure::Ambiguous));
    }
    let mut peer = Peer::new("");
    peer.broken = true;
    assert_eq!(
        exchange(&mut peer, &request()).err(),
        Some(Failure::Ambiguous)
    );
}

#[test]
fn unreachable_host_is_unsent() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let client = Https {
        port,
        ..Https::new(Trust::system().ok().unwrap())
    };
    let request = Request {
        host: "localhost".into(),
        ..request()
    };
    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    assert_eq!(client.post(&request, deadline).err(), Some(Failure::Unsent));
    assert_eq!(
        client.post(&request, Instant::now()).err(),
        Some(Failure::Unsent)
    );
}

/// Mailpit's own HTTPS API stands in for a provider. See tests/mailpit.sh.
#[test]
#[ignore = "requires the Mailpit servers from tests/mailpit.sh"]
fn mailpit_exercises_the_https_client() {
    let read = |name: &str| std::fs::read(std::env::var(name).unwrap()).unwrap();
    let post = |port: &str, authority: &str| {
        let client = Https {
            port: std::env::var(port).unwrap().parse().unwrap(),
            trust: Trust::only(vec![read(authority)]).ok().unwrap(),
        };
        let body = br#"{"From":{"Email":"notices@example.test"},"To":[{"Email":"https@example.test"}],"Subject":"HTTPS","HTML":"<p>x</p>"}"#;
        let request = Request {
            host: "localhost".into(),
            path: "/api/v1/send".into(),
            headers: vec![("Content-Type", "application/json".into())],
            body: body.to_vec(),
        };
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        client.post(&request, deadline).map(|r| (r.status, r.body))
    };
    let (status, body) = post("MAILPIT_HTTPS", "MAILPIT_CA").unwrap();
    assert_eq!(status, 200);
    assert!(String::from_utf8(body).unwrap().contains("\"ID\""));
    assert_eq!(
        post("MAILPIT_HTTPS", "MAILPIT_OTHER_CA"),
        Err(Failure::Unsent)
    );
    let other_name = post("MAILPIT_WRONG_HTTPS", "MAILPIT_CA");
    assert_eq!(other_name, Err(Failure::Unsent));
}
