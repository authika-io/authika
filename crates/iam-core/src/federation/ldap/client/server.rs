//! A small synthetic LDAP server over real sockets and real TLS. It speaks
//! enough of RFC 4511 for these tests and misbehaves on request.
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
    ServerConfig, ServerConnection, StreamOwned,
};
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::PathBuf,
    process::Command,
    sync::{Arc, Mutex, OnceLock},
    thread,
    time::Duration,
};

const PAGED: &[u8] = b"1.2.840.113556.1.4.319";
const START_TLS: &[u8] = b"1.3.6.1.4.1.1466.20037";

/// PEM files made with the OpenSSL command line, once per test process.
pub struct Pki(PathBuf);

pub fn pki() -> &'static Pki {
    static PKI: OnceLock<Pki> = OnceLock::new();
    PKI.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("authika-ldap-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let run = |args: &str| {
            let output = Command::new("openssl")
                .current_dir(&dir)
                .args(args.split_whitespace())
                .output()
                .expect("OpenSSL on PATH");
            let error = String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success(), "{args}: {error}");
        };
        let config = "[req]\ndistinguished_name=dn\n[dn]\n[root]\nbasicConstraints=critical,CA:true\n\
            keyUsage=critical,keyCertSign\n[ca]\ndefault_ca=own\n[own]\ndatabase=index\nserial=serial\n\
            new_certs_dir=.\ndefault_md=sha256\npolicy=any\nunique_subject=no\n[any]\n\
            commonName=supplied\n[good]\nsubjectAltName=DNS:ldap.example.invalid,\
            DNS:dc1.corp.example.invalid\n[other]\nsubjectAltName=DNS:other.example.invalid\n";
        std::fs::write(dir.join("cnf"), config).unwrap();
        std::fs::write(dir.join("index"), "").unwrap();
        std::fs::write(dir.join("serial"), "1000").unwrap();
        let key = "-newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -config cnf";
        for root in ["root", "foreign"] {
            run(&format!(
                "req -x509 {key} -extensions root -days 2 -subj /CN={root} -keyout {root}.key -out {root}.pem"
            ));
        }
        for (name, root, section, dates) in [
            ("good", "root", "good", "-days 1"),
            ("other", "root", "other", "-days 1"),
            ("foreign-leaf", "foreign", "good", "-days 1"),
            (
                "expired",
                "root",
                "good",
                "-startdate 20200101000000Z -enddate 20200102000000Z",
            ),
        ] {
            run(&format!(
                "req -new {key} -subj /CN={name} -keyout {name}.key -out {name}.csr"
            ));
            run(&format!(
                "ca -batch -notext -config cnf -extensions {section} {dates} -cert {root}.pem -keyfile {root}.key -in {name}.csr -out {name}.pem"
            ));
        }
        Pki(dir)
    })
}

impl Pki {
    pub fn pem(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.0.join(format!("{name}.pem"))).unwrap()
    }
    fn tls(&self, name: &str, old: bool) -> Arc<ServerConfig> {
        let versions: &[_] = if old {
            &[&rustls::version::TLS12]
        } else {
            &[&rustls::version::TLS13]
        };
        let key = PrivateKeyDer::from_pem_file(self.0.join(format!("{name}.key"))).unwrap();
        let provider = Arc::new(super::provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from_pem_slice(&self.pem(name)).unwrap()],
                key,
            )
            .unwrap();
        Arc::new(config)
    }
}

pub fn tlv(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let body = parts.concat();
    let mut out = vec![tag, 0x82];
    out.extend(u16::try_from(body.len()).unwrap().to_be_bytes());
    out.extend(body);
    out
}

/// Split one definite-length element from the front of the input.
fn take<'a>(input: &mut &'a [u8]) -> Option<(u8, &'a [u8])> {
    let (tag, first) = (*input.first()?, *input.get(1)?);
    let (length, start) = if first < 0x80 {
        (usize::from(first), 2)
    } else {
        let count = usize::from(first & 0x7f);
        let digits = input.get(2..2 + count)?;
        let length = digits.iter().fold(0, |n, b| n << 8 | usize::from(*b));
        (length, 2 + count)
    };
    let body = input.get(start..start + length)?;
    *input = &input[start + length..];
    Some((tag, body))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Quirk {
    None,
    /// Accept the TCP connection and never answer.
    Silent,
    /// Answer a search with bytes that are not LDAP.
    Garbage,
    /// Answer a search with an entry of the wrong shape.
    Malformed,
    Referral,
    /// Size limit exceeded after the first page, with a cookie to continue.
    Truncated,
    /// The same page and cookie forever.
    Endless,
    /// Omit the paging control from the response.
    Unpaged,
    /// Refuse StartTLS.
    RefuseTls,
    /// Append a forged plaintext bind success to the StartTLS response.
    InjectBind,
}

pub type Row = (String, Vec<(&'static str, Vec<Vec<u8>>)>);

pub struct Script {
    pub certificate: &'static str,
    pub start_tls: bool,
    pub tls12: bool,
    pub quirk: Quirk,
    pub rows: Vec<Row>,
    /// Distinguished name and password pairs.
    pub logins: Vec<(String, &'static str)>,
}

pub struct Server {
    pub address: SocketAddr,
    pub script: Arc<Mutex<Script>>,
    /// One line per request, prefixed by connection and protection.
    pub log: Arc<Mutex<Vec<String>>>,
}

trait Stream: Read + Write {}
impl<T: Read + Write> Stream for T {}

fn read(stream: &mut dyn Stream) -> Option<Vec<u8>> {
    let mut data = vec![0; 2];
    stream.read_exact(&mut data).ok()?;
    let mut length = usize::from(data[1]);
    if length >= 0x80 {
        let mut digits = vec![0; length & 0x7f];
        stream.read_exact(&mut digits).ok()?;
        length = digits.iter().fold(0, |n, b| n << 8 | usize::from(*b));
        data.extend(digits);
    }
    let mut body = vec![0; length];
    stream.read_exact(&mut body).ok()?;
    data.extend(body);
    Some(data)
}

fn result(id: &[u8], tag: u8, code: u8, controls: &[u8]) -> Vec<u8> {
    let body = tlv(tag, &[&[0x0a, 1, code], &tlv(4, &[]), &tlv(4, &[])]);
    tlv(0x30, &[&tlv(2, &[id]), &body, controls])
}

/// Supports the "and" and equality filters that the client sends.
fn matches(mut filter: &[u8], row: &Row) -> bool {
    match take(&mut filter) {
        Some((0xa0, mut terms)) => {
            while !terms.is_empty() {
                let before = terms;
                take(&mut terms).unwrap();
                if !matches(&before[..before.len() - terms.len()], row) {
                    return false;
                }
            }
            true
        }
        Some((0xa3, mut pair)) => {
            let name = take(&mut pair).unwrap().1;
            let value = take(&mut pair).unwrap().1;
            name.starts_with(b"object")
                || row.1.iter().any(|(key, values)| {
                    key.as_bytes() == name && values.iter().any(|v| v.eq_ignore_ascii_case(value))
                })
        }
        other => panic!("unexpected filter {other:?}"),
    }
}

impl Server {
    pub fn start(script: Script) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = Self {
            address: listener.local_addr().unwrap(),
            script: Arc::new(Mutex::new(script)),
            log: Arc::default(),
        };
        let (script, log) = (server.script.clone(), server.log.clone());
        thread::spawn(move || {
            for (number, socket) in listener.incoming().enumerate() {
                let (script, log) = (script.clone(), log.clone());
                thread::spawn(move || connection(number, socket.unwrap(), &script, &log));
            }
        });
        server
    }

    /// Requests seen since the last call, without the search details.
    pub fn drain(&self) -> Vec<String> {
        std::mem::take(&mut self.log.lock().unwrap())
    }
}

fn connection(
    number: usize,
    mut socket: TcpStream,
    script: &Mutex<Script>,
    log: &Mutex<Vec<String>>,
) {
    let wait = Some(Duration::from_secs(10));
    socket.set_read_timeout(wait).unwrap();
    let (tls, start, quirk) = {
        let s = script.lock().unwrap();
        (pki().tls(s.certificate, s.tls12), s.start_tls, s.quirk)
    };
    if quirk == Quirk::Silent {
        thread::sleep(Duration::from_secs(3));
        return;
    }
    if start {
        let Some(message) = read(&mut socket) else {
            return;
        };
        let known = message.windows(START_TLS.len()).any(|w| w == START_TLS);
        let name = if known { "starttls" } else { "other" };
        log.lock().unwrap().push(format!("{number} plain {name}"));
        let refused = quirk == Quirk::RefuseTls;
        let mut reply = result(&[1], 0x78, if refused { 52 } else { 0 }, &[]);
        if quirk == Quirk::InjectBind {
            for id in 1..4 {
                reply.extend(result(&[id], 0x61, 0, &[]));
            }
        }
        socket.write_all(&reply).unwrap();
        if refused {
            // Anything sent now would be a downgrade to plaintext.
            if read(&mut socket).is_some() {
                log.lock().unwrap().push(format!("{number} plain leaked"));
            }
            return;
        }
    }
    let mut stream = StreamOwned::new(ServerConnection::new(tls).unwrap(), socket);
    while let Some(message) = read(&mut stream) {
        let replies = answer(number, &message, script, log);
        if replies.is_empty() || stream.write_all(&replies).and(stream.flush()).is_err() {
            return;
        }
    }
}

fn answer(
    number: usize,
    message: &[u8],
    script: &Mutex<Script>,
    log: &Mutex<Vec<String>>,
) -> Vec<u8> {
    let script = script.lock().unwrap();
    let note = |line: &str| log.lock().unwrap().push(format!("{number} tls {line}"));
    let mut rest = message;
    let mut rest = take(&mut rest).unwrap().1;
    let id = take(&mut rest).unwrap().1;
    let (tag, mut op) = take(&mut rest).unwrap();
    let text = |op: &mut &[u8]| String::from_utf8(take(op).unwrap().1.to_vec()).unwrap();
    match tag {
        0x60 => {
            take(&mut op);
            let (dn, password) = (text(&mut op), text(&mut op));
            note(&format!("bind {dn}"));
            let known = |(name, secret): &(String, &str)| *name == dn && *secret == password;
            let code = if script.logins.iter().any(known) {
                0
            } else {
                49
            };
            result(id, 0x61, code, &[])
        }
        0x63 => {
            let base = text(&mut op);
            note(&format!("search {base}"));
            for _ in 0..5 {
                take(&mut op);
            }
            let rows: Vec<_> = script.rows.iter().filter(|r| matches(op, r)).collect();
            // At most two entries per page, whatever size was requested.
            let page = page_cookie(rest);
            let first = page.first().map_or(0, |n| usize::from(*n));
            let first = if script.quirk == Quirk::Endless {
                0
            } else {
                first
            };
            let mut out = Vec::new();
            for (dn, attributes) in rows.iter().skip(first).take(2) {
                let attributes: Vec<_> = attributes
                    .iter()
                    .map(|(name, values)| {
                        let values: Vec<_> = values.iter().map(|v| tlv(4, &[v])).collect();
                        let values: Vec<&[u8]> = values.iter().map(|v| &v[..]).collect();
                        tlv(0x30, &[&tlv(4, &[name.as_bytes()]), &tlv(0x31, &values)])
                    })
                    .collect();
                let attributes: Vec<&[u8]> = attributes.iter().map(|a| &a[..]).collect();
                let entry = [tlv(4, &[dn.as_bytes()]), tlv(0x30, &attributes)].concat();
                out.extend(tlv(0x30, &[&tlv(2, &[id]), &tlv(0x64, &[&entry])]));
            }
            match script.quirk {
                Quirk::Garbage => return b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec(),
                Quirk::Malformed => {
                    return tlv(0x30, &[&tlv(2, &[id]), &tlv(0x64, &[&[2, 1, 0]])]);
                }
                Quirk::Referral => {
                    let url = tlv(4, &[b"ldap://attacker.invalid/"]);
                    out.extend(tlv(0x30, &[&tlv(2, &[id]), &tlv(0x73, &[&url])]));
                }
                _ => (),
            }
            let more = first + 2 < rows.len() || script.quirk == Quirk::Endless;
            let cookie = [u8::try_from(first + 2).unwrap()];
            let cookie: &[u8] = if more { &cookie } else { &[] };
            let value = tlv(0x30, &[&[2, 1, 0], &tlv(4, &[cookie])]);
            let control = tlv(0x30, &[&tlv(4, &[PAGED]), &tlv(4, &[&value])]);
            let controls = tlv(0xa0, &[&control]);
            let truncated = script.quirk == Quirk::Truncated && first == 0;
            let code = if truncated { 4 } else { 0 };
            let controls: &[u8] = if script.quirk == Quirk::Unpaged {
                &[]
            } else {
                &controls
            };
            out.extend(result(id, 0x65, code, controls));
            out
        }
        // Unbind and anything unexpected close the connection.
        _ => Vec::new(),
    }
}

/// Read the cookie from the paging control, which must be marked critical.
fn page_cookie(mut controls: &[u8]) -> Vec<u8> {
    let mut control = take(&mut controls).expect("controls").1;
    let mut control = take(&mut control).unwrap().1;
    assert_eq!(take(&mut control).unwrap().1, PAGED);
    assert_eq!(take(&mut control).unwrap().0, 1, "criticality");
    let mut value = take(&mut control).unwrap().1;
    let mut value = take(&mut value).unwrap().1;
    take(&mut value);
    take(&mut value).unwrap().1.to_vec()
}
