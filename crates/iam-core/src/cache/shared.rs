//! Redis protocol adapter shared by several nodes (#243). TLS and a named
//! account are mandatory. Calls block for a bounded time, so run them on a
//! blocking worker. The version check in `lookup` remains the authority on
//! freshness. Nothing here can make a superseded version current.
use super::{Cache, Entry, Error, Key, Scope};
use crate::password_policy::ClientConstraint;
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, ServerName},
    ClientConfig, ClientConnection, RootCertStore, StreamOwned,
};
use std::{
    fmt,
    io::{Read, Write},
    net::{SocketAddr, TcpStream, ToSocketAddrs},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// Covers a fresh connection, handshake, sign-in and command together.
const DEADLINE: Duration = Duration::from_millis(750);
/// After a failure, refuse without dialing so callers cannot pile up.
const COOLDOWN: Duration = Duration::from_secs(1);
const REPLY_LIMIT: usize = 512;

// One key per scope. Versions are zero-padded so string order is numeric
// order, because Lua numbers lose precision above 2^53.
const GET: &str = "local v=redis.call('GET',KEYS[1]) \
    if not v then return {} end return {v,tostring(redis.call('PTTL',KEYS[1]))}";
// The caller sends an absolute server time. A delayed command can therefore
// never extend the authoritative deadline.
const INSERT: &str = "local t=redis.call('TIME') \
    local left=tonumber(ARGV[2])-(t[1]*1000+math.floor(t[2]/1000)) \
    if left<1 then return 'expired' end \
    local old=redis.call('GET',KEYS[1]) \
    if old then local v=string.sub(old,1,20) \
      if v>ARGV[1] then return 'newer' end \
      if v==ARGV[1] then if old==ARGV[1]..ARGV[3] then return 'same' end return 'conflict' end \
    end redis.call('SET',KEYS[1],ARGV[1]..ARGV[3],'PX',left) return 'stored'";
const INVALIDATE: &str = "local old=redis.call('GET',KEYS[1]) \
    if old and string.sub(old,1,20)<=ARGV[1] then redis.call('DEL',KEYS[1]) end return 'ok'";

/// Connection settings. Debug output never includes the password.
pub struct Settings {
    host: String,
    port: u16,
    name: ServerName<'static>,
    tls: Arc<ClientConfig>,
    user: String,
    password: String,
    namespace: String,
}

impl fmt::Debug for Settings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Settings")
            .field("namespace", &self.namespace)
            .finish_non_exhaustive()
    }
}

impl Settings {
    /// `authority` is the PEM bundle of the private CA. System roots are not
    /// consulted. Give each environment its own namespace and an account
    /// whose key pattern permits only that namespace.
    pub fn new(
        (host, port): (&str, u16),
        authority: &[u8],
        (user, password): (&str, &str),
        namespace: &str,
    ) -> Result<Self, Error> {
        let label = |s: &str, max| {
            (1..=max).contains(&s.len())
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        };
        // The shared default account usually has access to every key.
        if port == 0
            || !label(user, 32)
            || user == "default"
            || !label(namespace, 32)
            || !(16..=256).contains(&password.len())
        {
            return Err(Error::Invalid);
        }
        let name = ServerName::try_from(host.to_owned()).map_err(|_| Error::Invalid)?;
        let mut roots = RootCertStore::empty();
        for certificate in CertificateDer::pem_slice_iter(authority) {
            let certificate = certificate.map_err(|_| Error::Invalid)?;
            roots.add(certificate).map_err(|_| Error::Invalid)?;
        }
        if roots.is_empty() {
            return Err(Error::Invalid);
        }
        // Match SQLx, whose TLS already uses ring. Moving both to a provider
        // with post-quantum key exchange is one reviewed dependency decision.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| Error::Invalid)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            host: host.to_owned(),
            port,
            name,
            tls: Arc::new(tls),
            user: user.to_owned(),
            password: password.to_owned(),
            namespace: namespace.to_owned(),
        })
    }

    fn key(&self, scope: Scope) -> String {
        let (realm, client) = scope.ids();
        format!("authika:{}:constraint:1:{realm}:{client}", self.namespace)
    }
}

enum Reply {
    Text(String),
    List(Vec<String>),
}

/// Any transport, sign-in or protocol fault. Server text is discarded.
struct Fault;

impl<E: std::error::Error> From<E> for Fault {
    fn from(_: E) -> Self {
        Self
    }
}

struct Connection {
    stream: StreamOwned<ClientConnection, TcpStream>,
    pending: Vec<u8>,
}

impl Connection {
    fn open(settings: &Settings, until: Instant) -> Result<Self, Fault> {
        // Resolve again on every attempt so that a failover can move the name.
        let addresses: Vec<_> = (settings.host.as_str(), settings.port)
            .to_socket_addrs()?
            .collect();
        let socket = dial(&addresses, until)?;
        socket.set_nodelay(true)?;
        let session = ClientConnection::new(settings.tls.clone(), settings.name.clone())?;
        let mut connection = Self {
            stream: StreamOwned::new(session, socket),
            pending: Vec::new(),
        };
        let words = ["AUTH", &settings.user, &settings.password];
        match connection.call(&words, until)? {
            Reply::Text(s) if s == "OK" => Ok(connection),
            _ => Err(Fault),
        }
    }

    fn call(&mut self, words: &[&str], until: Instant) -> Result<Reply, Fault> {
        let mut request = format!("*{}\r\n", words.len());
        for word in words {
            request.push_str(&format!("${}\r\n{word}\r\n", word.len()));
        }
        self.stream.sock.set_write_timeout(Some(left(until)?))?;
        self.stream.sock.set_read_timeout(Some(left(until)?))?;
        self.stream.write_all(request.as_bytes())?;
        self.stream.flush()?;
        let reply = self.reply(until)?;
        // Nothing is pipelined, so leftover bytes mean a confused peer.
        self.pending.is_empty().then_some(reply).ok_or(Fault)
    }

    fn reply(&mut self, until: Instant) -> Result<Reply, Fault> {
        let line = self.line(until)?;
        if let Some(count) = line.strip_prefix('*') {
            let count: usize = count.parse()?;
            if count > 2 {
                return Err(Fault);
            }
            let mut items = Vec::new();
            for _ in 0..count {
                let head = self.line(until)?;
                items.push(self.text(&head, until)?);
            }
            return Ok(Reply::List(items));
        }
        self.text(&line, until).map(Reply::Text)
    }

    fn text(&mut self, head: &str, until: Instant) -> Result<String, Fault> {
        if let Some(simple) = head.strip_prefix('+') {
            return Ok(simple.to_owned());
        }
        // Errors, nulls and unexpected types all end here.
        let size: usize = head.strip_prefix('$').ok_or(Fault)?.parse()?;
        if size > REPLY_LIMIT {
            return Err(Fault);
        }
        while self.pending.len() < size + 2 {
            self.fill(until)?;
        }
        let rest = self.pending.split_off(size + 2);
        let mut text = std::mem::replace(&mut self.pending, rest);
        if !text.ends_with(b"\r\n") {
            return Err(Fault);
        }
        text.truncate(size);
        Ok(String::from_utf8(text)?)
    }

    fn line(&mut self, until: Instant) -> Result<String, Fault> {
        loop {
            if let Some(end) = self.pending.windows(2).position(|w| w == b"\r\n") {
                let line = String::from_utf8(self.pending[..end].to_vec())?;
                self.pending.drain(..end + 2);
                return Ok(line);
            }
            self.fill(until)?;
        }
    }

    fn fill(&mut self, until: Instant) -> Result<(), Fault> {
        if self.pending.len() > REPLY_LIMIT * 2 {
            return Err(Fault);
        }
        self.stream.sock.set_read_timeout(Some(left(until)?))?;
        let mut chunk = [0; 512];
        let n = self.stream.read(&mut chunk)?;
        if n == 0 {
            return Err(Fault);
        }
        self.pending.extend_from_slice(&chunk[..n]);
        Ok(())
    }
}

/// Try every address in order. A dual-stack name often resolves to an address
/// that nobody listens on.
fn dial(addresses: &[SocketAddr], until: Instant) -> Result<TcpStream, Fault> {
    for (index, address) in addresses.iter().enumerate() {
        // Share the time, so a silent address leaves some for the next.
        let share = left(until)? / (addresses.len() - index) as u32;
        if let Ok(socket) = TcpStream::connect_timeout(address, share) {
            return Ok(socket);
        }
    }
    Err(Fault)
}

fn left(until: Instant) -> Result<Duration, Fault> {
    let left = until.saturating_duration_since(Instant::now());
    (!left.is_zero()).then_some(left).ok_or(Fault)
}

#[derive(Default)]
struct Link {
    connection: Option<Connection>,
    retry: Option<Instant>,
}

pub struct Shared {
    settings: Settings,
    link: Mutex<Link>,
}

impl Shared {
    /// Does not connect. An unreachable cache surfaces on first use.
    pub fn new(settings: Settings) -> Self {
        Self {
            settings,
            link: Mutex::default(),
        }
    }

    /// Every command sent through here is safe to repeat.
    fn run<T>(
        &self,
        mut work: impl FnMut(&mut Connection, Instant) -> Result<T, Fault>,
    ) -> Result<T, Error> {
        let mut link = self.link.lock().map_err(|_| Error::Unavailable)?;
        let now = Instant::now();
        if link.retry.is_some_and(|at| now < at) {
            return Err(Error::Unavailable);
        }
        let until = now + DEADLINE;
        // An idle connection may have closed. Try it, then dial once.
        if let Some(mut open) = link.connection.take() {
            if let Ok(value) = work(&mut open, until) {
                link.connection = Some(open);
                return Ok(value);
            }
        }
        let fresh = Connection::open(&self.settings, until).and_then(|mut connection| {
            let value = work(&mut connection, until)?;
            Ok((connection, value))
        });
        match fresh {
            Ok((connection, value)) => {
                link.connection = Some(connection);
                link.retry = None;
                Ok(value)
            }
            Err(Fault) => {
                link.retry = Some(Instant::now() + COOLDOWN);
                Err(Error::Unavailable)
            }
        }
    }
}

fn version(key: Key) -> String {
    format!("{:020}", key.version)
}

impl Cache for Shared {
    fn get(&self, key: Key, now: Instant) -> Result<Option<Entry>, Error> {
        let name = self.settings.key(key.scope);
        let reply = self.run(|c, until| c.call(&["EVAL", GET, "1", &name], until))?;
        let Reply::List(items) = reply else {
            return Err(Error::Conflict);
        };
        let [value, ttl] = &items[..] else {
            return if items.is_empty() {
                Ok(None)
            } else {
                Err(Error::Conflict)
            };
        };
        let (stored, minimum) = value.split_once(':').ok_or(Error::Conflict)?;
        if stored != version(key) {
            return Ok(None);
        }
        let minimum = match minimum {
            "-" => None,
            raw => Some(raw.parse().map_err(|_| Error::Conflict)?),
        };
        let (realm, client) = key.scope.ids();
        let rule = ClientConstraint {
            realm,
            client,
            minimum,
        };
        // Measure from before the request, so transit time shortens the entry.
        // A value without an expiry or outside policy bounds is corrupt.
        let ttl = ttl.parse().map_err(|_| Error::Conflict)?;
        Entry::new(key, rule, now, Duration::from_millis(ttl))
            .map(Some)
            .map_err(|_| Error::Conflict)
    }

    fn insert(&self, entry: Entry, now: Instant) -> Result<(), Error> {
        if !entry.valid_at(now) {
            return Err(Error::Invalid);
        }
        let name = self.settings.key(entry.key.scope);
        let version = version(entry.key);
        let value = match entry.minimum {
            None => ":-".to_owned(),
            Some(n) => format!(":{n}"),
        };
        let outcome = self.run(|c, until| {
            let Reply::List(time) = c.call(&["TIME"], until)? else {
                return Err(Fault);
            };
            let [seconds, micros] = &time[..] else {
                return Err(Fault);
            };
            let clock = seconds.parse::<u64>()? * 1000 + micros.parse::<u64>()? / 1000;
            let left = entry.expires.saturating_duration_since(Instant::now());
            let deadline = (clock + left.as_millis() as u64).to_string();
            c.call(
                &["EVAL", INSERT, "1", &name, &version, &deadline, &value],
                until,
            )
        })?;
        match outcome {
            Reply::Text(s) if matches!(&s[..], "stored" | "same" | "newer" | "expired") => Ok(()),
            _ => Err(Error::Conflict),
        }
    }

    fn invalidate_through(&self, key: Key) -> Result<(), Error> {
        let name = self.settings.key(key.scope);
        let version = version(key);
        self.run(|c, until| c.call(&["EVAL", INVALIDATE, "1", &name, &version], until))
            .map(|_| ())
    }
}

#[cfg(test)]
mod tests;
