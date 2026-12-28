//! Deadline-bound TCP and TLS client streams.
use super::{delivery::valid_domain, Denied};
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, ServerName},
    ClientConfig, ClientConnection, RootCertStore, StreamOwned,
};
use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream, ToSocketAddrs},
    sync::{mpsc, Arc},
    thread,
    time::{Duration, Instant},
};

/// Certificate authorities accepted for outgoing connections. There is no way
/// to disable certificate or host name verification.
#[derive(Clone)]
pub struct Trust(Arc<ClientConfig>);

impl Trust {
    /// Use the operating system trust store. Fail if it is missing or empty.
    pub fn system() -> Result<Self, Denied> {
        Self::build(rustls_native_certs::load_native_certs().certs)
    }

    /// Trust only these DER certificates, for a private authority.
    pub fn only(authorities: Vec<Vec<u8>>) -> Result<Self, Denied> {
        Self::build(authorities.into_iter().map(CertificateDer::from).collect())
    }

    /// Trust only the certificates in this PEM text.
    pub fn pem(text: &[u8]) -> Result<Self, Denied> {
        let authorities: Result<Vec<_>, _> = CertificateDer::pem_slice_iter(text).collect();
        Self::build(authorities.map_err(|_| Denied)?)
    }

    fn build(authorities: Vec<CertificateDer<'static>>) -> Result<Self, Denied> {
        let mut roots = RootCertStore::empty();
        if roots.add_parsable_certificates(authorities).0 == 0 {
            return Err(Denied);
        }
        // The database client already uses this backend. Upstream deprecates it
        // because it lacks post-quantum key exchange. See the review notes in
        // docs/m2-email-providers.md before changing it.
        #[expect(deprecated)]
        let backend = rustls::crypto::ring::default_provider();
        let config = ClientConfig::builder_with_provider(Arc::new(backend))
            .with_safe_default_protocol_versions()
            .map_err(|_| Denied)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self(Arc::new(config)))
    }
}

/// Every read and write is limited by one absolute deadline.
pub(super) struct Timed {
    socket: TcpStream,
    deadline: Instant,
}

impl Timed {
    pub(super) fn connect(host: &str, port: u16, deadline: Instant) -> io::Result<Self> {
        for address in resolve(host, port, deadline)? {
            let left = remaining(deadline)?;
            if let Ok(socket) = TcpStream::connect_timeout(&address, left) {
                socket.set_nodelay(true)?;
                return Ok(Self { socket, deadline });
            }
        }
        Err(io::ErrorKind::NotConnected.into())
    }

    fn arm(&self) -> io::Result<()> {
        let left = Some(remaining(self.deadline)?);
        self.socket.set_read_timeout(left)?;
        self.socket.set_write_timeout(left)
    }

    /// Finish the handshake and verify the certificate for this exact host.
    pub(super) fn secure(mut self, host: &str, trust: &Trust) -> io::Result<Secure> {
        let name = ServerName::try_from(host.to_owned()).map_err(io::Error::other)?;
        let mut session = ClientConnection::new(trust.0.clone(), name).map_err(io::Error::other)?;
        while session.is_handshaking() {
            session.complete_io(&mut self)?;
        }
        Ok(StreamOwned::new(session, self))
    }
}

pub(super) type Secure = StreamOwned<ClientConnection, Timed>;

impl Read for Timed {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.arm()?;
        self.socket.read(buffer)
    }
}

impl Write for Timed {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.arm()?;
        self.socket.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(left)
}

/// The system resolver cannot be cancelled. Stop waiting at the deadline and
/// let the lookup thread end by itself.
fn resolve(host: &str, port: u16, deadline: Instant) -> io::Result<Vec<SocketAddr>> {
    let left = remaining(deadline)?;
    let host = host.to_owned();
    let (sender, receiver) = mpsc::channel();
    thread::Builder::new().spawn(move || {
        let result = (host.as_str(), port).to_socket_addrs();
        let _ = sender.send(result.map(Iterator::collect));
    })?;
    receiver
        .recv_timeout(left)
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}

pub(super) fn valid_host(host: &str) -> bool {
    host == "localhost" || valid_domain(host)
}
