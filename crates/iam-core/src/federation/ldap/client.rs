//! The LDAP client for the federation policy, built on ldap3 and rustls. Calls
//! block, so run them on a blocking thread in an async service.
use super::{Client, Config, Entry, Peer, Protocol, Query, Snapshot, Transport};
use crate::password_policy::history::Denied;
use ldap3::{
    controls::{Control, ControlType, MakeCritical, PagedResults},
    Ldap, LdapConnAsync, LdapConnSettings, Scope, SearchEntry, StdStream,
};
use rustls::{
    client::{
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        WebPkiServerVerifier,
    },
    crypto::{ring, CryptoProvider},
    pki_types::{pem::PemObject, CertificateDer, ServerName, UnixTime},
    ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme,
};
use std::{
    future::Future,
    net::SocketAddr,
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};
use tokio::runtime::{Builder, Runtime};
use uuid::Uuid;

const PAGE: usize = 500;

/// Resolved by the realm-scoped secret store. No Debug, to keep it out of logs.
pub struct Material {
    /// Scope in which both references were resolved.
    pub realm: Uuid,
    pub directory: Uuid,
    /// Must equal the reference in the configuration.
    pub trust_anchor: Uuid,
    /// Only these roots are trusted, never the system store.
    pub roots_pem: Vec<u8>,
    pub bind_secret: Uuid,
    pub password: String,
}

/// Runs the standard rustls checks and records what they confirmed.
#[derive(Debug)]
struct Recorder {
    checks: Arc<WebPkiServerVerifier>,
    seen: Mutex<(Option<String>, Option<Protocol>)>,
}

impl Recorder {
    fn record(&self, edit: impl FnOnce(&mut (Option<String>, Option<Protocol>))) {
        if let Ok(mut seen) = self.seen.lock() {
            edit(&mut seen);
        }
    }

    fn evidence(&self) -> Option<(String, Protocol)> {
        let seen = self.seen.lock().ok()?;
        Some((seen.0.clone()?, seen.1?))
    }
}

impl ServerCertVerifier for Recorder {
    fn verify_server_cert(
        &self,
        certificate: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let valid = self
            .checks
            .verify_server_cert(certificate, intermediates, name, ocsp, now)?;
        self.record(|seen| seen.0 = Some(name.to_str().into_owned()));
        Ok(valid)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        let valid = self
            .checks
            .verify_tls12_signature(message, certificate, signature)?;
        self.record(|seen| seen.1 = Some(Protocol::Tls12));
        Ok(valid)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        let valid = self
            .checks
            .verify_tls13_signature(message, certificate, signature)?;
        self.record(|seen| seen.1 = Some(Protocol::Tls13));
        Ok(valid)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.checks.supported_verify_schemes()
    }
}

/// Deprecated only because ring has no post-quantum key exchange. The database
/// client uses ring too, and the alternative would add another crypto library.
#[allow(deprecated)]
fn provider() -> CryptoProvider {
    ring::default_provider()
}

/// One instance per configured directory. Every failure is reported as Denied.
pub struct Connector {
    material: Material,
    roots: Arc<RootCertStore>,
    provider: Arc<CryptoProvider>,
    address: Option<SocketAddr>,
    limit: Duration,
    runtime: Option<Runtime>,
    /// A checked connection that has not been used yet.
    ready: Option<(Ldap, super::Settings, super::Profile)>,
}

impl Connector {
    /// The limit covers each connection, search or password check as a whole.
    pub fn new(material: Material, limit: Duration) -> Result<Self, Denied> {
        if !super::valid_password(&material.password) || limit.is_zero() {
            return Err(Denied);
        }
        let mut roots = RootCertStore::empty();
        for certificate in CertificateDer::pem_slice_iter(&material.roots_pem) {
            let certificate = certificate.map_err(|_| Denied)?;
            roots.add(certificate).map_err(|_| Denied)?;
        }
        if roots.is_empty() {
            return Err(Denied);
        }
        let runtime = Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| Denied)?;
        Ok(Self {
            material,
            roots: Arc::new(roots),
            provider: Arc::new(provider()),
            address: None,
            limit,
            runtime: Some(runtime),
            ready: None,
        })
    }

    /// Connect to this approved address instead of resolving the host. The
    /// certificate must still match the configured host.
    #[must_use]
    pub fn pinned(mut self, address: SocketAddr) -> Self {
        self.address = Some(address);
        self
    }

    /// Use a separate thread, so that this also works below another runtime.
    /// The library panics on some malformed input, which the thread contains.
    fn run<T: Send>(
        &self,
        work: impl Future<Output = Result<T, Denied>> + Send,
    ) -> Result<T, Denied> {
        let runtime = self.runtime.as_ref().ok_or(Denied)?;
        let limited = async { tokio::time::timeout(self.limit, work).await };
        thread::scope(|scope| scope.spawn(|| runtime.block_on(limited)).join())
            .map_err(|_| Denied)?
            .map_err(|_| Denied)?
    }

    async fn open(&self, config: &Config) -> Result<(Ldap, Peer), Denied> {
        if config.settings.realm != self.material.realm
            || config.settings.id != self.material.directory
            || config.trust_anchor() != self.material.trust_anchor
            || config.bind_secret() != self.material.bind_secret
        {
            return Err(Denied);
        }
        let checks =
            WebPkiServerVerifier::builder_with_provider(self.roots.clone(), self.provider.clone())
                .build()
                .map_err(|_| Denied)?;
        let recorder = Arc::new(Recorder {
            checks,
            seen: Mutex::default(),
        });
        // A new configuration per connection prevents session resumption, so
        // the certificate is checked every time.
        let tls = ClientConfig::builder_with_provider(self.provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|_| Denied)?
            .dangerous()
            .with_custom_certificate_verifier(recorder.clone())
            .with_no_client_auth();
        let (scheme, upgrade) = match config.transport() {
            Transport::Ldaps => ("ldaps", false),
            Transport::StartTls => ("ldap", true),
            Transport::Plain => return Err(Denied),
        };
        let mut settings = LdapConnSettings::new()
            .set_config(Arc::new(tls))
            .set_starttls(upgrade);
        if let Some(address) = self.address {
            let stream = tokio::net::TcpStream::connect(address)
                .await
                .and_then(tokio::net::TcpStream::into_std)
                .map_err(|_| Denied)?;
            settings = settings.set_std_stream(StdStream::Tcp(stream));
        }
        let url = format!("{scheme}://{}:{}", config.host(), config.port());
        let (connection, ldap) = LdapConnAsync::with_settings(settings, &url)
            .await
            .map_err(|_| Denied)?;
        tokio::spawn(connection.drive());
        let (host, protocol) = recorder.evidence().ok_or(Denied)?;
        let peer = Peer {
            host,
            trust_anchor: self.material.trust_anchor,
            protocol,
        };
        Ok((ldap, peer))
    }

    async fn read(
        &self,
        mut ldap: Ldap,
        config: &Config,
        query: &Query<'_>,
    ) -> Result<Snapshot, Denied> {
        bind(&mut ldap, config.bind_dn(), &self.material.password).await?;
        let mut entries = Vec::new();
        let mut complete = true;
        let mut cookie = Vec::new();
        // The library's paging adapter ignores the result code of all but the
        // last page, so check every page here.
        loop {
            let page = PagedResults {
                size: i32::try_from(PAGE.min(query.limit.saturating_add(1))).map_err(|_| Denied)?,
                cookie: std::mem::take(&mut cookie),
            };
            let mut stream = ldap
                .with_controls(page.critical())
                .streaming_search(
                    query.base,
                    Scope::Subtree,
                    &query.filter,
                    query.attributes.to_vec(),
                )
                .await
                .map_err(|_| Denied)?;
            while let Some(item) = stream.next().await.map_err(|_| Denied)? {
                if item.is_ref() || item.is_intermediate() {
                    complete = false;
                    continue;
                }
                if entries.len() >= query.limit {
                    return Err(Denied);
                }
                let found = SearchEntry::construct(item);
                let text = found.attrs.into_iter().map(|(name, values)| {
                    let values = values.into_iter().map(String::into_bytes).collect();
                    (name, values)
                });
                entries.push(Entry {
                    dn: found.dn,
                    attributes: text.chain(found.bin_attrs).collect(),
                });
            }
            let done = stream.finish().await;
            if done.rc != 0 || !done.refs.is_empty() {
                return Err(Denied);
            }
            let next = done.ctrls.iter().find_map(|control| match control {
                Control(Some(ControlType::PagedResults), raw) => {
                    Some(raw.parse::<PagedResults>().cookie)
                }
                _ => None,
            });
            cookie = next.ok_or(Denied)?;
            if cookie.is_empty() {
                break;
            }
        }
        let _ = ldap.unbind().await;
        Ok(Snapshot { entries, complete })
    }
}

/// A server that answers with a referral has not checked the password.
async fn bind(ldap: &mut Ldap, dn: &str, password: &str) -> Result<(), Denied> {
    if dn.is_empty() || password.is_empty() {
        return Err(Denied);
    }
    let answer = ldap.simple_bind(dn, password).await.map_err(|_| Denied)?;
    (answer.rc == 0 && answer.refs.is_empty())
        .then_some(())
        .ok_or(Denied)
}

impl Client for Connector {
    fn connect(&mut self, config: &Config) -> Result<Peer, Denied> {
        self.ready = None;
        let (ldap, peer) = self.run(self.open(config))?;
        self.ready = Some((ldap, config.settings.clone(), config.profile));
        Ok(peer)
    }

    fn search(&mut self, config: &Config, query: &Query<'_>) -> Result<Snapshot, Denied> {
        // A checked connection is single-use, including on scope mismatch.
        let (ldap, settings, profile) = self.ready.take().ok_or(Denied)?;
        if settings != config.settings
            || profile != config.profile
            || query.base != settings.base_dn
        {
            return Err(Denied);
        }
        self.run(self.read(ldap, config, query))
    }

    fn verify_password(&mut self, config: &Config, dn: &str, password: &str) -> Result<(), Denied> {
        if !super::Dn::parse(dn)?.beneath(&config.base) || !super::valid_password(password) {
            return Err(Denied);
        }
        self.run(async {
            // The TLS checks run again, because this is a new connection.
            let (mut ldap, peer) = self.open(config).await?;
            if peer.host != config.host() {
                return Err(Denied);
            }
            bind(&mut ldap, dn, password).await?;
            let _ = ldap.unbind().await;
            Ok(())
        })
    }
}

impl Drop for Connector {
    fn drop(&mut self) {
        // A plain drop would panic inside an async context.
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

#[cfg(test)]
mod live;
#[cfg(test)]
mod server;
#[cfg(test)]
mod tests;
