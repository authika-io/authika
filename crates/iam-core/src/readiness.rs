//! Optional PostgreSQL connectivity for startup and readiness checks.
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use sqlx::PgPool;
use std::{fmt, time::Duration};

#[derive(Clone)]
pub struct Readiness(Option<PgPool>);

#[derive(Debug)]
pub struct InvalidDatabaseUrl;

impl fmt::Display for InvalidDatabaseUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("expected a PostgreSQL URL with a TCP host")
    }
}

impl std::error::Error for InvalidDatabaseUrl {}

impl Readiness {
    /// Only an absent configuration selects the health-only mode.
    pub fn new(url: Option<&str>) -> Result<Self, InvalidDatabaseUrl> {
        let Some(url) = url else {
            return Ok(Self(None));
        };
        // SQLx can otherwise fall back to a default host or a local socket.
        let authority = url
            .strip_prefix("postgres://")
            .or_else(|| url.strip_prefix("postgresql://"))
            .ok_or(InvalidDatabaseUrl)?
            .split(['/', '?', '#'])
            .next()
            .unwrap_or_default();
        let host = authority.rsplit('@').next().unwrap_or_default();
        if host.is_empty()
            || host.starts_with(':')
            || url.contains('#')
            || url.contains(char::is_whitespace)
        {
            return Err(InvalidDatabaseUrl);
        }
        let options: PgConnectOptions = url.parse().map_err(|_| InvalidDatabaseUrl)?;
        if options.get_socket().is_some()
            || options.get_host().is_empty()
            || options.get_port() == 0
        {
            return Err(InvalidDatabaseUrl);
        }
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(Duration::from_secs(2))
            .test_before_acquire(true)
            .connect_lazy_with(options.ssl_mode(PgSslMode::VerifyFull));
        Ok(Self(Some(pool)))
    }

    pub async fn ready(&self) -> bool {
        // Acquisition includes either a fresh authenticated handshake or an
        // idle connection ping within the same deadline. No unbounded query.
        match &self.0 {
            None => true,
            Some(pool) => pool.acquire().await.is_ok(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn only_missing_configuration_skips_postgres() {
        assert!(Readiness::new(None).unwrap().ready().await);
        for url in [
            "",
            "https://example.test/db",
            "postgres:///db",
            "postgres://user@/db",
            "postgres://localhost:0/db",
            "postgres://localhost/db?host=/tmp",
            "postgres://%2Ftmp/db",
            "postgres://localhost:bad/db",
        ] {
            assert!(Readiness::new(Some(url)).is_err());
        }
    }

    #[tokio::test]
    async fn stalled_postgres_handshake_fails_closed() {
        // Leave the socket listening without completing a PostgreSQL handshake.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("postgresql://{}/authika", listener.local_addr().unwrap());
        let probe = Readiness::new(Some(&url)).unwrap();
        let result = tokio::time::timeout(Duration::from_secs(5), probe.ready()).await;
        assert!(!result.expect("readiness exceeded its deadline"));
    }
}
