//! Optional PostgreSQL connectivity for startup and readiness checks.
use crate::postgres::pool::bounded;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use sqlx::PgPool;
use std::{fmt, time::Duration};

const DEADLINE: Duration = Duration::from_secs(2);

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
            .acquire_timeout(DEADLINE)
            .test_before_acquire(true)
            .connect_lazy_with(options.ssl_mode(PgSslMode::VerifyFull));
        Ok(Self(Some(pool)))
    }

    pub async fn ready(&self) -> bool {
        let Some(pool) = &self.0 else {
            return true;
        };
        // One deadline covers the handshake or idle ping and the role query.
        // A standby accepts connections but cannot issue or revoke sessions,
        // and its reads may predate a revocation. Never route traffic to it.
        let primary = bounded(pool, DEADLINE, async |connection| {
            sqlx::query_scalar("SELECT NOT pg_is_in_recovery()")
                .fetch_one(&mut **connection)
                .await
        });
        primary.await.unwrap_or(false)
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
