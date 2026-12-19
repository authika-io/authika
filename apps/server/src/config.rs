//! Startup validation. Errors identify the setting but never include its value.
use std::{env, ffi::OsString, fmt, net::SocketAddr};
use url::Url;

pub struct Config {
    pub bind: SocketAddr,
    pub database_url: Option<String>,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("bind", &self.bind)
            .field(
                "database_url",
                &self.database_url.as_ref().map(|_| "[redacted]"),
            )
            .finish()
    }
}

impl Config {
    pub fn load() -> Result<Self, &'static str> {
        Self::parse(
            env::var_os("AUTHIKA_BIND"),
            env::var_os("AUTHIKA_DATABASE_URL"),
        )
    }

    fn parse(bind: Option<OsString>, database_url: Option<OsString>) -> Result<Self, &'static str> {
        let bind = bind.unwrap_or_else(|| "127.0.0.1:8080".into());
        let bind = bind
            .to_str()
            .and_then(|s| s.parse::<SocketAddr>().ok())
            .filter(|addr| addr.port() != 0)
            .ok_or("AUTHIKA_BIND must be an IP address with a nonzero port")?;
        let database_url = database_url.map(validate_database_url).transpose()?;
        Ok(Self { bind, database_url })
    }
}

fn validate_database_url(value: OsString) -> Result<String, &'static str> {
    const INVALID: &str =
        "Invalid AUTHIKA_DATABASE_URL. Expected a PostgreSQL URL with a host and database";
    let raw = value.into_string().map_err(|_| INVALID)?;
    let url = Url::parse(&raw).map_err(|_| INVALID)?;
    let (authority, database) = raw
        .split_once("://")
        .and_then(|(_, rest)| rest.split_once('/'))
        .ok_or(INVALID)?;
    // Reject ambiguous empty ports and paths normalized by the URL parser.
    if authority.ends_with(':')
        || database
            .split('?')
            .next()
            .is_none_or(|name| name.contains('/'))
    {
        return Err(INVALID);
    }
    // Reject options that could override the destination, weaken TLS or reach driver logs.
    if !matches!(url.scheme(), "postgres" | "postgresql")
        || url.host_str().is_none_or(|host| host.contains('%'))
        || url.port() == Some(0)
        || url.path().len() <= 1
        || url.path()[1..].contains('/')
        || url.fragment().is_some()
        || !matches!(url.query(), None | Some("sslmode=verify-full"))
        || raw
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return Err(INVALID);
    }
    Ok(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_missing_settings_use_defaults() {
        let config = Config::parse(None, None).unwrap();
        assert_eq!(config.bind.to_string(), "127.0.0.1:8080");
        assert!(config.database_url.is_none());
        for value in [
            "",
            "localhost:8080",
            "127.0.0.1",
            "127.0.0.1:0",
            "[::1]:65536",
        ] {
            assert!(Config::parse(Some(value.into()), None).is_err());
        }
    }

    #[test]
    fn valid_settings_are_preserved_and_debug_is_redacted() {
        for raw in [
            "postgres://user:example@localhost:5432/authika",
            "postgresql://[::1]/authika?sslmode=verify-full",
        ] {
            let config = Config::parse(Some("[::1]:9000".into()), Some(raw.into())).unwrap();
            assert_eq!(config.bind.to_string(), "[::1]:9000");
            assert!(config.database_url.as_deref() == Some(raw));
            let debug = format!("{config:?}");
            assert!(
                debug.contains("[redacted]")
                    && !debug.contains("example")
                    && !debug.contains("authika")
            );
        }
    }

    #[test]
    fn invalid_urls_never_reach_diagnostics() {
        for raw in [
            "",
            "https://db/authika",
            "postgres:///authika",
            "postgres://db",
            "postgres://db:0/test",
            "postgres://db:/test",
            "postgres://db/other/../test",
            "postgres://db:99999/test",
            "postgres://db/a/b",
            "postgres://db/a#fragment",
            "postgres://db/a?sslmode=disable",
            "postgres://db/a?host=other",
            "postgres://user:example@db/invalid name",
        ] {
            let error = Config::parse(None, Some(raw.into())).unwrap_err();
            assert!(error.contains("AUTHIKA_DATABASE_URL") && !error.contains("example"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn invalid_unicode_never_falls_back_to_defaults() {
        use std::os::unix::ffi::OsStringExt;
        let invalid = OsString::from_vec(vec![0xff]);
        assert!(Config::parse(Some(invalid.clone()), None).is_err());
        assert!(Config::parse(None, Some(invalid)).is_err());
    }
}
