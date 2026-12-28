//! Startup validation. Errors identify the setting but never include its value.
use std::{env, ffi::OsString, fmt, net::SocketAddr, path::PathBuf};
use url::Url;

pub struct Config {
    pub bind: SocketAddr,
    pub database_url: Option<String>,
    pub sign_in: Option<SignInSettings>,
}

/// Present only when the operator turned the sign-in service on.
pub struct SignInSettings {
    pub origin: String,
    pub keys: PathBuf,
    pub database_url: String,
    /// Old identity systems whose accounts move at their first sign-in.
    pub sources: Option<PathBuf>,
}

/// For the separate email worker. The file holds the provider credentials.
pub struct EmailSettings {
    pub origin: String,
    pub file: PathBuf,
    pub database_url: String,
}

impl EmailSettings {
    pub fn load() -> Result<Self, &'static str> {
        Self::parse(
            env::var_os("AUTHIKA_PUBLIC_URL"),
            env::var_os("AUTHIKA_EMAIL_FILE"),
            env::var_os("AUTHIKA_DATABASE_URL"),
        )
    }

    fn parse(
        origin: Option<OsString>,
        file: Option<OsString>,
        database_url: Option<OsString>,
    ) -> Result<Self, &'static str> {
        let (Some(origin), Some(file), Some(database_url)) = (origin, file, database_url) else {
            return Err("The email worker needs AUTHIKA_PUBLIC_URL, AUTHIKA_EMAIL_FILE and AUTHIKA_DATABASE_URL");
        };
        Ok(Self {
            origin: validate_origin(origin)?,
            file: file.into(),
            database_url: validate_database_url(database_url)?,
        })
    }
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("bind", &self.bind)
            .field(
                "database_url",
                &self.database_url.as_ref().map(|_| "[redacted]"),
            )
            .field("sign_in", &self.sign_in.is_some())
            .finish()
    }
}

impl Config {
    pub fn load() -> Result<Self, &'static str> {
        let mut config = Self::parse(
            env::var_os("AUTHIKA_BIND"),
            env::var_os("AUTHIKA_DATABASE_URL"),
        )?;
        config.sign_in = sign_in(
            env::var_os("AUTHIKA_PUBLIC_URL"),
            env::var_os("AUTHIKA_SIGNING_KEYS"),
            config.database_url.as_deref(),
        )?;
        if let Some(file) = env::var_os("AUTHIKA_LEGACY_FILE") {
            config
                .sign_in
                .as_mut()
                .ok_or("AUTHIKA_LEGACY_FILE needs the sign-in service")?
                .sources = Some(file.into());
        }
        Ok(config)
    }

    fn parse(bind: Option<OsString>, database_url: Option<OsString>) -> Result<Self, &'static str> {
        let bind = bind.unwrap_or_else(|| "127.0.0.1:8080".into());
        let bind = bind
            .to_str()
            .and_then(|s| s.parse::<SocketAddr>().ok())
            .filter(|addr| addr.port() != 0)
            .ok_or("AUTHIKA_BIND must be an IP address with a nonzero port")?;
        let database_url = database_url.map(validate_database_url).transpose()?;
        Ok(Self {
            bind,
            database_url,
            sign_in: None,
        })
    }
}

fn sign_in(
    origin: Option<OsString>,
    keys: Option<OsString>,
    database_url: Option<&str>,
) -> Result<Option<SignInSettings>, &'static str> {
    let (origin, keys) = match (origin, keys) {
        (None, None) => return Ok(None),
        (Some(origin), Some(keys)) => (origin, PathBuf::from(keys)),
        _ => return Err("Set AUTHIKA_PUBLIC_URL and AUTHIKA_SIGNING_KEYS together"),
    };
    if !keys.is_absolute() {
        return Err("AUTHIKA_SIGNING_KEYS must be an absolute path");
    }
    let database_url = database_url
        .ok_or("AUTHIKA_DATABASE_URL is required for the sign-in service")?
        .to_owned();
    Ok(Some(SignInSettings {
        origin: validate_origin(origin)?,
        keys,
        database_url,
        sources: None,
    }))
}

fn validate_origin(origin: OsString) -> Result<String, &'static str> {
    origin
        .into_string()
        .ok()
        .filter(|raw| public_origin(raw))
        .ok_or("AUTHIKA_PUBLIC_URL must be https://HOST or http://127.0.0.1:PORT without a path")
}

/// Exactly the origin that browsers send. Plain HTTP is for one machine only.
fn public_origin(raw: &str) -> bool {
    let Ok(url) = Url::parse(raw) else {
        return false;
    };
    let allowed = match url.scheme() {
        "https" => url.domain().is_some(),
        "http" => url.host_str() == Some("127.0.0.1"),
        _ => false,
    };
    allowed && url.origin().ascii_serialization() == raw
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
    fn sign_in_needs_every_setting_and_a_plain_origin() {
        let load = |origin: Option<&str>, keys: Option<&str>, database: Option<&str>| {
            sign_in(origin.map(Into::into), keys.map(Into::into), database)
                .map(|settings| settings.map(|s| s.origin))
        };
        let (keys, database) = (Some("/keys"), Some("postgres://db/authika"));
        assert_eq!(load(None, None, database), Ok(None));
        for origin in [
            "https://id.example.test",
            "https://id.example.test:8443",
            "http://127.0.0.1:8080",
        ] {
            assert_eq!(
                load(Some(origin), keys, database),
                Ok(Some(origin.to_owned()))
            );
        }
        for origin in [
            "",
            "id.example.test",
            "http://id.example.test",
            "http://localhost:8080",
            "https://id.example.test/",
            "https://id.example.test/path",
            "https://id.example.test:443",
            "https://ID.example.test",
            "https://user@id.example.test",
            "https://id.example.test?private",
            "https://192.0.2.1",
        ] {
            let error = load(Some(origin), keys, database).unwrap_err();
            assert!(error.contains("AUTHIKA_PUBLIC_URL") && !error.contains("private"));
        }
        let origin = Some("https://id.example.test");
        assert!(load(origin, None, database).is_err());
        assert!(load(None, keys, database).is_err());
        assert!(load(origin, Some("keys"), database).is_err());
        assert!(load(origin, keys, None).is_err());
    }

    #[test]
    fn email_worker_needs_every_setting() {
        let load = |origin: Option<&str>, file: Option<&str>, database: Option<&str>| {
            let [origin, file, database] = [origin, file, database].map(|v| v.map(Into::into));
            EmailSettings::parse(origin, file, database).err()
        };
        let good = [
            Some("https://id.example.test"),
            Some("/run/email.json"),
            Some("postgres://db/authika"),
        ];
        assert_eq!(load(good[0], good[1], good[2]), None);
        for missing in 0..3 {
            let mut less = good;
            less[missing] = None;
            assert!(load(less[0], less[1], less[2]).is_some());
        }
        assert!(load(Some("http://id.example.test"), good[1], good[2]).is_some());
        assert!(load(good[0], good[1], Some("mysql://db/a")).is_some());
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
