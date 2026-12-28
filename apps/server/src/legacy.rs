//! Old identity systems, one per realm, from the file in AUTHIKA_LEGACY_FILE.
//! docs/first-login.md explains when a password is sent there.
use crate::settings::{invalid, Fields};
use iam_core::{
    legacy_password::{keycloak::Keycloak, Endpoint, Validator},
    notifications::smtp::Trust,
    rate_limit::{Limiter, Limits},
};
use std::{
    collections::HashMap,
    path::Path,
    sync::{Mutex, OnceLock},
    time::Duration,
};
use uuid::Uuid;

const FILE: &str = "AUTHIKA_LEGACY_FILE";
/// Together with the local work this stays below the page deadline.
const TIMEOUT: Duration = Duration::from_secs(4);
/// Requests to the old system at the same time, per process.
const SLOTS: usize = 16;
/// Per process and minute. The budget per login name is much lower.
const LIMITS: Limits = Limits {
    window: Duration::from_secs(60),
    realm: 600,
    client: 600,
    elevated: 600,
};

type Check = Validator<Box<Limiter>, Keycloak>;

pub struct Source {
    client: String,
    /// Taken by the first request, which knows the ID of the realm.
    waiting: Mutex<Option<Keycloak>>,
    ready: OnceLock<Option<Check>>,
}

impl Source {
    pub fn client(&self) -> &str {
        &self.client
    }

    /// None if the settings and the realm do not fit. The person is refused.
    pub fn check(&self, realm: Uuid) -> Option<&Check> {
        let build = || {
            let keycloak = self.waiting.lock().ok()?.take()?;
            let only = Uuid::from_u128(1);
            let endpoint = Endpoint::keycloak(realm, only, keycloak.issuer()).ok()?;
            let limiter = Box::new(Limiter::new(realm, LIMITS, &[only]).ok()?);
            Validator::new(endpoint, keycloak, limiter, only, TIMEOUT, SLOTS).ok()
        };
        self.ready.get_or_init(build).as_ref()
    }
}

/// Every realm in the file must be one that this server signs for.
pub fn load(path: &Path, served: impl Fn(&str) -> bool) -> Result<HashMap<String, Source>, String> {
    read(Fields::load(FILE, path)?, served)
}

fn read(fields: Fields, served: impl Fn(&str) -> bool) -> Result<HashMap<String, Source>, String> {
    let mut sources = HashMap::new();
    for (realm, mut fields) in fields.groups()? {
        if !served(&realm) {
            return Err(format!("{FILE} names a realm without a signing key"));
        }
        let trust = match fields.trust()? {
            Some(trust) => trust,
            None => Trust::system().map_err(|_| {
                format!("{FILE}: this system has no certificate authorities. Set ca_file")
            })?,
        };
        let issuer = fields.text("issuer")?;
        let client = fields.text("client")?;
        let secret = fields.secret("client_secret")?;
        let keycloak = Keycloak::new(&issuer, &client, secret, trust)
            .map_err(|_| invalid(FILE, "issuer or client"))?;
        fields.finish()?;
        let source = Source {
            client,
            waiting: Mutex::new(Some(keycloak)),
            ready: OnceLock::new(),
        };
        sources.insert(realm, source);
    }
    Ok(sources)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn load(value: Value) -> Result<HashMap<String, Source>, String> {
        read(Fields::parse(FILE, value.to_string().as_bytes())?, |name| {
            name == "east"
        })
    }

    #[test]
    fn settings_are_complete_and_never_repeated() {
        let ca = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/email/ca.pem");
        let good = json!({"issuer": "https://old.example.test/realms/a", "client": "mover",
                          "client_secret": "synthetic-private", "ca_file": ca});
        let sources = load(json!({"east": good})).unwrap();
        let source = &sources["east"];
        assert_eq!(source.client(), "mover");
        let realm = Uuid::from_u128(7);
        for _ in 0..2 {
            assert_eq!(
                source.check(realm).unwrap().issuer(),
                "https://old.example.test/realms/a"
            );
        }
        assert!(load(json!({"west": good})).is_err());
        assert!(load(json!({"east": "synthetic-private"})).is_err());
        for (name, value) in [
            ("issuer", json!("http://synthetic-private.test/realms/a")),
            ("issuer", json!("https://synthetic-private.test")),
            ("client", json!("")),
            ("client_secret", json!("synthetic private")),
            ("client_secret", Value::Null),
            ("ca_file", json!("synthetic-private")),
            ("synthetic-private", json!("x")),
        ] {
            let mut bad = good.clone();
            bad[name] = value;
            let error = load(json!({"east": bad})).err().unwrap();
            assert!(
                error.starts_with(FILE) && !error.contains("private"),
                "{error}"
            );
        }
    }
}
