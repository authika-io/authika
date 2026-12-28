//! Password check with a Keycloak realm through its token endpoint and the
//! password grant. One request, no redirect, no retry. The tokens are only
//! read here, and the session that Keycloak opened is closed again.
use super::{Answer, Attempt, Decision, Endpoint, Outage, Refused, Transport};
use crate::notifications::{
    delivery::Secret,
    http::{Https, Request, Response, Transport as _},
    smtp::Trust,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::Value;
use std::{
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Longest wait of the background thread. The caller's deadline is shorter.
const LIMIT: Duration = Duration::from_secs(10);

pub struct Keycloak(Arc<Source>);

struct Source {
    issuer: String,
    host: String,
    path: String,
    client: String,
    secret: Secret,
    https: Https,
}

/// Host, port and path of an issuer such as `https://id.example.com/realms/x`.
pub(super) fn split(issuer: &str) -> Option<(&str, u16, &str)> {
    let rest = issuer.strip_prefix("https://")?;
    let at = rest.find('/')?;
    let (authority, path) = rest.split_at(at);
    let (host, port) = match authority.split_once(':') {
        None => (authority, 443),
        Some((host, port)) => {
            let number: u16 = port.parse().ok()?;
            // One spelling only, because the issuer is compared as text.
            if number == 0 || number == 443 || number.to_string() != port {
                return None;
            }
            (host, number)
        }
    };
    let plain = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
    };
    let valid = issuer.len() <= 512
        && crate::notifications::valid_host(host)
        && !host.bytes().any(|b| b.is_ascii_uppercase())
        && path[1..].split('/').all(plain);
    valid.then_some((host, port, path))
}

fn encode(value: &str) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            out.push(byte as char);
        } else {
            write!(out, "%{byte:02X}").expect("writing to a string");
        }
    }
    out
}

impl Keycloak {
    pub fn new(issuer: &str, client: &str, secret: Secret, trust: Trust) -> Result<Self, Refused> {
        let (host, port, path) = split(issuer).ok_or(Refused::Invalid)?;
        if client.is_empty() || client.len() > 128 || !client.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(Refused::Invalid);
        }
        Ok(Self(Arc::new(Source {
            issuer: issuer.into(),
            host: host.into(),
            path: path.into(),
            client: client.into(),
            secret,
            https: Https::on_port(trust, port),
        })))
    }

    pub fn issuer(&self) -> &str {
        &self.0.issuer
    }

    pub fn client(&self) -> &str {
        &self.0.client
    }
}

impl Source {
    /// The credentials go in the body only.
    fn post(
        &self,
        call: &str,
        fields: &[(&str, &str)],
        deadline: Instant,
    ) -> Result<Response, Outage> {
        let mut body = format!(
            "client_id={}&client_secret={}",
            encode(&self.client),
            encode(self.secret.expose())
        );
        for (name, value) in fields {
            body += &format!("&{name}={}", encode(value));
        }
        let mut request = Request {
            host: self.host.clone(),
            path: format!("{}/protocol/openid-connect/{call}", self.path),
            headers: vec![("Content-Type", "application/x-www-form-urlencoded".into())],
            body: body.into_bytes(),
        };
        let response = self.https.post(&request, deadline);
        // Overwrite our copy where the optimizer allows it.
        request.body.fill(0);
        std::hint::black_box(&request.body);
        response.map_err(|_| Outage)
    }

    fn check(
        &self,
        login: &str,
        password: &str,
        deadline: Instant,
    ) -> Result<(Decision, Option<String>), Outage> {
        let fields = [
            ("grant_type", "password"),
            ("scope", "openid"),
            ("username", login),
            ("password", password),
        ];
        let response = self.post("token", &fields, deadline)?;
        let reply: Value = serde_json::from_slice(&response.body).map_err(|_| Outage)?;
        match response.status {
            200 => {
                let session = reply["refresh_token"].as_str().map(str::to_owned);
                let decision = self.identity(&reply["id_token"]).ok_or(Outage)?;
                Ok((decision, session))
            }
            // Also for a disabled account, a pending action and a missing
            // one-time code. The client's own errors use other codes.
            400 | 401 if reply["error"] == "invalid_grant" => Ok((Decision::Rejected, None)),
            _ => Err(Outage),
        }
    }

    /// The token came straight from the pinned token endpoint over verified
    /// TLS, which OpenID Connect Core 3.1.3.7 accepts in place of a signature.
    fn identity(&self, token: &Value) -> Option<Decision> {
        let payload = token.as_str()?.split('.').nth(1)?;
        let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()?;
        let audience = match &claims["aud"] {
            Value::String(only) => *only == self.client,
            Value::Array(many) => many.len() == 1 && many[0] == self.client.as_str(),
            _ => false,
        };
        let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
        if claims["iss"] != self.issuer.as_str() || !audience || claims["exp"].as_u64()? <= now {
            return None;
        }
        Some(Decision::Accepted {
            subject: claims["sub"].as_str()?.into(),
            login: claims["preferred_username"].as_str()?.into(),
            enabled: true,
            second_factor: false,
        })
    }
}

impl Transport for Keycloak {
    async fn check(&self, endpoint: &Endpoint, attempt: Attempt<'_>) -> Result<Answer, Outage> {
        if endpoint.issuer() != self.0.issuer {
            return Err(Outage);
        }
        let source = self.0.clone();
        let login = attempt.login.to_owned();
        let password = super::Password::new(attempt.password.expose().to_owned());
        let (sender, receiver) = tokio::sync::oneshot::channel();
        // The thread ends at its own deadline even if nobody waits anymore.
        tokio::task::spawn_blocking(move || {
            let deadline = Instant::now() + LIMIT;
            let result = source.check(&login, password.expose(), deadline);
            drop(password);
            let (result, session) = match result {
                Ok((decision, session)) => (Ok(decision), session),
                Err(outage) => (Err(outage), None),
            };
            let _ = sender.send(result);
            // Nobody will use this session. If this fails it expires there.
            if let Some(token) = session {
                let _ = source.post("logout", &[("refresh_token", &token)], deadline);
            }
        });
        let decision = receiver.await.map_err(|_| Outage)??;
        Ok(Answer {
            // One connection carries one attempt, so the reply cannot be another's.
            attempt: attempt.id,
            issuer: self.0.issuer.clone(),
            decision,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn source() -> Keycloak {
        let ca = include_bytes!("../../../../apps/server/tests/fixtures/email/ca.pem");
        let trust = Trust::pem(ca).ok().unwrap();
        let secret = Secret::new("synthetic").unwrap();
        Keycloak::new(
            "https://old.example.test/realms/main",
            "mover",
            secret,
            trust,
        )
        .ok()
        .unwrap()
    }

    #[test]
    fn issuers_have_one_spelling() {
        assert_eq!(
            split("https://old.example.com:8443/auth/realms/a"),
            Some(("old.example.com", 8443, "/auth/realms/a"))
        );
        for bad in [
            "http://old.example.com/realms/a",
            "https://old.example.com",
            "https://old.example.com/",
            "https://old.example.com/realms/a/",
            "https://old.example.com/realms/../a",
            "https://old.example.com/realms/a?b",
            "https://old.example.com:443/realms/a",
            "https://old.example.com:08443/realms/a",
            "https://OLD.example.com/realms/a",
            "https://user@old.example.com/realms/a",
            "https://192.0.2.1:x/realms/a",
        ] {
            assert_eq!(split(bad), None, "{bad}");
        }
    }

    #[test]
    fn form_values_cannot_add_fields() {
        assert_eq!(encode("a&b=c d+%é"), "a%26b%3Dc%20d%2B%25%C3%A9");
    }

    #[test]
    fn identity_is_bound_to_issuer_client_and_time() {
        let source = source();
        let good = json!({"iss": "https://old.example.test/realms/main", "aud": "mover",
                          "exp": 4_000_000_000_u64, "sub": "s-1", "preferred_username": "alice"});
        let read = |claims: &Value| {
            let body = URL_SAFE_NO_PAD.encode(claims.to_string());
            source.0.identity(&json!(format!("x.{body}.x")))
        };
        assert!(
            matches!(read(&good), Some(Decision::Accepted { subject, login, .. })
            if subject == "s-1" && login == "alice")
        );
        for (name, value) in [
            ("iss", json!("https://old.example.test/realms/other")),
            ("aud", json!("other")),
            ("aud", json!(["mover", "other"])),
            ("aud", Value::Null),
            ("exp", json!(1)),
            ("exp", json!("4000000000")),
            ("sub", Value::Null),
            ("preferred_username", json!(7)),
        ] {
            let mut bad = good.clone();
            bad[name] = value;
            assert!(read(&bad).is_none(), "{name}");
        }
        for token in [json!(null), json!("x"), json!("x.!.x")] {
            assert!(source.0.identity(&token).is_none());
        }
    }
}
