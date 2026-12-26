//! Offline policy pins. No URL from discovery or from a callback is fetched.
use iam_core::password_policy::history::Denied;
use uuid::Uuid;

#[derive(Clone)]
pub enum Profile {
    Google,
    Entra(Uuid),
    Okta { org: String, server: String },
    Generic(String),
}

fn label(value: &str) -> bool {
    (1..=63).contains(&value.len())
        && !value.starts_with('-')
        && !value.ends_with('-')
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

impl Profile {
    pub fn samples() -> [Self; 4] {
        [
            Self::Google,
            Self::Entra(Uuid::new_v4()),
            Self::Okta {
                org: "demo".into(),
                server: "default".into(),
            },
            Self::Generic("https://partner.example.invalid".into()),
        ]
    }

    pub fn issuer(&self) -> Result<String, Denied> {
        match self {
            Self::Google => Ok("https://accounts.google.com".into()),
            Self::Entra(tenant) if !tenant.is_nil() => {
                Ok(format!("https://login.microsoftonline.com/{tenant}/v2.0"))
            }
            Self::Okta { org, server }
                if label(org)
                    && (1..=64).contains(&server.len())
                    && server
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')) =>
            {
                Ok(format!("https://{org}.okta.com/oauth2/{server}"))
            }
            Self::Generic(issuer)
                if issuer
                    .strip_prefix("https://")
                    .and_then(|s| s.strip_suffix(".example.invalid"))
                    .is_some_and(label) =>
            {
                Ok(issuer.clone())
            }
            _ => Err(Denied),
        }
    }

    pub fn endpoints(&self) -> Result<[String; 3], Denied> {
        let issuer = self.issuer()?;
        Ok(match self {
            Self::Google => [
                "https://accounts.google.com/o/oauth2/v2/auth".into(),
                "https://oauth2.googleapis.com/token".into(),
                "https://www.googleapis.com/oauth2/v3/certs".into(),
            ],
            Self::Entra(tenant) => {
                let base = format!("https://login.microsoftonline.com/{tenant}");
                [
                    format!("{base}/oauth2/v2.0/authorize"),
                    format!("{base}/oauth2/v2.0/token"),
                    format!("{base}/discovery/v2.0/keys"),
                ]
            }
            Self::Okta { .. } => [
                format!("{issuer}/v1/authorize"),
                format!("{issuer}/v1/token"),
                format!("{issuer}/v1/keys"),
            ],
            Self::Generic(_) => [
                format!("{issuer}/authorize"),
                format!("{issuer}/token"),
                format!("{issuer}/jwks"),
            ],
        })
    }

    // Only one audience is supported. A second authorized party cannot
    // present a token on behalf of this demo client.
    pub fn validate_claims(
        &self,
        tid: Option<&str>,
        azp: Option<&str>,
        audience: Uuid,
    ) -> Result<(), Denied> {
        if audience.is_nil() || azp.is_some_and(|party| party != audience.to_string()) {
            return Err(Denied);
        }
        match self {
            Self::Entra(tenant) if !tenant.is_nil() && tid == Some(tenant.to_string().as_str()) => {
                Ok(())
            }
            Self::Entra(_) => Err(Denied),
            _ if tid.is_some() => Err(Denied),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exact_provider_pins() {
        for url in [
            "http://localhost",
            "https://127.0.0.1",
            "https://a@b.example.invalid",
            "https://a.example.invalid/",
            "https://a.b.example.invalid",
            "https://a.example.invalid:443",
        ] {
            assert!(Profile::Generic(url.into()).endpoints().is_err());
        }
        for (org, server) in [
            ("corp.evil", "default"),
            ("corp", "../keys"),
            ("-corp", "default"),
            ("corp", "a%2fb"),
            ("corp", ""),
        ] {
            assert!(Profile::Okta {
                org: org.into(),
                server: server.into()
            }
            .endpoints()
            .is_err());
        }
        assert!(Profile::Entra(Uuid::nil()).issuer().is_err());
    }

    #[test]
    fn reject_other_parties_and_tenants() {
        let client = Uuid::new_v4();
        let tenant = Uuid::new_v4();
        for tid in [None, Some("common"), Some(client.to_string().as_str())] {
            assert!(Profile::Entra(tenant)
                .validate_claims(tid, None, client)
                .is_err());
        }
        assert!(Profile::Entra(tenant)
            .validate_claims(Some(&tenant.to_string()), None, client)
            .is_ok());
        assert!(Profile::Google
            .validate_claims(None, Some(&client.to_string()), client)
            .is_ok());
        assert!(Profile::Google
            .validate_claims(None, Some(&tenant.to_string()), client)
            .is_err());
        assert!(Profile::Google
            .validate_claims(Some(&tenant.to_string()), None, client)
            .is_err());
    }
}
