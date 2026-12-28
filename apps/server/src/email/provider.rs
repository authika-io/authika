//! Loads one mail account from the JSON file named by AUTHIKA_EMAIL_FILE.
//! Errors name a field but never include its value.
use iam_core::notifications::{
    delivery::{Address, Route, Secret},
    http::Https,
    providers::*,
    smtp::{Login, Security, Server, Smtp, Trust},
    Denied, Provider,
};
use iam_core::postgres::email::Recipient;
use serde_json::{Map, Value};
use std::{path::Path, sync::Arc};
use uuid::Uuid;

const LARGEST: u64 = 64 * 1024;

pub enum Channel {
    Smtp(Arc<Server>),
    Api(Arc<dyn Service>, Trust),
}

/// Fields that were not read yet.
struct Fields(Map<String, Value>);

impl Fields {
    fn optional(&mut self, name: &str) -> Result<Option<String>, String> {
        match self.0.remove(name) {
            None => Ok(None),
            Some(Value::String(value)) if !value.is_empty() => Ok(Some(value)),
            Some(_) => Err(format!("AUTHIKA_EMAIL_FILE: {name} must be a text value")),
        }
    }

    fn text(&mut self, name: &str) -> Result<String, String> {
        self.optional(name)?
            .ok_or_else(|| format!("AUTHIKA_EMAIL_FILE: {name} is missing"))
    }

    fn secret(&mut self, name: &str) -> Result<Secret, String> {
        Secret::new(&self.text(name)?).map_err(|_| invalid(name))
    }

    fn number<T: TryFrom<u64>>(&mut self, name: &str) -> Result<T, String> {
        self.0
            .remove(name)
            .and_then(|value| value.as_u64())
            .filter(|value| *value > 0)
            .and_then(|value| T::try_from(value).ok())
            .ok_or_else(|| invalid(name))
    }

    /// The choice must be explicit, because it decides where personal data goes.
    fn choice<T>(
        &mut self,
        name: &str,
        known: impl IntoIterator<Item = (&'static str, T)>,
    ) -> Result<T, String> {
        let value = self.text(name)?;
        known
            .into_iter()
            .find(|(option, _)| *option == value)
            .map(|(_, choice)| choice)
            .ok_or_else(|| invalid(name))
    }

    /// A file next to the settings, so that keys and certificates stay in PEM.
    fn file(&mut self, name: &str) -> Result<Option<Vec<u8>>, String> {
        self.optional(name)?
            .map(|path| read(Path::new(&path)).ok_or_else(|| invalid(name)))
            .transpose()
    }
}

fn invalid(name: &str) -> String {
    format!("AUTHIKA_EMAIL_FILE: {name} is not valid")
}

fn read(path: &Path) -> Option<Vec<u8>> {
    use std::io::Read;
    if !path.is_absolute() {
        return None;
    }
    let mut content = Vec::new();
    let file = std::fs::File::open(path).ok()?;
    file.take(LARGEST + 1).read_to_end(&mut content).ok()?;
    (content.len() as u64 <= LARGEST).then_some(content)
}

fn smtp(fields: &mut Fields, trust: Option<Trust>) -> Result<Server, String> {
    let system = || trust.map_or_else(|| Trust::system().map_err(|_| no_trust()), Ok);
    let security = match fields.text("security")?.as_str() {
        "starttls" => Security::StartTls(system()?),
        "tls" => Security::Implicit(system()?),
        "local" => Security::LoopbackPlaintext,
        _ => return Err(invalid("security")),
    };
    let login = match fields.optional("username")? {
        None => None,
        Some(username) => Some(Login {
            username: Secret::new(&username).map_err(|_| invalid("username"))?,
            password: fields.secret("password")?,
        }),
    };
    Ok(Server {
        host: fields.text("host")?,
        port: fields.number("port")?,
        security,
        login,
    })
}

fn no_trust() -> String {
    "AUTHIKA_EMAIL_FILE: this system has no certificate authorities. Set ca_file".into()
}

fn service(name: &str, fields: &mut Fields) -> Result<Arc<dyn Service>, String> {
    Ok(match name {
        "brevo" => Arc::new(Brevo {
            key: fields.secret("key")?,
        }),
        "sendgrid" => Arc::new(SendGrid {
            key: fields.secret("key")?,
            region: fields.choice(
                "region",
                [
                    ("global", SendGridRegion::Global),
                    ("eu", SendGridRegion::Eu),
                ],
            )?,
        }),
        "ses" => Arc::new(
            AmazonSes::new(
                &fields.text("region")?,
                fields.secret("access_key")?,
                fields.secret("secret_key")?,
                match fields.optional("session_token")? {
                    None => None,
                    Some(token) => Some(Secret::new(&token).map_err(|_| invalid("session_token"))?),
                },
            )
            .map_err(|_| invalid("region"))?,
        ),
        "mailgun" => Arc::new(
            Mailgun::new(
                fields.secret("key")?,
                fields.choice(
                    "region",
                    [
                        ("us", MailgunRegion::Us),
                        ("eu", MailgunRegion::Eu),
                        ("au", MailgunRegion::Au),
                    ],
                )?,
                &fields.text("domain")?,
            )
            .map_err(|_| invalid("domain"))?,
        ),
        "postmark" => Arc::new(Postmark {
            token: fields.secret("key")?,
        }),
        "resend" => Arc::new(Resend {
            key: fields.secret("key")?,
        }),
        "mailjet" => Arc::new(Mailjet {
            key: fields.secret("key")?,
            secret: fields.secret("secret")?,
        }),
        "sparkpost" => Arc::new(SparkPost {
            key: fields.secret("key")?,
            region: fields.choice(
                "region",
                [("us", SparkPostRegion::Us), ("eu", SparkPostRegion::Eu)],
            )?,
        }),
        "mailersend" => Arc::new(MailerSend {
            token: fields.secret("key")?,
        }),
        "elastic-email" => Arc::new(ElasticEmailV5 {
            key: fields.secret("key")?,
        }),
        "elastic-email-v4" => Arc::new(ElasticEmail {
            key: fields.secret("key")?,
        }),
        "smtp2go" => Arc::new(Smtp2Go {
            key: fields.secret("key")?,
            region: fields.choice(
                "region",
                [
                    ("global", Smtp2GoRegion::Global),
                    ("us", Smtp2GoRegion::Us),
                    ("eu", Smtp2GoRegion::Eu),
                    ("eu2", Smtp2GoRegion::Eu2),
                    ("au", Smtp2GoRegion::Au),
                ],
            )?,
        }),
        "zeptomail" => Arc::new(ZeptoMail {
            key: fields.secret("key")?,
            data_center: fields.choice(
                "region",
                [
                    ("us", ZohoDataCenter::Us),
                    ("eu", ZohoDataCenter::Eu),
                    ("au", ZohoDataCenter::Au),
                    ("in", ZohoDataCenter::In),
                    ("ca", ZohoDataCenter::Ca),
                    ("jp", ZohoDataCenter::Jp),
                    ("ae", ZohoDataCenter::Ae),
                    ("sg", ZohoDataCenter::Sg),
                    ("uk", ZohoDataCenter::Uk),
                    ("sa", ZohoDataCenter::Sa),
                ],
            )?,
        }),
        "mailchimp" => Arc::new(MailchimpTransactional {
            key: fields.secret("key")?,
        }),
        "scaleway" => Arc::new(Scaleway {
            key: fields.secret("key")?,
            project: fields
                .text("project")?
                .parse()
                .map_err(|_| invalid("project"))?,
        }),
        "azure" => Arc::new(
            AzureEmail::new(&fields.text("resource")?, &fields.secret("key")?)
                .map_err(|_| invalid("resource or key"))?,
        ),
        "oracle" => Arc::new(
            OracleEmail::new(
                &fields.text("region")?,
                &fields.text("compartment")?,
                &OracleIdentity {
                    tenancy: fields.secret("tenancy")?,
                    user: fields.secret("user")?,
                    fingerprint: fields.secret("fingerprint")?,
                },
                &fields
                    .file("key_file")?
                    .ok_or_else(|| invalid("key_file"))?,
            )
            .map_err(|_| invalid("region, compartment, identity or key_file"))?,
        ),
        "mailtrap" => Arc::new(Mailtrap {
            token: fields.secret("key")?,
        }),
        "sendpulse" => Arc::new(SendPulse {
            key: fields.secret("key")?,
        }),
        "socketlabs" => Arc::new(SocketLabs {
            server: fields.number("server")?,
            key: fields.secret("key")?,
            host: fields.choice(
                "host",
                [
                    ("classic", SocketLabsHost::Classic),
                    ("cx", SocketLabsHost::Cx),
                ],
            )?,
        }),
        "plunk" => Arc::new(Plunk {
            key: fields.secret("key")?,
        }),
        _ => return Err(invalid("provider")),
    })
}

impl Channel {
    pub fn load(path: &Path) -> Result<Self, String> {
        let content = read(path).ok_or(
            "AUTHIKA_EMAIL_FILE must be the absolute path of a readable file of at most 64 KiB",
        )?;
        Self::parse(&content)
    }

    fn parse(content: &[u8]) -> Result<Self, String> {
        // The parser's own message could quote a credential.
        let Ok(Value::Object(fields)) = serde_json::from_slice(content) else {
            return Err("AUTHIKA_EMAIL_FILE must contain one JSON object".into());
        };
        let mut fields = Fields(fields);
        let name = fields.text("provider")?;
        let trust = fields
            .file("ca_file")?
            .map(|text| Trust::pem(&text).map_err(|_| invalid("ca_file")))
            .transpose()?;
        let channel = if name == "smtp" {
            let server = Arc::new(smtp(&mut fields, trust)?);
            // Fail now rather than on the first message.
            let sender = Address::new("check@example.invalid").map_err(|_| invalid("host"))?;
            Smtp::new(
                Route::new(Uuid::from_u128(1), sender, Nobody).map_err(|_| invalid("host"))?,
                server.clone(),
            )
            .map_err(|_| invalid("host, security or username"))?;
            Self::Smtp(server)
        } else {
            let service = service(&name, &mut fields)?;
            let trust = match trust {
                Some(trust) => trust,
                None => Trust::system().map_err(|_| no_trust())?,
            };
            Self::Api(service, trust)
        };
        // A misspelled option must not be ignored. Its name could be a
        // misplaced credential, so do not repeat it.
        if !fields.0.is_empty() {
            return Err(
                "AUTHIKA_EMAIL_FILE contains a field that this provider does not use".into(),
            );
        }
        Ok(channel)
    }

    pub fn provider(
        &self,
        realm: Uuid,
        sender: Address,
        recipient: Recipient,
    ) -> Result<Box<dyn Provider>, Denied> {
        let route = Route::new(realm, sender, recipient)?;
        Ok(match self {
            Self::Smtp(server) => Box::new(Smtp::new(route, server.clone())?),
            Self::Api(service, trust) => Box::new(Adapter::new(
                route,
                service.clone(),
                Https::new(trust.clone()),
            )),
        })
    }
}

/// Only for the check of the SMTP settings at start.
struct Nobody;

impl iam_core::notifications::delivery::Directory for Nobody {
    fn resolve(
        &self,
        _: Uuid,
        _: Uuid,
        _: std::time::Instant,
    ) -> Result<Address, iam_core::notifications::delivery::Unresolved> {
        Err(iam_core::notifications::delivery::Unresolved::Missing)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A throwaway authority, so that no test needs a system trust store.
    fn load(mut value: Value) -> Result<Channel, String> {
        let ca = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/email/ca.pem");
        if value["security"] != "local" {
            value["ca_file"] = ca.into();
        }
        Channel::parse(value.to_string().as_bytes())
    }

    fn error(value: Value) -> String {
        match load(value) {
            Ok(_) => panic!("accepted"),
            Err(error) => error,
        }
    }

    fn accounts() -> Vec<Value> {
        let simple = [
            "brevo",
            "postmark",
            "resend",
            "mailersend",
            "elastic-email",
            "elastic-email-v4",
            "mailchimp",
            "mailtrap",
            "sendpulse",
            "plunk",
        ];
        let regional = ["sendgrid", "sparkpost", "smtp2go", "zeptomail"];
        let mut all: Vec<Value> = simple
            .iter()
            .map(|name| json!({"provider": name, "key": "synthetic-key"}))
            .collect();
        all.extend(
            regional
                .iter()
                .map(|name| json!({"provider": name, "key": "synthetic-key", "region": "eu"})),
        );
        all.extend([
            json!({"provider": "smtp", "host": "mail.example.test", "port": 587, "security": "starttls",
                   "username": "u", "password": "synthetic-key"}),
            json!({"provider": "smtp", "host": "mail.example.test", "port": 465, "security": "tls"}),
            json!({"provider": "smtp", "host": "localhost", "port": 1025, "security": "local"}),
            json!({"provider": "ses", "region": "eu-west-1", "access_key": "a", "secret_key": "synthetic-key"}),
            json!({"provider": "mailgun", "key": "synthetic-key", "region": "eu", "domain": "mg.example.test"}),
            json!({"provider": "mailjet", "key": "a", "secret": "synthetic-key"}),
            json!({"provider": "scaleway", "key": "synthetic-key",
                   "project": "00000000-0000-4000-8000-000000000001"}),
            json!({"provider": "azure", "resource": "contoso.europe", "key": "c3ludGhldGlj"}),
            json!({"provider": "socketlabs", "server": 7, "key": "synthetic-key", "host": "cx"}),
        ]);
        all
    }

    #[test]
    fn every_provider_loads_from_its_fields() {
        for account in accounts() {
            assert!(load(account.clone()).is_ok(), "{account}");
        }
    }

    #[test]
    fn missing_and_unknown_fields_stop_the_start() {
        for account in accounts() {
            let fields = account.as_object().unwrap();
            for name in fields.keys().filter(|name| *name != "username") {
                // Without a password a login is refused, never sent in part.
                let mut less = fields.clone();
                less.remove(name);
                assert!(load(less.into()).is_err(), "{account} without {name}");
            }
            let mut more = account.clone();
            more["synthetic-private"] = json!("synthetic-key");
            assert!(!error(more).contains("synthetic"));
        }
    }

    #[test]
    fn errors_never_repeat_a_value() {
        for value in [
            json!({"provider": "synthetic-private"}),
            json!({"provider": "brevo", "key": "synthetic private"}),
            json!({"provider": "brevo", "key": ["synthetic-private"]}),
            json!({"provider": "sendgrid", "key": "synthetic-private", "region": "synthetic-private"}),
            json!({"provider": "ses", "region": "synthetic_private", "access_key": "a", "secret_key": "b"}),
            json!({"provider": "smtp", "host": "synthetic private", "port": 1, "security": "tls"}),
            json!({"provider": "smtp", "host": "mail.example.test", "port": 0, "security": "tls"}),
            json!({"provider": "smtp", "host": "mail.example.test", "port": 70000, "security": "tls"}),
            json!({"provider": "smtp", "host": "mail.example.test", "port": 25, "security": "none"}),
            // Plain text only to this machine, and never with a password.
            json!({"provider": "smtp", "host": "mail.example.test", "port": 25, "security": "local"}),
            json!({"provider": "smtp", "host": "localhost", "port": 25, "security": "local",
                   "username": "u", "password": "synthetic-private"}),
        ] {
            let error = error(value);
            assert!(
                error.starts_with("AUTHIKA_EMAIL_FILE") && !error.contains("synthetic"),
                "{error}"
            );
        }
        for text in ["", "[]", "{\"key\": synthetic-private}"] {
            let error = Channel::parse(text.as_bytes()).err().unwrap();
            assert!(!error.contains("synthetic"));
        }
        assert!(Channel::load(Path::new("relative.json")).is_err());
    }
}
