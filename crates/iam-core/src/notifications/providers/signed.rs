//! Services that authenticate a digest of each request with a private key.
use super::{has_text, judge, valid_label, Message, Outcome, Request, Response, Secret, Service};
use crate::notifications::{delivery::Clock, Denied};
use base64::{engine::general_purpose::STANDARD, Engine};
use ring::{digest, hmac, rand::SystemRandom, signature};
use rustls::pki_types::{pem::PemObject, PrivateKeyDer};
use serde_json::json;

fn sha256(data: &[u8]) -> digest::Digest {
    digest::digest(&digest::SHA256, data)
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Lowercase region name such as `eu-west-1`. It becomes one DNS label.
fn valid_region(region: &str) -> bool {
    valid_label(region)
        && region.contains('-')
        && region
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

pub struct AmazonSes {
    region: String,
    access_key: Secret,
    secret_key: Secret,
    session_token: Option<Secret>,
}

impl AmazonSes {
    /// Commercial AWS regions only. A temporary credential needs its token.
    pub fn new(
        region: &str,
        access_key: Secret,
        secret_key: Secret,
        session_token: Option<Secret>,
    ) -> Result<Self, Denied> {
        if !valid_region(region) {
            return Err(Denied);
        }
        Ok(Self {
            region: region.into(),
            access_key,
            secret_key,
            session_token,
        })
    }

    /// AWS Signature Version 4 with a fixed set of signed headers.
    fn sign(&self, request: &mut Request, clock: &Clock) {
        let time = clock.compact();
        let date = &time[..8];
        let mut canonical = format!(
            "POST\n{}\n\ncontent-type:application/json\nhost:{}\nx-amz-date:{time}\n",
            request.path, request.host
        );
        let mut signed = "content-type;host;x-amz-date".to_owned();
        request.headers.push(("X-Amz-Date", time.clone()));
        if let Some(token) = &self.session_token {
            canonical += &format!("x-amz-security-token:{}\n", token.expose());
            signed += ";x-amz-security-token";
            let token = token.expose().to_owned();
            request.headers.push(("X-Amz-Security-Token", token));
        }
        canonical += &format!("\n{signed}\n{}", hex(sha256(&request.body).as_ref()));
        let scope = format!("{date}/{}/ses/aws4_request", self.region);
        let text = format!(
            "AWS4-HMAC-SHA256\n{time}\n{scope}\n{}",
            hex(sha256(canonical.as_bytes()).as_ref())
        );
        let mac = |key: &[u8], data: &str| {
            hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), data.as_bytes())
        };
        let mut key = mac(format!("AWS4{}", self.secret_key.expose()).as_bytes(), date);
        for part in [self.region.as_str(), "ses", "aws4_request"] {
            key = mac(key.as_ref(), part);
        }
        let value = format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={}",
            self.access_key.expose(),
            hex(mac(key.as_ref(), &text).as_ref())
        );
        request.headers.push(("Authorization", value));
    }
}

pub struct AzureEmail {
    host: String,
    key: hmac::Key,
}

impl AzureEmail {
    /// `resource` is the endpoint name before `.communication.azure.com`,
    /// optionally with its geography, such as `contoso.europe`.
    pub fn new(resource: &str, access_key: &Secret) -> Result<Self, Denied> {
        let key = STANDARD.decode(access_key.expose()).map_err(|_| Denied)?;
        if key.is_empty() || !resource.split('.').all(valid_label) {
            return Err(Denied);
        }
        Ok(Self {
            host: format!("{resource}.communication.azure.com"),
            key: hmac::Key::new(hmac::HMAC_SHA256, &key),
        })
    }

    fn sign(&self, request: &mut Request, clock: &Clock) {
        let date = clock.http();
        let hash = STANDARD.encode(sha256(&request.body));
        let text = format!("POST\n{}\n{date};{};{hash}", request.path, request.host);
        let signature = STANDARD.encode(hmac::sign(&self.key, text.as_bytes()));
        request.headers.extend([
            ("x-ms-date", date),
            ("x-ms-content-sha256", hash),
            (
                "Authorization",
                format!(
                    "HMAC-SHA256 SignedHeaders=x-ms-date;host;x-ms-content-sha256&Signature={signature}"
                ),
            ),
        ]);
    }
}

pub struct OracleIdentity {
    pub tenancy: Secret,
    pub user: Secret,
    pub fingerprint: Secret,
}

pub struct OracleEmail {
    host: String,
    compartment: String,
    key_id: String,
    key: signature::RsaKeyPair,
}

impl OracleEmail {
    /// Commercial realm only. `pem` is an unencrypted RSA key of at least
    /// 2048 bits, in PKCS#8 or PKCS#1 form.
    pub fn new(
        region: &str,
        compartment: &str,
        identity: &OracleIdentity,
        pem: &[u8],
    ) -> Result<Self, Denied> {
        let key_id = [&identity.tenancy, &identity.user, &identity.fingerprint]
            .map(Secret::expose)
            .join("/");
        if !valid_region(region) || compartment.is_empty() || key_id.contains(['"', '\\']) {
            return Err(Denied);
        }
        let key = match PrivateKeyDer::from_pem_slice(pem).map_err(|_| Denied)? {
            PrivateKeyDer::Pkcs8(der) => signature::RsaKeyPair::from_pkcs8(der.secret_pkcs8_der()),
            PrivateKeyDer::Pkcs1(der) => signature::RsaKeyPair::from_der(der.secret_pkcs1_der()),
            _ => return Err(Denied),
        };
        Ok(Self {
            host: format!("cell0.submit.email.{region}.oci.oraclecloud.com"),
            compartment: compartment.into(),
            key_id,
            key: key.map_err(|_| Denied)?,
        })
    }

    fn sign(&self, request: &mut Request, clock: &Clock) -> Option<()> {
        let date = clock.http();
        let hash = STANDARD.encode(sha256(&request.body));
        let text = signing_text(request, &date, &hash);
        let mut signature = vec![0; self.key.public().modulus_len()];
        self.key
            .sign(
                &signature::RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                text.as_bytes(),
                &mut signature,
            )
            .ok()?;
        let value = format!(
            "Signature version=\"1\",keyId=\"{}\",algorithm=\"rsa-sha256\",headers=\"date \
             (request-target) host content-length content-type x-content-sha256\",signature=\"{}\"",
            self.key_id,
            STANDARD.encode(signature)
        );
        request.headers.extend([
            ("Date", date),
            ("x-content-sha256", hash),
            ("Authorization", value),
        ]);
        Some(())
    }
}

fn signing_text(request: &Request, date: &str, hash: &str) -> String {
    format!(
        "date: {date}\n(request-target): post {}\nhost: {}\ncontent-length: {}\n\
         content-type: application/json\nx-content-sha256: {hash}",
        request.path,
        request.host,
        request.body.len()
    )
}

fn unsigned(host: &str, path: &str, body: serde_json::Value) -> Request {
    Request {
        host: host.into(),
        path: path.into(),
        headers: vec![("Content-Type", "application/json".into())],
        body: body.to_string().into_bytes(),
    }
}

impl Service for AmazonSes {
    fn request(&self, m: &Message) -> Option<Request> {
        let body = json!({
            "FromEmailAddress": m.from.as_str(),
            "Destination": {"ToAddresses": [m.to.as_str()]},
            "Content": {"Simple": {
                "Subject": {"Charset": "UTF-8", "Data": m.subject},
                "Body": {"Html": {"Charset": "UTF-8", "Data": m.html}}
            }},
            "EmailTags": [{"Name": "authika_ref", "Value": m.reference}]
        });
        let host = format!("email.{}.amazonaws.com", self.region);
        let mut request = unsigned(&host, "/v2/email/outbound-emails", body);
        self.sign(&mut request, &Clock::new(m.now));
        Some(request)
    }

    fn verdict(&self, response: &Response) -> Outcome {
        judge(response, |value| has_text(&value["MessageId"]))
    }
}

impl Service for AzureEmail {
    fn request(&self, m: &Message) -> Option<Request> {
        let body = json!({
            "senderAddress": m.from.as_str(),
            "content": {"subject": m.subject, "html": m.html},
            "recipients": {"to": [{"address": m.to.as_str()}]}
        });
        let path = "/emails:send?api-version=2025-09-01";
        let mut request = unsigned(&self.host, path, body);
        let operation = ("Operation-Id", m.reference.to_string());
        request.headers.push(operation);
        self.sign(&mut request, &Clock::new(m.now));
        Some(request)
    }

    /// Success only means that the service accepted a background operation.
    fn verdict(&self, response: &Response) -> Outcome {
        judge(response, |value| match value["status"].as_str()? {
            "NotStarted" | "Running" | "Succeeded" => Some(true),
            "Failed" | "Canceled" => Some(false),
            _ => None,
        })
    }
}

impl Service for OracleEmail {
    fn request(&self, m: &Message) -> Option<Request> {
        let body = json!({
            "sender": {
                "senderAddress": {"email": m.from.as_str()},
                "compartmentId": self.compartment
            },
            "recipients": {"to": [{"email": m.to.as_str()}]},
            "subject": m.subject,
            "bodyHtml": m.html,
            "messageId": format!("{}@{}", m.reference, m.from.domain())
        });
        let mut request = unsigned(&self.host, "/20220926/actions/submitEmail", body);
        self.sign(&mut request, &Clock::new(m.now))?;
        Some(request)
    }

    /// The only recipient is either accepted or on the suppression list.
    fn verdict(&self, response: &Response) -> Outcome {
        judge(response, |value| {
            has_text(&value["messageId"])?;
            has_text(&value["envelopeId"])?;
            Some(value["suppressedRecipients"].as_array()?.is_empty())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    /// 2015-08-30 12:36:00 UTC
    fn clock() -> Clock {
        Clock::new(UNIX_EPOCH + Duration::from_secs(1_440_938_160))
    }

    fn request(host: &str, path: &str) -> Request {
        Request {
            host: host.into(),
            path: path.into(),
            headers: Vec::new(),
            body: b"{}".to_vec(),
        }
    }

    fn header<'a>(request: &'a Request, name: &str) -> &'a str {
        let mut headers = request.headers.iter();
        &headers.find(|(header, _)| *header == name).unwrap().1
    }

    /// Expected values were computed with the vendor's botocore 1.45.8.
    #[test]
    fn aws_signature_matches_the_vendor_client() {
        let secret = |value| Secret::new(value).unwrap();
        for (token, signed, signature) in [
            (
                None,
                "content-type;host;x-amz-date",
                "d530369537e0ce1f645d302d2d186c0f02955abc06ea2b889d278c16dfe6c46d",
            ),
            (
                Some(secret("synthetic-session")),
                "content-type;host;x-amz-date;x-amz-security-token",
                "292a19091d96b213564f0718d48ffb53f21959e1fb1d0fd6935eef7b48de1416",
            ),
        ] {
            let (access, private) = (secret("synthetic-access"), secret("synthetic-secret"));
            let ses = AmazonSes::new("eu-west-1", access, private, token)
                .ok()
                .unwrap();
            let mut request = request("email.eu-west-1.amazonaws.com", "/v2/email/outbound-emails");
            ses.sign(&mut request, &clock());
            assert_eq!(
                header(&request, "Authorization"),
                format!(
                    "AWS4-HMAC-SHA256 Credential=synthetic-access/20150830/eu-west-1/ses/\
                     aws4_request, SignedHeaders={signed}, Signature={signature}"
                )
            );
        }
    }

    /// Expected values were computed with Python's hmac and hashlib modules
    /// from the string-to-sign in Microsoft's signing tutorial.
    #[test]
    fn azure_signature_matches_an_independent_calculation() {
        let key = Secret::new("c3ludGhldGljLWF6dXJlLWtleQ==").unwrap();
        let azure = AzureEmail::new("contoso", &key).ok().unwrap();
        let path = "/emails:send?api-version=2025-09-01";
        let mut request = request("contoso.communication.azure.com", path);
        azure.sign(&mut request, &clock());
        assert_eq!(
            header(&request, "x-ms-date"),
            "Sun, 30 Aug 2015 12:36:00 GMT"
        );
        assert_eq!(
            header(&request, "x-ms-content-sha256"),
            "RBNvo1WzZ4oRRq0W9+hknpT7T8If536DEMBg9hyq/4o="
        );
        assert_eq!(
            header(&request, "Authorization"),
            "HMAC-SHA256 SignedHeaders=x-ms-date;host;x-ms-content-sha256&\
             Signature=UyywnjI0Acu1EShkc1MXzkIoq7Xp1sJrGGeU9YPvDJI="
        );
    }

    /// The text follows the POST example in Oracle's request signing guide.
    #[test]
    fn oracle_signing_text_matches_the_published_example() {
        let mut example = request(
            "iaas.us-phoenix-1.oraclecloud.com",
            "/20160918/volumeAttachments",
        );
        example.body = vec![b' '; 316];
        let hash = "V9Z20UJTvkvpJ50flBzKE32+6m2zJjweHpDMX/U4Uy0=";
        assert_eq!(
            signing_text(&example, "Thu, 05 Jan 2014 21:31:40 GMT", hash),
            "date: Thu, 05 Jan 2014 21:31:40 GMT\n\
             (request-target): post /20160918/volumeAttachments\n\
             host: iaas.us-phoenix-1.oraclecloud.com\n\
             content-length: 316\n\
             content-type: application/json\n\
             x-content-sha256: V9Z20UJTvkvpJ50flBzKE32+6m2zJjweHpDMX/U4Uy0="
        );
    }

    #[test]
    fn oracle_signature_verifies_with_the_public_key() {
        use aws_lc_rs::{encoding::AsDer, rsa::KeySize, signature::KeyPair};
        let pair = aws_lc_rs::rsa::KeyPair::generate(KeySize::Rsa2048).unwrap();
        let label = "PRIVATE KEY";
        let pem = format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            STANDARD.encode(pair.as_der().unwrap().as_ref())
        );
        let identity = OracleIdentity {
            tenancy: Secret::new("t").unwrap(),
            user: Secret::new("u").unwrap(),
            fingerprint: Secret::new("aa:bb").unwrap(),
        };
        let oracle = OracleEmail::new("eu-paris-1", "c", &identity, pem.as_bytes())
            .ok()
            .unwrap();
        let mut request = request(&oracle.host, "/20220926/actions/submitEmail");
        oracle.sign(&mut request, &clock()).unwrap();
        let value = header(&request, "Authorization");
        assert!(value.starts_with(
            "Signature version=\"1\",keyId=\"t/u/aa:bb\",algorithm=\"rsa-sha256\",headers=\"date \
             (request-target) host content-length content-type x-content-sha256\",signature=\""
        ));
        let signature = value.rsplit("signature=\"").next().unwrap();
        let signature = STANDARD.decode(signature.trim_end_matches('"')).unwrap();
        let date = header(&request, "Date").to_owned();
        let hash = header(&request, "x-content-sha256").to_owned();
        let text = signing_text(&request, &date, &hash);
        let key = signature::UnparsedPublicKey::new(
            &signature::RSA_PKCS1_2048_8192_SHA256,
            pair.public_key().as_ref(),
        );
        key.verify(text.as_bytes(), &signature).unwrap();
        assert!(key.verify(b"other", &signature).is_err());
    }
}
