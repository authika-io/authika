//! Adapters for hosted mail APIs. Each service only maps a notice to one
//! request and one response to an outcome. See docs/m2-email-providers.md.
use super::{
    delivery::{valid_domain, valid_label, Directory, Message, Route, Secret},
    http::{Failure, Request, Response, Transport},
    Denied, Email, Key, Lookup, Outcome, Provider,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::{sync::Arc, time::Instant};

mod signed;
pub use signed::{AmazonSes, AzureEmail, OracleEmail, OracleIdentity};

pub trait Service: Send + Sync {
    /// None means that this service cannot represent the message.
    fn request(&self, message: &Message) -> Option<Request>;
    fn verdict(&self, response: &Response) -> Outcome;
}

/// One loaded provider account can serve the routes of several realms.
impl Service for Arc<dyn Service> {
    fn request(&self, message: &Message) -> Option<Request> {
        (**self).request(message)
    }

    fn verdict(&self, response: &Response) -> Outcome {
        (**self).verdict(response)
    }
}

/// One realm, one sender and one provider account.
///
/// A message can contain a password reset link. Where the provider documents a
/// switch, the request turns off click tracking, which would rewrite the link.
pub struct Adapter<D, T> {
    route: Route<D>,
    service: Box<dyn Service>,
    transport: T,
}

impl<D: Directory, T: Transport> Adapter<D, T> {
    pub fn new(route: Route<D>, service: impl Service + 'static, transport: T) -> Self {
        Self {
            route,
            service: Box::new(service),
            transport,
        }
    }
}

impl<D: Directory, T: Transport> Provider for Adapter<D, T> {
    fn send(&self, email: Email) -> Outcome {
        let message = match self.route.message(&email) {
            Ok(message) => message,
            Err(outcome) => return outcome,
        };
        let Some(request) = self.service.request(&message) else {
            return Outcome::Permanent;
        };
        match self.transport.post(&request, email.deadline) {
            Ok(response) => self.service.verdict(&response),
            Err(Failure::Unsent) => Outcome::Transient,
            Err(Failure::Ambiguous) => Outcome::Unknown,
        }
    }

    /// No provider documents an immediately consistent query that can prove
    /// non-delivery, so an ambiguous send is never released for retry.
    fn lookup(&self, _: Key, _: Instant) -> Lookup {
        Lookup::Unknown
    }
}

/// Outcome of a response without a success status. Only an explicit throttle
/// is retried. A conflict or server error can follow an accepted message.
fn refused(status: u16) -> Outcome {
    match status {
        429 => Outcome::Transient,
        408 | 409 | 500.. => Outcome::Unknown,
        _ => Outcome::Permanent,
    }
}

/// `accepted` returns None unless the body proves either result.
fn judge(response: &Response, accepted: impl FnOnce(&Value) -> Option<bool>) -> Outcome {
    if !(200..300).contains(&response.status) {
        return refused(response.status);
    }
    match body(response).as_ref().and_then(accepted) {
        Some(true) => Outcome::Accepted,
        Some(false) => Outcome::Permanent,
        None => Outcome::Unknown,
    }
}

fn body(response: &Response) -> Option<Value> {
    serde_json::from_slice(&response.body).ok()
}

fn has_text(value: &Value) -> Option<bool> {
    value.as_str().filter(|text| !text.is_empty()).map(|_| true)
}

fn post(host: &str, path: &str, credential: (&'static str, String), body: Value) -> Request {
    Request {
        host: host.into(),
        path: path.into(),
        headers: vec![credential, ("Content-Type", "application/json".into())],
        body: body.to_string().into_bytes(),
    }
}

fn bearer(key: &Secret) -> (&'static str, String) {
    ("Authorization", format!("Bearer {}", key.expose()))
}

fn basic(username: &str, password: &Secret) -> (&'static str, String) {
    let pair = STANDARD.encode(format!("{username}:{}", password.expose()));
    ("Authorization", format!("Basic {pair}"))
}

fn idempotent(mut request: Request, message: &Message) -> Request {
    let key = message.reference.to_string();
    request.headers.push(("Idempotency-Key", key));
    request
}

pub struct Brevo {
    pub key: Secret,
}

pub enum SendGridRegion {
    Global,
    /// Requires an EU subuser and IP address.
    Eu,
}

pub struct SendGrid {
    pub key: Secret,
    pub region: SendGridRegion,
}

pub enum MailgunRegion {
    Us,
    Eu,
    /// Contract accounts only.
    Au,
}

pub struct Mailgun {
    key: Secret,
    region: MailgunRegion,
    domain: String,
}

impl Mailgun {
    pub fn new(key: Secret, region: MailgunRegion, domain: &str) -> Result<Self, Denied> {
        valid_domain(domain)
            .then(|| Self {
                key,
                region,
                domain: domain.into(),
            })
            .ok_or(Denied)
    }
}

pub struct Postmark {
    pub token: Secret,
}

pub struct Resend {
    pub key: Secret,
}

pub struct Mailjet {
    pub key: Secret,
    pub secret: Secret,
}

pub enum SparkPostRegion {
    Us,
    Eu,
}

pub struct SparkPost {
    pub key: Secret,
    pub region: SparkPostRegion,
}

pub struct MailerSend {
    pub token: Secret,
}

pub struct ElasticEmail {
    pub key: Secret,
}

/// Uses the v5 endpoint and response envelope. Keep v4 callers opt-in.
pub struct ElasticEmailV5 {
    pub key: Secret,
}

pub enum Smtp2GoRegion {
    /// Routed by request origin. Prefer an explicit region.
    Global,
    Us,
    Eu,
    /// Hosted only in the European Economic Area.
    Eu2,
    Au,
}

pub struct Smtp2Go {
    pub key: Secret,
    pub region: Smtp2GoRegion,
}

/// Zoho serves the former ZeptoMail API from these CPaaS hosts.
pub enum ZohoDataCenter {
    Us,
    Eu,
    Au,
    In,
    Ca,
    Jp,
    Ae,
    Sg,
    Uk,
    Sa,
}

pub struct ZeptoMail {
    pub key: Secret,
    pub data_center: ZohoDataCenter,
}

pub struct MailchimpTransactional {
    pub key: Secret,
}

/// Only the fr-par region offers this service.
pub struct Scaleway {
    pub key: Secret,
    pub project: uuid::Uuid,
}

pub struct Mailtrap {
    pub token: Secret,
}

/// Uses a static API key, not the OAuth client credentials flow.
pub struct SendPulse {
    pub key: Secret,
}

pub enum SocketLabsHost {
    /// Default of the vendor's own client libraries.
    Classic,
    /// Host in the current version 2 guide.
    Cx,
}

pub struct SocketLabs {
    pub server: u32,
    pub key: Secret,
    pub host: SocketLabsHost,
}

pub struct Plunk {
    pub key: Secret,
}

impl Service for Brevo {
    fn request(&self, m: &Message) -> Option<Request> {
        let body = json!({
            "sender": {"email": m.from.as_str()},
            "to": [{"email": m.to.as_str()}],
            "subject": m.subject,
            "htmlContent": m.html,
            "headers": {"idempotencyKey": m.reference}
        });
        let credential = ("api-key", self.key.expose().into());
        Some(post("api.brevo.com", "/v3/smtp/email", credential, body))
    }

    fn verdict(&self, response: &Response) -> Outcome {
        // The same key was accepted within the last 30 minutes.
        let duplicate =
            || body(response).is_some_and(|value| value["code"] == "duplicate_parameter");
        if response.status == 400 && duplicate() {
            return Outcome::Unknown;
        }
        judge(response, |value| has_text(&value["messageId"]))
    }
}

impl Service for SendGrid {
    fn request(&self, m: &Message) -> Option<Request> {
        let host = match self.region {
            SendGridRegion::Global => "api.sendgrid.com",
            SendGridRegion::Eu => "api.eu.sendgrid.com",
        };
        let body = json!({
            "personalizations": [{
                "to": [{"email": m.to.as_str()}],
                "custom_args": {"authika_ref": m.reference}
            }],
            "from": {"email": m.from.as_str()},
            "subject": m.subject,
            "content": [{"type": "text/html", "value": m.html}],
            "tracking_settings": {
                "click_tracking": {"enable": false, "enable_text": false},
                "open_tracking": {"enable": false}
            }
        });
        Some(post(host, "/v3/mail/send", bearer(&self.key), body))
    }

    /// Success has no body. Status 200 only validates a sandbox message.
    fn verdict(&self, response: &Response) -> Outcome {
        match response.status {
            202 => Outcome::Accepted,
            200..=299 => Outcome::Unknown,
            status => refused(status),
        }
    }
}

impl Service for Mailgun {
    fn request(&self, m: &Message) -> Option<Request> {
        let host = match self.region {
            MailgunRegion::Us => "api.mailgun.net",
            MailgunRegion::Eu => "api.eu.mailgun.net",
            MailgunRegion::Au => "api.au.mailgun.net",
        };
        let reference = m.reference.to_string();
        let boundary = format!("authika-{reference}");
        if m.html.contains(&boundary) {
            return None;
        }
        let mut form = String::new();
        for (name, value) in [
            ("from", m.from.as_str()),
            ("to", m.to.as_str()),
            ("subject", m.subject),
            ("html", m.html),
            ("o:tracking", "no"),
            ("v:authika_ref", &reference),
        ] {
            form += &format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
            );
        }
        form += &format!("--{boundary}--\r\n");
        let kind = format!("multipart/form-data; boundary={boundary}");
        Some(Request {
            host: host.into(),
            path: format!("/v3/{}/messages", self.domain),
            headers: vec![basic("api", &self.key), ("Content-Type", kind)],
            body: form.into_bytes(),
        })
    }

    fn verdict(&self, response: &Response) -> Outcome {
        // The recipient rate limit uses 420 instead of 429.
        if response.status == 420 {
            return Outcome::Transient;
        }
        judge(response, |value| has_text(&value["id"]))
    }
}

impl Service for Postmark {
    fn request(&self, m: &Message) -> Option<Request> {
        let body = json!({
            "From": m.from.as_str(),
            "To": m.to.as_str(),
            "Subject": m.subject,
            "HtmlBody": m.html,
            "TrackOpens": false,
            "TrackLinks": "None",
            "Metadata": {"authika_ref": m.reference}
        });
        let credential = ("X-Postmark-Server-Token", self.token.expose().into());
        Some(post("api.postmarkapp.com", "/email", credential, body))
    }

    fn verdict(&self, response: &Response) -> Outcome {
        judge(response, |value| Some(value["ErrorCode"].as_i64()? == 0))
    }
}

impl Service for Resend {
    fn request(&self, m: &Message) -> Option<Request> {
        let body = json!({
            "from": m.from.as_str(),
            "to": [m.to.as_str()],
            "subject": m.subject,
            "html": m.html
        });
        let request = post("api.resend.com", "/emails", bearer(&self.key), body);
        Some(idempotent(request, m))
    }

    fn verdict(&self, response: &Response) -> Outcome {
        judge(response, |value| has_text(&value["id"]))
    }
}

impl Service for Mailjet {
    fn request(&self, m: &Message) -> Option<Request> {
        let body = json!({"Messages": [{
            "From": {"Email": m.from.as_str()},
            "To": [{"Email": m.to.as_str()}],
            "Subject": m.subject,
            "HTMLPart": m.html,
            "TrackOpens": "disabled",
            "TrackClicks": "disabled",
            "CustomID": m.reference
        }]});
        let credential = basic(self.key.expose(), &self.secret);
        Some(post("api.mailjet.com", "/v3.1/send", credential, body))
    }

    fn verdict(&self, response: &Response) -> Outcome {
        judge(response, |value| {
            match value["Messages"][0]["Status"].as_str()? {
                "success" => Some(true),
                "error" => Some(false),
                _ => None,
            }
        })
    }
}

impl Service for SparkPost {
    fn request(&self, m: &Message) -> Option<Request> {
        let host = match self.region {
            SparkPostRegion::Us => "api.sparkpost.com",
            SparkPostRegion::Eu => "api.eu.sparkpost.com",
        };
        let body = json!({
            "options": {"transactional": true, "open_tracking": false, "click_tracking": false},
            "recipients": [{"address": {"email": m.to.as_str()}}],
            "content": {
                "from": {"email": m.from.as_str()},
                "subject": m.subject,
                "html": m.html
            }
        });
        let credential = ("Authorization", self.key.expose().into());
        let request = post(host, "/api/v1/transmissions", credential, body);
        Some(idempotent(request, m))
    }

    fn verdict(&self, response: &Response) -> Outcome {
        match response.status {
            // An account limit was exceeded and no message was sent.
            420 => Outcome::Transient,
            // Code 2000 reports validation errors on a created transmission.
            422 => match body(response).map(|value| value["errors"][0]["code"].clone()) {
                Some(code) if code == "2000" || code == 2000 => Outcome::Unknown,
                _ => Outcome::Permanent,
            },
            _ => judge(response, |value| {
                let count = |name: &str| value["results"][name].as_u64();
                match count("total_accepted_recipients")? {
                    0 if count("total_rejected_recipients")? > 0 => Some(false),
                    0 => None,
                    _ => Some(true),
                }
            }),
        }
    }
}

impl Service for MailerSend {
    fn request(&self, m: &Message) -> Option<Request> {
        let body = json!({
            "from": {"email": m.from.as_str()},
            "to": [{"email": m.to.as_str()}],
            "subject": m.subject,
            "html": m.html
        });
        let credential = bearer(&self.token);
        Some(post("api.mailersend.com", "/v1/email", credential, body))
    }

    /// The message ID is in a header. It is absent if nothing was sent.
    fn verdict(&self, response: &Response) -> Outcome {
        let identified = response
            .headers
            .iter()
            .any(|(name, value)| name == "x-message-id" && !value.is_empty());
        match response.status {
            421 => Outcome::Transient,
            202 if identified => Outcome::Accepted,
            _ => judge(response, |value| {
                (value["warnings"][0]["type"] == "ALL_SUPPRESSED").then_some(false)
            }),
        }
    }
}

impl Service for ElasticEmail {
    fn request(&self, m: &Message) -> Option<Request> {
        let body = json!({
            "Recipients": {"To": [m.to.as_str()]},
            "Content": {
                "From": m.from.as_str(),
                "Subject": m.subject,
                "Body": [{"ContentType": "HTML", "Content": m.html, "Charset": "utf-8"}]
            }
        });
        let credential = ("X-ElasticEmail-ApiKey", self.key.expose().into());
        let path = "/v4/emails/transactional";
        Some(idempotent(
            post("api.elasticemail.com", path, credential, body),
            m,
        ))
    }

    fn verdict(&self, response: &Response) -> Outcome {
        // A proxy can also return 503. Require the documented unsent result.
        if response.status == 503
            && body(response).is_some_and(|v| {
                v["Error"] == "Idempotency-Key could not be confirmed, retry later"
            })
        {
            return Outcome::Transient;
        }
        judge(response, |value| has_text(&value["TransactionID"]))
    }
}

impl Service for ElasticEmailV5 {
    fn request(&self, m: &Message) -> Option<Request> {
        let body = json!({
            "Recipients": {"To": [m.to.as_str()]},
            "Content": {
                "From": m.from.as_str(),
                "Subject": m.subject,
                "Body": [{"ContentType": "Html", "Content": m.html, "Charset": "utf-8"}]
            },
            "Options": {"TrackClicks": false, "TrackOpens": false}
        });
        let credential = ("X-Auth-Token", self.key.expose().into());
        let path = "/v5/emails/transactional";
        Some(idempotent(
            post("api.elasticemail.com", path, credential, body),
            m,
        ))
    }

    fn verdict(&self, response: &Response) -> Outcome {
        match response.status {
            202 => judge(response, |value| {
                if !matches!(value["state"].as_str()?, "Pending" | "Complete")
                    || !value["blockers"].as_array()?.is_empty()
                {
                    return None;
                }
                has_text(&value["data"]["TransactionId"])
            }),
            200..=299 => Outcome::Unknown,
            // A 503 may also mean api_outcome_unknown. Only retry a
            // confirmed refusal, preserving the original idempotency key.
            503 if body(response).is_some_and(|v| {
                matches!(
                    v["code"].as_str(),
                    Some("idempotency_key_unconfirmed" | "api_unavailable")
                )
            }) =>
            {
                Outcome::Transient
            }
            status => refused(status),
        }
    }
}

impl Service for Smtp2Go {
    fn request(&self, m: &Message) -> Option<Request> {
        let host = match self.region {
            Smtp2GoRegion::Global => "api.smtp2go.com",
            Smtp2GoRegion::Us => "us-api.smtp2go.com",
            Smtp2GoRegion::Eu => "eu-api.smtp2go.com",
            Smtp2GoRegion::Eu2 => "eu2-api.smtp2go.com",
            Smtp2GoRegion::Au => "au-api.smtp2go.com",
        };
        let body = json!({
            "sender": m.from.as_str(),
            "to": [m.to.as_str()],
            "subject": m.subject,
            "html_body": m.html
        });
        let credential = ("X-Smtp2go-Api-Key", self.key.expose().into());
        Some(post(host, "/v3/email/send", credential, body))
    }

    fn verdict(&self, response: &Response) -> Outcome {
        judge(response, |value| {
            let count = |name: &str| value["data"][name].as_u64();
            match (count("succeeded")?, count("failed")?) {
                (1.., 0) => Some(true),
                (0, 1..) => Some(false),
                _ => None,
            }
        })
    }
}

impl Service for ZeptoMail {
    fn request(&self, m: &Message) -> Option<Request> {
        let host = match self.data_center {
            ZohoDataCenter::Us => "cpaas.zoho.com",
            ZohoDataCenter::Eu => "cpaas.zoho.eu",
            ZohoDataCenter::Au => "cpaas.zoho.com.au",
            ZohoDataCenter::In => "cpaas.zoho.in",
            ZohoDataCenter::Ca => "cpaas.zohocloud.ca",
            ZohoDataCenter::Jp => "cpaas.zoho.jp",
            ZohoDataCenter::Ae => "cpaas.zoho.ae",
            ZohoDataCenter::Sg => "cpaas.zoho.sg",
            ZohoDataCenter::Uk => "cpaas.zoho.uk",
            ZohoDataCenter::Sa => "cpaas.zoho.sa",
        };
        let body = json!({
            "from": {"address": m.from.as_str()},
            "to": [{"email_address": {"address": m.to.as_str()}}],
            "subject": m.subject,
            "htmlbody": m.html,
            "track_opens": false,
            "track_clicks": false,
            "client_reference": m.reference
        });
        let value = format!("Zoho-enczapikey {}", self.key.expose());
        Some(post(host, "/v1.1/email", ("Authorization", value), body))
    }

    fn verdict(&self, response: &Response) -> Outcome {
        judge(response, |value| has_text(&value["data"][0]["code"]))
    }
}

impl Service for MailchimpTransactional {
    /// This API only accepts its key in the encrypted request body.
    fn request(&self, m: &Message) -> Option<Request> {
        let body = json!({
            "key": self.key.expose(),
            "message": {
                "from_email": m.from.as_str(),
                "to": [{"email": m.to.as_str()}],
                "subject": m.subject,
                "html": m.html,
                "track_opens": false,
                "track_clicks": false,
                "metadata": {"authika_ref": m.reference}
            }
        });
        Some(Request {
            host: "mandrillapp.com".into(),
            path: "/api/1.4/messages/send".into(),
            headers: vec![("Content-Type", "application/json".into())],
            body: body.to_string().into_bytes(),
        })
    }

    fn verdict(&self, response: &Response) -> Outcome {
        judge(response, |value| match value[0]["status"].as_str()? {
            "sent" | "queued" | "scheduled" => Some(true),
            "rejected" | "invalid" => Some(false),
            _ => None,
        })
    }
}

impl Service for Scaleway {
    fn request(&self, m: &Message) -> Option<Request> {
        let body = json!({
            "from": {"email": m.from.as_str()},
            "to": [{"email": m.to.as_str()}],
            "subject": m.subject,
            "text": m.subject,
            "html": m.html,
            "project_id": self.project,
            "additional_headers": [{"key": "X-Authika-Ref", "value": m.reference}]
        });
        let path = "/transactional-email/v1alpha1/regions/fr-par/emails";
        let credential = ("X-Auth-Token", self.key.expose().into());
        Some(post("api.scaleway.com", path, credential, body))
    }

    fn verdict(&self, response: &Response) -> Outcome {
        judge(response, |value| {
            let email = &value["emails"][0];
            has_text(&email["id"]).map(|_| email["status"] != "failed")
        })
    }
}

impl Service for Mailtrap {
    fn request(&self, m: &Message) -> Option<Request> {
        let body = json!({
            "from": {"email": m.from.as_str()},
            "to": [{"email": m.to.as_str()}],
            "subject": m.subject,
            "html": m.html,
            "custom_variables": {"authika_ref": m.reference}
        });
        let credential = bearer(&self.token);
        Some(post("send.api.mailtrap.io", "/api/send", credential, body))
    }

    fn verdict(&self, response: &Response) -> Outcome {
        judge(response, |value| value["success"].as_bool())
    }
}

impl Service for SendPulse {
    fn request(&self, m: &Message) -> Option<Request> {
        let body = json!({"email": {
            "from": {"name": m.from.as_str(), "email": m.from.as_str()},
            "to": [{"email": m.to.as_str()}],
            "subject": m.subject,
            "html": STANDARD.encode(m.html),
            "text": m.subject
        }});
        let credential = bearer(&self.key);
        Some(post("api.sendpulse.com", "/smtp/emails", credential, body))
    }

    fn verdict(&self, response: &Response) -> Outcome {
        judge(response, |value| value["result"].as_bool())
    }
}

impl Service for SocketLabs {
    fn request(&self, m: &Message) -> Option<Request> {
        if self.server == 0 || m.subject.chars().count() > 200 {
            return None;
        }
        let host = match self.host {
            SocketLabsHost::Classic => "inject.socketlabs.com",
            SocketLabsHost::Cx => "inject-cx.socketlabs.com",
        };
        // The vendor client sends its current 61-character keys as a bearer
        // token. The documented request body carries every older key.
        let current = matches!(
            self.key.expose().split_once('.'),
            Some((public, private)) if public.len() == 20 && private.len() == 40
        );
        let mut body = json!({
            "serverId": self.server,
            "Messages": [{
                "To": [{"emailAddress": m.to.as_str()}],
                "From": {"emailAddress": m.from.as_str()},
                "Subject": m.subject,
                "HtmlBody": m.html,
                "MessageId": m.reference
            }]
        });
        let mut headers = vec![("Content-Type", "application/json".into())];
        if current {
            headers.push(bearer(&self.key));
        } else {
            body["APIKey"] = self.key.expose().into();
        }
        Some(Request {
            host: host.into(),
            path: "/api/v1/email".into(),
            headers,
            body: body.to_string().into_bytes(),
        })
    }

    fn verdict(&self, response: &Response) -> Outcome {
        let code = body(response).map(|value| value["ErrorCode"].clone());
        if (200..300).contains(&response.status) && code.is_some_and(|code| code == "OverQuota") {
            return Outcome::Transient;
        }
        judge(response, |value| match value["ErrorCode"].as_str()? {
            "Success" if value["MessageResults"].as_array()?.is_empty() => Some(true),
            "InvalidAuthentication" | "NoValidRecipients" => Some(false),
            // Preserve ambiguous or unrecognized results for reconciliation.
            _ => None,
        })
    }
}

impl Service for Plunk {
    fn request(&self, m: &Message) -> Option<Request> {
        let body = json!({
            "to": m.to.as_str(),
            "from": m.from.as_str(),
            "subject": m.subject,
            "body": m.html
        });
        let request = post("next-api.useplunk.com", "/v1/send", bearer(&self.key), body);
        Some(idempotent(request, m))
    }

    fn verdict(&self, response: &Response) -> Outcome {
        judge(response, |value| value["success"].as_bool())
    }
}

#[cfg(test)]
mod tests;
