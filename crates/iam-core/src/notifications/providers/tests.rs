//! Shared contract suite. Every provider runs through every scenario with a
//! scripted transport. No test opens a socket or uses a real credential.
use super::*;
use crate::{
    notifications::{delivery::*, Intent, Language, Mailbox, Status, Template},
    realm::RealmState::Active,
};
use std::{
    collections::VecDeque,
    sync::{Barrier, Mutex},
    thread,
    time::Duration,
};
use uuid::Uuid;

const EAST: Uuid = Uuid::from_u128(1);
const WEST: Uuid = Uuid::from_u128(2);
const FROM: &str = "notices@example.test";
const TO: &str = "user@example.test";
const SUBJECT: &str = "Votre mot de passe a été modifié";
const HTML: &str = "<p>East</p><p>Votre mot de passe a été modifié</p>";

fn key() -> Secret {
    Secret::new("synthetic-key").unwrap()
}

type Reply = Result<Response, Failure>;

fn reply(status: u16, body: &str) -> Reply {
    Ok(Response {
        status,
        headers: Vec::new(),
        body: body.into(),
    })
}

#[derive(Default)]
struct Script {
    replies: Mutex<VecDeque<Reply>>,
    sent: Mutex<Vec<Request>>,
}

impl Transport for &Script {
    fn post(&self, request: &Request, deadline: Instant) -> Reply {
        assert!(deadline > Instant::now());
        self.sent.lock().unwrap().push(request.clone());
        self.replies.lock().unwrap().pop_front().unwrap()
    }
}

struct Book(fn() -> Result<Address, Unresolved>);

impl Directory for Book {
    fn resolve(&self, realm: Uuid, _: Uuid, _: Instant) -> Result<Address, Unresolved> {
        assert_eq!(realm, EAST);
        self.0()
    }
}

struct Boxed(Box<dyn Service>);

impl Service for Boxed {
    fn request(&self, message: &Message) -> Option<Request> {
        self.0.request(message)
    }
    fn verdict(&self, response: &Response) -> Outcome {
        self.0.verdict(response)
    }
}

fn route(book: fn() -> Result<Address, Unresolved>) -> Route<Book> {
    let sender = Address::new(FROM).ok().unwrap();
    Route::new(EAST, sender, Book(book)).ok().unwrap()
}

fn user() -> Result<Address, Unresolved> {
    Ok(Address::new(TO).ok().unwrap())
}

fn mailbox<'a>(case: &Case, script: &'a Script) -> Mailbox<Adapter<Book, &'a Script>> {
    let adapter = Adapter::new(route(user), Boxed((case.service)()), script);
    Mailbox::new(EAST, "East", Duration::from_secs(5), adapter).unwrap()
}

fn intent() -> Intent {
    Intent {
        key: Key {
            realm: EAST,
            intent: Uuid::new_v4(),
        },
        destination: Uuid::new_v4(),
        template: Template::PasswordChanged,
        language: Language::French,
        expires: Instant::now() + Duration::from_secs(60),
    }
}

/// How the provider learns the stable reference of one notice.
enum Stable {
    Header(&'static str),
    Body,
    Absent,
}

struct Case {
    name: &'static str,
    service: fn() -> Box<dyn Service>,
    host: &'static str,
    path: &'static str,
    /// Exact credential header. Signed services are checked separately.
    credential: Option<(&'static str, &'static str)>,
    stable: Stable,
    /// The complete JSON body, given the reference. None for a form body.
    body: fn(&str) -> Option<Value>,
    accepted: fn() -> Vec<Reply>,
    rejected: &'static [(u16, &'static str)],
    transient: &'static [(u16, &'static str)],
    ambiguous: &'static [(u16, &'static str)],
}

fn cases() -> Vec<Case> {
    vec![
        Case {
            name: "Brevo",
            service: || Box::new(Brevo { key: key() }),
            host: "api.brevo.com",
            path: "/v3/smtp/email",
            credential: Some(("api-key", "synthetic-key")),
            stable: Stable::Body,
            body: |id| {
                Some(json!({
                    "sender": {"email": FROM}, "to": [{"email": TO}], "subject": SUBJECT,
                    "htmlContent": HTML, "headers": {"idempotencyKey": id}
                }))
            },
            accepted: || vec![reply(201, r#"{"messageId":"<1@relay.example.test>"}"#)],
            rejected: &[(400, r#"{"code":"invalid_parameter"}"#)],
            transient: &[],
            // The same key was accepted within the last 30 minutes.
            ambiguous: &[(400, r#"{"code":"duplicate_parameter","message":"x"}"#)],
        },
        Case {
            name: "SendGrid",
            service: || {
                Box::new(SendGrid {
                    key: key(),
                    region: SendGridRegion::Eu,
                })
            },
            host: "api.eu.sendgrid.com",
            path: "/v3/mail/send",
            credential: Some(("Authorization", "Bearer synthetic-key")),
            stable: Stable::Body,
            body: |id| {
                Some(json!({
                    "personalizations": [{"to": [{"email": TO}], "custom_args": {"authika_ref": id}}],
                    "from": {"email": FROM}, "subject": SUBJECT,
                    "content": [{"type": "text/html", "value": HTML}],
                    "tracking_settings": {
                        "click_tracking": {"enable": false, "enable_text": false},
                        "open_tracking": {"enable": false}
                    }
                }))
            },
            accepted: || vec![reply(202, "")],
            rejected: &[(413, "{}")],
            transient: &[],
            // Status 200 only validates a message in sandbox mode.
            ambiguous: &[(200, "")],
        },
        Case {
            name: "Amazon SES",
            service: || Box::new(ses(None)),
            host: "email.eu-west-1.amazonaws.com",
            path: "/v2/email/outbound-emails",
            credential: None,
            stable: Stable::Body,
            body: |id| {
                Some(json!({
                    "FromEmailAddress": FROM, "Destination": {"ToAddresses": [TO]},
                    "Content": {"Simple": {
                        "Subject": {"Charset": "UTF-8", "Data": SUBJECT},
                        "Body": {"Html": {"Charset": "UTF-8", "Data": HTML}}
                    }},
                    "EmailTags": [{"Name": "authika_ref", "Value": id}]
                }))
            },
            accepted: || vec![reply(200, r#"{"MessageId":"1"}"#)],
            rejected: &[
                (400, r#"{"message":"Email address is not verified."}"#),
                (404, "{}"),
            ],
            transient: &[],
            ambiguous: &[],
        },
        Case {
            name: "Mailgun",
            service: || {
                Box::new(
                    Mailgun::new(key(), MailgunRegion::Eu, "mg.example.test")
                        .ok()
                        .unwrap(),
                )
            },
            host: "api.eu.mailgun.net",
            path: "/v3/mg.example.test/messages",
            // api:synthetic-key
            credential: Some(("Authorization", "Basic YXBpOnN5bnRoZXRpYy1rZXk=")),
            stable: Stable::Body,
            body: |_| None,
            accepted: || {
                vec![reply(
                    200,
                    r#"{"id":"<1@x>","message":"Queued. Thank you."}"#,
                )]
            },
            rejected: &[(404, "{}")],
            transient: &[(420, "{}")],
            ambiguous: &[],
        },
        Case {
            name: "Postmark",
            service: || Box::new(Postmark { token: key() }),
            host: "api.postmarkapp.com",
            path: "/email",
            credential: Some(("X-Postmark-Server-Token", "synthetic-key")),
            stable: Stable::Body,
            body: |id| {
                Some(json!({
                    "From": FROM, "To": TO, "Subject": SUBJECT, "HtmlBody": HTML,
                    "TrackOpens": false, "TrackLinks": "None",
                    "Metadata": {"authika_ref": id}
                }))
            },
            accepted: || {
                vec![reply(
                    200,
                    r#"{"ErrorCode":0,"Message":"OK","MessageID":"1"}"#,
                )]
            },
            rejected: &[(422, r#"{"ErrorCode":406}"#), (200, r#"{"ErrorCode":406}"#)],
            transient: &[],
            ambiguous: &[(200, r#"{"ErrorCode":"0"}"#)],
        },
        Case {
            name: "Resend",
            service: || Box::new(Resend { key: key() }),
            host: "api.resend.com",
            path: "/emails",
            credential: Some(("Authorization", "Bearer synthetic-key")),
            stable: Stable::Header("Idempotency-Key"),
            body: |_| Some(json!({"from": FROM, "to": [TO], "subject": SUBJECT, "html": HTML})),
            accepted: || vec![reply(200, r#"{"id":"1"}"#)],
            rejected: &[(422, "{}")],
            transient: &[],
            ambiguous: &[(409, r#"{"name":"concurrent_idempotent_requests"}"#)],
        },
        Case {
            name: "Mailjet",
            service: || {
                Box::new(Mailjet {
                    key: Secret::new("synthetic-id").unwrap(),
                    secret: key(),
                })
            },
            host: "api.mailjet.com",
            path: "/v3.1/send",
            // synthetic-id:synthetic-key
            credential: Some((
                "Authorization",
                "Basic c3ludGhldGljLWlkOnN5bnRoZXRpYy1rZXk=",
            )),
            stable: Stable::Body,
            body: |id| {
                Some(json!({"Messages": [{
                    "From": {"Email": FROM}, "To": [{"Email": TO}], "Subject": SUBJECT,
                    "HTMLPart": HTML, "CustomID": id, "TrackOpens": "disabled", "TrackClicks": "disabled"
                }]}))
            },
            accepted: || vec![reply(200, r#"{"Messages":[{"Status":"success"}]}"#)],
            rejected: &[(200, r#"{"Messages":[{"Status":"error"}]}"#)],
            transient: &[],
            ambiguous: &[(200, r#"{"Messages":[]}"#)],
        },
        Case {
            name: "SparkPost",
            service: || {
                Box::new(SparkPost {
                    key: key(),
                    region: SparkPostRegion::Eu,
                })
            },
            host: "api.eu.sparkpost.com",
            path: "/api/v1/transmissions",
            credential: Some(("Authorization", "synthetic-key")),
            stable: Stable::Header("Idempotency-Key"),
            body: |_| {
                Some(json!({
                    "options": {"transactional": true, "open_tracking": false, "click_tracking": false},
                    "recipients": [{"address": {"email": TO}}],
                    "content": {"from": {"email": FROM}, "subject": SUBJECT, "html": HTML}
                }))
            },
            accepted: || {
                vec![reply(
                    200,
                    r#"{"results":{"total_rejected_recipients":0,"total_accepted_recipients":1,"id":"1"}}"#,
                )]
            },
            rejected: &[
                (
                    200,
                    r#"{"results":{"total_rejected_recipients":1,"total_accepted_recipients":0}}"#,
                ),
                (422, r#"{"errors":[{"code":"1603"}]}"#),
            ],
            // No message is sent once an account limit is exceeded.
            transient: &[(420, "{}")],
            // The transmission was created despite validation errors.
            ambiguous: &[(422, r#"{"errors":[{"code":"2000"}]}"#), (409, "{}")],
        },
        Case {
            name: "MailerSend",
            service: || Box::new(MailerSend { token: key() }),
            host: "api.mailersend.com",
            path: "/v1/email",
            credential: Some(("Authorization", "Bearer synthetic-key")),
            stable: Stable::Absent,
            body: |_| {
                Some(json!({
                    "from": {"email": FROM}, "to": [{"email": TO}], "subject": SUBJECT, "html": HTML
                }))
            },
            accepted: || {
                vec![Ok(Response {
                    status: 202,
                    headers: vec![("x-message-id".into(), "1".into())],
                    body: Vec::new(),
                })]
            },
            rejected: &[
                (202, r#"{"warnings":[{"type":"ALL_SUPPRESSED"}]}"#),
                (422, "{}"),
            ],
            transient: &[(421, "")],
            ambiguous: &[(202, "")],
        },
        Case {
            name: "Elastic Email",
            service: || Box::new(ElasticEmail { key: key() }),
            host: "api.elasticemail.com",
            path: "/v4/emails/transactional",
            credential: Some(("X-ElasticEmail-ApiKey", "synthetic-key")),
            stable: Stable::Header("Idempotency-Key"),
            body: |_| {
                Some(json!({
                    "Recipients": {"To": [TO]},
                    "Content": {
                        "From": FROM, "Subject": SUBJECT,
                        "Body": [{"ContentType": "HTML", "Content": HTML, "Charset": "utf-8"}]
                    }
                }))
            },
            accepted: || vec![reply(200, r#"{"TransactionID":"1","MessageID":"2"}"#)],
            rejected: &[(422, "{}")],
            // Documented: the key was not confirmed and nothing was sent.
            transient: &[(
                503,
                r#"{"Error":"Idempotency-Key could not be confirmed, retry later"}"#,
            )],
            ambiguous: &[(409, "{}")],
        },
        Case {
            name: "Elastic Email v5",
            service: || Box::new(ElasticEmailV5 { key: key() }),
            host: "api.elasticemail.com",
            path: "/v5/emails/transactional",
            credential: Some(("X-Auth-Token", "synthetic-key")),
            stable: Stable::Header("Idempotency-Key"),
            body: |_| {
                Some(json!({
                    "Recipients": {"To": [TO]},
                    "Content": {
                        "From": FROM, "Subject": SUBJECT,
                        "Body": [{"ContentType": "Html", "Content": HTML, "Charset": "utf-8"}]
                    },
                    "Options": {"TrackClicks": false, "TrackOpens": false}
                }))
            },
            accepted: || {
                vec![reply(
                    202,
                    r#"{"state":"Pending","data":{"TransactionId":"1"},"blockers":[]}"#,
                )]
            },
            rejected: &[
                (422, r#"{"code":"idempotency_key_reused"}"#),
                (403, r#"{"code":"daily_send_limit_reached"}"#),
            ],
            transient: &[
                (503, r#"{"code":"idempotency_key_unconfirmed"}"#),
                (503, r#"{"code":"api_unavailable"}"#),
            ],
            ambiguous: &[
                (409, r#"{"code":"idempotency_key_in_progress"}"#),
                (503, r#"{"code":"api_outcome_unknown"}"#),
                (202, r#"{"state":"Pending","data":{},"blockers":[]}"#),
                (
                    202,
                    r#"{"state":"Blocked","data":{"TransactionId":"1"},"blockers":[]}"#,
                ),
                (
                    202,
                    r#"{"state":"Pending","data":{"TransactionId":"1"},"blockers":[{}]}"#,
                ),
                (200, r#"{"TransactionID":"1"}"#),
            ],
        },
        Case {
            name: "SMTP2GO",
            service: || {
                Box::new(Smtp2Go {
                    key: key(),
                    region: Smtp2GoRegion::Eu2,
                })
            },
            host: "eu2-api.smtp2go.com",
            path: "/v3/email/send",
            credential: Some(("X-Smtp2go-Api-Key", "synthetic-key")),
            stable: Stable::Absent,
            body: |_| {
                Some(json!({"sender": FROM, "to": [TO], "subject": SUBJECT, "html_body": HTML}))
            },
            accepted: || {
                vec![reply(
                    200,
                    r#"{"data":{"succeeded":1,"failed":0,"email_id":"1"}}"#,
                )]
            },
            rejected: &[
                (
                    200,
                    r#"{"data":{"succeeded":0,"failed":1,"failures":["x"]}}"#,
                ),
                (402, "{}"),
            ],
            transient: &[],
            ambiguous: &[(200, r#"{"data":{"succeeded":0,"failed":0}}"#)],
        },
        Case {
            name: "ZeptoMail",
            service: || {
                Box::new(ZeptoMail {
                    key: key(),
                    data_center: ZohoDataCenter::Eu,
                })
            },
            host: "cpaas.zoho.eu",
            path: "/v1.1/email",
            credential: Some(("Authorization", "Zoho-enczapikey synthetic-key")),
            stable: Stable::Body,
            body: |id| {
                Some(json!({
                    "from": {"address": FROM}, "to": [{"email_address": {"address": TO}}],
                    "subject": SUBJECT, "htmlbody": HTML, "client_reference": id,
                    "track_opens": false, "track_clicks": false
                }))
            },
            accepted: || {
                vec![reply(
                    201,
                    r#"{"data":[{"code":"EM_104","message":"OK"}],"message":"OK","request_id":"1"}"#,
                )]
            },
            rejected: &[(400, r#"{"error":{"code":"TM_3004"}}"#)],
            transient: &[],
            ambiguous: &[(200, r#"{"error":{"code":"TM_3601"}}"#)],
        },
        Case {
            name: "Mailchimp Transactional",
            service: || Box::new(MailchimpTransactional { key: key() }),
            host: "mandrillapp.com",
            path: "/api/1.4/messages/send",
            credential: None,
            stable: Stable::Body,
            body: |id| {
                Some(json!({"key": "synthetic-key", "message": {
                    "from_email": FROM, "to": [{"email": TO}], "subject": SUBJECT, "html": HTML,
                    "track_opens": false, "track_clicks": false,
                    "metadata": {"authika_ref": id}
                }}))
            },
            accepted: || {
                ["sent", "queued", "scheduled"]
                    .map(|status| reply(200, &json!([{"status": status}]).to_string()))
                    .into()
            },
            rejected: &[
                (
                    200,
                    r#"[{"status":"rejected","reject_reason":"hard-bounce"}]"#,
                ),
                (200, r#"[{"status":"invalid"}]"#),
            ],
            transient: &[],
            ambiguous: &[(200, r#"[{"status":"new-state"}]"#)],
        },
        Case {
            name: "Scaleway",
            service: || {
                Box::new(Scaleway {
                    key: key(),
                    project: Uuid::from_u128(9),
                })
            },
            host: "api.scaleway.com",
            path: "/transactional-email/v1alpha1/regions/fr-par/emails",
            credential: Some(("X-Auth-Token", "synthetic-key")),
            stable: Stable::Body,
            body: |id| {
                Some(json!({
                    "from": {"email": FROM}, "to": [{"email": TO}], "subject": SUBJECT,
                    "text": SUBJECT, "html": HTML, "project_id": Uuid::from_u128(9),
                    "additional_headers": [{"key": "X-Authika-Ref", "value": id}]
                }))
            },
            accepted: || vec![reply(200, r#"{"emails":[{"id":"1","status":"new"}]}"#)],
            rejected: &[(200, r#"{"emails":[{"id":"1","status":"failed"}]}"#)],
            transient: &[],
            ambiguous: &[(200, r#"{"emails":[]}"#)],
        },
        Case {
            name: "Azure",
            service: || Box::new(azure()),
            host: "contoso.communication.azure.com",
            path: "/emails:send?api-version=2025-09-01",
            credential: None,
            stable: Stable::Header("Operation-Id"),
            body: |_| {
                Some(json!({
                    "senderAddress": FROM, "content": {"subject": SUBJECT, "html": HTML},
                    "recipients": {"to": [{"address": TO}]}
                }))
            },
            accepted: || {
                ["NotStarted", "Running", "Succeeded"]
                    .map(|status| reply(202, &json!({"id": "1", "status": status}).to_string()))
                    .into()
            },
            rejected: &[
                (202, r#"{"id":"1","status":"Failed"}"#),
                (202, r#"{"id":"1","status":"Canceled"}"#),
            ],
            transient: &[],
            ambiguous: &[(202, r#"{"id":"1"}"#)],
        },
        Case {
            name: "Oracle",
            service: || Box::new(oracle()),
            host: "cell0.submit.email.eu-frankfurt-1.oci.oraclecloud.com",
            path: "/20220926/actions/submitEmail",
            credential: None,
            stable: Stable::Body,
            body: |id| {
                Some(json!({
                    "sender": {
                        "senderAddress": {"email": FROM}, "compartmentId": "synthetic-compartment"
                    },
                    "recipients": {"to": [{"email": TO}]}, "subject": SUBJECT, "bodyHtml": HTML,
                    "messageId": format!("{id}@example.test")
                }))
            },
            accepted: || {
                vec![reply(
                    200,
                    r#"{"messageId":"1","envelopeId":"2","suppressedRecipients":[]}"#,
                )]
            },
            rejected: &[(
                200,
                r#"{"messageId":"1","envelopeId":"2","suppressedRecipients":[{"email":"x"}]}"#,
            )],
            transient: &[],
            ambiguous: &[
                (200, r#"{"messageId":"1","envelopeId":"2"}"#),
                (200, r#"{"envelopeId":"2","suppressedRecipients":[]}"#),
                (200, r#"{"messageId":"1","suppressedRecipients":[]}"#),
            ],
        },
        Case {
            name: "Mailtrap",
            service: || Box::new(Mailtrap { token: key() }),
            host: "send.api.mailtrap.io",
            path: "/api/send",
            credential: Some(("Authorization", "Bearer synthetic-key")),
            stable: Stable::Body,
            body: |id| {
                Some(json!({
                    "from": {"email": FROM}, "to": [{"email": TO}], "subject": SUBJECT,
                    "html": HTML, "custom_variables": {"authika_ref": id}
                }))
            },
            accepted: || vec![reply(200, r#"{"success":true,"message_ids":["1"]}"#)],
            rejected: &[(200, r#"{"success":false,"errors":["x"]}"#)],
            transient: &[],
            ambiguous: &[(200, r#"{"success":"true"}"#)],
        },
        Case {
            name: "SendPulse",
            service: || Box::new(SendPulse { key: key() }),
            host: "api.sendpulse.com",
            path: "/smtp/emails",
            credential: Some(("Authorization", "Bearer synthetic-key")),
            stable: Stable::Absent,
            body: |_| {
                Some(json!({"email": {
                    "from": {"name": FROM, "email": FROM}, "to": [{"email": TO}],
                    "subject": SUBJECT, "html": STANDARD.encode(HTML), "text": SUBJECT
                }}))
            },
            accepted: || vec![reply(200, r#"{"result":true,"id":"1"}"#)],
            rejected: &[(200, r#"{"result":false}"#)],
            transient: &[],
            ambiguous: &[(200, r#"{"error_code":2020202020}"#)],
        },
        Case {
            name: "SocketLabs",
            service: || {
                Box::new(SocketLabs {
                    server: 12345,
                    key: key(),
                    host: SocketLabsHost::Cx,
                })
            },
            host: "inject-cx.socketlabs.com",
            path: "/api/v1/email",
            credential: None,
            stable: Stable::Body,
            body: |id| {
                Some(
                    json!({"serverId": 12345, "APIKey": "synthetic-key", "Messages": [{
                        "To": [{"emailAddress": TO}], "From": {"emailAddress": FROM},
                        "Subject": SUBJECT, "HtmlBody": HTML, "MessageId": id
                    }]}),
                )
            },
            accepted: || vec![reply(200, r#"{"ErrorCode":"Success","MessageResults":[]}"#)],
            rejected: &[
                (200, r#"{"ErrorCode":"InvalidAuthentication"}"#),
                (200, r#"{"ErrorCode":"NoValidRecipients"}"#),
            ],
            transient: &[(200, r#"{"ErrorCode":"OverQuota"}"#)],
            ambiguous: &[
                (200, r#"{"ErrorCode":"Success"}"#),
                (
                    200,
                    r#"{"ErrorCode":"Success","MessageResults":[{"ErrorCode":"Timeout"}]}"#,
                ),
                (200, r#"{"ErrorCode":"Unexpected"}"#),
                (200, r#"{"ErrorCode":"Warning"}"#),
                (200, r#"{"ErrorCode":"Timeout"}"#),
                (200, r#"{"ErrorCode":"InternalError"}"#),
                (200, r#"{"ErrorCode":"UnknownError"}"#),
            ],
        },
        Case {
            name: "Plunk",
            service: || Box::new(Plunk { key: key() }),
            host: "next-api.useplunk.com",
            path: "/v1/send",
            credential: Some(("Authorization", "Bearer synthetic-key")),
            stable: Stable::Header("Idempotency-Key"),
            body: |_| Some(json!({"to": TO, "from": FROM, "subject": SUBJECT, "body": HTML})),
            accepted: || {
                vec![reply(
                    200,
                    r#"{"success":true,"data":{"emails":[{"email":"1","status":"queued"}]}}"#,
                )]
            },
            rejected: &[(200, r#"{"success":false}"#), (422, "{}")],
            transient: &[],
            ambiguous: &[(409, r#"{"code":"IDEMPOTENCY_KEY_REUSED"}"#)],
        },
    ]
}

fn ses(session: Option<Secret>) -> AmazonSes {
    let access = Secret::new("synthetic-access").unwrap();
    let secret = Secret::new("synthetic-secret").unwrap();
    AmazonSes::new("eu-west-1", access, secret, session)
        .ok()
        .unwrap()
}

fn azure() -> AzureEmail {
    // synthetic-azure-key
    let key = Secret::new("c3ludGhldGljLWF6dXJlLWtleQ==").unwrap();
    AzureEmail::new("contoso", &key).ok().unwrap()
}

fn identity() -> OracleIdentity {
    OracleIdentity {
        tenancy: Secret::new("tenancy").unwrap(),
        user: Secret::new("user").unwrap(),
        fingerprint: Secret::new("aa:bb").unwrap(),
    }
}

/// One generated key per test process. No private key is stored in the source.
fn oracle_pem() -> &'static str {
    use aws_lc_rs::{encoding::AsDer, rsa::KeySize};
    static PEM: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    PEM.get_or_init(|| {
        let key = aws_lc_rs::rsa::KeyPair::generate(KeySize::Rsa2048).unwrap();
        let der = key.as_der().unwrap();
        let text = STANDARD.encode(der.as_ref());
        let lines: Vec<_> = text
            .as_bytes()
            .chunks(64)
            .map(String::from_utf8_lossy)
            .collect();
        let label = "PRIVATE KEY";
        format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            lines.join("\n")
        )
    })
}

fn oracle() -> OracleEmail {
    let (region, compartment) = ("eu-frankfurt-1", "synthetic-compartment");
    OracleEmail::new(region, compartment, &identity(), oracle_pem().as_bytes())
        .ok()
        .unwrap()
}

fn check(case: &Case, replies: impl IntoIterator<Item = Reply>, expected: Status) {
    for answer in replies {
        let label = answer.as_ref().map_or_else(
            |failure| format!("{failure:?}"),
            |r| format!("{} {}", r.status, String::from_utf8_lossy(&r.body)),
        );
        let script = Script::default();
        script.replies.lock().unwrap().push_back(answer);
        let m = mailbox(case, &script);
        let a = intent();
        assert_eq!(m.send(Active, a), Ok(expected), "{}: {label}", case.name);
        if expected != Status::Ready {
            // A replay returns the stored result without another request.
            assert_eq!(m.send(Active, a), Ok(expected), "{}: {label}", case.name);
        }
        assert_eq!(script.sent.lock().unwrap().len(), 1);
    }
}

fn listed(replies: &[(u16, &str)]) -> Vec<Reply> {
    replies
        .iter()
        .map(|(status, body)| reply(*status, body))
        .collect()
}

#[test]
fn all_tracked_providers_are_covered() {
    let names: std::collections::HashSet<_> = cases().iter().map(|case| case.name).collect();
    // Twenty providers, with separate Elastic Email v4 and v5 wire contracts.
    assert_eq!(names.len(), 21);
}

#[test]
fn requests_match_the_documented_contract() {
    for case in cases() {
        let name = case.name;
        let script = Script::default();
        script
            .replies
            .lock()
            .unwrap()
            .extend((case.accepted)().into_iter().take(1));
        let a = intent();
        assert_eq!(
            mailbox(&case, &script).send(Active, a),
            Ok(Status::Accepted),
            "{name}"
        );
        let sent = script.sent.lock().unwrap();
        let request = &sent[0];
        assert_eq!(
            (request.host.as_str(), request.path.as_str()),
            (case.host, case.path)
        );
        let id = reference(a.key).to_string();
        let text = String::from_utf8(request.body.clone()).unwrap();
        if let Some(expected) = (case.body)(&id) {
            assert_eq!(
                serde_json::from_str::<Value>(&text).unwrap(),
                expected,
                "{name}"
            );
            let kind = ("Content-Type", "application/json".to_owned());
            assert!(request.headers.contains(&kind), "{name}");
        }
        if let Some((header, value)) = case.credential {
            assert!(request.headers.contains(&(header, value.into())), "{name}");
        }
        match case.stable {
            Stable::Header(header) => assert!(request.headers.contains(&(header, id))),
            Stable::Body => assert!(text.contains(&id), "{name}"),
            Stable::Absent => assert!(!text.contains(&id), "{name}"),
        }
        // Neither internal identifier leaves the service, and no credential
        // appears where a proxy or access log would record it.
        for hidden in [a.key.intent, a.key.realm, a.destination] {
            assert!(!text.contains(&hidden.to_string()), "{name}");
        }
        assert!(!request.path.contains("synthetic-key"), "{name}");
    }
}

#[test]
fn success_and_rejection_are_final() {
    for case in cases() {
        check(&case, (case.accepted)(), Status::Accepted);
        check(&case, listed(case.rejected), Status::Permanent);
        // Invalid input, unauthorized, forbidden and an unfollowed redirect.
        let common = [(400, "{}"), (401, "{}"), (403, "{}"), (302, "")];
        check(&case, listed(&common), Status::Permanent);
    }
}

#[test]
fn throttling_and_refused_connections_are_retried_with_the_same_reference() {
    for case in cases() {
        check(&case, listed(case.transient), Status::Ready);
        check(&case, [Err(Failure::Unsent)], Status::Ready);
        let script = Script::default();
        script.replies.lock().unwrap().extend([
            reply(429, "{}"),
            Err(Failure::Unsent),
            reply(429, "{}"),
        ]);
        let m = mailbox(&case, &script);
        let a = intent();
        for expected in [
            Status::Ready,
            Status::Ready,
            Status::Exhausted,
            Status::Exhausted,
        ] {
            assert_eq!(m.send(Active, a), Ok(expected), "{}", case.name);
        }
        let sent = script.sent.lock().unwrap();
        assert_eq!(sent.len(), 3);
        assert!(sent.iter().all(|request| request.body == sent[0].body));
        if let Stable::Header(name) = case.stable {
            let find = |request: &Request| {
                let mut headers = request.headers.iter();
                headers.find(|(header, _)| *header == name).cloned()
            };
            assert!(sent.iter().all(|request| find(request) == find(&sent[0])));
        }
    }
}

#[test]
fn throttle_recovery_stops_after_acceptance_and_does_not_expose_provider_text() {
    for case in cases() {
        let script = Script::default();
        script.replies.lock().unwrap().extend([
            reply(429, r#"{"detail":"synthetic-key"}"#),
            (case.accepted)().remove(0),
        ]);
        let m = mailbox(&case, &script);
        let a = intent();
        let throttled = m.send(Active, a);
        assert_eq!(throttled, Ok(Status::Ready), "{}", case.name);
        assert!(!format!("{throttled:?}").contains("synthetic-key"));
        assert_eq!(m.send(Active, a), Ok(Status::Accepted), "{}", case.name);
        assert_eq!(m.send(Active, a), Ok(Status::Accepted), "{}", case.name);
        let sent = script.sent.lock().unwrap();
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0].body, sent[1].body);
    }
}

#[test]
fn timeouts_outages_and_malformed_results_never_resend() {
    for case in cases() {
        let name = case.name;
        check(&case, [Err(Failure::Ambiguous)], Status::Unknown);
        check(&case, listed(case.ambiguous), Status::Unknown);
        let outages = [408, 500, 502, 503, 504].into_iter();
        check(
            &case,
            outages.map(|status| reply(status, "<html>")),
            Status::Unknown,
        );
        // SendGrid documents an empty success body, so there is none to check.
        if name != "SendGrid" {
            let accepted = (case.accepted)().remove(0).ok().unwrap().status;
            for body in ["", "{", "null", "[]", "{}", "[{}]", "\"ok\"", "<html>"] {
                check(&case, [reply(accepted, body)], Status::Unknown);
            }
        }
        let script = Script::default();
        script
            .replies
            .lock()
            .unwrap()
            .push_back(Err(Failure::Ambiguous));
        let m = mailbox(&case, &script);
        let a = intent();
        assert_eq!(m.send(Active, a), Ok(Status::Unknown));
        assert_eq!(m.reconcile(Active, a), Ok(Status::Unknown), "{name}");
        assert_eq!(m.send(Active, a), Ok(Status::Unknown), "{name}");
    }
}

#[test]
fn concurrent_duplicates_send_one_request() {
    for case in cases() {
        let script = Script::default();
        script
            .replies
            .lock()
            .unwrap()
            .extend((case.accepted)().into_iter().take(1));
        let m = mailbox(&case, &script);
        let a = intent();
        let gate = Barrier::new(4);
        thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    gate.wait();
                    let status = m.send(Active, a);
                    assert!(matches!(status, Ok(Status::Accepted | Status::Busy)));
                });
            }
        });
        assert_eq!(script.sent.lock().unwrap().len(), 1, "{}", case.name);
    }
}

#[test]
fn realm_and_directory_failures_stop_before_the_transport() {
    for case in cases() {
        let script = Script::default();
        let build = |realm, book| {
            let adapter = Adapter::new(route(book), Boxed((case.service)()), &script);
            Mailbox::new(realm, "Realm", Duration::from_secs(5), adapter).unwrap()
        };
        let other = Intent {
            key: Key {
                realm: WEST,
                intent: Uuid::new_v4(),
            },
            ..intent()
        };
        assert_eq!(build(WEST, user).send(Active, other), Ok(Status::Permanent));
        let missing = build(EAST, || Err(Unresolved::Missing));
        assert_eq!(missing.send(Active, intent()), Ok(Status::Permanent));
        let unavailable = build(EAST, || Err(Unresolved::Unavailable));
        assert_eq!(unavailable.send(Active, intent()), Ok(Status::Ready));
        assert!(script.sent.lock().unwrap().is_empty());
    }
}

#[test]
fn mailgun_form_has_one_part_per_field() {
    let case = cases()
        .into_iter()
        .find(|case| case.name == "Mailgun")
        .unwrap();
    let script = Script::default();
    script.replies.lock().unwrap().extend((case.accepted)());
    let a = intent();
    assert_eq!(
        mailbox(&case, &script).send(Active, a),
        Ok(Status::Accepted)
    );
    let sent = script.sent.lock().unwrap();
    let id = reference(a.key).to_string();
    let boundary = format!("authika-{id}");
    let kind = format!("multipart/form-data; boundary={boundary}");
    assert!(sent[0].headers.contains(&("Content-Type", kind)));
    let mut expected = String::new();
    for (name, value) in [
        ("from", FROM),
        ("to", TO),
        ("subject", SUBJECT),
        ("html", HTML),
        ("o:tracking", "no"),
        ("v:authika_ref", &id),
    ] {
        expected += &format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
        );
    }
    expected += &format!("--{boundary}--\r\n");
    assert_eq!(String::from_utf8(sent[0].body.clone()).unwrap(), expected);
}

#[test]
fn regional_hosts_are_fixed() {
    let message = Message {
        from: &Address::new(FROM).ok().unwrap(),
        to: Address::new(TO).ok().unwrap(),
        subject: SUBJECT,
        html: HTML,
        reference: Uuid::from_u128(1),
        now: std::time::UNIX_EPOCH,
    };
    let host = |service: &dyn Service| service.request(&message).unwrap().host;
    let sendgrid = |region| host(&SendGrid { key: key(), region });
    assert_eq!(sendgrid(SendGridRegion::Global), "api.sendgrid.com");
    let mailgun = |region| host(&Mailgun::new(key(), region, "mg.example.test").ok().unwrap());
    assert_eq!(mailgun(MailgunRegion::Us), "api.mailgun.net");
    assert_eq!(mailgun(MailgunRegion::Au), "api.au.mailgun.net");
    let sparkpost = |region| host(&SparkPost { key: key(), region });
    assert_eq!(sparkpost(SparkPostRegion::Us), "api.sparkpost.com");
    let smtp2go = |region| host(&Smtp2Go { key: key(), region });
    assert_eq!(smtp2go(Smtp2GoRegion::Global), "api.smtp2go.com");
    assert_eq!(smtp2go(Smtp2GoRegion::Us), "us-api.smtp2go.com");
    assert_eq!(smtp2go(Smtp2GoRegion::Eu), "eu-api.smtp2go.com");
    assert_eq!(smtp2go(Smtp2GoRegion::Au), "au-api.smtp2go.com");
    use ZohoDataCenter::*;
    for (data_center, expected) in [
        (Us, "cpaas.zoho.com"),
        (Au, "cpaas.zoho.com.au"),
        (In, "cpaas.zoho.in"),
        (Ca, "cpaas.zohocloud.ca"),
        (Jp, "cpaas.zoho.jp"),
        (Ae, "cpaas.zoho.ae"),
        (Sg, "cpaas.zoho.sg"),
        (Uk, "cpaas.zoho.uk"),
        (Sa, "cpaas.zoho.sa"),
    ] {
        let zepto = ZeptoMail {
            key: key(),
            data_center,
        };
        assert_eq!(host(&zepto), expected);
    }
    let classic = SocketLabs {
        server: 1,
        key: key(),
        host: SocketLabsHost::Classic,
    };
    assert_eq!(host(&classic), "inject.socketlabs.com");
    let invalid = SocketLabs {
        server: 0,
        ..classic
    };
    assert!(invalid.request(&message).is_none());
}

#[test]
fn configuration_cannot_redirect_credentials() {
    for region in [
        "",
        "eu",
        "eu-west-1.example.test",
        "eu-west-1/",
        "EU-WEST-1",
        "a-b@c",
    ] {
        assert!(
            AmazonSes::new(region, key(), key(), None).is_err(),
            "{region}"
        );
        let pem = oracle_pem().as_bytes();
        assert!(OracleEmail::new(region, "c", &identity(), pem).is_err());
    }
    for domain in ["", "localhost", "a.test/../x", "a.test?x", "a b.test"] {
        assert!(Mailgun::new(key(), MailgunRegion::Us, domain).is_err());
    }
    let valid = Secret::new("c3ludGhldGlj").unwrap();
    for resource in ["", "a/b", "evil.test/", "a..b", "a@b"] {
        assert!(AzureEmail::new(resource, &valid).is_err());
    }
    assert!(AzureEmail::new("contoso.europe", &valid).is_ok());
    assert!(AzureEmail::new("contoso", &Secret::new("not-base64!").unwrap()).is_err());
    assert!(OracleEmail::new("eu-paris-1", "c", &identity(), b"not a key").is_err());
}

#[test]
fn socketlabs_places_each_key_format_once() {
    let message = Message {
        from: &Address::new(FROM).ok().unwrap(),
        to: Address::new(TO).ok().unwrap(),
        subject: SUBJECT,
        html: HTML,
        reference: Uuid::from_u128(1),
        now: std::time::UNIX_EPOCH,
    };
    let current = format!("{}.{}", "p".repeat(20), "s".repeat(40));
    for (value, in_header) in [("synthetic-key", false), (current.as_str(), true)] {
        let service = SocketLabs {
            server: 1,
            key: Secret::new(value).unwrap(),
            host: SocketLabsHost::Classic,
        };
        let request = service.request(&message).unwrap();
        let header = ("Authorization", format!("Bearer {value}"));
        assert_eq!(request.headers.contains(&header), in_header);
        let body = String::from_utf8(request.body).unwrap();
        assert_eq!(body.contains(value), !in_header);
    }
}
