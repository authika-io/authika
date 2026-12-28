//! Process-local email delivery contract for trusted outbox workers.
use crate::{
    activation::Delivery,
    realm::{RealmSlug, RealmState},
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};
use uuid::Uuid;

pub mod delivery;
pub mod http;
pub mod providers;
pub mod smtp;
mod wire;
pub(crate) use wire::valid_host;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Template {
    NewDevice,
    Login(LoginContext),
    PasswordChanged,
    /// Needs a mailbox with a reset page.
    PasswordReset(ResetProof),
}

/// Secret part of one reset link. It has no debug output.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ResetProof([u8; 32]);

impl ResetProof {
    pub fn new(proof: Delivery) -> Self {
        Self(proof.into_bytes())
    }
}

/// Address of the hosted page that accepts a reset proof.
pub struct ResetPage(String);

impl ResetPage {
    /// `origin` comes from the server configuration, never from a request.
    pub fn new(origin: &str, realm: &RealmSlug) -> Result<Self, Denied> {
        let safe = |b: u8| b.is_ascii_alphanumeric() || b"-.:[]/".contains(&b);
        if !origin.starts_with("http") || !origin.bytes().all(safe) {
            return Err(Denied);
        }
        Ok(Self(format!("{origin}/realms/{}/reset", realm.as_str())))
    }
}

/// No IP address, city, user agent or device identifier crosses the provider boundary.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DeviceClass {
    Browser,
    Mobile,
    Unknown,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Location {
    UsualRegion,
    DifferentRegion,
    Withheld,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct LoginContext {
    utc_hour: u8,
    device: DeviceClass,
    location: Location,
}

impl LoginContext {
    pub fn new(utc_hour: u8, device: DeviceClass, location: Location) -> Result<Self, Denied> {
        if utc_hour >= 24 {
            return Err(Denied);
        }
        Ok(Self {
            utc_hour,
            device,
            location,
        })
    }

    fn detail(self, language: Language) -> String {
        use Language::*;
        let device = match (self.device, language) {
            (DeviceClass::Browser, English) => "browser",
            (DeviceClass::Browser, French) => "navigateur",
            (DeviceClass::Mobile, _) => "mobile",
            (DeviceClass::Unknown, English) => "unknown device",
            (DeviceClass::Unknown, French) => "appareil inconnu",
        };
        let location = match (self.location, language) {
            (Location::UsualRegion, English) => "usual region",
            (Location::UsualRegion, French) => "région habituelle",
            (Location::DifferentRegion, English) => "different region",
            (Location::DifferentRegion, French) => "autre région",
            (Location::Withheld, English) => "location withheld",
            (Location::Withheld, French) => "lieu masqué",
        };
        format!("<p>{:02}:00 UTC · {device} · {location}</p>", self.utc_hour)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Language {
    English,
    French,
}

impl Language {
    /// Support language or language-region tags. Never interpolate a locale into content.
    pub fn resolve(tag: &str, fallback: Self) -> Result<Self, Denied> {
        let (lang, region) = match tag.split_once('-') {
            Some((language, region)) => (language, Some(region)),
            None => (tag, None),
        };
        let valid = |v: &str| v.len() == 2 && v.bytes().all(|c| c.is_ascii_alphabetic());
        if !valid(lang) || region.is_some_and(|v| !valid(v)) {
            return Err(Denied);
        }
        Ok(if lang.eq_ignore_ascii_case("fr") {
            Self::French
        } else if lang.eq_ignore_ascii_case("en") {
            Self::English
        } else {
            fallback
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Key {
    pub realm: Uuid,
    pub intent: Uuid,
}

/// Loaded from an authorized outbox. The destination is an immutable reference
/// to a verified address in this realm. Never pass an actual address here.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Intent {
    pub key: Key,
    pub destination: Uuid,
    pub template: Template,
    pub language: Language,
    pub expires: Instant,
}

/// Whether a public display name can be shown in a message. Markup and line
/// breaks are refused.
pub fn valid_label(label: &str) -> bool {
    !label.trim().is_empty()
        && label.len() <= 80
        && label
            .chars()
            .all(|c| c.is_alphanumeric() || " .-&'".contains(c))
}

/// Private adapter input. No arbitrary template variables or debug output.
pub struct Email {
    pub key: Key,
    pub destination: Uuid,
    pub template: Template,
    pub language: Language,
    pub subject: &'static str,
    pub html: String,
    pub deadline: Instant,
}

#[derive(Clone, Copy)]
pub enum Outcome {
    Accepted,
    Transient,
    Permanent,
    Unknown,
}

#[derive(Clone, Copy)]
pub enum Lookup {
    Accepted,
    DefinitelyNotDelivered,
    Unknown,
}

/// Enforce the absolute deadline in the transport. Every attempt must use the
/// same realm + intent idempotency key. A timeout is always ambiguous.
pub trait Provider {
    fn send(&self, email: Email) -> Outcome;
    fn lookup(&self, key: Key, deadline: Instant) -> Lookup;
}

impl Provider for Box<dyn Provider> {
    fn send(&self, email: Email) -> Outcome {
        (**self).send(email)
    }

    fn lookup(&self, key: Key, deadline: Instant) -> Lookup {
        (**self).lookup(key, deadline)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Ready,
    Busy,
    Accepted,
    Permanent,
    Unknown,
    Exhausted,
    Expired,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Denied;

struct Entry {
    intent: Intent,
    attempts: u8,
    status: Status,
}

pub struct Mailbox<P> {
    realm: Uuid,
    escaped_label: String,
    reset_page: Option<ResetPage>,
    provider: P,
    timeout: Duration,
    entries: Mutex<HashMap<Uuid, Entry>>,
}

impl<P: Provider> Mailbox<P> {
    /// The one variable is the realm's approved public display name. Render
    /// into a text node only. Never accept it from a notification request.
    pub fn new(realm: Uuid, label: &str, timeout: Duration, provider: P) -> Result<Self, Denied> {
        if realm.is_nil()
            || !valid_label(label)
            || timeout.is_zero()
            || timeout > Duration::from_secs(30)
        {
            return Err(Denied);
        }
        Ok(Self {
            realm,
            escaped_label: label.replace('&', "&amp;").replace('\'', "&#39;"),
            reset_page: None,
            provider,
            timeout,
            entries: Mutex::default(),
        })
    }

    pub fn with_reset_page(self, page: ResetPage) -> Self {
        Self {
            reset_page: Some(page),
            ..self
        }
    }

    fn render(&self, intent: Intent, deadline: Instant) -> Email {
        use Language::*;
        use Template::*;
        let subject = match (intent.template, intent.language) {
            (Login(_), English) => "New sign-in",
            (Login(_), French) => "Nouvelle connexion",
            (NewDevice, English) => "Sign-in from a new device",
            (NewDevice, French) => "Connexion depuis un nouvel appareil",
            (PasswordChanged, English) => "Your password was changed",
            (PasswordChanged, French) => "Votre mot de passe a été modifié",
            (PasswordReset(_), English) => "Reset your password",
            (PasswordReset(_), French) => "Réinitialisez votre mot de passe",
        };
        let detail = match intent.template {
            Login(context) => context.detail(intent.language),
            PasswordReset(proof) => self.link(proof, intent.language),
            NewDevice | PasswordChanged => String::new(),
        };
        Email {
            key: intent.key,
            destination: intent.destination,
            template: intent.template,
            language: intent.language,
            subject,
            html: format!("<p>{}</p><p>{subject}</p>{detail}", self.escaped_label),
            deadline,
        }
    }

    /// The visible text is the address itself, so a reader can check it.
    fn link(&self, proof: ResetProof, language: Language) -> String {
        let page = self.reset_page.as_ref().map_or("", |page| &page.0);
        let address = format!("{page}?token={}", URL_SAFE_NO_PAD.encode(proof.0));
        let (before, after) = match language {
            Language::English => (
                "Someone asked to reset the password of your account. \
                 Open this link within 30 minutes to choose a new one:",
                "If this was not you, ignore this message. Your password stays the same.",
            ),
            Language::French => (
                "Une réinitialisation du mot de passe de votre compte a été demandée. \
                 Ouvrez ce lien dans les 30 minutes pour en choisir un nouveau :",
                "Si ce n’était pas vous, ignorez ce message. Votre mot de passe reste inchangé.",
            ),
        };
        format!("<p>{before}</p><p><a href=\"{address}\">{address}</a></p><p>{after}</p>")
    }

    /// The worker must reauthorize the realm, destination and operation before
    /// every call. Ordinary replay never reconciles or retries an ambiguous send.
    pub fn send(&self, state: RealmState, intent: Intent) -> Result<Status, Denied> {
        self.run(state, intent, false)
    }

    pub fn reconcile(&self, state: RealmState, intent: Intent) -> Result<Status, Denied> {
        self.run(state, intent, true)
    }

    fn run(&self, state: RealmState, intent: Intent, lookup: bool) -> Result<Status, Denied> {
        if state.require_active().is_err()
            || intent.key.realm != self.realm
            || intent.key.intent.is_nil()
            || intent.destination.is_nil()
            || (matches!(intent.template, Template::PasswordReset(_)) && self.reset_page.is_none())
        {
            return Err(Denied);
        }
        let id = intent.key.intent;
        let deadline = {
            let mut entries = self.entries.lock().map_err(|_| Denied)?;
            let now = Instant::now();
            if !entries.contains_key(&id) {
                if lookup || entries.len() >= 10_000 {
                    return Err(Denied);
                }
                if now >= intent.expires {
                    return Ok(Status::Expired);
                }
            }
            let entry = entries.entry(id).or_insert(Entry {
                intent,
                attempts: 0,
                status: Status::Ready,
            });
            if entry.intent != intent {
                return Err(Denied);
            }
            if lookup {
                if entry.status != Status::Unknown {
                    return Ok(entry.status);
                }
            } else {
                if entry.status != Status::Ready {
                    return Ok(entry.status);
                }
                if now >= intent.expires {
                    entry.status = Status::Expired;
                    return Ok(entry.status);
                }
            }
            let deadline = now.checked_add(self.timeout).ok_or(Denied)?;
            entry.status = Status::Busy;
            if lookup {
                deadline
            } else {
                entry.attempts += 1;
                deadline.min(intent.expires)
            }
        };
        // Do not call provider code while holding the deduplication lock.
        let result = if lookup {
            match self.provider.lookup(intent.key, deadline) {
                Lookup::Accepted => Outcome::Accepted,
                Lookup::DefinitelyNotDelivered => Outcome::Transient,
                Lookup::Unknown => Outcome::Unknown,
            }
        } else {
            self.provider.send(self.render(intent, deadline))
        };
        let late = Instant::now() >= deadline;
        let mut entries = self.entries.lock().map_err(|_| Denied)?;
        let entry = entries.get_mut(&id).ok_or(Denied)?;
        entry.status = match result {
            _ if late => Status::Unknown,
            Outcome::Accepted => Status::Accepted,
            Outcome::Permanent => Status::Permanent,
            Outcome::Unknown => Status::Unknown,
            Outcome::Transient if entry.attempts >= 3 => Status::Exhausted,
            Outcome::Transient if Instant::now() >= intent.expires => Status::Expired,
            Outcome::Transient => Status::Ready,
        };
        Ok(entry.status)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::VecDeque, sync::Barrier, thread};
    use RealmState::{Active, Disabled};

    const EAST: Uuid = Uuid::from_u128(1);
    const WEST: Uuid = Uuid::from_u128(2);
    const TIMEOUT: Duration = Duration::from_secs(3);

    struct Fake {
        sent: Mutex<Vec<Email>>,
        responses: Mutex<VecDeque<Outcome>>,
        lookups: Mutex<VecDeque<Lookup>>,
    }

    impl Fake {
        fn new(responses: &[Outcome], lookups: &[Lookup]) -> Self {
            Self {
                sent: Mutex::default(),
                responses: Mutex::new(responses.iter().copied().collect()),
                lookups: Mutex::new(lookups.iter().copied().collect()),
            }
        }
    }

    impl Provider for Fake {
        fn send(&self, email: Email) -> Outcome {
            assert!(email.deadline <= Instant::now() + TIMEOUT);
            self.sent.lock().unwrap().push(email);
            self.responses.lock().unwrap().pop_front().unwrap()
        }
        fn lookup(&self, key: Key, deadline: Instant) -> Lookup {
            assert!(self.sent.lock().unwrap().last().unwrap().key == key);
            assert!(deadline <= Instant::now() + TIMEOUT);
            self.lookups.lock().unwrap().pop_front().unwrap()
        }
    }

    fn mailbox(results: &[Outcome], lookups: &[Lookup]) -> Mailbox<Fake> {
        Mailbox::new(EAST, "L'Est & Co", TIMEOUT, Fake::new(results, lookups)).unwrap()
    }

    fn intent() -> Intent {
        Intent {
            key: Key {
                realm: EAST,
                intent: Uuid::new_v4(),
            },
            destination: Uuid::new_v4(),
            template: Template::NewDevice,
            language: Language::French,
            expires: Instant::now() + Duration::from_secs(60),
        }
    }

    #[test]
    fn login_notice_deduplicates_failure_and_limits_context() {
        use DeviceClass::Browser;
        use Location::Withheld;
        assert!(LoginContext::new(24, Browser, Withheld).is_err());
        let m = mailbox(&[Outcome::Permanent], &[]);
        let event = Intent {
            template: Template::Login(LoginContext::new(9, Browser, Withheld).unwrap()),
            ..intent()
        };
        for _ in 0..2 {
            assert_eq!(m.send(Active, event), Ok(Status::Permanent));
        }
        let sent = m.provider.sent.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert!(sent[0]
            .html
            .ends_with("<p>09:00 UTC · navigateur · lieu masqué</p>"));
        assert!(!sent[0].html.contains(&event.key.intent.to_string()));
    }

    #[test]
    fn localization_and_closed_template_variables() {
        use Language::*;
        for label in [
            "",
            " ",
            "<script>",
            "x\r\nTo",
            "{{secret}}",
            &"a".repeat(81),
        ] {
            assert!(Mailbox::new(EAST, label, TIMEOUT, Fake::new(&[], &[])).is_err());
        }
        for tag in ["", "en-", "en-UK-US", "fr\n", "en-<x>"] {
            assert!(Language::resolve(tag, English).is_err());
        }
        assert!(Language::resolve("fr-CA", English).unwrap() == French);
        assert!(Language::resolve("EN-gb", French).unwrap() == English);
        assert!(Language::resolve("de", French).unwrap() == French);
        let m = mailbox(&[Outcome::Accepted; 2], &[]);
        let a = intent();
        assert_eq!(m.send(Active, a), Ok(Status::Accepted));
        let b = Intent {
            template: Template::PasswordChanged,
            language: English,
            ..intent()
        };
        assert_eq!(m.send(Active, b), Ok(Status::Accepted));
        let sent = m.provider.sent.lock().unwrap();
        assert_eq!(
            sent[0].html,
            "<p>L&#39;Est &amp; Co</p><p>Connexion depuis un nouvel appareil</p>"
        );
        assert_eq!(sent[1].subject, "Your password was changed");
        assert!(!sent[0].html.contains(&a.destination.to_string()));
    }

    #[test]
    fn reset_links_need_a_page_and_carry_only_the_proof() {
        let slug = RealmSlug::parse("east").unwrap();
        for origin in ["", "id.example.test", "https://x\"><b>", "https://x?a"] {
            assert!(ResetPage::new(origin, &slug).is_err(), "{origin}");
        }
        let proof = || ResetProof([255; 32]);
        for (language, subject) in [
            (Language::English, "Reset your password"),
            (Language::French, "Réinitialisez votre mot de passe"),
        ] {
            let event = Intent {
                template: Template::PasswordReset(proof()),
                language,
                ..intent()
            };
            let m = mailbox(&[Outcome::Accepted], &[]);
            assert_eq!(m.send(Active, event), Err(Denied));
            let page = ResetPage::new("https://id.example.test", &slug).unwrap();
            let m = m.with_reset_page(page);
            assert_eq!(m.send(Active, event), Ok(Status::Accepted));
            let sent = m.provider.sent.lock().unwrap();
            assert_eq!(sent[0].subject, subject);
            let link = format!(
                "https://id.example.test/realms/east/reset?token={}8",
                "_".repeat(42)
            );
            assert!(sent[0]
                .html
                .contains(&format!("<a href=\"{link}\">{link}</a>")));
            assert!(!sent[0].html.contains(&event.destination.to_string()));
        }
    }

    #[test]
    fn authorization_expiry_and_replay_bind_all_fields() {
        let m = mailbox(&[Outcome::Permanent], &[]);
        let a = intent();
        let other = Intent {
            key: Key {
                realm: WEST,
                ..a.key
            },
            ..a
        };
        assert_eq!(m.send(Active, other), Err(Denied));
        assert_eq!(m.send(Disabled, a), Err(Denied));
        assert_eq!(
            m.send(
                Active,
                Intent {
                    destination: Uuid::nil(),
                    ..a
                }
            ),
            Err(Denied)
        );
        assert_eq!(
            m.send(
                Active,
                Intent {
                    expires: Instant::now(),
                    ..a
                }
            ),
            Ok(Status::Expired)
        );
        assert_eq!(m.reconcile(Active, a), Err(Denied));
        for _ in 0..2 {
            assert_eq!(m.send(Active, a), Ok(Status::Permanent));
        }
        for changed in [
            Intent {
                template: Template::PasswordChanged,
                ..a
            },
            Intent {
                destination: Uuid::new_v4(),
                ..a
            },
            Intent {
                language: Language::English,
                ..a
            },
            Intent {
                expires: a.expires + TIMEOUT,
                ..a
            },
        ] {
            assert_eq!(m.send(Active, changed), Err(Denied));
        }
        assert_eq!(m.provider.sent.lock().unwrap().len(), 1);
        let west =
            Mailbox::new(WEST, "West", TIMEOUT, Fake::new(&[Outcome::Accepted], &[])).unwrap();
        assert_eq!(west.send(Active, other), Ok(Status::Accepted));
    }

    #[test]
    fn ambiguous_delivery_requires_authoritative_lookup() {
        let m = mailbox(
            &[Outcome::Unknown, Outcome::Accepted],
            &[Lookup::Unknown, Lookup::DefinitelyNotDelivered],
        );
        let a = intent();
        for _ in 0..2 {
            assert_eq!(m.send(Active, a), Ok(Status::Unknown));
        }
        assert_eq!(m.reconcile(Disabled, a), Err(Denied));
        assert_eq!(m.reconcile(Active, a), Ok(Status::Unknown));
        assert_eq!(m.reconcile(Active, a), Ok(Status::Ready));
        assert_eq!(m.send(Active, a), Ok(Status::Accepted));
        let sent = m.provider.sent.lock().unwrap();
        assert!(sent.len() == 2 && sent[0].key == sent[1].key);
    }

    #[test]
    fn reconciliation_cannot_refresh_retry_budget() {
        let m = mailbox(
            &[Outcome::Transient, Outcome::Transient, Outcome::Unknown],
            &[Lookup::DefinitelyNotDelivered],
        );
        let a = intent();
        for _ in 0..2 {
            assert_eq!(m.send(Active, a), Ok(Status::Ready));
        }
        assert_eq!(m.send(Active, a), Ok(Status::Unknown));
        assert_eq!(m.reconcile(Active, a), Ok(Status::Exhausted));
        assert_eq!(m.send(Active, a), Ok(Status::Exhausted));
        assert_eq!(m.provider.sent.lock().unwrap().len(), 3);
    }

    #[test]
    fn concurrent_duplicates_and_accepted_lookup_only_send_once() {
        let m = mailbox(&[Outcome::Unknown], &[Lookup::Accepted]);
        let a = intent();
        let gate = Barrier::new(4);
        thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    gate.wait();
                    assert!(matches!(
                        m.send(Active, a),
                        Ok(Status::Unknown | Status::Busy)
                    ));
                });
            }
        });
        assert_eq!(m.reconcile(Active, a), Ok(Status::Accepted));
        assert_eq!(m.send(Active, a), Ok(Status::Accepted));
        assert_eq!(m.provider.sent.lock().unwrap().len(), 1);
    }
    #[test]
    fn late_result_is_ambiguous_even_if_transport_reports_failure() {
        struct Slow;
        impl Provider for Slow {
            fn send(&self, email: Email) -> Outcome {
                thread::sleep(email.deadline.saturating_duration_since(Instant::now()));
                Outcome::Transient
            }
            fn lookup(&self, _: Key, _: Instant) -> Lookup {
                Lookup::Unknown
            }
        }
        let m = Mailbox::new(EAST, "East", Duration::from_millis(1), Slow).unwrap();
        let a = intent();
        assert_eq!(m.send(Active, a), Ok(Status::Unknown));
        assert_eq!(m.send(Active, a), Ok(Status::Unknown));
    }
}
