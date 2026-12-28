//! Shared rules for adapters that send a rendered notice to a mail service.
use super::{Denied, Email, Key, Outcome};
use std::{
    fmt,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

/// Provider credential. It cannot be printed, compared or serialized.
pub struct Secret(String);

impl Secret {
    /// Visible ASCII only, so a credential can never add a header or command.
    pub fn new(value: &str) -> Result<Self, Denied> {
        let valid =
            (1..=8192).contains(&value.len()) && value.bytes().all(|c| c.is_ascii_graphic());
        valid.then(|| Self(value.into())).ok_or(Denied)
    }

    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret([redacted])")
    }
}

/// Bare ASCII mailbox. Display names, quoted local parts, address literals
/// and internationalized addresses are rejected.
#[derive(Clone, PartialEq, Eq)]
pub struct Address(String);

impl Address {
    pub fn new(value: &str) -> Result<Self, Denied> {
        let (local, domain) = value.split_once('@').ok_or(Denied)?;
        let atom = |part: &str| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&c))
        };
        let valid = value.len() <= 254
            && local.len() <= 64
            && local.split('.').all(atom)
            && valid_domain(domain);
        valid.then(|| Self(value.into())).ok_or(Denied)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub(super) fn domain(&self) -> &str {
        self.0.split_once('@').map_or("", |(_, domain)| domain)
    }
}

/// Lowercase or mixed-case DNS name with at least two labels.
pub(super) fn valid_domain(domain: &str) -> bool {
    domain.len() <= 253 && domain.contains('.') && domain.split('.').all(valid_label)
}

pub(super) fn valid_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && label
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        && !label.starts_with('-')
        && !label.ends_with('-')
}

pub enum Unresolved {
    /// Absent, unverified, replaced or owned by another realm.
    Missing,
    /// The directory could not answer. Nothing was sent.
    Unavailable,
}

/// Resolves an immutable destination reference to a verified address.
/// Implementations must scope the query to the realm and honor the deadline.
pub trait Directory {
    fn resolve(
        &self,
        realm: Uuid,
        destination: Uuid,
        deadline: Instant,
    ) -> Result<Address, Unresolved>;
}

/// One realm's approved sender and address directory.
pub struct Route<D> {
    realm: Uuid,
    sender: Address,
    directory: D,
}

impl<D: Directory> Route<D> {
    pub fn new(realm: Uuid, sender: Address, directory: D) -> Result<Self, Denied> {
        if realm.is_nil() {
            return Err(Denied);
        }
        Ok(Self {
            realm,
            sender,
            directory,
        })
    }

    /// Fail before any network access unless the notice belongs to this realm.
    pub(super) fn message<'a>(&'a self, email: &'a Email) -> Result<Message<'a>, Outcome> {
        if email.key.realm != self.realm {
            return Err(Outcome::Permanent);
        }
        let to = self
            .directory
            .resolve(self.realm, email.destination, email.deadline)
            .map_err(|error| match error {
                Unresolved::Missing => Outcome::Permanent,
                Unresolved::Unavailable => Outcome::Transient,
            })?;
        Ok(Message {
            from: &self.sender,
            to,
            subject: email.subject,
            html: &email.html,
            reference: reference(email.key),
            now: SystemTime::now(),
        })
    }
}

pub struct Message<'a> {
    pub(super) from: &'a Address,
    pub(super) to: Address,
    pub(super) subject: &'a str,
    pub(super) html: &'a str,
    pub(super) reference: Uuid,
    pub(super) now: SystemTime,
}

/// Stable per realm and intent, without disclosing either identifier to the
/// provider. Some services require the version bits of a random UUID.
pub(super) fn reference(key: Key) -> Uuid {
    let mut input = b"authika.email.v1".to_vec();
    input.extend_from_slice(key.realm.as_bytes());
    input.extend_from_slice(key.intent.as_bytes());
    let digest = ring::digest::digest(&ring::digest::SHA256, &input);
    let mut bytes = [0; 16];
    bytes.copy_from_slice(&digest.as_ref()[..16]);
    uuid::Builder::from_random_bytes(bytes).into_uuid()
}

/// UTC calendar fields for signed requests and message headers.
pub(super) struct Clock {
    year: u64,
    month: usize,
    day: u64,
    hour: u64,
    minute: u64,
    second: u64,
    weekday: usize,
}

impl Clock {
    pub(super) fn new(now: SystemTime) -> Self {
        let seconds = now
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_secs();
        let days = seconds / 86_400;
        // Count from 1 March 0000 so that a leap day ends its year.
        let shifted = days + 719_468;
        let era = shifted / 146_097;
        let of_era = shifted % 146_097;
        let year = (of_era - of_era / 1_460 + of_era / 36_524 - of_era / 146_096) / 365;
        let of_year = of_era - (365 * year + year / 4 - year / 100);
        let index = (5 * of_year + 2) / 153;
        let month = if index < 10 { index + 3 } else { index - 9 };
        Self {
            year: year + era * 400 + u64::from(month <= 2),
            month: month as usize,
            day: of_year - (153 * index + 2) / 5 + 1,
            hour: seconds / 3_600 % 24,
            minute: seconds / 60 % 60,
            second: seconds % 60,
            weekday: (days % 7) as usize,
        }
    }

    /// `Thu, 01 Jan 1970 00:00:00` without a zone suffix.
    fn calendar(&self) -> String {
        const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
        const MONTHS: [&str; 12] = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        format!(
            "{}, {:02} {} {:04} {:02}:{:02}:{:02}",
            DAYS[self.weekday],
            self.day,
            MONTHS[self.month - 1],
            self.year,
            self.hour,
            self.minute,
            self.second
        )
    }

    pub(super) fn http(&self) -> String {
        format!("{} GMT", self.calendar())
    }

    pub(super) fn mail(&self) -> String {
        format!("{} +0000", self.calendar())
    }

    /// `19700101T000000Z`
    pub(super) fn compact(&self) -> String {
        format!(
            "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    #[test]
    fn addresses_cannot_carry_headers_commands_or_names() {
        for valid in ["a@example.test", "first.last+tag@mail.example.test"] {
            assert_eq!(Address::new(valid).ok().unwrap().as_str(), valid);
        }
        let long = format!("{}@example.test", "a".repeat(65));
        for invalid in [
            "",
            "example.test",
            "@example.test",
            "a@",
            "a@localhost",
            "a@b@example.test",
            ".a@example.test",
            "a..b@example.test",
            "a b@example.test",
            "a@example.test\r\nBcc: b@example.test",
            "Name <a@example.test>",
            "a,b@example.test",
            "\"a\"@example.test",
            "a@[127.0.0.1]",
            "a@-example.test",
            "é@example.test",
            &long,
        ] {
            assert!(Address::new(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn secrets_are_bounded_and_never_printed() {
        for invalid in ["", "a b", "a\r\nX: y", "é", &"a".repeat(8193)] {
            assert!(Secret::new(invalid).is_err());
        }
        let secret = Secret::new("synthetic-value").unwrap();
        assert_eq!(format!("{secret:?}"), "Secret([redacted])");
    }

    #[test]
    fn references_are_stable_opaque_and_realm_scoped() {
        let key = Key {
            realm: Uuid::from_u128(1),
            intent: Uuid::from_u128(2),
        };
        let swapped = Key {
            realm: key.intent,
            intent: key.realm,
        };
        assert_eq!(reference(key), reference(key));
        assert_ne!(reference(key), reference(swapped));
        assert!(![key.realm, key.intent].contains(&reference(key)));
        assert_eq!(reference(key).get_version_num(), 4);
    }

    #[test]
    fn clock_formats_known_instants() {
        for (seconds, http, compact) in [
            (0, "Thu, 01 Jan 1970 00:00:00 GMT", "19700101T000000Z"),
            (
                951_827_696,
                "Tue, 29 Feb 2000 12:34:56 GMT",
                "20000229T123456Z",
            ),
            (
                1_440_938_160,
                "Sun, 30 Aug 2015 12:36:00 GMT",
                "20150830T123600Z",
            ),
            (
                4_107_542_399,
                "Sun, 28 Feb 2100 23:59:59 GMT",
                "21000228T235959Z",
            ),
            (
                4_107_542_400,
                "Mon, 01 Mar 2100 00:00:00 GMT",
                "21000301T000000Z",
            ),
        ] {
            let clock = Clock::new(UNIX_EPOCH + Duration::from_secs(seconds));
            assert_eq!(clock.http(), http);
            assert_eq!(clock.compact(), compact);
            assert_eq!(clock.mail(), http.replace("GMT", "+0000"));
        }
    }
}
