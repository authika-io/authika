//! SAML 2.0 service provider checks for the identity broker. A reviewed library
//! must parse the XML and verify its signature. The policy here never touches XML;
//! [`verifier`] adapts the library to it.
pub mod verifier;

use super::dns_name;
use crate::{
    broker::{Adapter, Metadata, Verified},
    flow::{authentication::Provider, Binding},
    password_policy::history::Denied,
};
use std::collections::HashMap;
use uuid::Uuid;

/// Allowed clock difference in seconds.
pub const SKEW: u64 = 60;
/// Furthest accepted expiry from now, in seconds.
pub const MAX_VALIDITY: u64 = 600;
pub const MAX_RESPONSE: usize = 256 * 1024;
const MAX_SEEN: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    RsaSha256,
    EcdsaSha256,
    /// Everything else, including SHA-1 and HMAC.
    Other,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum NameFormat {
    Persistent,
    /// Includes transient and email formats, which cannot identify a link.
    Other,
}

/// Unsigned unless the response ID is among the signed references.
pub struct Response {
    pub id: String,
    pub issuer: Option<String>,
    pub destination: Option<String>,
    pub in_response_to: Option<String>,
    pub success: bool,
}

pub struct Confirmation {
    pub bearer: bool,
    pub recipient: Option<String>,
    pub in_response_to: Option<String>,
    pub not_on_or_after: Option<u64>,
}

/// Times are Unix seconds. Contains personal data, so there is no Debug.
pub struct Assertion {
    pub id: String,
    pub issuer: String,
    pub audiences: Vec<String>,
    pub not_before: u64,
    pub not_on_or_after: u64,
    pub authenticated_at: u64,
    pub subject: String,
    pub format: NameFormat,
    pub confirmation: Confirmation,
}

pub struct Verdict {
    /// The pinned key that actually verified every signature.
    pub key: Uuid,
    pub algorithm: Algorithm,
    pub response: Response,
    /// IDs of the elements covered by a valid signature.
    pub signed: Vec<String>,
    /// Every assertion in the document, including unsigned ones.
    pub assertions: Vec<Assertion>,
}

pub struct Trust<'a> {
    pub issuer: &'a str,
    /// Opaque handles for pinned certificates, resolved within this provider.
    pub keys: &'a [Uuid],
}

/// Reject DTDs, external entities, duplicate IDs, encrypted assertions,
/// unexpected transforms and more than one confirmation. Ignore any key in the
/// document. Read assertion fields from the verified bytes, never by a second
/// lookup in the original document. Return Denied on any failure or outage.
pub trait SignatureLibrary {
    fn verify(&mut self, trust: &Trust<'_>, response: &[u8]) -> Result<Verdict, Denied>;
}

pub struct Contact {
    pub reference: Uuid,
    /// Set by local policy for this provider. SAML itself carries no such claim.
    pub verified: bool,
    pub profile_complete: bool,
}

/// Trusted realm-local lookup keyed by the persistent subject.
pub trait Contacts {
    fn resolve(&self, realm: Uuid, subject: &str) -> Result<Contact, Denied>;
}

/// Fields for the authentication request that the reviewed library encodes.
pub struct AuthnRequest<'a> {
    pub id: String,
    pub issuer: &'a str,
    pub entity_id: &'a str,
    pub acs: &'a str,
}

/// An XML ID cannot start with a digit, hence the prefix.
fn request_id(nonce: Uuid) -> String {
    format!("_{}", nonce.simple())
}

fn valid_acs(url: &str) -> bool {
    url.len() <= 2048
        && url
            .strip_prefix("https://")
            .and_then(|rest| rest.split_once('/'))
            .is_some_and(|(host, path)| {
                dns_name(host)
                    && path.split('/').all(|part| {
                        !matches!(part, "" | "." | "..")
                            && part
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"-_.~".contains(&b))
                    })
            })
}

/// One authoritative instance per provider. Share it across all interactions,
/// because it remembers accepted assertion IDs until they expire.
pub struct Registration {
    provider: Provider,
    issuer: String,
    audience: Uuid,
    entity_id: String,
    acs: String,
    keys: Vec<Uuid>,
    seen: HashMap<String, u64>,
}

impl Registration {
    /// Trusted, prevalidated configuration. Two keys allow certificate rotation.
    pub fn new(metadata: &Metadata, acs: String, keys: Vec<Uuid>) -> Result<Self, Denied> {
        let valid = match keys.as_slice() {
            [key] => !key.is_nil(),
            [first, second] => !first.is_nil() && !second.is_nil() && first != second,
            _ => false,
        };
        if !valid || !valid_acs(&acs) {
            return Err(Denied);
        }
        Ok(Self {
            provider: metadata.provider(),
            issuer: metadata.issuer().to_owned(),
            audience: metadata.audience(),
            entity_id: format!("urn:uuid:{}", metadata.audience()),
            acs,
            keys,
            seen: HashMap::new(),
        })
    }

    pub fn request(&self, nonce: Uuid) -> AuthnRequest<'_> {
        AuthnRequest {
            id: request_id(nonce),
            issuer: &self.issuer,
            entity_id: &self.entity_id,
            acs: &self.acs,
        }
    }

    /// Bind one posted response to the broker. The caller finds the pending
    /// interaction through a browser-bound cookie, not through RelayState.
    pub fn exchange<'a, L: SignatureLibrary, C: Contacts>(
        &'a mut self,
        library: &'a mut L,
        contacts: &'a C,
        response: &'a [u8],
        now: u64,
    ) -> Exchange<'a, L, C> {
        Exchange {
            registration: self,
            library,
            contacts,
            response,
            now,
        }
    }

    fn check(&self, verdict: Verdict, nonce: Uuid, now: u64) -> Result<Assertion, Denied> {
        let Verdict {
            key,
            algorithm,
            response,
            signed,
            assertions,
        } = verdict;
        // More than one assertion leaves room for signature wrapping.
        let [assertion] = <[Assertion; 1]>::try_from(assertions).map_err(|_| Denied)?;
        let expected = Some(request_id(nonce));
        let latest = now.checked_add(MAX_VALIDITY).ok_or(Denied)?;
        let current = |until: u64| now < until.saturating_add(SKEW) && until <= latest;
        let confirmation = &assertion.confirmation;

        let signature = self.keys.contains(&key)
            && algorithm != Algorithm::Other
            && (1..=256).contains(&assertion.id.len())
            && response.id != assertion.id
            && signed.contains(&assertion.id)
            && signed
                .iter()
                .all(|id| *id == assertion.id || *id == response.id);
        let envelope = response.success
            && response.issuer.is_none_or(|i| i == self.issuer)
            && response.destination.as_ref() == Some(&self.acs)
            && response.in_response_to == expected;
        let conditions = assertion.issuer == self.issuer
            && assertion.audiences.contains(&self.entity_id)
            && assertion.not_before < assertion.not_on_or_after
            && assertion.not_before <= now.saturating_add(SKEW)
            && current(assertion.not_on_or_after)
            && assertion.authenticated_at <= now.saturating_add(SKEW);
        // The recipient is inside the signed assertion, unlike the destination.
        let subject = confirmation.bearer
            && confirmation.recipient.as_ref() == Some(&self.acs)
            && confirmation.in_response_to == expected
            && confirmation.not_on_or_after.is_some_and(current)
            && assertion.format == NameFormat::Persistent
            && !assertion.subject.is_empty();
        (signature && envelope && conditions && subject)
            .then_some(assertion)
            .ok_or(Denied)
    }
}

pub struct Exchange<'a, L, C> {
    registration: &'a mut Registration,
    library: &'a mut L,
    contacts: &'a C,
    response: &'a [u8],
    now: u64,
}

impl<L: SignatureLibrary, C: Contacts> Adapter for Exchange<'_, L, C> {
    fn verify(
        &mut self,
        metadata: &Metadata,
        flow: Binding,
        nonce: Uuid,
    ) -> Result<Verified, Denied> {
        let registration = &mut *self.registration;
        let provider = registration.provider;
        if metadata.provider().id != provider.id
            || metadata.provider().realm != provider.realm
            || metadata.issuer() != registration.issuer
            || metadata.audience() != registration.audience
            || flow.realm != provider.realm
            || !(1..=MAX_RESPONSE).contains(&self.response.len())
        {
            return Err(Denied);
        }
        let trust = Trust {
            issuer: &registration.issuer,
            keys: &registration.keys,
        };
        let verdict = self.library.verify(&trust, self.response)?;
        let assertion = registration.check(verdict, nonce, self.now)?;

        // Remember an ID for as long as the assertion could still be accepted.
        let now = self.now;
        registration
            .seen
            .retain(|_, until| now < until.saturating_add(SKEW));
        if registration.seen.contains_key(&assertion.id) || registration.seen.len() >= MAX_SEEN {
            return Err(Denied);
        }
        registration
            .seen
            .insert(assertion.id, assertion.not_on_or_after);

        let contact = self.contacts.resolve(provider.realm, &assertion.subject)?;
        Ok(Verified {
            issuer: assertion.issuer,
            audience: registration.audience,
            nonce,
            subject: assertion.subject,
            contact: contact.reference,
            email_verified: contact.verified,
            profile_complete: contact.profile_complete,
        })
    }
}

#[cfg(test)]
mod tests;
