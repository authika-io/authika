//! Adapts the `samael` signature and schema crates to the SAML policy checks.
//! Those crates do all XML parsing, canonicalization and cryptography.
use super::{
    Algorithm, Assertion, AuthnRequest, Confirmation, NameFormat, Response, SignatureLibrary,
    Trust, Verdict, MAX_RESPONSE,
};
use crate::password_policy::history::Denied;
use base64::{engine::general_purpose::STANDARD, Engine};
use samael_crypto::{
    verify_and_extract_signed_with_keys, C14nAlgorithm, Certificate, DigestAlgorithm, KeyAlgorithm,
    PublicKey, SignatureAlgorithm, SignaturePolicy,
};
use samael_schema::{Issuer, NameIdPolicy, Timestamp, ToXmlDocument};
use uuid::Uuid;

const VERSION: &str = "2.0";
const SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
const BEARER: &str = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
const PERSISTENT: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";
const ENTITY: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:entity";
const POST_BINDING: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
const MIN_RSA_BITS: usize = 2048;

/// Holds the pinned certificates of one provider. Certificate dates and chains
/// are not evaluated: removing a certificate here is what ends its use.
pub struct Verifier {
    keys: Vec<(Uuid, Algorithm, PublicKey)>,
    policy: SignaturePolicy,
}

impl Verifier {
    /// Trusted configuration of one or two PEM certificates with their handles.
    pub fn new(certificates: &[(Uuid, &[u8])]) -> Result<Self, Denied> {
        if !(1..=2).contains(&certificates.len()) {
            return Err(Denied);
        }
        let mut keys: Vec<(Uuid, Algorithm, PublicKey)> = Vec::new();
        for (handle, pem) in certificates {
            let certificate = Certificate::from_pem(pem).map_err(|_| Denied)?;
            let key = certificate.public_key().map_err(|_| Denied)?;
            let algorithm = match key.key_algorithm() {
                KeyAlgorithm::Rsa if key.rsa_bits() >= Some(MIN_RSA_BITS) => Algorithm::RsaSha256,
                KeyAlgorithm::EcP256 => Algorithm::EcdsaSha256,
                _ => return Err(Denied),
            };
            if handle.is_nil() || keys.iter().any(|(known, ..)| known == handle) {
                return Err(Denied);
            }
            keys.push((*handle, algorithm, key.clone()));
        }
        let policy = SignaturePolicy::default()
            .with_signature_algorithms([
                SignatureAlgorithm::RsaSha256,
                SignatureAlgorithm::EcdsaSha256,
            ])
            .with_digest_algorithms([DigestAlgorithm::Sha256])
            .with_canonicalization_algorithms([C14nAlgorithm::Exclusive])
            .with_min_rsa_bits(MIN_RSA_BITS)
            .with_max_xml_bytes(MAX_RESPONSE)
            .with_max_xml_nodes(8192)
            .with_max_xml_depth(32)
            .with_max_signatures(2);
        Ok(Self { keys, policy })
    }
}

impl SignatureLibrary for Verifier {
    fn verify(&mut self, trust: &Trust<'_>, response: &[u8]) -> Result<Verdict, Denied> {
        let xml = std::str::from_utf8(response).map_err(|_| Denied)?;
        let pinned = trust
            .keys
            .iter()
            .map(|handle| self.keys.iter().find(|(known, ..)| known == handle))
            .collect::<Option<Vec<_>>>()
            .ok_or(Denied)?;
        // One key at a time, so the key found has verified every signature. With
        // a single key and SHA-256 only, its type also settles the algorithm.
        let (key, algorithm, verified) = pinned
            .into_iter()
            .find_map(|(handle, algorithm, key)| {
                let keys = std::slice::from_ref(key);
                verify_and_extract_signed_with_keys(xml, keys, &self.policy)
                    .ok()
                    .map(|verified| (*handle, *algorithm, verified))
            })
            .ok_or(Denied)?;
        if verified.has_encrypted_assertion() {
            return Err(Denied);
        }

        // The parser refuses a second assertion in the response.
        let (envelope, assertion, signed) = if verified.root_was_signed() {
            let mut envelope = read_response(verified.xml())?;
            let assertion = envelope.assertion.take().ok_or(Denied)?;
            let signed = vec![envelope.id.clone(), assertion.id.clone()];
            (envelope, assertion, signed)
        } else {
            // The envelope is unsigned. Its assertion must be the verified one,
            // and only the verified bytes supply the assertion's fields.
            let mut envelope = read_response(xml)?;
            let mut original = envelope.assertion.take().ok_or(Denied)?;
            // The verified bytes leave out the enveloped signature itself.
            original.signature = None;
            let assertion =
                samael_schema::Assertion::from_xml(verified.xml()).map_err(|_| Denied)?;
            if original != assertion {
                return Err(Denied);
            }
            let signed = vec![assertion.id.clone()];
            (envelope, assertion, signed)
        };
        Ok(Verdict {
            key,
            algorithm,
            response: Response {
                success: envelope.status.status_code.value == SUCCESS,
                id: envelope.id,
                issuer: envelope.issuer.map(entity).transpose()?,
                destination: envelope.destination,
                in_response_to: envelope.in_response_to,
            },
            signed,
            assertions: vec![convert(assertion)?],
        })
    }
}

fn read_response(xml: &str) -> Result<samael_schema::Response, Denied> {
    samael_schema::Response::from_xml(xml)
        .ok()
        .filter(|response| response.version == VERSION && response.encrypted_assertion.is_none())
        .ok_or(Denied)
}

fn entity(issuer: Issuer) -> Result<String, Denied> {
    if issuer.format.is_some_and(|format| format != ENTITY)
        || issuer.name_qualifier.is_some()
        || issuer.sp_name_qualifier.is_some()
        || issuer.sp_provided_id.is_some()
    {
        return Err(Denied);
    }
    issuer.value.ok_or(Denied)
}

/// Whole seconds. A fraction is dropped, which the clock skew already covers.
fn seconds(time: Option<Timestamp>) -> Result<u64, Denied> {
    time.and_then(|time| u64::try_from(time.as_second()).ok())
        .ok_or(Denied)
}

fn single<T>(items: Vec<T>) -> Result<T, Denied> {
    let [item] = <[T; 1]>::try_from(items).map_err(|_| Denied)?;
    Ok(item)
}

/// Refuses content that the policy has no field for but that could restrict use.
fn convert(assertion: samael_schema::Assertion) -> Result<Assertion, Denied> {
    let conditions = assertion.conditions.ok_or(Denied)?;
    let subject = assertion.subject.ok_or(Denied)?;
    let name = subject.name_id.ok_or(Denied)?;
    let confirmation = single(subject.subject_confirmations)?;
    let data = confirmation.subject_confirmation_data.ok_or(Denied)?;
    let statement = single(assertion.authn_statements)?;
    let audiences = single(conditions.audience_restrictions)?.audiences;
    let issuer = entity(assertion.issuer)?;
    if assertion.version != VERSION
        || !conditions.unknown_conditions.is_empty()
        || confirmation.name_id.is_some()
        || data.not_before.is_some()
        || name.name_qualifier.is_some_and(|q| q != issuer)
        || name
            .sp_name_qualifier
            .is_some_and(|q| !audiences.contains(&q))
    {
        return Err(Denied);
    }
    Ok(Assertion {
        id: assertion.id,
        issuer,
        audiences,
        not_before: seconds(conditions.not_before)?,
        not_on_or_after: seconds(conditions.not_on_or_after)?,
        authenticated_at: seconds(statement.authn_instant)?,
        subject: name.value,
        format: if name.format.as_deref() == Some(PERSISTENT) {
            NameFormat::Persistent
        } else {
            NameFormat::Other
        },
        confirmation: Confirmation {
            bearer: confirmation.method == BEARER,
            recipient: data.recipient,
            in_response_to: data.in_response_to,
            not_on_or_after: data
                .not_on_or_after
                .map(|time| seconds(Some(time)))
                .transpose()?,
        },
    })
}

/// Decodes the `SAMLResponse` form field, which some providers wrap in lines.
pub fn decode_response(field: &str) -> Result<Vec<u8>, Denied> {
    if field.len() > MAX_RESPONSE * 3 / 2 {
        return Err(Denied);
    }
    let joined: String = field.split(['\r', '\n']).collect();
    STANDARD
        .decode(joined)
        .ok()
        .filter(|xml| (1..=MAX_RESPONSE).contains(&xml.len()))
        .ok_or(Denied)
}

/// Encodes the `SAMLRequest` form field for the provider's sign-in URL, which
/// is trusted configuration. The request is unsigned.
pub fn encode_request(
    request: &AuthnRequest<'_>,
    destination: &str,
    now: u64,
) -> Result<String, Denied> {
    if !destination.starts_with("https://") {
        return Err(Denied);
    }
    let issued = i64::try_from(now)
        .ok()
        .and_then(|now| Timestamp::from_second(now).ok())
        .ok_or(Denied)?;
    let xml = samael_schema::AuthnRequest {
        id: request.id.clone(),
        issue_instant: issued,
        destination: Some(destination.to_owned()),
        issuer: Some(Issuer {
            value: Some(request.entity_id.to_owned()),
            ..Issuer::default()
        }),
        name_id_policy: Some(NameIdPolicy {
            format: Some(PERSISTENT.to_owned()),
            sp_name_qualifier: None,
            allow_create: Some(true),
        }),
        assertion_consumer_service_url: Some(request.acs.to_owned()),
        protocol_binding: Some(POST_BINDING.to_owned()),
        ..samael_schema::AuthnRequest::default()
    }
    .to_xml_document()
    .map_err(|_| Denied)?;
    Ok(STANDARD.encode(xml))
}

#[cfg(test)]
mod tests;
