//! `tests/saml/fixtures.sh` made these responses with xmlsec1 and pysaml2, which
//! share no code with the library under test. Attacks edit those fixtures.
use super::super::{Contact, Contacts, Registration, MAX_RESPONSE, MAX_VALIDITY, SKEW};
use super::*;
use crate::{
    broker::{Adapter, Metadata},
    flow::{authentication::Provider, Binding},
};
use base64::{engine::general_purpose::STANDARD, Engine};

macro_rules! fixture {
    ($name:literal) => {
        include_str!(concat!("../fixtures/", $name))
    };
}

const RSA: Uuid = Uuid::from_u128(3);
const EC: Uuid = Uuid::from_u128(4);
const FOREIGN: Uuid = Uuid::from_u128(5);
const NONCE: Uuid = Uuid::from_u128(9);
const AUDIENCE: Uuid = Uuid::from_u128(2);
const NOW: u64 = 1_800_000_000;
const ACS: &str = "https://login.example.invalid/saml/acs";
const ISSUER: &str = "https://east.example.invalid";
const PROVIDER: Provider = Provider {
    realm: Uuid::from_u128(1),
    id: Uuid::from_u128(5),
    enabled: true,
};
const ASSERTION: &str = fixture!("assertion.xml");
const RESPONSE: &str = fixture!("response.xml");
const BOTH: &str = fixture!("both.xml");

fn verifier() -> Verifier {
    Verifier::new(&[
        (RSA, fixture!("rsa.pem").as_bytes()),
        (EC, fixture!("ec.pem").as_bytes()),
    ])
    .unwrap()
}
fn verify(xml: &str) -> Result<Verdict, Denied> {
    let keys = [RSA, EC];
    let trust = Trust {
        issuer: ISSUER,
        keys: &keys,
    };
    verifier().verify(&trust, xml.as_bytes())
}
fn only(verdict: &Verdict) -> &Assertion {
    let [assertion] = verdict.assertions.as_slice() else {
        panic!("expected one assertion");
    };
    assertion
}

struct Known;
impl Contacts for Known {
    fn resolve(&self, _: Uuid, subject: &str) -> Result<Contact, Denied> {
        (subject == "opaque-subject")
            .then_some(Contact {
                reference: Uuid::from_u128(8),
                verified: true,
                profile_complete: true,
            })
            .ok_or(Denied)
    }
}

/// Runs the library and every policy check, as the broker would.
fn accepted_at(xml: &str, now: u64) -> bool {
    let metadata = Metadata::synthetic(PROVIDER, "east", AUDIENCE, Uuid::from_u128(7)).unwrap();
    let mut registration = Registration::new(&metadata, ACS.into(), vec![RSA, EC]).unwrap();
    let flow = Binding {
        realm: PROVIDER.realm,
        client: Uuid::from_u128(20),
        interaction: Uuid::from_u128(21),
    };
    let mut library = verifier();
    let mut exchange = registration.exchange(&mut library, &Known, xml.as_bytes(), now);
    exchange.verify(&metadata, flow, NONCE).is_ok()
}
fn accepted(xml: &str) -> bool {
    accepted_at(xml, NOW)
}

/// Replaces every occurrence and fails when the fixture has none.
fn edit(xml: &str, from: &str, to: &str) -> String {
    assert!(xml.contains(from), "fixture lacks {from}");
    xml.replace(from, to)
}
fn between<'a>(xml: &'a str, start: &str, end: &str) -> &'a str {
    let from = xml.find(start).unwrap();
    let to = from + xml[from..].find(end).unwrap() + end.len();
    &xml[from..to]
}
fn assertion(xml: &str) -> &str {
    between(xml, "<saml:Assertion ", "</saml:Assertion>")
}
fn signature(xml: &str) -> &str {
    between(xml, "<ds:Signature ", "</ds:Signature>")
}

#[test]
fn independently_signed_responses_pass_every_check() {
    for (name, xml, key, algorithm, response_signed) in [
        ("assertion", ASSERTION, RSA, Algorithm::RsaSha256, false),
        ("response", RESPONSE, RSA, Algorithm::RsaSha256, true),
        ("both", BOTH, RSA, Algorithm::RsaSha256, true),
        (
            "ecdsa",
            fixture!("ecdsa.xml"),
            EC,
            Algorithm::EcdsaSha256,
            false,
        ),
        (
            "pysaml2",
            fixture!("pysaml2.xml"),
            RSA,
            Algorithm::RsaSha256,
            true,
        ),
    ] {
        assert!(accepted(xml), "{name}");
        let verdict = verify(xml).unwrap();
        assert!(
            verdict.key == key && verdict.algorithm == algorithm,
            "{name}"
        );
        assert!(verdict.signed.contains(&only(&verdict).id), "{name}");
        assert_eq!(
            verdict.signed.contains(&verdict.response.id),
            response_signed,
            "{name}"
        );
    }
}

#[test]
fn verified_fields_are_mapped_exactly() {
    let verdict = verify(ASSERTION).unwrap();
    let response = &verdict.response;
    let request = format!("_{}", NONCE.simple());
    assert!(response.id == "_response" && response.success);
    assert_eq!(response.issuer.as_deref(), Some(ISSUER));
    assert_eq!(response.destination.as_deref(), Some(ACS));
    assert_eq!(response.in_response_to.as_ref(), Some(&request));
    let found = only(&verdict);
    assert!(found.id == "_assertion" && found.issuer == ISSUER);
    assert_eq!(found.audiences, [format!("urn:uuid:{AUDIENCE}")]);
    assert_eq!(found.not_before, NOW - 60);
    assert_eq!(found.not_on_or_after, NOW + 300);
    assert_eq!(found.authenticated_at, NOW - 120);
    assert_eq!(found.subject, "opaque-subject");
    assert!(found.format == NameFormat::Persistent);
    let confirmation = &found.confirmation;
    assert!(confirmation.bearer);
    assert_eq!(confirmation.recipient.as_deref(), Some(ACS));
    assert_eq!(confirmation.in_response_to.as_ref(), Some(&request));
    assert_eq!(confirmation.not_on_or_after, Some(NOW + 300));
}

#[test]
fn time_limits_apply_to_the_signed_values() {
    assert!(accepted_at(ASSERTION, NOW + 300 + SKEW - 1));
    assert!(!accepted_at(ASSERTION, NOW + 300 + SKEW));
    assert!(accepted_at(ASSERTION, NOW - 60 - SKEW));
    assert!(!accepted_at(ASSERTION, NOW - 60 - SKEW - 1));
    assert!(!accepted_at(ASSERTION, NOW + 300 - MAX_VALIDITY - 1));
}

#[test]
fn validly_signed_but_unacceptable_responses_fail() {
    for (name, xml) in [
        ("foreign key", fixture!("foreign.xml")),
        ("short RSA key", fixture!("small.xml")),
        ("SHA-1", fixture!("sha1.xml")),
        ("two assertions", fixture!("two.xml")),
        ("encrypted assertion", fixture!("encrypted.xml")),
        ("second signature by a foreign key", fixture!("mixed.xml")),
    ] {
        assert!(verify(xml).is_err(), "{name}");
    }
}

#[test]
fn two_pinned_keys_cannot_share_one_response() {
    // The assertion is signed by the second pinned key, the response by the first.
    let keys = [RSA, FOREIGN];
    let mut verifier = Verifier::new(&[
        (RSA, fixture!("rsa.pem").as_bytes()),
        (FOREIGN, fixture!("foreign.pem").as_bytes()),
    ])
    .unwrap();
    let trust = Trust {
        issuer: ISSUER,
        keys: &keys,
    };
    let mut check = |xml: &str| verifier.verify(&trust, xml.as_bytes());
    assert!(check(fixture!("mixed.xml")).is_err());
    assert!(check(fixture!("foreign.xml")).unwrap().key == FOREIGN);
}

#[test]
fn only_keys_trusted_for_the_provider_are_tried() {
    for (keys, valid) in [
        (vec![EC, RSA], true),
        (vec![RSA], true),
        (vec![EC], false),
        (vec![], false),
        // A handle without a certificate is a configuration error.
        (vec![RSA, FOREIGN], false),
    ] {
        let trust = Trust {
            issuer: ISSUER,
            keys: &keys,
        };
        let found = verifier().verify(&trust, ASSERTION.as_bytes());
        assert_eq!(found.is_ok(), valid);
    }
}

#[test]
fn tampering_breaks_the_signature() {
    for xml in [ASSERTION, RESPONSE, BOTH] {
        for (from, to) in [
            ("opaque-subject", "victim"),
            (
                "NotOnOrAfter=\"2027-01-15T08:05:00Z\"",
                "NotOnOrAfter=\"2027-01-15T08:06:00Z\"",
            ),
            ("nameid-format:persistent", "nameid-format:transient"),
            (
                "<saml:Audience>",
                "<saml:Audience>urn:x</saml:Audience><saml:Audience>",
            ),
            (
                "AuthnInstant=\"2027-01-15T07:58:00.123Z\"",
                "AuthnInstant=\"2027-01-15T07:59:00.123Z\"",
            ),
        ] {
            assert!(verify(&edit(xml, from, to)).is_err(), "{from}");
        }
        let digest = between(xml, "<ds:DigestValue>", "</ds:DigestValue>");
        let zeros = format!("<ds:DigestValue>{}=</ds:DigestValue>", "A".repeat(43));
        assert!(verify(&edit(xml, digest, &zeros)).is_err());
        let value = between(xml, "<ds:SignatureValue>", "</ds:SignatureValue>");
        let empty = "<ds:SignatureValue></ds:SignatureValue>";
        assert!(verify(&edit(xml, value, empty)).is_err());
    }
    for xml in [ASSERTION, RESPONSE] {
        assert!(verify(&edit(xml, signature(xml), "")).is_err());
    }
    // Without the outer signature the inner one still counts, but only for itself.
    let stripped = verify(&edit(BOTH, signature(BOTH), "")).unwrap();
    assert_eq!(stripped.signed, ["_assertion"]);
    // The envelope is protected only when the response itself is signed.
    let moved = "https://evil.example.invalid/acs";
    let destination = format!("Destination=\"{ACS}\"");
    let to = format!("Destination=\"{moved}\"");
    assert!(verify(&edit(RESPONSE, &destination, &to)).is_err());
    assert!(!accepted(&edit(ASSERTION, &destination, &to)));
    assert!(!accepted(&edit(
        ASSERTION,
        "status:Success",
        "status:Responder"
    )));
}

#[test]
fn signature_methods_cannot_be_weakened() {
    let c14n = "http://www.w3.org/2001/10/xml-exc-c14n#";
    let enveloped = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
    let more = "http://www.w3.org/2001/04/xmldsig-more";
    for (from, to) in [
        (format!("{more}#rsa-sha256"), format!("{more}#hmac-sha256")),
        (format!("{more}#rsa-sha256"), format!("{more}#rsa-sha512")),
        (
            format!("{more}#rsa-sha256"),
            "http://www.w3.org/2000/09/xmldsig#rsa-sha1".into(),
        ),
        (
            "http://www.w3.org/2001/04/xmlenc#sha256".into(),
            "http://www.w3.org/2000/09/xmldsig#sha1".into(),
        ),
        (c14n.into(), format!("{c14n}WithComments")),
        (
            c14n.into(),
            "http://www.w3.org/TR/2001/REC-xml-c14n-20010315".into(),
        ),
        (
            enveloped.into(),
            "http://www.w3.org/TR/1999/REC-xslt-19991116".into(),
        ),
        (
            enveloped.into(),
            "http://www.w3.org/TR/1999/REC-xpath-19991116".into(),
        ),
        ("URI=\"#_assertion\"".into(), "URI=\"\"".into()),
        (
            "URI=\"#_assertion\"".into(),
            "URI=\"file:///etc/passwd\"".into(),
        ),
        ("URI=\"#_assertion\"".into(), "URI=\"#_response\"".into()),
    ] {
        assert!(verify(&edit(ASSERTION, &from, &to)).is_err(), "{to}");
    }
}

#[test]
fn signature_wrapping_never_yields_a_forged_subject() {
    let signed = assertion(ASSERTION);
    let sig = signature(ASSERTION);
    let bare = edit(signed, sig, "");
    let forged = edit(
        &edit(&bare, "opaque-subject", "victim"),
        "\"_assertion\"",
        "\"_forged\"",
    );
    let same_id = edit(&bare, "opaque-subject", "victim");
    let forged_with = |inner: &str| {
        let at = forged.len() - "</saml:Assertion>".len();
        format!("{}{inner}</saml:Assertion>", &forged[..at])
    };
    let object = |content: &str| {
        let at = sig.len() - "</ds:Signature>".len();
        format!(
            "{}<ds:Object>{content}</ds:Object></ds:Signature>",
            &sig[..at]
        )
    };
    let extensions = |content: &str| format!("<samlp:Extensions>{content}</samlp:Extensions>");
    let issuer = "</saml:Issuer>";
    let wrapped_issuer = |content: &str| {
        // Extensions come straight after the response issuer.
        ASSERTION.replacen(issuer, &format!("{issuer}{}", extensions(content)), 1)
    };
    let cases = [
        (
            "forged first",
            edit(ASSERTION, signed, &format!("{forged}{signed}")),
        ),
        (
            "forged last",
            edit(ASSERTION, signed, &format!("{signed}{forged}")),
        ),
        (
            "same ID first",
            edit(ASSERTION, signed, &format!("{same_id}{signed}")),
        ),
        (
            "same ID last",
            edit(ASSERTION, signed, &format!("{signed}{same_id}")),
        ),
        (
            "signed inside forged",
            edit(ASSERTION, signed, &forged_with(signed)),
        ),
        (
            "signed inside extensions",
            edit(
                &wrapped_issuer(signed),
                &format!("</samlp:Status>{signed}"),
                &format!("</samlp:Status>{forged}"),
            ),
        ),
        (
            "signed inside signature object",
            edit(
                ASSERTION,
                signed,
                &edit(&forged, issuer, &format!("{issuer}{}", object(&bare))),
            ),
        ),
        (
            "signature moved to forged",
            edit(
                ASSERTION,
                signed,
                &format!("{}{bare}", edit(&forged, issuer, &format!("{issuer}{sig}"))),
            ),
        ),
        (
            "signature moved to response",
            edit(ASSERTION, signed, &format!("{sig}{forged}{bare}")),
        ),
    ];
    for (name, xml) in cases {
        assert!(verify(&xml).is_err(), "{name}");
    }

    // The same attacks on a response signature.
    let sig = signature(RESPONSE);
    let original = &RESPONSE[RESPONSE.find("<samlp:Response").unwrap()..];
    let bare = edit(original, sig, "");
    let outer = edit(original, "\"_response\"", "\"_outer\"");
    let outer = edit(&outer, "\"_assertion\"", "\"_forged\"");
    let outer = edit(&outer, "opaque-subject", "victim");
    let at = outer.trim_end().len() - "</samlp:Response>".len();
    let inside = |content: &str| format!("{}{content}</samlp:Response>", &outer[..at]);
    let at = sig.len() - "</ds:Signature>".len();
    let object = format!("{}<ds:Object>{bare}</ds:Object></ds:Signature>", &sig[..at]);
    for (name, xml) in [
        ("signed inside forged response", inside(original)),
        ("signed inside extensions", inside(&extensions(original))),
        (
            "signed inside signature object",
            edit(&outer, signature(&outer), &object),
        ),
    ] {
        assert!(verify(&xml).is_err(), "{name}");
    }

    // An ignored copy elsewhere may pass, but only with the signed subject.
    if let Ok(verdict) = verify(&wrapped_issuer(&forged)) {
        assert_eq!(only(&verdict).subject, "opaque-subject");
    }
}

#[test]
fn comments_cannot_shorten_the_subject() {
    // Canonicalization drops comments, so an added one keeps the signature valid.
    for split in ["opaque<!-- x -->-subject", "opaque-subject<!-- .evil -->"] {
        for xml in [ASSERTION, RESPONSE] {
            let verdict = verify(&edit(xml, "opaque-subject", split)).unwrap();
            assert_eq!(only(&verdict).subject, "opaque-subject");
        }
    }
    let verdict = verify(fixture!("comment.xml")).unwrap();
    assert_eq!(only(&verdict).subject, "opaque-subject");
}

#[test]
fn keys_inside_the_document_are_ignored() {
    // The attacker signs with a key of their own and embeds its certificate.
    let foreign = fixture!("foreign.xml");
    assert!(foreign.contains("<ds:X509Certificate>"));
    assert!(verify(foreign).is_err());
    // Removing or replacing the key information changes nothing.
    let info = between(ASSERTION, "<ds:KeyInfo>", "</ds:KeyInfo>");
    let other = between(foreign, "<ds:KeyInfo>", "</ds:KeyInfo>");
    for replacement in ["", other] {
        assert!(verify(&edit(ASSERTION, info, replacement)).unwrap().key == RSA);
    }
}

#[test]
fn hostile_or_malformed_xml_is_rejected() {
    let body = &ASSERTION[ASSERTION.find("<samlp:Response").unwrap()..];
    let dtd = |inner: &str| format!("<!DOCTYPE samlp:Response [{inner}]>{body}");
    let encrypted =
        "<saml:EncryptedAssertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\"/>";
    for (name, xml) in [
        ("empty", String::new()),
        ("not XML", "hello".into()),
        ("DTD", dtd("")),
        ("entity", dtd("<!ENTITY a \"b\">")),
        (
            "external entity",
            dtd("<!ENTITY a SYSTEM \"file:///etc/passwd\">"),
        ),
        ("truncated", ASSERTION[..ASSERTION.len() / 2].into()),
        ("trailing element", format!("{}<x/>", ASSERTION.trim_end())),
        (
            "deep nesting",
            format!("{}{}", "<a>".repeat(10_000), "</a>".repeat(10_000)),
        ),
        (
            "duplicate ID",
            edit(ASSERTION, "\"_response\"", "\"_assertion\""),
        ),
        ("bare assertion", assertion(ASSERTION).into()),
        (
            "extra encrypted assertion",
            edit(
                ASSERTION,
                "</samlp:Response>",
                &format!("{encrypted}</samlp:Response>"),
            ),
        ),
        (
            "response version",
            edit(
                ASSERTION,
                "ID=\"_response\" Version=\"2.0\"",
                "ID=\"_response\" Version=\"1.1\"",
            ),
        ),
    ] {
        assert!(verify(&xml).is_err(), "{name}");
    }
    let keys = [RSA];
    let trust = Trust {
        issuer: ISSUER,
        keys: &keys,
    };
    let mut verifier = verifier();
    assert!(verifier.verify(&trust, &[0xff, 0xfe, 0x00]).is_err());
    let padded = format!("{body}{}", " ".repeat(MAX_RESPONSE));
    assert!(verifier.verify(&trust, padded.as_bytes()).is_err());
}

/// Signed content is trusted, but anything the policy does not model must fail.
#[test]
fn unmodelled_assertion_content_is_refused() {
    let plain = edit(assertion(ASSERTION), signature(ASSERTION), "");
    let parse = |xml: &str| convert(samael_schema::Assertion::from_xml(xml).map_err(|_| Denied)?);
    let read = |xml: &str| parse(xml).is_ok();
    assert!(read(&plain));
    let confirmation = between(
        &plain,
        "<saml:SubjectConfirmation ",
        "</saml:SubjectConfirmation>",
    );
    let restriction = between(
        &plain,
        "<saml:AudienceRestriction>",
        "</saml:AudienceRestriction>",
    );
    let statement = between(&plain, "<saml:AuthnStatement ", "</saml:AuthnStatement>");
    let conditions = between(&plain, "<saml:Conditions ", "</saml:Conditions>");
    let subject = between(&plain, "<saml:Subject>", "</saml:Subject>");
    let twice = |part: &str| edit(&plain, part, &format!("{part}{part}"));
    for (name, xml) in [
        ("two confirmations", twice(confirmation)),
        ("no confirmation", edit(&plain, confirmation, "")),
        ("two audience restrictions", twice(restriction)),
        ("no audience restriction", edit(&plain, restriction, "")),
        ("two statements", twice(statement)),
        ("no statement", edit(&plain, statement, "")),
        ("no conditions", edit(&plain, conditions, "")),
        ("no subject", edit(&plain, subject, "")),
        (
            "unknown condition",
            edit(
                &plain,
                restriction,
                &format!("{restriction}<saml:Condition/>"),
            ),
        ),
        (
            "version",
            edit(&plain, "Version=\"2.0\"", "Version=\"1.1\""),
        ),
        (
            "confirmation start",
            edit(
                &plain,
                "<saml:SubjectConfirmationData ",
                "<saml:SubjectConfirmationData NotBefore=\"2027-01-15T07:59:00Z\" ",
            ),
        ),
        (
            "holder identity",
            edit(
                &plain,
                "<saml:SubjectConfirmationData ",
                "<saml:NameID>x</saml:NameID><saml:SubjectConfirmationData ",
            ),
        ),
        (
            "issuer format",
            edit(&plain, "<saml:Issuer>", "<saml:Issuer Format=\"urn:x\">"),
        ),
        (
            "name qualifier",
            edit(
                &plain,
                "<saml:NameID ",
                "<saml:NameID NameQualifier=\"https://west.example.invalid\" ",
            ),
        ),
        (
            "audience qualifier",
            edit(
                &plain,
                "<saml:NameID ",
                "<saml:NameID SPNameQualifier=\"urn:x\" ",
            ),
        ),
        (
            "time before 1970",
            edit(&plain, "2027-01-15T07:59:00Z", "1969-12-31T23:59:59Z"),
        ),
        (
            "missing start",
            edit(&plain, "NotBefore=\"2027-01-15T07:59:00Z\"", ""),
        ),
    ] {
        assert!(!read(&xml), "{name}");
    }
    let qualified =
        format!("<saml:NameID NameQualifier=\"{ISSUER}\" SPNameQualifier=\"urn:uuid:{AUDIENCE}\" ");
    assert!(read(&edit(&plain, "<saml:NameID ", &qualified)));
    let bearer = edit(&plain, "cm:bearer", "cm:sender-vouches");
    assert!(!parse(&bearer).unwrap().confirmation.bearer);
    let transient = edit(
        &plain,
        "nameid-format:persistent",
        "nameid-format:transient",
    );
    assert!(parse(&transient).unwrap().format == NameFormat::Other);
}

#[test]
fn certificates_are_checked_when_configured() {
    let rsa = fixture!("rsa.pem").as_bytes();
    for (name, keys) in [
        ("none", vec![]),
        ("nil handle", vec![(Uuid::nil(), rsa)]),
        ("same handle", vec![(RSA, rsa), (RSA, rsa)]),
        ("too many", vec![(RSA, rsa), (EC, rsa), (FOREIGN, rsa)]),
        (
            "short RSA key",
            vec![(RSA, fixture!("small.pem").as_bytes())],
        ),
        ("not a certificate", vec![(RSA, &b"hello"[..])]),
    ] {
        assert!(Verifier::new(&keys).is_err(), "{name}");
    }
}

#[test]
fn posted_form_values_are_decoded_strictly() {
    let field = STANDARD.encode(ASSERTION);
    assert!(decode_response(&field).unwrap() == ASSERTION.as_bytes());
    let lines: Vec<&str> = field
        .as_bytes()
        .chunks(76)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    assert!(decode_response(&lines.join("\r\n")).unwrap() == ASSERTION.as_bytes());
    let large = STANDARD.encode(vec![b'x'; MAX_RESPONSE + 1]);
    for field in ["", "\r\n", "a", "PHg-", "PHg_", "%3Cx", "PHgv PQ==", &large] {
        assert!(decode_response(field).is_err());
    }
    let full = STANDARD.encode(vec![b'x'; MAX_RESPONSE]);
    assert_eq!(decode_response(&full).unwrap().len(), MAX_RESPONSE);
}

#[test]
fn requests_are_encoded_for_the_post_binding() {
    let request = AuthnRequest {
        id: "_00000000000000000000000000000009".into(),
        issuer: ISSUER,
        entity_id: "urn:uuid:\"<&>",
        acs: ACS,
    };
    let sso = "https://east.example.invalid/sso";
    let xml = STANDARD
        .decode(encode_request(&request, sso, NOW).unwrap())
        .unwrap();
    let xml = String::from_utf8(xml).unwrap();
    let parsed = samael_schema::AuthnRequest::from_xml(&xml).unwrap();
    assert_eq!(parsed.id, request.id);
    assert_eq!(parsed.version, "2.0");
    assert_eq!(parsed.issue_instant.as_second(), NOW as i64);
    assert_eq!(parsed.destination.as_deref(), Some(sso));
    assert_eq!(parsed.assertion_consumer_service_url.as_deref(), Some(ACS));
    assert_eq!(parsed.issuer_value(), Some(request.entity_id));
    let policy = parsed.name_id_policy.unwrap();
    assert!(policy.format.unwrap().ends_with(":persistent"));
    assert!(parsed.protocol_binding.unwrap().ends_with(":HTTP-POST"));
    for destination in ["", "http://east.example.invalid/sso", "javascript:alert(1)"] {
        assert!(encode_request(&request, destination, NOW).is_err());
    }
    assert!(encode_request(&request, sso, u64::MAX).is_err());
}
