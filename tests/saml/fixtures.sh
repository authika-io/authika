#!/usr/bin/env bash
# Recreate the signed SAML fixtures with tools unrelated to the library under
# test: xmlsec1 signs hand-written XML, and pysaml2 acts as a whole provider.
# Ubuntu packages: xmlsec1 python3-pysaml2. Every private key is discarded.
# Set SAML_PYTHON when /usr/bin/python3 is not the distribution's version.
set -euo pipefail
cd "$(dirname "$0")/../.."
out=$PWD/crates/iam-core/src/federation/saml/fixtures
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

key() {
    openssl req -x509 -newkey "$2" "${@:3}" -nodes -days 3650 -subj "/CN=synthetic $1" \
        -keyout "$work/$1.key" -out "$work/$1.pem" 2>/dev/null
}
key rsa rsa:3072
key foreign rsa:3072
key small rsa:1024
key ec ec -pkeyopt ec_paramgen_curve:P-256
cp "$work"/{rsa,ec,foreign,small}.pem "$out/"

nonce=_00000000000000000000000000000009
acs=https://login.example.invalid/saml/acs
issuer=https://east.example.invalid
more=http://www.w3.org/2001/04/xmldsig-more
sha256=http://www.w3.org/2001/04/xmlenc#sha256

# signature ID ALGORITHM DIGEST
signature() {
    cat <<XML
<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="$2"/><ds:Reference URI="#$1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="$3"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature>
XML
}
# assertion ID SIGNATURE SUBJECT
assertion() {
    cat <<XML
<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="$1" Version="2.0" IssueInstant="2027-01-15T08:00:00Z"><saml:Issuer>$issuer</saml:Issuer>$2<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">$3</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="$nonce" NotOnOrAfter="2027-01-15T08:05:00Z" Recipient="$acs"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="2027-01-15T07:59:00Z" NotOnOrAfter="2027-01-15T08:05:00Z"><saml:AudienceRestriction><saml:Audience>urn:uuid:00000000-0000-0000-0000-000000000002</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="2027-01-15T07:58:00.123Z"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement></saml:Assertion>
XML
}
# response SIGNATURE CONTENT
response() {
    cat <<XML
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_response" Version="2.0" IssueInstant="2027-01-15T08:00:00Z" Destination="$acs" InResponseTo="$nonce"><saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">$issuer</saml:Issuer>$1<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>$2</samlp:Response>
XML
}
# sign NAME KEY ELEMENT ID, reading and replacing NAME.xml
sign() {
    xmlsec1 --sign --privkey-pem "$work/$2.key,$work/$2.pem" \
        --id-attr:ID urn:oasis:names:tc:SAML:2.0:assertion:Assertion \
        --id-attr:ID urn:oasis:names:tc:SAML:2.0:protocol:Response \
        --node-xpath "//*[@ID='$4']/*[local-name()='Signature']" \
        --output "$work/signed" "$work/$1.xml" >/dev/null
    mv "$work/signed" "$work/$1.xml"
    cp "$work/$1.xml" "$out/$1.xml"
}
inner() { signature _assertion "$more#rsa-sha256" "$sha256"; }
outer() { signature _response "$more#rsa-sha256" "$sha256"; }
subject=opaque-subject

response '' "$(assertion _assertion "$(inner)" $subject)" >"$work/assertion.xml"
sign assertion rsa Assertion _assertion
response "$(outer)" "$(assertion _assertion '' $subject)" >"$work/response.xml"
sign response rsa Response _response
response "$(outer)" "$(assertion _assertion "$(inner)" $subject)" >"$work/both.xml"
sign both rsa Assertion _assertion
sign both rsa Response _response
response "$(outer)" "$(assertion _assertion "$(inner)" $subject)" >"$work/mixed.xml"
sign mixed foreign Assertion _assertion
sign mixed rsa Response _response
response '' "$(assertion _assertion "$(signature _assertion "$more#ecdsa-sha256" "$sha256")" $subject)" >"$work/ecdsa.xml"
sign ecdsa ec Assertion _assertion
response '' "$(assertion _assertion "$(inner)" 'opaque<!-- x -->-subject')" >"$work/comment.xml"
sign comment rsa Assertion _assertion

# Validly signed, but against the policy.
response '' "$(assertion _assertion "$(inner)" $subject)" >"$work/foreign.xml"
sign foreign foreign Assertion _assertion
response '' "$(assertion _assertion "$(inner)" $subject)" >"$work/small.xml"
sign small small Assertion _assertion
sha1=http://www.w3.org/2000/09/xmldsig
response '' "$(assertion _assertion "$(signature _assertion "$sha1#rsa-sha1" "$sha1#sha1")" $subject)" >"$work/sha1.xml"
sign sha1 rsa Assertion _assertion
response "$(outer)" "$(assertion _assertion '' $subject)$(assertion _second '' other-subject)" >"$work/two.xml"
sign two rsa Response _response
response "$(outer)" '<saml:EncryptedAssertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"/>' >"$work/encrypted.xml"
sign encrypted rsa Response _response

"${SAML_PYTHON:-/usr/bin/python3}" -I tests/saml/provider.py "$work/rsa.key" "$work/rsa.pem" >"$out/pysaml2.xml"
