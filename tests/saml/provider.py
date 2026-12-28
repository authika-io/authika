"""Issue one synthetic response from pysaml2, a complete SAML provider."""
import calendar
import datetime
import sys
import time

import saml2.time_util
from saml2 import BINDING_HTTP_POST, BINDING_HTTP_REDIRECT
from saml2.assertion import Policy
from saml2.config import IdPConfig
from saml2.saml import NAMEID_FORMAT_PERSISTENT, NameID
from saml2.server import Server

ISSUER = "https://east.example.invalid"
AUDIENCE = "urn:uuid:00000000-0000-0000-0000-000000000002"
# The instant that the Rust tests treat as the present.
NOW = datetime.datetime(2027, 1, 15, 8, 0, 0)

NOW_SECONDS = calendar.timegm(NOW.timetuple())
real_gmtime = time.gmtime
time.gmtime = lambda seconds=None: real_gmtime(NOW_SECONDS if seconds is None else seconds)


class Clock(datetime.datetime):
    @classmethod
    def utcnow(cls):
        return NOW


saml2.time_util.datetime = Clock
key, certificate = sys.argv[1:]
AUDIENCE_METADATA = f"""<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata"
 entityID="{AUDIENCE}"><SPSSODescriptor
 protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><AssertionConsumerService
 Binding="{BINDING_HTTP_POST}" Location="https://login.example.invalid/saml/acs"
 index="0"/></SPSSODescriptor></EntityDescriptor>"""
config = IdPConfig().load({
    "entityid": ISSUER,
    "key_file": key,
    "cert_file": certificate,
    "xmlsec_binary": "/usr/bin/xmlsec1",
    "metadata": {"inline": [AUDIENCE_METADATA]},
    "service": {"idp": {"endpoints": {
        "single_sign_on_service": [(ISSUER + "/sso", BINDING_HTTP_REDIRECT)]}}},
})
provider = Server(config=config)
response = provider.create_authn_response(
    identity={},
    in_response_to="_00000000000000000000000000000009",
    destination="https://login.example.invalid/saml/acs",
    sp_entity_id=AUDIENCE,
    name_id=NameID(format=NAMEID_FORMAT_PERSISTENT, sp_name_qualifier=AUDIENCE,
                   text="opaque-subject"),
    authn={"class_ref": "urn:oasis:names:tc:SAML:2.0:ac:classes:Password",
           "authn_instant": NOW_SECONDS},
    release_policy=Policy({"default": {"lifetime": {"minutes": 5}}}),
    sign_response=True,
    sign_assertion=True,
    sign_alg="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
    digest_alg="http://www.w3.org/2001/04/xmlenc#sha256",
)
print(response)
