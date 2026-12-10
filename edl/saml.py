"""SAML 2.0 single sign-on, service provider side (optional).

The console sends the browser to the identity provider (IdP) with an AuthnRequest
(HTTP-Redirect binding) and receives the signed answer at /saml/acs (HTTP-POST binding).

Checking an XML signature safely is not something to hand-roll, so this module needs
the `signxml` package (pip install signxml). Without it SAML stays switched off and
the rest of the console works as before.

What is trusted, and only this:
  - the signature must verify against a certificate saved in the settings; a certificate
    carried inside the message is ignored;
  - every value used afterwards is read from the XML that signxml returns as signed,
    never from the message as received;
  - the assertion must be issued by the configured IdP, for this console (audience and
    recipient), inside its validity window, in answer to a request this server made
    in the last ten minutes, and not seen before.

Not supported: encrypted assertions, IdP-initiated sign-in, single logout.
"""
import base64
import datetime as dt
import re
import secrets
import threading
import time
import urllib.parse
import zlib

P = "urn:oasis:names:tc:SAML:2.0:protocol"
A = "urn:oasis:names:tc:SAML:2.0:assertion"
MD = "urn:oasis:names:tc:SAML:2.0:metadata"
DS = "http://www.w3.org/2000/09/xmldsig#"
REDIRECT = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
POST = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
BEARER = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success"
MAX_RESPONSE = 400_000
REQUEST_SECONDS = 600
SKEW_SECONDS = 120

_lock = threading.Lock()
_requests = {}    # AuthnRequest ID -> expiry
_seen = {}        # assertion ID -> expiry


class SamlError(Exception):
    pass


def available():
    try:
        import lxml.etree  # noqa: F401
        import signxml  # noqa: F401
        return True
    except Exception:
        return False


def _parser():
    from lxml import etree
    return etree.XMLParser(resolve_entities=False, no_network=True, dtd_validation=False, load_dtd=False, huge_tree=False)


# --------------------------------------------------------------------------- settings

def sp_urls(cfg):
    base = cfg["sp_base_url"]
    return {"entity_id": base + "/saml/metadata", "acs_url": base + "/saml/acs", "metadata_url": base + "/saml/metadata"}


def _clean_url(value, what, origin_only=False):
    value = str(value or "").strip()
    u = urllib.parse.urlsplit(value)
    if u.scheme not in ("https", "http") or not u.netloc or len(value) > 2000 or re.search(r"\s", value):
        raise SamlError(f"{what} must be an http or https address.")
    if origin_only:
        if u.path.strip("/") or u.query or u.fragment or u.username:
            raise SamlError(f"{what} must be just the address people open, for example https://edl.example.org:8766.")
        return f"{u.scheme}://{u.netloc.lower()}"
    return value


def _clean_cert(value):
    """A certificate as PEM text; accepts PEM or the bare base64 found in metadata."""
    from cryptography import x509
    text = str(value or "").strip()
    if "BEGIN CERTIFICATE" not in text:
        body = re.sub(r"\s+", "", text)
        text = "-----BEGIN CERTIFICATE-----\n" + "\n".join(body[i:i + 64] for i in range(0, len(body), 64)) + "\n-----END CERTIFICATE-----\n"
    try:
        cert = x509.load_pem_x509_certificate(text.encode())
    except Exception:
        raise SamlError("The IdP certificate is not a valid X.509 certificate.")
    from cryptography.hazmat.primitives.serialization import Encoding
    return cert.public_bytes(Encoding.PEM).decode()


def cert_summary(pem):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    cert = x509.load_pem_x509_certificate(pem.encode())
    try:
        expires = cert.not_valid_after_utc
    except AttributeError:
        expires = cert.not_valid_after.replace(tzinfo=dt.timezone.utc)
    return {"subject": cert.subject.rfc4514_string()[:200], "expires": expires.strftime("%Y-%m-%d"),
            "sha256": cert.fingerprint(hashes.SHA256()).hex()}


def parse_idp_metadata(xml):
    """Entity ID, redirect sign-on address and signing certificates from IdP metadata XML."""
    from lxml import etree
    try:
        root = etree.fromstring(xml.encode("utf-8") if isinstance(xml, str) else xml, _parser())
    except Exception:
        raise SamlError("The IdP metadata is not well-formed XML.")
    entity = root if root.tag == f"{{{MD}}}EntityDescriptor" else root.find(f".//{{{MD}}}EntityDescriptor")
    idp = entity.find(f"{{{MD}}}IDPSSODescriptor") if entity is not None else None
    if idp is None:
        raise SamlError("The metadata has no IDPSSODescriptor; is it the identity provider's metadata?")
    sso = next((e.get("Location") for e in idp.findall(f"{{{MD}}}SingleSignOnService") if e.get("Binding") == REDIRECT), None)
    if not sso:
        raise SamlError("The metadata lists no HTTP-Redirect sign-on address.")
    certs = []
    for kd in idp.findall(f"{{{MD}}}KeyDescriptor"):
        if kd.get("use") in (None, "signing"):
            for c in kd.iter(f"{{{DS}}}X509Certificate"):
                certs.append(c.text or "")
    if not certs:
        raise SamlError("The metadata carries no signing certificate.")
    return {"idp_entity_id": entity.get("entityID") or "", "idp_sso_url": sso, "idp_certs": certs}


def clean_settings(data):
    """Validate settings sent by the administrator; returns what is stored under "saml"."""
    if not available():
        raise SamlError("SAML needs the signxml package. Install it with: python3 -m pip install signxml")
    if not isinstance(data, dict):
        raise SamlError("Settings must be an object.")
    data = dict(data)
    if str(data.get("idp_metadata") or "").strip():
        data.update(parse_idp_metadata(str(data["idp_metadata"])[:MAX_RESPONSE]))
    certs = data.get("idp_certs")
    certs = [certs] if isinstance(certs, str) else certs if isinstance(certs, list) else []
    certs = [_clean_cert(c) for c in certs if str(c or "").strip()][:5]
    entity = str(data.get("idp_entity_id") or "").strip()
    attribute = str(data.get("user_attribute") or "").strip()
    if not entity or len(entity) > 1000:
        raise SamlError("The IdP entity ID is required.")
    if not certs:
        raise SamlError("At least one IdP signing certificate is required.")
    if len(attribute) > 300:
        raise SamlError("The user attribute name is too long.")
    return {"enabled": bool(data.get("enabled")), "sp_base_url": _clean_url(data.get("sp_base_url"), "The console address", True),
            "idp_entity_id": entity, "idp_sso_url": _clean_url(data.get("idp_sso_url"), "The IdP sign-on address"),
            "idp_certs": certs, "user_attribute": attribute}


def describe(cfg):
    """Settings as shown to the administrator."""
    if not cfg:
        return {"configured": False, "enabled": False}
    out = {k: cfg.get(k) for k in ("enabled", "sp_base_url", "idp_entity_id", "idp_sso_url", "user_attribute")}
    out.update(configured=True, sp=sp_urls(cfg), certs=[cert_summary(c) for c in cfg.get("idp_certs", [])] if available() else [])
    return out


def sp_metadata(cfg):
    sp = sp_urls(cfg)
    esc = lambda s: s.replace("&", "&amp;").replace('"', "&quot;").replace("<", "&lt;")
    return (f'<?xml version="1.0" encoding="UTF-8"?>\n<md:EntityDescriptor xmlns:md="{MD}" entityID="{esc(sp["entity_id"])}">'
            f'<md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" protocolSupportEnumeration="{P}">'
            f'<md:AssertionConsumerService Binding="{POST}" Location="{esc(sp["acs_url"])}" index="0" isDefault="true"/>'
            '</md:SPSSODescriptor></md:EntityDescriptor>\n')


# --------------------------------------------------------------------------- sign-in

def login_url(cfg, now=None):
    """Where to send the browser: the IdP's sign-on address carrying a new AuthnRequest."""
    now = time.time() if now is None else now
    sp = sp_urls(cfg)
    rid = "_" + secrets.token_hex(20)
    with _lock:
        for k in [k for k, exp in _requests.items() if exp < now]:
            del _requests[k]
        if len(_requests) > 5000:
            raise SamlError("Too many sign-ins in progress. Try again in a few minutes.")
        _requests[rid] = now + REQUEST_SECONDS
    esc = lambda s: s.replace("&", "&amp;").replace('"', "&quot;").replace("<", "&lt;")
    issued = dt.datetime.fromtimestamp(now, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    xml = (f'<samlp:AuthnRequest xmlns:samlp="{P}" xmlns:saml="{A}" ID="{rid}" Version="2.0" IssueInstant="{issued}" '
           f'Destination="{esc(cfg["idp_sso_url"])}" ProtocolBinding="{POST}" AssertionConsumerServiceURL="{esc(sp["acs_url"])}">'
           f'<saml:Issuer>{esc(sp["entity_id"])}</saml:Issuer></samlp:AuthnRequest>')
    deflater = zlib.compressobj(9, zlib.DEFLATED, -15)
    packed = base64.b64encode(deflater.compress(xml.encode()) + deflater.flush()).decode()
    sep = "&" if "?" in cfg["idp_sso_url"] else "?"
    return cfg["idp_sso_url"] + sep + urllib.parse.urlencode({"SAMLRequest": packed, "RelayState": "/"})


def _time(value):
    m = re.fullmatch(r"(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:\.\d+)?Z", str(value or ""))
    if not m:
        raise SamlError("The sign-in answer carries a time that cannot be read.")
    return dt.datetime(*map(int, m.groups()), tzinfo=dt.timezone.utc).timestamp()


def _verify(xml, certs):
    """The element (Response or Assertion) that carries a valid signature from a saved certificate."""
    from signxml import DigestAlgorithm, SignatureConfiguration, SignatureMethod, XMLVerifier
    methods = frozenset({SignatureMethod.RSA_SHA256, SignatureMethod.RSA_SHA384, SignatureMethod.RSA_SHA512,
                         SignatureMethod.ECDSA_SHA256, SignatureMethod.ECDSA_SHA384, SignatureMethod.ECDSA_SHA512})
    digests = frozenset({DigestAlgorithm.SHA256, DigestAlgorithm.SHA384, DigestAlgorithm.SHA512})
    last = None
    # A signature on the Response itself, else one on the Assertion directly inside it.
    for location in ("./", f"./{{{A}}}Assertion/"):
        for cert in certs:
            config = SignatureConfiguration(require_x509=True, location=location, expect_references=1,
                                            signature_methods=methods, digest_algorithms=digests)
            try:
                result = XMLVerifier().verify(xml, x509_cert=cert, parser=_parser(), expect_config=config)
            except Exception as e:
                last = e
                continue
            result = result[0] if isinstance(result, list) else result
            if result.signed_xml is None:
                continue
            return result.signed_xml
    raise SamlError(f"The sign-in answer is not signed by the configured identity provider ({type(last).__name__}).")


def process_response(saml_response, cfg, now=None):
    """Check the IdP's answer and return {"user", "name", "seconds"} for the session."""
    now = time.time() if now is None else now
    sp = sp_urls(cfg)
    if len(saml_response or "") > MAX_RESPONSE:
        raise SamlError("The sign-in answer is too large.")
    try:
        xml = base64.b64decode(saml_response, validate=False)
    except Exception:
        raise SamlError("The sign-in answer is not readable.")
    if not xml.strip():
        raise SamlError("The sign-in answer is empty.")

    signed = _verify(xml, cfg["idp_certs"])
    if signed.tag == f"{{{P}}}Response":
        code = signed.find(f"{{{P}}}Status/{{{P}}}StatusCode")
        if code is None or code.get("Value") != SUCCESS:
            raise SamlError("The identity provider did not sign you in.")
        if signed.find(f"{{{A}}}EncryptedAssertion") is not None:
            raise SamlError("Encrypted assertions are not supported. Turn assertion encryption off at the identity provider.")
        assertions = signed.findall(f"{{{A}}}Assertion")
        if len(assertions) != 1:
            raise SamlError("The sign-in answer must contain exactly one assertion.")
        assertion = assertions[0]
        if signed.get("Destination") not in (None, sp["acs_url"]):
            raise SamlError("The sign-in answer was meant for a different address.")
    elif signed.tag == f"{{{A}}}Assertion":
        assertion = signed
    else:
        raise SamlError("The signature covers neither the response nor the assertion.")

    issuer = assertion.find(f"{{{A}}}Issuer")
    if issuer is None or (issuer.text or "").strip() != cfg["idp_entity_id"]:
        raise SamlError("The assertion was issued by a different identity provider.")

    conditions = assertion.find(f"{{{A}}}Conditions")
    if conditions is None:
        raise SamlError("The assertion has no conditions.")
    if conditions.get("NotBefore") and _time(conditions.get("NotBefore")) > now + SKEW_SECONDS:
        raise SamlError("The assertion is not valid yet. Check this machine's clock.")
    if not conditions.get("NotOnOrAfter") or _time(conditions.get("NotOnOrAfter")) <= now - SKEW_SECONDS:
        raise SamlError("The assertion has expired. Sign in again.")
    audiences = [(a.text or "").strip() for a in conditions.iter(f"{{{A}}}Audience")]
    if sp["entity_id"] not in audiences:
        raise SamlError("The assertion was issued for a different application (audience mismatch).")

    subject = assertion.find(f"{{{A}}}Subject")
    confirmed = None
    for sc in subject.findall(f"{{{A}}}SubjectConfirmation") if subject is not None else []:
        data = sc.find(f"{{{A}}}SubjectConfirmationData")
        if sc.get("Method") != BEARER or data is None:
            continue
        if data.get("Recipient") != sp["acs_url"]:
            continue
        if not data.get("NotOnOrAfter") or _time(data.get("NotOnOrAfter")) <= now - SKEW_SECONDS:
            continue
        confirmed = data
        break
    if confirmed is None:
        raise SamlError("The assertion is not addressed to this console or has expired.")
    request_id = confirmed.get("InResponseTo") or ""
    assertion_id = assertion.get("ID") or ""
    if not assertion_id:
        raise SamlError("The assertion has no ID.")
    with _lock:
        for store in (_requests, _seen):
            for k in [k for k, exp in store.items() if exp < now]:
                del store[k]
        if _requests.pop(request_id, None) is None:
            raise SamlError("This sign-in was not started from the console, or took too long. Start again from the sign-in page.")
        if assertion_id in _seen:
            raise SamlError("This sign-in answer has already been used.")
        _seen[assertion_id] = _time(conditions.get("NotOnOrAfter")) + SKEW_SECONDS

    attributes = {}
    for attr in assertion.iter(f"{{{A}}}Attribute"):
        values = [(v.text or "").strip() for v in attr.findall(f"{{{A}}}AttributeValue")]
        attributes[attr.get("Name") or ""] = [v for v in values if v]
    name_id = subject.find(f"{{{A}}}NameID")
    user = (name_id.text or "").strip() if name_id is not None else ""
    if cfg.get("user_attribute"):
        user = (attributes.get(cfg["user_attribute"]) or [""])[0]
        if not user:
            raise SamlError(f"The assertion has no value for the attribute {cfg['user_attribute']}.")
    user = re.sub(r"[\x00-\x1f\x7f]", "", user)[:200]
    if not user:
        raise SamlError("The assertion does not name a user.")

    seconds = 8 * 3600
    for statement in assertion.findall(f"{{{A}}}AuthnStatement"):
        if statement.get("SessionNotOnOrAfter"):
            seconds = min(seconds, max(60, int(_time(statement.get("SessionNotOnOrAfter")) - now)))
    display = next((v[0] for k, v in attributes.items() if v and k.lower().rsplit("/", 1)[-1] in ("displayname", "name")), "")
    return {"user": user, "name": re.sub(r"[\x00-\x1f\x7f]", "", display)[:200] or user, "seconds": seconds}
