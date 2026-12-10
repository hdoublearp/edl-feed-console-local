"""python3 tests/test_auth.py  -- first-run setup, administrator sign-in with a one-time code, sessions,
and SAML single sign-on against a test identity provider (the SAML part runs only if signxml is installed)."""
import base64
import copy
import datetime as dt
import json
import os
import re
import stat
import sys
import tempfile
import time
import urllib.parse
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from edl import api, auth, saml  # noqa: E402

failures = 0
HOST = "localhost:8766"
BASE = "http://" + HOST


def check(name, cond):
    global failures
    if not cond:
        failures += 1
        print("FAIL", name)


def call(method, path, body=None, cookie=None, client="127.0.0.1", headers=None, form=None):
    h = {"Host": HOST}
    if cookie:
        h["Cookie"] = cookie
    raw = b""
    if form is not None:
        h["Content-Type"] = "application/x-www-form-urlencoded"
        raw = urllib.parse.urlencode(form).encode()
    elif method == "POST":
        h.update({"Content-Type": "application/json", "X-EDL-Console": "1", "Origin": BASE})
        raw = json.dumps(body if body is not None else {}).encode()
    h.update(headers or {})
    status, out_headers, out = api.handle(method, path, h, raw, client)
    try:
        data = json.loads(out)
    except ValueError:
        data = out
    return status, data, out_headers


def cookie_of(headers):
    return headers.get("Set-Cookie", "").split(";", 1)[0]


def current_code(secret, offset=0):
    return auth.totp_code(secret, int(time.time() // 30) + offset)


# One-time codes: the RFC 6238 test vectors (SHA-1, 6 digits).
RFC = base64.b32encode(b"12345678901234567890").decode()
check("totp matches RFC 6238", auth.totp_code(RFC, 59 // 30) == "287082" and auth.totp_code(RFC, 1111111109 // 30) == "081804"
      and auth.totp_code(RFC, 20000000000 // 30) == "353130")
check("totp accepts the neighbouring step only", auth.totp_match(RFC, auth.totp_code(RFC, 99), now=100 * 30) == 99
      and auth.totp_match(RFC, auth.totp_code(RFC, 97), now=100 * 30) is None)
check("totp refuses a used step", auth.totp_match(RFC, auth.totp_code(RFC, 100), now=100 * 30, after_step=100) is None)
check("totp refuses junk", auth.totp_match(RFC, "abc", now=0) is None and auth.totp_match(RFC, "", now=0) is None)

stored = auth.hash_password("correct horse battery staple")
check("password hash is salted and slow", stored["iterations"] >= 600000 and len(base64.b64decode(stored["salt"])) == 16
      and stored["hash"] != auth.hash_password("correct horse battery staple")["hash"])
check("password check", auth.check_password("correct horse battery staple", stored) and not auth.check_password("Correct horse battery staple", stored))

# QR code: structure only here (size, finder patterns); scanning is checked by hand.
for n, size in ((10, 21), (30, 25), (50, 29), (75, 33), (100, 37), (130, 41)):
    m = auth.qr_matrix("x" * n)
    finder = [[max(abs(x - 3), abs(y - 3)) not in (2,) for x in range(7)] for y in range(7)]
    check(f"qr for {n} bytes is {size} modules with finder patterns", len(m) == size and all(len(r) == size for r in m)
          and [r[:7] for r in m[:7]] == finder and [r[-7:] for r in m[:7]] == finder and [r[:7] for r in m[-7:]] == finder)
try:
    auth.qr_matrix("x" * 135)
    check("qr refuses text it cannot hold", False)
except ValueError:
    pass

with tempfile.TemporaryDirectory() as d:
    os.environ.update(EDL_DATA_DIR=d, EDL_ALLOWED_HOSTS=HOST)
    os.environ.pop("EDL_TLS", None)
    auth_file = Path(d) / "auth" / "auth.json"

    # Before the first-run choice: only the sign-in page answers, and setup only on this machine.
    check("first open goes to the sign-in page", call("GET", "/")[0] == 302 and call("GET", "/")[2]["Location"] == "/login")
    check("sign-in page and its files are served", all(call("GET", p)[0] == 200 for p in ("/login", "/auth.js", "/app.css", "/theme.js")))
    check("nothing else is served before setup", call("GET", "/api/me")[0] == 401 and call("GET", "/api/state")[0] == 401
          and call("GET", "/feeds/temporary.txt")[0] == 401 and call("GET", "/policy.json")[0] == 401 and call("GET", "/app.js")[0] == 401
          and call("POST", "/api/requests", {"v": 1})[0] == 401)
    st = call("GET", "/api/auth/status")[1]
    check("status before setup", st["mode"] == "setup" and st["local_client"] and not st["signed_in"])
    check("status tells a remote browser it is remote", call("GET", "/api/auth/status", client="192.0.2.9")[1]["local_client"] is False)
    check("setup refused from another machine", call("POST", "/api/auth/setup/skip", client="192.0.2.9")[0] == 403
          and call("POST", "/api/auth/setup/begin", {"username": "root", "password": "x" * 20}, client="192.0.2.9")[0] == 403)
    check("setup refused without the console header", call("POST", "/api/auth/setup/skip", headers={"X-EDL-Console": ""})[0] == 403)
    check("weak password refused", call("POST", "/api/auth/setup/begin", {"username": "root", "password": "short"})[0] == 422)
    check("odd user name refused", call("POST", "/api/auth/setup/begin", {"username": "ro ot", "password": "x" * 20})[0] == 422)
    check("password equal to the name refused", call("POST", "/api/auth/setup/begin", {"username": "administrator", "password": "Administrator"})[0] == 422)

    PASSWORD = "a long test passphrase"
    status, begun, _ = call("POST", "/api/auth/setup/begin", {"username": "root", "password": PASSWORD})
    secret = begun["secret"]
    check("setup hands out a secret and a QR code", status == 200 and len(base64.b32decode(secret)) == 20
          and begun["uri"] == f"otpauth://totp/EDL%20Console:root?secret={secret}&issuer=EDL%20Console"
          and len(begun["qr"]) == len(begun["qr"][0]) and set("".join(begun["qr"])) == {"0", "1"})
    check("nothing is stored until the code is proven", not auth_file.exists())
    check("wrong enrolment code refused", call("POST", "/api/auth/setup/finish", {"token": begun["token"], "code": "000000"})[0] == 422
          and not auth_file.exists())
    check("unknown setup token refused", call("POST", "/api/auth/setup/finish", {"token": "nope", "code": current_code(secret)})[0] == 410)
    check("setup finishes with the right code", call("POST", "/api/auth/setup/finish", {"token": begun["token"], "code": current_code(secret)})[0] == 200)
    saved = json.loads(auth_file.read_text())
    check("administrator is stored with a salted hash, not the password",
          saved["mode"] == "local" and saved["admin"]["username"] == "root" and PASSWORD not in auth_file.read_text()
          and saved["admin"]["password"]["algorithm"] == "pbkdf2-hmac-sha256" and saved["admin"]["password"]["iterations"] >= 600000)
    if os.name == "posix":
        check("auth file is private to its owner", stat.S_IMODE(auth_file.stat().st_mode) == 0o600)
    check("setup cannot be run twice", call("POST", "/api/auth/setup/begin", {"username": "evil", "password": "x" * 20})[0] == 409
          and call("POST", "/api/auth/setup/skip")[0] == 409)

    # Sign-in: name, password and a fresh code, all three.
    check("console needs a session now", call("GET", "/")[0] == 302 and call("GET", "/api/me")[1]["code"] == "unauthenticated")
    check("the enrolment code cannot be reused to sign in",
          call("POST", "/api/auth/login", {"username": "root", "password": PASSWORD, "code": current_code(secret)})[0] == 401)
    check("wrong password refused", call("POST", "/api/auth/login", {"username": "root", "password": "wrong wrong wrong", "code": current_code(secret, 1)})[0] == 401)
    check("wrong code refused", call("POST", "/api/auth/login", {"username": "root", "password": PASSWORD, "code": "123456"})[0] == 401)
    r1 = call("POST", "/api/auth/login", {"username": "nobody", "password": PASSWORD, "code": current_code(secret, 1)})
    r2 = call("POST", "/api/auth/login", {"username": "root", "password": "wrong wrong wrong", "code": current_code(secret, 1)})
    check("answers do not say which part was wrong", r1[0] == r2[0] == 401 and r1[1]["message"] == r2[1]["message"])
    check("locked after five failures, even with the right details",
          call("POST", "/api/auth/login", {"username": "root", "password": PASSWORD, "code": current_code(secret, 1)})[0] == 429)
    auth._failures.update(count=0, locked_until=0.0)
    status, _, headers = call("POST", "/api/auth/login", {"username": "Root", "password": PASSWORD, "code": current_code(secret, 1)})
    cookie = cookie_of(headers)
    check("sign-in sets a session cookie", status == 200 and cookie.startswith("edl_session=") and "HttpOnly" in headers["Set-Cookie"]
          and "SameSite=Lax" in headers["Set-Cookie"] and "Secure" not in headers["Set-Cookie"])
    check("the same code cannot be used twice",
          call("POST", "/api/auth/login", {"username": "root", "password": PASSWORD, "code": current_code(secret, 1)})[0] == 401)
    auth._failures.update(count=0, locked_until=0.0)
    me = call("GET", "/api/me", cookie=cookie)[1]
    check("session identifies the administrator", me["user"] == "root" and me["role"] == "admin" and me["auth"]["mode"] == "local")
    check("console is served with a session", call("GET", "/", cookie=cookie)[0] == 200 and call("GET", "/api/state", cookie=cookie)[0] == 200)
    check("a made-up cookie is refused", call("GET", "/api/me", cookie="edl_session=" + "A" * 43)[0] == 401)
    os.environ["EDL_TLS"] = "1"
    check("cookie is marked Secure over HTTPS", "Secure" in auth.session_cookie("x", api.secure_cookies()))
    os.environ.pop("EDL_TLS")
    check("login without the console header is refused",
          call("POST", "/api/auth/login", {"username": "root", "password": PASSWORD, "code": "1"}, headers={"X-EDL-Console": ""})[0] == 403)

    # Requests are recorded under the signed-in name.
    feeds = Path(d) / "feeds"
    feeds.mkdir()
    (feeds / "temporary.txt").write_text("")
    req = {"v": 1, "feed": "temp", "ttl_hours": 1, "category": "c2", "source": "siem", "ticket": "", "reason": "t", "entries": ["45.155.205.233"]}
    check("request needs a session", call("POST", "/api/requests", req)[0] == 401)
    check("request applied with a session", call("POST", "/api/requests", req, cookie=cookie)[0] == 200
          and json.loads((Path(d) / "ledger" / "edl-ledger.json").read_text())["entries"][0]["added_by"] == "root")

    # SAML settings and sign-in.
    check("SAML settings need the administrator", call("GET", "/api/auth/saml")[0] == 403 and call("POST", "/api/auth/saml", {})[0] == 403)
    check("SAML sign-in is off until configured", call("GET", "/saml/login")[2].get("Location") == "/login"
          and call("POST", "/saml/acs", form={"SAMLResponse": "x"})[0] == 404 and call("GET", "/saml/metadata")[0] == 404)

    if not saml.available():
        print("signxml is not installed: SAML checks skipped")
        check("SAML settings say the package is missing", call("GET", "/api/auth/saml", cookie=cookie)[1]["available"] is False
              and call("POST", "/api/auth/saml", {"enabled": True}, cookie=cookie)[0] == 422)
    else:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        from lxml import etree
        from signxml import XMLSigner, methods

        def make_idp(cn):
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
            now = dt.datetime.now(dt.timezone.utc)
            cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                    .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
                    .not_valid_after(now + dt.timedelta(days=30)).sign(key, hashes.SHA256()))
            return (key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
                    cert.public_bytes(serialization.Encoding.PEM).decode())

        IDP_KEY, IDP_CERT = make_idp("Test IdP")
        EVIL_KEY, EVIL_CERT = make_idp("Evil IdP")
        IDP = "https://idp.example/entity"
        SSO = "https://idp.example/sso"
        P, A, DS = saml.P, saml.A, saml.DS
        cert_b64 = "".join(IDP_CERT.strip().splitlines()[1:-1])
        METADATA = (f'<md:EntityDescriptor xmlns:md="{saml.MD}" xmlns:ds="{DS}" entityID="{IDP}"><md:IDPSSODescriptor '
                    f'protocolSupportEnumeration="{P}"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert_b64}'
                    f'</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>'
                    f'<md:SingleSignOnService Binding="{saml.POST}" Location="https://idp.example/post"/>'
                    f'<md:SingleSignOnService Binding="{saml.REDIRECT}" Location="{SSO}"/></md:IDPSSODescriptor></md:EntityDescriptor>')

        check("bad SAML settings refused", call("POST", "/api/auth/saml", {"enabled": True, "sp_base_url": BASE, "idp_entity_id": IDP,
              "idp_sso_url": SSO, "idp_certs": ["not a certificate"]}, cookie=cookie)[0] == 422
              and call("POST", "/api/auth/saml", {"enabled": True, "sp_base_url": "javascript:alert(1)", "idp_metadata": METADATA}, cookie=cookie)[0] == 422
              and call("POST", "/api/auth/saml", {"enabled": True, "sp_base_url": BASE + "/path", "idp_metadata": METADATA}, cookie=cookie)[0] == 422)
        status, shown, _ = call("POST", "/api/auth/saml", {"enabled": True, "sp_base_url": BASE + "/", "idp_metadata": METADATA}, cookie=cookie)
        check("SAML settings saved from pasted metadata", status == 200 and shown["idp_entity_id"] == IDP and shown["idp_sso_url"] == SSO
              and shown["sp"] == {"entity_id": BASE + "/saml/metadata", "acs_url": BASE + "/saml/acs", "metadata_url": BASE + "/saml/metadata"}
              and len(shown["certs"]) == 1 and "Test IdP" in shown["certs"][0]["subject"])
        check("settings can be saved again keeping the certificate", call("POST", "/api/auth/saml", {
              "enabled": True, "sp_base_url": BASE, "idp_entity_id": IDP, "idp_sso_url": SSO, "keep_certs": True}, cookie=cookie)[0] == 200
              and len(call("GET", "/api/auth/saml", cookie=cookie)[1]["certs"]) == 1)
        check("status offers single sign-on", call("GET", "/api/auth/status")[1]["saml"] == {"available": True, "configured": True, "enabled": True})
        meta = call("GET", "/saml/metadata")
        check("SP metadata is served", meta[0] == 200 and BASE.encode() + b"/saml/acs" in meta[1])
        cfg = auth.load()["saml"]

        def start():
            """Begin a sign-in the way the browser does; returns the AuthnRequest ID."""
            status, _, headers = call("GET", "/saml/login")
            url = urllib.parse.urlsplit(headers["Location"])
            q = urllib.parse.parse_qs(url.query)
            xml = zlib.decompress(base64.b64decode(q["SAMLRequest"][0]), -15).decode()
            assert status == 302 and headers["Location"].startswith(SSO + "?"), headers
            assert f'AssertionConsumerServiceURL="{BASE}/saml/acs"' in xml and f">{BASE}/saml/metadata<" in xml
            return re.search(r' ID="([^"]+)"', xml).group(1)

        def ts(seconds):
            return (dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")

        def build(request_id, user="alice@example.org", sign="assertion", key=IDP_KEY, cert=IDP_CERT, issuer=IDP,
                  audience=BASE + "/saml/metadata", recipient=BASE + "/saml/acs", expires=300, status=saml.SUCCESS, signature=True):
            aid, rid = "_a" + os.urandom(8).hex(), "_r" + os.urandom(8).hex()
            assertion = etree.fromstring(
                f'<saml:Assertion xmlns:saml="{A}" ID="{aid}" Version="2.0" IssueInstant="{ts(0)}"><saml:Issuer>{issuer}</saml:Issuer>'
                f'<ds:Signature xmlns:ds="{DS}" Id="placeholder"/>'
                f'<saml:Subject><saml:NameID>{user}</saml:NameID><saml:SubjectConfirmation Method="{saml.BEARER}">'
                f'<saml:SubjectConfirmationData InResponseTo="{request_id}" Recipient="{recipient}" NotOnOrAfter="{ts(expires)}"/>'
                f'</saml:SubjectConfirmation></saml:Subject>'
                f'<saml:Conditions NotBefore="{ts(-60)}" NotOnOrAfter="{ts(expires)}"><saml:AudienceRestriction><saml:Audience>{audience}'
                f'</saml:Audience></saml:AudienceRestriction></saml:Conditions>'
                f'<saml:AuthnStatement AuthnInstant="{ts(0)}" SessionNotOnOrAfter="{ts(3600)}"/>'
                f'<saml:AttributeStatement><saml:Attribute Name="email"><saml:AttributeValue>mail-{user}</saml:AttributeValue></saml:Attribute>'
                f'<saml:Attribute Name="displayName"><saml:AttributeValue>Alice Example</saml:AttributeValue></saml:Attribute>'
                f'</saml:AttributeStatement></saml:Assertion>')
            signer = XMLSigner(method=methods.enveloped, signature_algorithm="rsa-sha256", digest_algorithm="sha256",
                               c14n_algorithm="http://www.w3.org/2001/10/xml-exc-c14n#")
            if sign != "assertion" or not signature:
                assertion.remove(assertion.find(f"{{{DS}}}Signature"))
            elif signature:
                assertion = signer.sign(assertion, key=key, cert=cert, reference_uri="#" + aid)
            response = etree.fromstring(
                f'<samlp:Response xmlns:samlp="{P}" xmlns:saml="{A}" ID="{rid}" Version="2.0" IssueInstant="{ts(0)}" '
                f'Destination="{recipient}" InResponseTo="{request_id}"><saml:Issuer>{issuer}</saml:Issuer>'
                + (f'<ds:Signature xmlns:ds="{DS}" Id="placeholder"/>' if sign == "response" and signature else "")
                + f'<samlp:Status><samlp:StatusCode Value="{status}"/></samlp:Status></samlp:Response>')
            response.append(assertion)
            if sign == "response" and signature:
                response = signer.sign(response, key=key, cert=cert, reference_uri="#" + rid)
            return response

        def post(response):
            xml = response if isinstance(response, bytes) else etree.tostring(response)
            return call("POST", "/saml/acs", form={"SAMLResponse": base64.b64encode(xml).decode(), "RelayState": "/"})

        def refused(result, word=None):
            status, _, headers = result
            loc = urllib.parse.unquote_plus(headers.get("Location", ""))
            return status == 303 and loc.startswith("/login?error=") and "Set-Cookie" not in headers and (word is None or word in loc)

        status, _, headers = post(build(start()))
        sso_cookie = cookie_of(headers)
        check("signed assertion signs the user in", status == 303 and headers["Location"] == "/" and sso_cookie.startswith("edl_session="))
        me = call("GET", "/api/me", cookie=sso_cookie)[1]
        check("SAML user is an operator recorded under the NameID", me["user"] == "alice@example.org" and me["name"] == "Alice Example"
              and me["role"] == "operator" and me["auth"]["method"] == "saml")
        check("SAML user can use the feeds but not the sign-in settings",
              call("POST", "/api/requests", {**req, "entries": ["45.155.205.234"]}, cookie=sso_cookie)[0] == 200
              and call("GET", "/api/auth/saml", cookie=sso_cookie)[0] == 403
              and call("POST", "/api/auth/saml", {"enabled": False}, cookie=sso_cookie)[0] == 403)
        status, _, headers = post(build(start(), user="bob@example.org", sign="response"))
        check("signed response signs the user in", status == 303 and headers["Location"] == "/"
              and call("GET", "/api/me", cookie=cookie_of(headers))[1]["user"] == "bob@example.org")

        good = build(start())
        first, second = post(good), post(good)
        check("an answer cannot be replayed", "Set-Cookie" in first[2] and refused(second))
        saml._requests[re.search(r'InResponseTo="([^"]+)"', etree.tostring(good).decode()).group(1)] = time.time() + 60
        check("not even if its request were still open", refused(post(good), "already been used"))
        check("unsigned answer refused", refused(post(build(start(), signature=False)), "not signed"))
        check("answer signed by another key refused", refused(post(build(start(), key=EVIL_KEY, cert=EVIL_CERT)), "not signed")
              and refused(post(build(start(), key=EVIL_KEY, cert=EVIL_CERT, sign="response")), "not signed"))
        tampered = build(start())
        tampered.find(f".//{{{A}}}NameID").text = "root"
        check("answer changed after signing refused", refused(post(tampered), "not signed"))
        check("answer not started here refused", refused(post(build("_made_up_request")), "not started"))
        check("answer for another application refused", refused(post(build(start(), audience="https://other.example/saml")), "audience"))
        check("answer for another address refused", refused(post(build(start(), recipient="https://other.example/saml/acs")), "not addressed"))
        check("expired answer refused", refused(post(build(start(), expires=-600)), "expired"))
        check("answer from another issuer refused", refused(post(build(start(), issuer="https://evil.example/idp")), "different identity provider"))
        check("failed status refused", refused(post(build(start(), sign="response", status="urn:oasis:names:tc:SAML:2.0:status:Responder")), "did not sign"))
        check("garbage refused", refused(post(b"not xml at all")) and refused(post(b"")) and refused(post(b"<a/>")))

        # Signature wrapping: a forged assertion placed around or beside a genuinely signed one.
        rid = start()
        wrapped = build(rid, user="alice@example.org")
        genuine = wrapped.find(f"{{{A}}}Assertion")
        forged = copy.deepcopy(genuine)
        forged.set("ID", "_forged")
        forged.remove(forged.find(f"{{{DS}}}Signature"))
        forged.find(f".//{{{A}}}NameID").text = "root"
        wrapped.insert(wrapped.index(genuine), forged)                      # forged first, genuine after
        result = post(wrapped)
        who = call("GET", "/api/me", cookie=cookie_of(result[2]))[1].get("user") if "Set-Cookie" in result[2] else None
        check("forged assertion beside a signed one is never trusted", who in (None, "alice@example.org"))
        rid = start()
        wrapped = build(rid, user="alice@example.org")
        genuine = wrapped.find(f"{{{A}}}Assertion")
        forged = copy.deepcopy(genuine)
        forged.set("ID", "_forged2")
        forged.find(f".//{{{A}}}NameID").text = "root"
        wrapped.remove(genuine)
        holder = etree.SubElement(forged.find(f"{{{DS}}}Signature"), f"{{{DS}}}Object")
        holder.append(genuine)                                               # genuine hidden inside the forged one's signature
        wrapped.append(forged)
        result = post(wrapped)
        who = call("GET", "/api/me", cookie=cookie_of(result[2]))[1].get("user") if "Set-Cookie" in result[2] else None
        check("forged assertion wrapping a signed one is never trusted", who in (None, "alice@example.org"))

        # Recording people under an attribute instead of the NameID.
        call("POST", "/api/auth/saml", {"enabled": True, "sp_base_url": BASE, "idp_entity_id": IDP, "idp_sso_url": SSO,
                                        "keep_certs": True, "user_attribute": "email"}, cookie=cookie)
        status, _, headers = post(build(start(), user="carol@example.org"))
        check("user attribute is used when configured", call("GET", "/api/me", cookie=cookie_of(headers))[1]["user"] == "mail-carol@example.org")

        # Switching single sign-on off ends SAML sessions and the offer, not the administrator's session.
        check("switching SAML off", call("POST", "/api/auth/saml", {"enabled": False, "sp_base_url": BASE, "idp_entity_id": IDP,
              "idp_sso_url": SSO, "keep_certs": True}, cookie=cookie)[0] == 200)
        check("SAML sessions end when it is switched off", call("GET", "/api/me", cookie=sso_cookie)[0] == 401
              and call("GET", "/api/me", cookie=cookie)[0] == 200 and call("GET", "/saml/login")[2]["Location"] == "/login"
              and call("GET", "/api/auth/status")[1]["saml"]["enabled"] is False)

    # Sign-out, then reset.
    check("sign-out ends the session", call("POST", "/api/auth/logout", cookie=cookie)[0] == 200 and call("GET", "/api/me", cookie=cookie)[0] == 401)
    check("reset returns to first-run setup", auth.reset() and call("GET", "/api/auth/status")[1]["mode"] == "setup" and not auth_file.exists())

    # Skipping sign-in: the console works as before, and an administrator can still be added later, from this machine.
    check("skip", call("POST", "/api/auth/setup/skip")[0] == 200 and call("GET", "/api/auth/status")[1]["mode"] == "none")
    os.environ["EDL_USER"] = "operator"
    me = call("GET", "/api/me")[1]
    check("without sign-in requests are recorded under the operator name", me["user"] == "operator" and me["auth"]["mode"] == "none")
    check("login is refused when sign-in is off", call("POST", "/api/auth/login", {"username": "root", "password": "x", "code": "1"})[0] == 409)
    check("an administrator can be added later, only from this machine",
          call("POST", "/api/auth/setup/begin", {"username": "root", "password": PASSWORD}, client="192.0.2.9")[0] == 403
          and call("POST", "/api/auth/setup/begin", {"username": "root", "password": PASSWORD})[0] == 200)

print("FAILED" if failures else "auth: all passed")
sys.exit(1 if failures else 0)
