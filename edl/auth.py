"""Optional sign-in for the console: one local administrator with a password and a
time-based one-time code (TOTP), browser sessions, and the stored SAML settings.

Standard library only. Everything persistent is in <data>/auth/auth.json:

  mode       absent until the first-run choice is made; then "none" (no sign-in) or "local"
  admin      username, salted password hash (PBKDF2-HMAC-SHA256), TOTP secret
  saml       single sign-on settings, see edl/saml.py

The password is never stored. The TOTP secret has to be stored as it is, because the
server needs it to check codes; the file is created readable by its owner only.
Sessions are kept in memory and end when the server stops.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import struct
import threading
import time

from . import core

AUTH_DIR, AUTH_FILE = "auth", "auth.json"
PBKDF2_ITERATIONS = 600_000
USERNAME_RE = re.compile(r"[A-Za-z0-9._-]{1,32}")
PASSWORD_MIN, PASSWORD_MAX = 12, 256
TOTP_STEP, TOTP_DIGITS, TOTP_WINDOW = 30, 6, 1
ISSUER = "EDL Console"
SESSION_SECONDS = 8 * 3600
SETUP_SECONDS = 15 * 60
MAX_FAILURES, LOCK_SECONDS = 5, 60
COOKIE = "edl_session"

_lock = threading.RLock()
_sessions = {}        # token -> {"user", "name", "role", "method", "expires"}
_pending = {}         # setup token -> {"username", "password", "secret", "expires"}
_failures = {"count": 0, "locked_until": 0.0}


class AuthError(Exception):
    def __init__(self, status, code, message):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


# --------------------------------------------------------------------------- settings file

def _path():
    return core.data_dir() / AUTH_DIR / AUTH_FILE


def load():
    try:
        data = json.loads(_path().read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {"version": 1}
    if not isinstance(data, dict):
        raise RuntimeError(f"{_path()} is not a JSON object.")
    return data


def save(cfg):
    p = _path()
    p.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(p.parent, 0o700)
    except OSError:
        pass
    tmp = p.with_name(f"{p.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=1)
        f.write("\n")
    os.replace(tmp, p)


def reset():
    """Forget the administrator, the SAML settings and every session (server.py --reset-auth)."""
    with _lock:
        _sessions.clear()
        _pending.clear()
        try:
            _path().unlink()
            return True
        except FileNotFoundError:
            return False


# --------------------------------------------------------------------------- passwords

def hash_password(password, salt=None, iterations=PBKDF2_ITERATIONS):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return {"algorithm": "pbkdf2-hmac-sha256", "iterations": iterations,
            "salt": base64.b64encode(salt).decode(), "hash": base64.b64encode(digest).decode()}


def check_password(password, stored):
    try:
        salt, want = base64.b64decode(stored["salt"]), base64.b64decode(stored["hash"])
        got = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, int(stored["iterations"]))
    except (KeyError, TypeError, ValueError):
        return False
    return hmac.compare_digest(got, want)


_DUMMY = hash_password("not a real password")   # so an unknown username costs the same as a wrong password


# --------------------------------------------------------------------------- TOTP (RFC 6238)

def new_totp_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode()


def totp_code(secret, step):
    key = base64.b32decode(secret)
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(number % 10 ** TOTP_DIGITS).zfill(TOTP_DIGITS)


def totp_match(secret, code, now=None, after_step=-1):
    """The time step the code is valid for (now, or one step either side), or None.
    Steps up to after_step are refused, so a code cannot be used twice."""
    code = re.sub(r"\s", "", str(code or ""))
    if not re.fullmatch(r"\d{%d}" % TOTP_DIGITS, code):
        return None
    current = int((time.time() if now is None else now) // TOTP_STEP)
    found = None
    for step in range(current - TOTP_WINDOW, current + TOTP_WINDOW + 1):
        if hmac.compare_digest(totp_code(secret, step), code) and step > after_step:
            found = step
    return found


def otpauth_uri(username, secret):
    issuer = ISSUER.replace(" ", "%20")
    return f"otpauth://totp/{issuer}:{username}?secret={secret}&issuer={issuer}"


# --------------------------------------------------------------------------- QR code

# Byte mode, error correction level L, versions 1 to 6: enough for the otpauth address.
_QR_VERSIONS = {1: (19, 7, 1), 2: (34, 10, 1), 3: (55, 15, 1), 4: (80, 20, 1), 5: (108, 26, 1), 6: (136, 18, 2)}


def _gf_mul(x, y):
    z = 0
    for i in range(7, -1, -1):
        z = (z << 1) ^ ((z >> 7) * 0x11D)
        z ^= ((y >> i) & 1) * x
    return z


def _rs_divisor(degree):
    result = [0] * (degree - 1) + [1]
    root = 1
    for _ in range(degree):
        for j in range(degree):
            result[j] = _gf_mul(result[j], root)
            if j + 1 < degree:
                result[j] ^= result[j + 1]
        root = _gf_mul(root, 2)
    return result


def _rs_remainder(data, divisor):
    result = [0] * len(divisor)
    for b in data:
        factor = b ^ result.pop(0)
        result.append(0)
        for i, coef in enumerate(divisor):
            result[i] ^= _gf_mul(coef, factor)
    return result


def qr_matrix(text):
    """The QR code for text as a list of rows of booleans (True = dark)."""
    data = text.encode("utf-8")
    version = next((v for v, (cw, _, _) in sorted(_QR_VERSIONS.items()) if len(data) <= cw - 2), None)
    if version is None:
        raise ValueError("Text is too long for the QR code.")
    codewords, ec_len, blocks = _QR_VERSIONS[version]

    bits = [0, 1, 0, 0] + [(len(data) >> i) & 1 for i in range(7, -1, -1)]
    for b in data:
        bits += [(b >> i) & 1 for i in range(7, -1, -1)]
    bits += [0] * min(4, codewords * 8 - len(bits))
    bits += [0] * (-len(bits) % 8)
    stream = [int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8)]
    for pad in ([0xEC, 0x11] * codewords)[:codewords - len(stream)]:
        stream.append(pad)

    per_block = codewords // blocks
    divisor = _rs_divisor(ec_len)
    data_blocks = [stream[i * per_block:(i + 1) * per_block] for i in range(blocks)]
    ec_blocks = [_rs_remainder(b, divisor) for b in data_blocks]
    final = [b[i] for i in range(per_block) for b in data_blocks] + [b[i] for i in range(ec_len) for b in ec_blocks]
    final_bits = [(b >> i) & 1 for b in final for i in range(7, -1, -1)]

    size = 17 + 4 * version
    dark = [[False] * size for _ in range(size)]
    fixed = [[False] * size for _ in range(size)]

    def put(x, y, value):
        if 0 <= x < size and 0 <= y < size:
            dark[y][x], fixed[y][x] = bool(value), True

    for i in range(size):                      # timing patterns
        put(6, i, i % 2 == 0)
        put(i, 6, i % 2 == 0)
    for cx, cy in ((3, 3), (size - 4, 3), (3, size - 4)):   # finder patterns with separators
        for dy in range(-4, 5):
            for dx in range(-4, 5):
                put(cx + dx, cy + dy, max(abs(dx), abs(dy)) not in (2, 4))
    if version > 1:                            # one alignment pattern
        c = size - 7
        for dy in range(-2, 3):
            for dx in range(-2, 3):
                put(c + dx, c + dy, max(abs(dx), abs(dy)) != 1)

    def put_format(mask):
        value = (0b01 << 3) | mask               # level L
        rem = value
        for _ in range(10):
            rem = (rem << 1) ^ ((rem >> 9) * 0x537)
        fmt = ((value << 10) | rem) ^ 0x5412
        bit = lambda i: (fmt >> i) & 1
        for i in range(6):
            put(8, i, bit(i))
        put(8, 7, bit(6)); put(8, 8, bit(7)); put(7, 8, bit(8))
        for i in range(9, 15):
            put(14 - i, 8, bit(i))
        for i in range(8):
            put(size - 1 - i, 8, bit(i))
        for i in range(8, 15):
            put(8, size - 15 + i, bit(i))
        put(8, size - 8, True)

    put_format(0)                              # reserves the format areas before data is placed
    i = 0
    right = size - 1
    while right >= 1:
        if right == 6:
            right = 5
        for vert in range(size):
            for j in range(2):
                x = right - j
                y = size - 1 - vert if ((right + 1) & 2) == 0 else vert
                if not fixed[y][x]:
                    dark[y][x] = bool(final_bits[i]) if i < len(final_bits) else False
                    i += 1
        right -= 2

    masks = [lambda x, y: (x + y) % 2 == 0, lambda x, y: y % 2 == 0, lambda x, y: x % 3 == 0,
             lambda x, y: (x + y) % 3 == 0, lambda x, y: (x // 3 + y // 2) % 2 == 0,
             lambda x, y: x * y % 2 + x * y % 3 == 0, lambda x, y: (x * y % 2 + x * y % 3) % 2 == 0,
             lambda x, y: ((x + y) % 2 + x * y % 3) % 2 == 0]

    def masked(mask):
        return [[dark[y][x] ^ (masks[mask](x, y) and not fixed[y][x]) for x in range(size)] for y in range(size)]

    def penalty(m):
        score = 0
        for lines in (m, list(zip(*m))):                      # runs of five or more
            for line in lines:
                run = 1
                for a, b in zip(line, line[1:]):
                    run = run + 1 if a == b else 1
                    score += 3 if run == 5 else 1 if run > 5 else 0
        for y in range(size - 1):                             # 2x2 blocks
            for x in range(size - 1):
                if m[y][x] == m[y][x + 1] == m[y + 1][x] == m[y + 1][x + 1]:
                    score += 3
        total = sum(map(sum, m))                              # balance
        score += abs(total * 20 - size * size * 10) // (size * size) * 10
        return score

    best = min(range(8), key=lambda k: penalty(masked(k)))
    result = masked(best)
    dark = result
    put_format(best)
    return dark


# --------------------------------------------------------------------------- first-run setup

def setup_skip():
    with _lock:
        cfg = load()
        if cfg.get("mode"):
            raise AuthError(409, "already_set_up", "Sign-in has already been set up.")
        cfg["mode"] = "none"
        save(cfg)


def setup_begin(username, password):
    """Check the chosen name and password and hand out a TOTP secret to enrol. Nothing
    is stored until setup_finish proves the authenticator app produces the right code."""
    username, password = str(username or "").strip(), str(password or "")
    if not USERNAME_RE.fullmatch(username):
        raise AuthError(422, "rejected", "The user name must be 1 to 32 letters, digits, dots, dashes or underscores.")
    if not PASSWORD_MIN <= len(password) <= PASSWORD_MAX:
        raise AuthError(422, "rejected", f"The password must be at least {PASSWORD_MIN} characters.")
    if password.lower() == username.lower():
        raise AuthError(422, "rejected", "The password must differ from the user name.")
    with _lock:
        if load().get("mode") == "local":
            raise AuthError(409, "already_set_up", "An administrator already exists.")
        now = time.time()
        for t in [t for t, p in _pending.items() if p["expires"] < now]:
            del _pending[t]
        token, secret = secrets.token_urlsafe(24), new_totp_secret()
        _pending.clear()            # one enrolment at a time
        _pending[token] = {"username": username, "password": hash_password(password), "secret": secret,
                           "expires": now + SETUP_SECONDS}
    uri = otpauth_uri(username, secret)
    return {"token": token, "secret": secret, "uri": uri,
            "qr": ["".join("1" if c else "0" for c in row) for row in qr_matrix(uri)]}


def setup_finish(token, code):
    with _lock:
        pending = _pending.get(str(token or ""))
        if not pending or pending["expires"] < time.time():
            raise AuthError(410, "expired", "This setup has expired. Start again.")
        step = totp_match(pending["secret"], code)
        if step is None:
            raise AuthError(422, "rejected", "That code is not right. Check the clock on this machine and on your phone, then enter the current code.")
        cfg = load()
        if cfg.get("mode") == "local":
            raise AuthError(409, "already_set_up", "An administrator already exists.")
        cfg["mode"] = "local"
        cfg["admin"] = {"username": pending["username"], "password": pending["password"],
                        "totp_secret": pending["secret"], "totp_last_step": step,
                        "created_at": int(time.time())}
        save(cfg)
        _pending.clear()
        return pending["username"]


# --------------------------------------------------------------------------- sign-in and sessions

def login(username, password, code):
    """Check name, password and one-time code together; the answer never says which was wrong."""
    wrong = AuthError(401, "bad_credentials", "Wrong user name, password or code.")
    with _lock:
        now = time.time()
        if _failures["locked_until"] > now:
            wait = int(_failures["locked_until"] - now) + 1
            raise AuthError(429, "locked", f"Too many failed attempts. Try again in {wait} seconds.")
        cfg = load()
        admin = cfg.get("admin") if cfg.get("mode") == "local" else None
        name_ok = bool(admin) and hmac.compare_digest(str(username or "").strip().lower().encode(),
                                                      admin["username"].lower().encode())
        password_ok = check_password(str(password or ""), admin["password"] if admin else _DUMMY)
        step = totp_match(admin["totp_secret"], code, after_step=admin.get("totp_last_step", -1)) if admin else None
        if not (name_ok and password_ok and step is not None):
            _failures["count"] += 1
            if _failures["count"] >= MAX_FAILURES:
                _failures.update(count=0, locked_until=now + LOCK_SECONDS)
            raise wrong
        _failures.update(count=0, locked_until=0.0)
        admin["totp_last_step"] = step
        save(cfg)
        return create_session(admin["username"], admin["username"], "admin", "local")


def create_session(user, name, role, method, seconds=SESSION_SECONDS):
    with _lock:
        now = time.time()
        for t in [t for t, s in _sessions.items() if s["expires"] < now]:
            del _sessions[t]
        token = secrets.token_urlsafe(32)
        _sessions[token] = {"user": user, "name": name or user, "role": role, "method": method,
                            "expires": now + min(seconds, SESSION_SECONDS)}
        return token


def session_from(cookie_header):
    """(token, session) for the session cookie in a Cookie header, or (None, None)."""
    for part in (cookie_header or "").split(";"):
        key, _, value = part.strip().partition("=")
        if key == COOKIE and value:
            with _lock:
                s = _sessions.get(value)
                if s and s["expires"] > time.time():
                    return value, dict(s)
                _sessions.pop(value, None)
    return None, None


def sessions():
    """Who is signed in right now, without the tokens. In memory only."""
    now = time.time()
    with _lock:
        return [{"user": s["user"], "method": s["method"], "role": s["role"], "expires": int(s["expires"])}
                for s in _sessions.values() if s["expires"] >= now]


def end_session(token):
    with _lock:
        _sessions.pop(token, None)


def end_sessions(method):
    with _lock:
        for t in [t for t, s in _sessions.items() if s["method"] == method]:
            del _sessions[t]


def session_cookie(token, secure=False):
    if token is None:
        return f"{COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax"
    return (f"{COOKIE}={token}; Path=/; Max-Age={SESSION_SECONDS}; HttpOnly; SameSite=Lax"
            + ("; Secure" if secure else ""))
