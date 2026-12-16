"""HX OPS SECURITY 3.1.0: time-based one-time codes (RFC 6238, SHA-1, 6 digits, 30 s) and recovery codes.

Standard library only. Works with Microsoft Authenticator, Google Authenticator, Authy, 1Password, Bitwarden and others.
"""
import base64, hashlib, hmac, re, secrets, struct, time, urllib.parse

STEP = 30
DIGITS = 6
WINDOW = 1  # accept the previous, current and next 30-second code (clock drift)
CODE = re.compile(r'[0-9]{6}\Z')
RECOVERY = re.compile(r'[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}\Z')
SECRET = re.compile(r'[A-Z2-7]{32}\Z')
ALPHABET = 'abcdefghjkmnpqrstuvwxyz23456789'  # no 0/o/1/l/i


def new_secret():
    """160-bit secret, base32 without padding (32 characters)."""
    return base64.b32encode(secrets.token_bytes(20)).decode()


def _key(secret):
    if not isinstance(secret, str) or not SECRET.fullmatch(secret):
        raise ValueError('Invalid TOTP secret')
    return base64.b32decode(secret)


def code_at(secret, counter):
    mac = hmac.new(_key(secret), struct.pack('>Q', counter), hashlib.sha1).digest()
    o = mac[-1] & 15
    return str((struct.unpack('>I', mac[o:o + 4])[0] & 0x7fffffff) % 10 ** DIGITS).zfill(DIGITS)


def clean(code):
    return code.replace(' ', '').replace('-', '').strip() if isinstance(code, str) else ''


def match(secret, code, last=-1, now=None):
    """Return the matched time step, or None. A step at or before `last` is refused (no replay)."""
    code = clean(code)
    if not CODE.fullmatch(code):
        return None
    t = int((time.time() if now is None else now) // STEP)
    found = None
    for step in range(t - WINDOW, t + WINDOW + 1):
        if step > last and hmac.compare_digest(code_at(secret, step), code):
            found = step
    return found


def uri(secret, user, issuer='HyperX RMM'):
    label = urllib.parse.quote(issuer + ':' + user, safe=':@')
    q = urllib.parse.urlencode({'secret': secret, 'issuer': issuer, 'algorithm': 'SHA1', 'digits': DIGITS, 'period': STEP}, quote_via=urllib.parse.quote)
    return 'otpauth://totp/' + label + '?' + q


def _hash_recovery(code):
    return hashlib.sha256(('hx-recovery:' + code).encode()).hexdigest()


def new_recovery(n=10):
    """Return (codes shown once to the user, hashes to store)."""
    codes = ['-'.join(''.join(secrets.choice(ALPHABET) for _ in range(4)) for _ in range(3)) for _ in range(n)]
    return codes, [_hash_recovery(c) for c in codes]


def use_recovery(hashes, code):
    """Return the remaining hashes if `code` is an unused recovery code, else None."""
    code = code.strip().lower() if isinstance(code, str) else ''
    if not RECOVERY.fullmatch(code) or not isinstance(hashes, list):
        return None
    h = _hash_recovery(code)
    hit = [x for x in hashes if isinstance(x, str) and hmac.compare_digest(x, h)]
    if not hit:
        return None
    return [x for x in hashes if x != hit[0]]
