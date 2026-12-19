"""HX PASSKEYS 1.0: WebAuthn passkeys as a second factor, with the standard library and python3-cryptography.

A passkey replaces the 6-digit authenticator code after the password; the password is still needed. Registration
asks for no attestation ("none"): HX RMM trusts the public key it is given while the person is signed in and has
just entered a current authenticator code. Sign-in checks, as the WebAuthn Level 2 specification says:

  client data   type (webauthn.create or webauthn.get), the challenge this server issued, and the origin
  authenticator data   the SHA-256 of the relying party ID (the dashboard's host name) and the user-present flag
  signature     over authenticatorData || SHA-256(clientDataJSON), with the stored key
  sign count    when the authenticator keeps one, it must go up (a lower count suggests a cloned authenticator)

Keys: ES256 (ECDSA P-256), EdDSA (Ed25519) and RS256 (RSA PKCS#1 v1.5 with SHA-256). Stored per credential: its ID
(base64url), the public key as SubjectPublicKeyInfo DER (base64), the algorithm and the last sign count.
"""
import base64, hashlib, json, secrets, struct

ES256, EDDSA, RS256 = -7, -8, -257
ALGORITHMS = (ES256, EDDSA, RS256)
UP, UV, AT = 0x01, 0x04, 0x40
MAX_CBOR = 16384


class Invalid(ValueError):
    pass


def need(ok, msg):
    if not ok:
        raise Invalid(msg)


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b'=').decode()


def unb64u(s):
    need(isinstance(s, str) and len(s) <= 32768, 'Invalid passkey answer')
    try:
        return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))
    except (ValueError, TypeError):
        raise Invalid('Invalid passkey answer') from None


def challenge():
    return b64u(secrets.token_bytes(32))


# ---------------------------------------------------------------------------------------------- CBOR (RFC 8949)

def cbor(data, i=0, depth=0):
    """Decode one CBOR item at offset i. Returns (value, next offset). Definite lengths only, as WebAuthn uses."""
    need(depth < 8 and i < len(data), 'Invalid passkey data')
    ib = data[i]; major, info = ib >> 5, ib & 31; i += 1
    if info < 24:
        n = info
    elif info in (24, 25, 26, 27):
        size = 1 << (info - 24)
        need(i + size <= len(data), 'Invalid passkey data')
        n = int.from_bytes(data[i:i + size], 'big'); i += size
    else:
        raise Invalid('Invalid passkey data')
    if major == 0:
        return n, i
    if major == 1:
        return -1 - n, i
    if major in (2, 3):
        need(i + n <= len(data), 'Invalid passkey data')
        raw = data[i:i + n]
        return (bytes(raw) if major == 2 else raw.decode('utf-8')), i + n
    if major == 4:
        need(n <= 64, 'Invalid passkey data')
        out = []
        for _ in range(n):
            v, i = cbor(data, i, depth + 1); out.append(v)
        return out, i
    if major == 5:
        need(n <= 64, 'Invalid passkey data')
        out = {}
        for _ in range(n):
            k, i = cbor(data, i, depth + 1); v, i = cbor(data, i, depth + 1)
            need(isinstance(k, (int, str)), 'Invalid passkey data'); out[k] = v
        return out, i
    if major == 7 and info in (20, 21, 22):
        return {20: False, 21: True, 22: None}[info], i
    raise Invalid('Invalid passkey data')


# ---------------------------------------------------------------------------------------------- keys

def cose_key(m):
    """(algorithm, SubjectPublicKeyInfo DER) from a COSE_Key map."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
    need(isinstance(m, dict), 'Invalid passkey key')
    kty, alg = m.get(1), m.get(3)
    need(alg in ALGORITHMS, 'This passkey uses an algorithm HX RMM does not accept')
    try:
        if alg == ES256:
            need(kty == 2 and m.get(-1) == 1 and len(m.get(-2) or b'') == 32 and len(m.get(-3) or b'') == 32, 'Invalid passkey key')
            key = ec.EllipticCurvePublicNumbers(int.from_bytes(m[-2], 'big'), int.from_bytes(m[-3], 'big'), ec.SECP256R1()).public_key()
        elif alg == EDDSA:
            need(kty == 1 and m.get(-1) == 6 and len(m.get(-2) or b'') == 32, 'Invalid passkey key')
            key = ed25519.Ed25519PublicKey.from_public_bytes(m[-2])
        else:
            need(kty == 3 and isinstance(m.get(-1), bytes) and isinstance(m.get(-2), bytes), 'Invalid passkey key')
            n, e = int.from_bytes(m[-1], 'big'), int.from_bytes(m[-2], 'big')
            need(n.bit_length() >= 2048, 'RSA passkeys need at least 2048 bits')
            key = rsa.RSAPublicNumbers(e, n).public_key()
    except ValueError as e:
        if isinstance(e, Invalid):
            raise
        raise Invalid('Invalid passkey key') from None
    return alg, key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def check_signature(alg, spki, signature, data):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, padding
    key = serialization.load_der_public_key(spki)
    try:
        if alg == ES256:
            key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
        elif alg == EDDSA:
            key.verify(signature, data)
        elif alg == RS256:
            key.verify(signature, data, padding.PKCS1v15(), hashes.SHA256())
        else:
            raise Invalid('Unknown passkey algorithm')
    except (InvalidSignature, ValueError, TypeError):
        raise Invalid('The passkey signature does not match') from None


# ---------------------------------------------------------------------------------------------- ceremonies

def _client_data(raw, kind, chal, origin):
    try:
        c = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        raise Invalid('Invalid passkey answer') from None
    need(isinstance(c, dict) and c.get('type') == kind, 'Invalid passkey answer')
    need(isinstance(c.get('challenge'), str) and secrets.compare_digest(c['challenge'], chal), 'This passkey answer is for another request; try again')
    need(c.get('origin') == origin, 'This passkey answer came from another web address')
    need(c.get('crossOrigin') in (None, False), 'This passkey answer came from another web address')


def _auth_data(a, rp_id):
    need(len(a) >= 37, 'Invalid passkey data')
    need(secrets.compare_digest(a[:32], hashlib.sha256(rp_id.encode()).digest()), 'This passkey belongs to another site')
    flags = a[32]
    need(flags & UP, 'The passkey did not confirm that someone is present')
    return flags, struct.unpack('>I', a[33:37])[0]


def register(resp, chal, rp_id, origin):
    """Check a navigator.credentials.create() answer. resp: {id, clientDataJSON, attestationObject} (base64url).
    Returns {'id', 'key', 'alg', 'sign_count'} to store."""
    need(isinstance(resp, dict), 'Invalid passkey answer')
    _client_data(unb64u(resp.get('clientDataJSON')), 'webauthn.create', chal, origin)
    att = unb64u(resp.get('attestationObject'))
    need(len(att) <= MAX_CBOR, 'Invalid passkey data')
    obj, end = cbor(att)
    need(isinstance(obj, dict) and isinstance(obj.get('authData'), bytes) and isinstance(obj.get('fmt'), str), 'Invalid passkey data')
    a = obj['authData']
    flags, count = _auth_data(a, rp_id)
    need(flags & AT and len(a) >= 55, 'The passkey sent no key')
    n = struct.unpack('>H', a[53:55])[0]
    need(16 <= n <= 1023 and len(a) >= 55 + n + 1, 'Invalid passkey data')
    cred_id = a[55:55 + n]
    key, _ = cbor(a, 55 + n)
    alg, spki = cose_key(key)
    need(resp.get('id') in (None, b64u(cred_id)), 'Invalid passkey answer')
    return {'id': b64u(cred_id), 'key': base64.b64encode(spki).decode(), 'alg': alg, 'sign_count': count}


def challenge_of(resp):
    """The challenge a navigator.credentials.get() answer claims to answer, to find the request it belongs to (HX
    ACCOUNT SECURITY 1.0: sign-in without a password has no user name to look it up by). authenticate() checks it."""
    try:
        c = json.loads(unb64u(resp.get('clientDataJSON')))
    except (AttributeError, ValueError, UnicodeDecodeError, Invalid):
        return None
    v = c.get('challenge') if isinstance(c, dict) else None
    return v if isinstance(v, str) and len(v) <= 128 else None


def authenticate(resp, chal, rp_id, origin, cred, require_uv=False):
    """Check a navigator.credentials.get() answer for the stored credential cred. Returns the new sign count.
    require_uv: the passkey itself must have checked the person (fingerprint, face or PIN), because no password is asked."""
    need(isinstance(resp, dict) and resp.get('id') == cred['id'], 'Invalid passkey answer')
    raw = unb64u(resp.get('clientDataJSON'))
    _client_data(raw, 'webauthn.get', chal, origin)
    a = unb64u(resp.get('authenticatorData'))
    flags, count = _auth_data(a, rp_id)
    need(not require_uv or flags & UV, 'This passkey did not ask for your fingerprint, face or PIN. Set a PIN on the security key, or sign in with your password.')
    check_signature(cred['alg'], base64.b64decode(cred['key']), unb64u(resp.get('signature')), a + hashlib.sha256(raw).digest())
    old = int(cred.get('sign_count') or 0)
    need(not (count or old) or count > old, 'This passkey may have been copied (its counter went back); remove it and add it again')
    return count


def creation_options(chal, rp_id, user, existing, kind='any'):
    """What the browser's navigator.credentials.create() needs (binary values as base64url; the page decodes them).
    kind (HX ACCOUNT SECURITY 1.0): 'device' offers this computer or a phone first (Windows Hello, Touch ID, Face ID,
    Android), 'key' a hardware security key such as a YubiKey (USB, NFC or Bluetooth), 'any' lets the browser ask."""
    # Discoverable when the authenticator can: such a passkey also signs in without the password (HX ACCOUNT SECURITY 1.0).
    sel = {'residentKey': 'preferred', 'requireResidentKey': False, 'userVerification': 'preferred'}
    if kind == 'key':
        sel['authenticatorAttachment'] = 'cross-platform'
    hints = {'device': ['client-device', 'hybrid'], 'key': ['security-key']}.get(kind)
    return {**({'hints': hints} if hints else {}), 'challenge': chal, 'rp': {'id': rp_id, 'name': 'HX RMM'},
            'user': {'id': b64u(hashlib.sha256(('hyperx-rmm:' + user).encode()).digest()[:16]), 'name': user, 'displayName': user},
            'pubKeyCredParams': [{'type': 'public-key', 'alg': a} for a in ALGORITHMS],
            'excludeCredentials': [{'type': 'public-key', 'id': c['id']} for c in existing],
            'authenticatorSelection': sel,
            'attestation': 'none', 'extensions': {'credProps': True}, 'timeout': 120000}


def request_options(chal, rp_id, existing):
    return {'challenge': chal, 'rpId': rp_id, 'allowCredentials': [{'type': 'public-key', 'id': c['id']} for c in existing],
            'userVerification': 'preferred', 'timeout': 120000}


def passwordless_options(chal, rp_id):
    """Sign-in with a passkey alone: no user name, so the browser offers the passkeys it holds for this site, and the
    passkey must check the person itself."""
    return {'challenge': chal, 'rpId': rp_id, 'allowCredentials': [], 'userVerification': 'required', 'timeout': 120000}
