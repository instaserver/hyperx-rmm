#!/usr/bin/env python3
"""HyperX RMM browser push (Web Push): alerts and approval requests on phones and desktops, through the browser's own
push service, with no app store app and no third-party account.

How it works
  * The server has one VAPID key pair (RFC 8292), made on first use: /etc/hyperx-rmm/webpush/vapid.json (root only,
    mode 0600). The public half is given to browsers; the private half never leaves the server.
  * A signed-in user turns push on for one browser (Administration -> Notifications, or the Approvals page). The
    browser's push subscription (endpoint and keys) is stored in /var/lib/hyperx-rmm/notify/webpush.json (root only).
  * Every message is encrypted for that browser (RFC 8291, aes128gcm), so the push service carries it but cannot
    read it. Only the push services of the browsers themselves are accepted as endpoints (PUSH_HOSTS).
  * Alerts go to every device of an enabled account. Approval requests go only to administrators' devices.

It is the "webpush" channel of hxnotify (routing, quiet hours and the digest apply as for any channel), and
notify_approval() sends approval requests at once. Needs the python3-cryptography package.

  hxwebpush.py status                  key, devices
  hxwebpush.py test [USER]             a test notice to every device (or one account's devices)
  hxwebpush.py rotate-keys --confirm   new VAPID keys; every device has to turn push on again
"""
import base64, fcntl, hashlib, hmac, json, os, pathlib, re, secrets, ssl, struct, sys, time, urllib.error, urllib.parse, urllib.request

KEYS = pathlib.Path('/etc/hyperx-rmm/webpush/vapid.json')
STORE = pathlib.Path('/var/lib/hyperx-rmm/notify/webpush.json')
USERS = pathlib.Path('/var/lib/hyperx-rmm/identity/users.json')
# The push services of Chrome/Edge/Android (FCM), Firefox (Mozilla autopush), Safari/iOS (Apple) and Edge on
# Windows (WNS). A browser only ever hands out one of these, so anything else is refused: the server never posts to
# an address a browser could make up.
PUSH_HOSTS = ('fcm.googleapis.com', 'android.googleapis.com', 'updates.push.services.mozilla.com',
              'push.services.mozilla.com', 'web.push.apple.com', 'notify.windows.com')
MAX_DEVICES = 200          # per server
MAX_PER_USER = 10          # per account; the oldest goes first
MAX_PAYLOAD = 3000         # bytes of JSON before encryption (push services take 4096 bytes including overhead)
RECORD_SIZE = 4096
TTL = 24 * 3600            # how long a push service keeps a message for a device that is offline
JWT_LIFE = 12 * 3600
TIMEOUT = 10
USER_AGENT = 'HyperX-RMM-Push/1.0'
B64 = re.compile(r'[A-Za-z0-9_-]+=*\Z')
USER = re.compile(r'[a-z][a-z0-9_.-]{1,31}\Z')


class Invalid(ValueError):
    pass


def _need(ok, msg):
    if not ok: raise Invalid(msg)


def b64d(s):
    _need(isinstance(s, str) and len(s) <= 512 and B64.fullmatch(s), 'Invalid key')
    s = s.rstrip('=')
    return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))


def b64e(b):
    return base64.urlsafe_b64encode(b).rstrip(b'=').decode()


def available():
    """'' when browser push can work here, else why not."""
    try:
        import cryptography.hazmat.primitives.asymmetric.ec  # noqa: F401
        return ''
    except ImportError:
        return 'Browser push needs the python3-cryptography package: sudo apt install python3-cryptography'


# ---------------------------------------------------------------------------------------------- keys

def _ec():
    from cryptography.hazmat.primitives.asymmetric import ec
    return ec


def _public_raw(key):
    from cryptography.hazmat.primitives import serialization
    return key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def _write_private(path, obj):
    path = pathlib.Path(path); path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    t = path.with_name('.' + path.name + '.' + secrets.token_hex(4))
    with open(os.open(t, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as f:
        json.dump(obj, f, indent=2); f.write('\n'); f.flush(); os.fsync(f.fileno())
    t.replace(path)


def new_keys():
    from cryptography.hazmat.primitives import serialization
    key = _ec().generate_private_key(_ec().SECP256R1())
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    return {'private_pem': pem, 'public': b64e(_public_raw(key)), 'created': int(time.time())}


def load_keys(path=None, create=False):
    """The VAPID key pair: {'key': private key object, 'public': base64url}. create=True makes one when missing."""
    from cryptography.hazmat.primitives import serialization
    p = pathlib.Path(path or KEYS)
    try:
        d = json.loads(p.read_text())
    except FileNotFoundError:
        if not create: raise Invalid('Browser push is not set up yet: no device has turned it on')
        d = new_keys(); _write_private(p, d)
    except (OSError, ValueError):
        raise Invalid('The browser push key cannot be read')
    key = serialization.load_pem_private_key(d['private_pem'].encode(), None)
    _need(isinstance(key, _ec().EllipticCurvePrivateKey) and key.curve.name == 'secp256r1', 'The browser push key is not a P-256 key')
    return {'key': key, 'public': b64e(_public_raw(key))}


def public_key(path=None, create=True):
    return load_keys(path, create)['public']


def vapid_jwt(key, endpoint, subject, now=None):
    """RFC 8292: an ES256-signed JWT for the push service that owns endpoint."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    u = urllib.parse.urlsplit(endpoint)
    claims = {'aud': f'{u.scheme}://{u.netloc}', 'exp': int((time.time() if now is None else now) + JWT_LIFE), 'sub': subject}
    signing = b64e(json.dumps({'typ': 'JWT', 'alg': 'ES256'}, separators=(',', ':')).encode()) + '.' + \
        b64e(json.dumps(claims, separators=(',', ':')).encode())
    r, s = decode_dss_signature(key.sign(signing.encode(), _ec().ECDSA(hashes.SHA256())))
    return signing + '.' + b64e(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))


def subject():
    """The VAPID contact: the dashboard address from the settings (push services may use it to reach the operator)."""
    try:
        import hxsettings
        return hxsettings.OPS_URL
    except Exception:
        return 'https://example.com'


# ---------------------------------------------------------------------------------------------- encryption (RFC 8291)

def _hmac(key, data):
    return hmac.new(key, data, hashlib.sha256).digest()


def encrypt(plaintext, ua_public, auth_secret, salt=None, sender_key=None):
    """Encrypt plaintext for one browser subscription. Returns the aes128gcm body (header and one record)."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    ec = _ec()
    _need(len(ua_public) == 65 and ua_public[0] == 4, 'Invalid browser key')
    _need(len(auth_secret) == 16, 'Invalid browser auth secret')
    _need(len(plaintext) <= RECORD_SIZE - 17 - 86, 'Message too long')
    peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), ua_public)
    as_key = sender_key or ec.generate_private_key(ec.SECP256R1()); as_public = _public_raw(as_key)
    salt = salt or secrets.token_bytes(16)
    ecdh = as_key.exchange(ec.ECDH(), peer)
    prk_key = _hmac(auth_secret, ecdh)
    ikm = _hmac(prk_key, b'WebPush: info\x00' + ua_public + as_public + b'\x01')
    prk = _hmac(salt, ikm)
    cek = _hmac(prk, b'Content-Encoding: aes128gcm\x00\x01')[:16]
    nonce = _hmac(prk, b'Content-Encoding: nonce\x00\x01')[:12]
    record = AESGCM(cek).encrypt(nonce, plaintext + b'\x02', None)
    return salt + struct.pack('>IB', RECORD_SIZE, len(as_public)) + as_public + record


# ---------------------------------------------------------------------------------------------- subscriptions

def check_endpoint(endpoint):
    _need(isinstance(endpoint, str) and 20 <= len(endpoint) <= 1024, 'Invalid push address')
    u = urllib.parse.urlsplit(endpoint)
    host = (u.hostname or '').lower()
    _need(u.scheme == 'https' and not u.username and not u.password and u.port in (None, 443), 'Invalid push address')
    _need(any(host == h or host.endswith('.' + h) for h in PUSH_HOSTS),
          'This browser uses a push service HyperX RMM does not know (' + (host[:80] or 'none') + ')')
    return endpoint


def check_subscription(sub):
    """Clean a PushSubscription.toJSON() from the browser: {endpoint, keys: {p256dh, auth}}."""
    _need(isinstance(sub, dict) and isinstance(sub.get('keys'), dict), 'Invalid push subscription')
    endpoint = check_endpoint(sub.get('endpoint'))
    pub = b64d(sub['keys'].get('p256dh')); auth = b64d(sub['keys'].get('auth'))
    _need(len(pub) == 65 and pub[0] == 4 and len(auth) == 16, 'Invalid push subscription keys')
    try:
        _ec().EllipticCurvePublicKey.from_encoded_point(_ec().SECP256R1(), pub)
    except ValueError:
        raise Invalid('Invalid push subscription keys') from None
    return {'endpoint': endpoint, 'p256dh': b64e(pub), 'auth': b64e(auth)}


def device_id(endpoint):
    return hashlib.sha256(endpoint.encode()).hexdigest()[:16]


class Store:
    """The subscriptions, under an exclusive lock: with Store() as s: s.data['devices'][id] = {...}; s.save()."""

    def __init__(self, path=None):
        self.file = pathlib.Path(path or STORE)

    def __enter__(self):
        self.file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.fd = os.open(self.file.with_name('.webpush.lock'), os.O_RDWR | os.O_CREAT, 0o600); fcntl.flock(self.fd, fcntl.LOCK_EX)
        try:
            d = json.loads(self.file.read_text()); self.data = d if isinstance(d, dict) else {}
        except (OSError, ValueError):
            self.data = {}
        if not isinstance(self.data.get('devices'), dict): self.data['devices'] = {}
        return self

    def save(self):
        _write_private(self.file, self.data)

    def __exit__(self, *a):
        os.close(self.fd); return False


def devices(path=None):
    try:
        d = json.loads(pathlib.Path(path or STORE).read_text()).get('devices')
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError, AttributeError):
        return {}


def public_device(i, d):
    return {'id': i, 'user': d.get('user'), 'label': d.get('label', ''), 'created': d.get('created'),
            'last_ok': d.get('last_ok'), 'last_error': d.get('last_error', ''), 'service': urllib.parse.urlsplit(d.get('endpoint', '')).hostname or ''}


def label_of(ua):
    """A short device name from the browser's User-Agent, e.g. 'Safari on iPhone' (nothing else is kept)."""
    ua = ua if isinstance(ua, str) else ''
    browser = next((b for k, b in (('Edg/', 'Edge'), ('Firefox/', 'Firefox'), ('CriOS', 'Chrome'), ('Chrome/', 'Chrome'), ('Safari/', 'Safari')) if k in ua), 'Browser')
    system = next((s for k, s in (('iPhone', 'iPhone'), ('iPad', 'iPad'), ('Android', 'Android'), ('Windows', 'Windows'), ('Mac OS X', 'macOS'), ('Linux', 'Linux')) if k in ua), '')
    return browser + (' on ' + system if system else '')


def subscribe(user, sub, label='', path=None, now=None):
    _need(isinstance(user, str) and USER.fullmatch(user), 'Invalid account')
    clean = check_subscription(sub); now = time.time() if now is None else now; i = device_id(clean['endpoint'])
    with Store(path) as s:
        dev = s.data['devices']
        prev = dev.get(i) or {}  # the same browser again keeps its date; signed in as someone else, it moves to them
        dev[i] = dict(clean, user=user, label=str(label)[:60], created=prev.get('created', int(now)) if prev.get('user') == user else int(now))
        mine = sorted((k for k, v in dev.items() if v.get('user') == user), key=lambda k: dev[k].get('created', 0))
        for k in mine[:-MAX_PER_USER]: del dev[k]
        _need(len(dev) <= MAX_DEVICES, 'Too many devices have push turned on. Remove some first.')
        s.save()
    return i


def unsubscribe(user, endpoint=None, device=None, admin=False, path=None):
    """Remove one device. A user removes their own; an administrator (admin=True) may remove anyone's."""
    i = device or (device_id(endpoint) if isinstance(endpoint, str) else None)
    with Store(path) as s:
        d = s.data['devices'].get(i)
        if not d: return False
        _need(admin or d.get('user') == user, 'That device belongs to another account')
        del s.data['devices'][i]; s.save()
    return True


def clear(path=None):
    with Store(path) as s:
        n = len(s.data['devices']); s.data['devices'] = {}; s.save()
    return n


# ---------------------------------------------------------------------------------------------- sending

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw): return None


OPENER = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=ssl.create_default_context()))


def accounts(path=None):
    """{user: role} for enabled accounts, from Identity's users.json (readable by root)."""
    d = json.loads(pathlib.Path(path or USERS).read_text())
    return {n: (v.get('role', 'admin') if v.get('role', 'admin') in ('admin', 'viewer') else 'viewer')
            for n, v in d.items() if isinstance(v, dict) and v.get('enabled') is True}


def payload(kind, title, body, severity='info', url='/', tag=None):
    """The JSON the service worker shows. Clipped to fit one push message."""
    p = {'kind': kind, 'title': str(title)[:120], 'body': str(body), 'severity': severity, 'url': url[:300] if isinstance(url, str) and url.startswith('/') and not url.startswith('//') else '/',
         'tag': str(tag or kind)[:64], 'time': int(time.time())}
    raw = json.dumps(p, separators=(',', ':')).encode()
    while len(raw) > MAX_PAYLOAD:
        p['body'] = p['body'][:len(p['body']) * 9 // 10 - 1] + '…'
        raw = json.dumps(p, separators=(',', ':')).encode()
    return raw


def push_one(dev, data, keys, urgency='normal', opener=None, now=None):
    """Send one encrypted message to one device. Returns (status, reason); status 0 when nothing reached the service."""
    body = encrypt(data, b64d(dev['p256dh']), b64d(dev['auth']))
    jwt = vapid_jwt(keys['key'], check_endpoint(dev['endpoint']), subject(), now)
    req = urllib.request.Request(dev['endpoint'], data=body, method='POST', headers={
        'Content-Type': 'application/octet-stream', 'Content-Encoding': 'aes128gcm', 'TTL': str(TTL), 'Urgency': urgency,
        'Authorization': f'vapid t={jwt}, k={keys["public"]}', 'User-Agent': USER_AGENT})
    try:
        with (opener or OPENER).open(req, timeout=TIMEOUT) as r:
            return r.status, ''
    except urllib.error.HTTPError as e:
        return e.code, f'The push service answered HTTP {e.code}'
    except urllib.error.URLError as e:
        return 0, 'Certificate not trusted' if isinstance(e.reason, ssl.SSLCertVerificationError) else 'Could not reach the push service'
    except (OSError, ValueError):
        return 0, 'Could not reach the push service'


def send(kind, title, body, severity='info', url='/', tag=None, who=None, admins_only=False, opener=None, path=None,
         users_path=None, keys_path=None, now=None):
    """Send to every device of the chosen accounts. Returns (sent, failed, reason of the last failure).
    who: one account name or None for all; admins_only: only administrators (approval requests).
    A device the push service says is gone (404/410) is removed."""
    why = available()
    if why: raise Invalid(why)
    dev = devices(path)
    if not dev: raise Invalid('No device has turned on browser push yet')
    try:
        acc = accounts(users_path)
    except (OSError, ValueError, AttributeError):
        raise Invalid('The account list cannot be read') from None
    keys = load_keys(keys_path)
    data = payload(kind, title, body, severity, url, tag)
    urgency = 'high' if severity == 'critical' or kind == 'approval' else 'normal'
    targets = {i: d for i, d in dev.items() if d.get('user') in acc and (who is None or d.get('user') == who)
               and (not admins_only or acc[d['user']] == 'admin')}
    if not targets: raise Invalid('No device of ' + ('that account' if who else 'an administrator' if admins_only else 'an enabled account') + ' has turned on browser push')
    sent = failed = 0; last = ''; gone = []; seen = {}
    t = time.time() if now is None else now
    for i, d in targets.items():
        try:
            status, reason = push_one(d, data, keys, urgency, opener, now)
        except Invalid as e:
            status, reason = 0, str(e)
        if 200 <= status < 300: sent += 1; seen[i] = {'last_ok': int(t), 'last_error': ''}
        else:
            failed += 1; last = reason or 'Failed'
            if status in (404, 410): gone.append(i)
            else: seen[i] = {'last_error': last[:120]}
    try:
        with Store(path) as s:
            for i in gone: s.data['devices'].pop(i, None)
            for i, v in seen.items():
                if i in s.data['devices']: s.data['devices'][i].update(v)
            s.save()
    except OSError:
        pass  # a read-only sandbox: the next sender tidies up
    return sent, failed, last


def notify_approval(title, body, url='/#approvals', tag='approval', opener=None, **kw):
    """Tell administrators' devices that something waits for their approval. Never raises; returns a short outcome."""
    try:
        sent, failed, why = send('approval', title, body, 'warning', url, tag, admins_only=True, opener=opener, **kw)
        return f'Browser push sent to {sent} device' + ('s' if sent != 1 else '') + (f', {failed} failed ({why})' if failed else '')
    except Invalid as e:
        return 'Browser push not sent: ' + str(e)
    except Exception as e:
        return 'Browser push error: ' + type(e).__name__


def main(argv):
    if argv == ['status']:
        why = available(); dev = devices()
        out = {'available': not why, 'problem': why, 'key': KEYS.exists(), 'devices': [public_device(i, d) for i, d in dev.items()]}
        print(json.dumps(out, indent=2)); return 0
    if argv[:1] == ['test'] and len(argv) <= 2:
        sent, failed, why = send('test', 'HyperX RMM test notice', 'Browser push works on this device. (Sent from the server console.)',
                                 who=argv[1] if len(argv) == 2 else None)
        print(f'Sent to {sent}, failed {failed}' + (f': {why}' if why else '')); return 0 if sent else 1
    if argv == ['rotate-keys', '--confirm']:
        n = clear(); _write_private(KEYS, new_keys())
        print(f'New browser push keys. {n} device(s) removed: turn push on again on each device.'); return 0
    print('Use: status | test [USER] | rotate-keys --confirm', file=sys.stderr); return 2


if __name__ == '__main__':
    os.umask(0o077)
    try:
        sys.exit(main(sys.argv[1:]))
    except Invalid as e:
        print(e, file=sys.stderr); sys.exit(2)
