"""HX PASSKEYS 1.0: WebAuthn passkeys as the second factor (src/identity/hx_webauthn.py and the Identity service).

A small software authenticator below makes registration and sign-in answers the way a browser does, so the checks run
without a browser: challenge, origin, relying party, user presence, signature and the sign counter."""
import base64, hashlib, json, pathlib, struct, sys, tempfile, time, unittest
from unittest import mock
import helpers

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'src' / 'identity'))
import hx_totp, identity_session  # noqa: E402
import hx_webauthn as WA  # noqa: E402

try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa, padding
except ImportError:
    ec = None
try:
    import aiohttp  # noqa: F401
    from aiohttp.test_utils import TestClient, TestServer
except ImportError:
    aiohttp = None

RP, ORIGIN = 'ops.example.com', 'https://ops.example.com'


def enc(v):
    """Just enough CBOR to build what an authenticator sends."""
    def head(major, n):
        if n < 24: return bytes([major << 5 | n])
        for info, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
            if n < 1 << (8 * size): return bytes([major << 5 | info]) + n.to_bytes(size, 'big')
    if v is None: return bytes([0xf6])
    if isinstance(v, bool): return bytes([0xf5 if v else 0xf4])
    if isinstance(v, int): return head(0, v) if v >= 0 else head(1, -1 - v)
    if isinstance(v, bytes): return head(2, len(v)) + v
    if isinstance(v, str): b = v.encode(); return head(3, len(b)) + b
    if isinstance(v, list): return head(4, len(v)) + b''.join(enc(x) for x in v)
    if isinstance(v, dict): return head(5, len(v)) + b''.join(enc(k) + enc(x) for k, x in v.items())
    raise TypeError(v)


class Authenticator:
    def __init__(self, alg=WA.ES256, counter=True):
        self.alg, self.count, self.counter = alg, 0, counter
        self.cred = bytes(range(1, 33)) + bytes([alg & 0xff])
        if alg == WA.ES256:
            self.key = ec.generate_private_key(ec.SECP256R1()); n = self.key.public_key().public_numbers()
            self.cose = {1: 2, 3: alg, -1: 1, -2: n.x.to_bytes(32, 'big'), -3: n.y.to_bytes(32, 'big')}
        elif alg == WA.EDDSA:
            self.key = ed25519.Ed25519PrivateKey.generate()
            raw = self.key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            self.cose = {1: 1, 3: alg, -1: 6, -2: raw}
        else:
            self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048); n = self.key.public_key().public_numbers()
            self.cose = {1: 3, 3: alg, -1: n.n.to_bytes(256, 'big'), -2: n.e.to_bytes(3, 'big')}

    def auth_data(self, rp, flags, attested=False):
        if self.counter: self.count += 1
        a = hashlib.sha256(rp.encode()).digest() + bytes([flags]) + struct.pack('>I', self.count if self.counter else 0)
        if attested:
            a += bytes(16) + struct.pack('>H', len(self.cred)) + self.cred + enc(self.cose)
        return a

    def client(self, kind, chal, origin=ORIGIN):
        return json.dumps({'type': kind, 'challenge': chal, 'origin': origin, 'crossOrigin': False}).encode()

    def create(self, options, origin=ORIGIN, rp=None, flags=WA.UP | WA.UV | WA.AT):
        cd = self.client('webauthn.create', options['challenge'], origin)
        att = enc({'fmt': 'none', 'attStmt': {}, 'authData': self.auth_data(rp or options['rp']['id'], flags, True)})
        return {'id': WA.b64u(self.cred), 'clientDataJSON': WA.b64u(cd), 'attestationObject': WA.b64u(att)}

    def get(self, options, origin=ORIGIN, rp=None, flags=WA.UP | WA.UV):
        cd = self.client('webauthn.get', options['challenge'], origin)
        a = self.auth_data(rp or options['rpId'], flags)
        msg = a + hashlib.sha256(cd).digest()
        if self.alg == WA.ES256: sig = self.key.sign(msg, ec.ECDSA(hashes.SHA256()))
        elif self.alg == WA.EDDSA: sig = self.key.sign(msg)
        else: sig = self.key.sign(msg, padding.PKCS1v15(), hashes.SHA256())
        return {'id': WA.b64u(self.cred), 'clientDataJSON': WA.b64u(cd), 'authenticatorData': WA.b64u(a), 'signature': WA.b64u(sig)}


@unittest.skipUnless(ec, 'python3-cryptography not installed')
class Ceremonies(unittest.TestCase):
    def test_every_algorithm(self):
        for alg in WA.ALGORITHMS:
            a = Authenticator(alg); chal = WA.challenge()
            cred = WA.register(a.create(WA.creation_options(chal, RP, 'alice', [])), chal, RP, ORIGIN)
            self.assertEqual((cred['alg'], cred['id']), (alg, WA.b64u(a.cred)))
            chal = WA.challenge()
            cred['sign_count'] = WA.authenticate(a.get(WA.request_options(chal, RP, [cred])), chal, RP, ORIGIN, cred)
            self.assertEqual(cred['sign_count'], 2)

    def test_refusals(self):
        a = Authenticator(); chal = WA.challenge(); opts = WA.creation_options(chal, RP, 'alice', [])
        with self.assertRaisesRegex(WA.Invalid, 'another request'): WA.register(a.create(opts), WA.challenge(), RP, ORIGIN)
        with self.assertRaisesRegex(WA.Invalid, 'another web address'): WA.register(a.create(opts, origin='https://evil.example.net'), chal, RP, ORIGIN)
        with self.assertRaisesRegex(WA.Invalid, 'another site'): WA.register(a.create(opts, rp='evil.example.net'), chal, RP, ORIGIN)
        with self.assertRaisesRegex(WA.Invalid, 'present'): WA.register(a.create(opts, flags=WA.AT), chal, RP, ORIGIN)
        cred = WA.register(a.create(opts), chal, RP, ORIGIN)
        chal = WA.challenge(); ro = WA.request_options(chal, RP, [cred])
        good = a.get(ro)
        bad = dict(good, signature=WA.b64u(b'\x30\x06\x02\x01\x01\x02\x01\x01'))
        with self.assertRaisesRegex(WA.Invalid, 'signature'): WA.authenticate(bad, chal, RP, ORIGIN, cred)
        other = Authenticator()   # same credential ID, another key
        with self.assertRaisesRegex(WA.Invalid, 'signature'): WA.authenticate(other.get(ro), chal, RP, ORIGIN, cred)
        with self.assertRaisesRegex(WA.Invalid, 'another request'): WA.authenticate(a.get(ro), WA.challenge(), RP, ORIGIN, cred)
        tampered = dict(good, clientDataJSON=WA.b64u(json.dumps({'type': 'webauthn.create', 'challenge': chal, 'origin': ORIGIN}).encode()))
        with self.assertRaises(WA.Invalid): WA.authenticate(tampered, chal, RP, ORIGIN, cred)
        cred['sign_count'] = WA.authenticate(a.get(ro), chal, RP, ORIGIN, cred)
        a.count = 0   # a copied authenticator replays an old counter
        with self.assertRaisesRegex(WA.Invalid, 'copied'): WA.authenticate(a.get(ro), chal, RP, ORIGIN, cred)
        # an authenticator without a counter always sends 0, which is fine
        z = Authenticator(counter=False); c2 = WA.challenge()
        zc = WA.register(z.create(WA.creation_options(c2, RP, 'alice', [])), c2, RP, ORIGIN)
        for _ in range(2): self.assertEqual(WA.authenticate(z.get(ro), chal, RP, ORIGIN, zc), 0)

    def test_cbor_limits(self):
        self.assertEqual(WA.cbor(enc({'a': [1, -2, b'x', True, None]}))[0], {'a': [1, -2, b'x', True, None]})
        for raw in (b'\x5f', b'\x9f', b'\x81' * 20 + b'\x00', b'\x58\x05ab', b'\xfb' + bytes(8)):
            with self.assertRaises(WA.Invalid): WA.cbor(raw)


@unittest.skipUnless(aiohttp and ec, 'aiohttp or python3-cryptography not installed')
class SignInWithPasskey(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        import hxdirectory as DIR
        self.tmp = tempfile.TemporaryDirectory(); t = pathlib.Path(self.tmp.name)
        helpers.load_settings({'ops_url': ORIGIN, 'admin_networks': ['192.0.2.0/24']})
        (t / 'private.json').write_text(json.dumps({'admin_ipv4': ['192.0.2.0/24']}))
        sys.modules.pop('identity', None)
        import identity
        self.idm = identity
        self.patches = [mock.patch.object(identity, 'P', t), mock.patch.object(identity, 'PRIVATE', t / 'private.json'),
                        mock.patch.object(identity.shared, 'STATE', t / 'sessions.json'), mock.patch.object(DIR, 'PATH', t / 'directory' / 'directory.json'),
                        mock.patch.object(identity, 'HOST', RP), mock.patch.object(identity, 'ORIGIN', ORIGIN)]
        for p in self.patches: p.start()
        (t / 'users.json').write_text(json.dumps({'admin': identity.password_record('x' * 20)}))
        (t / 'sessions.json').write_text('{}')
        self.store = identity.Store(); self.client = TestClient(TestServer(self.store.app())); await self.client.start_server()

    async def asyncTearDown(self):
        await self.client.close()
        for p in self.patches: p.stop()
        self.tmp.cleanup()

    def users(self): return json.loads((pathlib.Path(self.tmp.name) / 'users.json').read_text())

    def put_users(self, u): (pathlib.Path(self.tmp.name) / 'users.json').write_text(json.dumps(u))

    def code(self):
        u = self.users(); u['admin']['totp']['last'] = -1; self.put_users(u)
        return hx_totp.code_at(u['admin']['totp']['secret'], int(time.time() // 30))

    async def post(self, path, data, cookie=None):
        self.store.fail_until = 0
        h = {'Host': RP, 'X-HX-Client': '192.0.2.10', 'X-HX-Transport': '192.0.2.10', 'Origin': ORIGIN}
        if cookie: h['Cookie'] = identity_session.COOKIE + '=' + cookie
        r = await self.client.post('/auth/api/' + path, json=data, headers=h)
        return r.status, (await r.json() if r.content_type == 'application/json' else await r.text()), r

    async def test_add_sign_in_and_remove(self):
        st, d, _ = await self.post('login', {'username': 'admin', 'password': 'x' * 20})
        st, d, r = await self.post('enroll', {'ticket': d['ticket'], 'code': hx_totp.code_at(d['secret'], int(time.time() // 30))})
        cookie = r.cookies[identity_session.COOKIE].value
        # adding a passkey needs a current authenticator code
        st, d, _ = await self.post('passkey/begin', {'code': '000000'}, cookie)
        self.assertEqual(st, 401)
        self.store.code_fail.clear()
        st, d, _ = await self.post('passkey/begin', {'code': self.code()}, cookie)
        self.assertEqual(st, 200, d)
        self.assertEqual(d['options']['rp']['id'], RP)
        a = Authenticator()
        st, d, _ = await self.post('passkey/finish', {'name': 'Laptop', 'credential': a.create(d['options'])}, cookie)
        self.assertEqual(st, 200, d)
        st, d, _ = await self.post('passkey/finish', {'name': 'Again', 'credential': a.create({'challenge': WA.challenge(), 'rp': {'id': RP}})}, cookie)
        self.assertEqual(st, 400)   # the challenge was used up
        self.assertEqual([k['name'] for k in self.users()['admin']['passkeys']], ['Laptop'])
        r = await self.client.get('/auth/api/users', headers={'Host': RP, 'X-HX-Client': '192.0.2.10', 'X-HX-Transport': '192.0.2.10',
                                                              'Cookie': identity_session.COOKIE + '=' + cookie})
        listed = await r.json()
        self.assertEqual(listed['my_passkeys'][0]['name'], 'Laptop'); self.assertNotIn('key', listed['my_passkeys'][0])
        self.assertEqual(listed['users'][0]['passkeys'], 1)
        # sign in: password, then the passkey instead of the code
        st, d, _ = await self.post('login', {'username': 'admin', 'password': 'x' * 20})
        self.assertEqual(d['need'], 'code'); self.assertEqual(len(d['passkey']['allowCredentials']), 1)
        st, d2, r = await self.post('login', {'username': 'admin', 'password': 'x' * 20, 'passkey': a.get(d['passkey'])})
        self.assertEqual(st, 200, d2)
        self.assertIn(identity_session.COOKIE, r.cookies)
        # a replayed answer is refused (the challenge is gone), and so is the wrong password
        st, _, _ = await self.post('login', {'username': 'admin', 'password': 'x' * 20, 'passkey': a.get(d['passkey'])})
        self.assertEqual(st, 401)
        self.store.code_fail.clear()
        st, d, _ = await self.post('login', {'username': 'admin', 'password': 'x' * 20})
        st, _, _ = await self.post('login', {'username': 'admin', 'password': 'wrong-password-1234', 'passkey': a.get(d['passkey'])})
        self.assertEqual(st, 401)
        self.assertEqual(self.users()['admin']['passkeys'][0]['sign_count'], 3)
        st, d, _ = await self.post('passkey/remove', {'id': WA.b64u(a.cred)}, cookie)
        self.assertEqual(st, 200, d); self.assertNotIn('passkeys', self.users()['admin'])
        st, d, _ = await self.post('login', {'username': 'admin', 'password': 'x' * 20})
        self.assertNotIn('passkey', d)


if __name__ == '__main__':
    unittest.main()
