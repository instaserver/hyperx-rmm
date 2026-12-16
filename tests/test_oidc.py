"""HX RMM OIDC 1.0.0: generic OpenID Connect sign-in (authentik, Keycloak, Okta, Entra ID, others).

The provider is simulated: discovery, keys, token and user info answers are stubbed at the HTTP layer, and ID tokens
are signed with an RSA key made for the test run."""
import asyncio, base64, hashlib, hmac, io, json, os, pathlib, random, stat, sys, tempfile, time, unittest
from contextlib import redirect_stdout, redirect_stderr
from unittest import mock
import helpers

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'src' / 'identity'))
import hxoidc as OIDC, hxdirectory as DIR, identity_session  # noqa: E402

try:
    import aiohttp  # noqa: F401
    from aiohttp.test_utils import TestClient, TestServer
except ImportError:
    aiohttp = None

ISSUER = 'https://sso.example.com/realms/example'
CLIENT = 'hyperx-rmm'
SECRET = 'a-client-secret-value'


def _prime(bits, rnd):
    while True:
        n = rnd.getrandbits(bits) | (1 << bits - 1) | 1
        if all(n % p for p in (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)) and all(_mr(n, rnd.randrange(2, n - 2)) for _ in range(24)):
            return n


def _mr(n, a):
    d, r = n - 1, 0
    while d % 2 == 0:
        d, r = d // 2, r + 1
    x = pow(a, d, n)
    if x in (1, n - 1):
        return True
    for _ in range(r - 1):
        x = pow(x, 2, n)
        if x == n - 1:
            return True
    return False


def _key():
    rnd = random.Random(20261216)
    e = 65537
    while True:
        p, q = _prime(1024, rnd), _prime(1024, rnd)
        phi = (p - 1) * (q - 1)
        if p != q and phi % e and (p * q).bit_length() == 2048:
            return p * q, e, pow(e, -1, phi)


N, E, D = _key()
b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b'=').decode()
JWK = {'kty': 'RSA', 'kid': 'k1', 'use': 'sig', 'alg': 'RS256', 'n': b64(N.to_bytes(256, 'big')), 'e': b64(E.to_bytes(3, 'big'))}


def sign(claims, alg='RS256', kid='k1', key=None):
    head = b64(json.dumps({'alg': alg, 'kid': kid, 'typ': 'JWT'}).encode()) + '.' + b64(json.dumps(claims).encode())
    if alg == 'RS256':
        name, info = OIDC.DIGEST_INFO[alg]
        t = info + hashlib.new(name, head.encode()).digest()
        em = b'\x00\x01' + b'\xff' * (256 - len(t) - 3) + b'\x00' + t
        sig = pow(int.from_bytes(em, 'big'), D, N).to_bytes(256, 'big')
    elif alg == 'HS256':
        sig = hmac.new((key or SECRET).encode(), head.encode(), 'sha256').digest()
    else:
        sig = b'sig'
    return head + '.' + b64(sig)


META = {'issuer': ISSUER, 'authorization_endpoint': ISSUER + '/protocol/openid-connect/auth',
        'token_endpoint': ISSUER + '/protocol/openid-connect/token', 'jwks_uri': ISSUER + '/protocol/openid-connect/certs',
        'userinfo_endpoint': ISSUER + '/protocol/openid-connect/userinfo', 'response_types_supported': ['code'],
        'code_challenge_methods_supported': ['S256'], 'token_endpoint_auth_methods_supported': ['client_secret_basic', 'client_secret_post']}


def cfg(**kw):
    d = dict(OIDC.DEFAULT, enabled=True, provider='keycloak', issuer=ISSUER, client_id=CLIENT, client_secret=SECRET,
             groups=[{'value': 'HyperX RMM Administrators', 'name': 'Admins', 'role': 'admin'},
                     {'value': 'HyperX RMM Read-only', 'name': 'Read-only', 'role': 'viewer'}])
    d.update(kw)
    return d


def claims(nonce='n1', **kw):
    d = {'iss': ISSUER, 'aud': CLIENT, 'sub': 'f3b1c2d4-0000-4000-8000-000000000001', 'exp': time.time() + 300, 'iat': time.time(),
         'nonce': nonce, 'preferred_username': 'alice@example.com', 'name': 'Alice', 'groups': ['HyperX RMM Administrators']}
    d.update(kw)
    return d


class Provider:
    """Stands in for the provider's HTTP endpoints."""

    def __init__(self):
        self.claims = claims()
        self.userinfo = None
        self.token_error = None
        self.forms = []
        self.meta = dict(META)

    def get(self, url, c, token=None):
        if url.endswith('/.well-known/openid-configuration'):
            return self.meta
        if url == META['jwks_uri']:
            return {'keys': [JWK]}
        if url == META['userinfo_endpoint']:
            assert token == 'at-1'
            return self.userinfo or {}
        raise OIDC.Denied('unexpected ' + url)

    def token(self, meta, c, form):
        self.forms.append(form)
        if self.token_error:
            e = OIDC.Denied('The provider refused the request: ' + self.token_error)
            e.error, e.code = self.token_error, 401 if self.token_error == 'invalid_client' else 400
            raise e
        return {'id_token': sign(self.claims), 'access_token': 'at-1'}

    def patch(self):
        OIDC._meta.clear(); OIDC._keys.clear()
        return [mock.patch.object(OIDC, '_get', self.get), mock.patch.object(OIDC, '_token', self.token)]


class Settings(unittest.TestCase):
    def test_validate(self):
        good = {'provider': 'okta', 'issuer': 'https://example.okta.com', 'client_id': '0oa1', 'client_secret': 'x' * 20,
                'groups': [{'value': 'HyperX RMM Administrators', 'role': 'admin'}]}
        v = OIDC.validate(good, {})
        self.assertEqual(v['scopes'], 'openid profile email groups')      # Okta needs the groups scope
        self.assertEqual(v['groups'][0]['name'], 'HyperX RMM Administrators')
        self.assertFalse(v['enabled'])
        self.assertEqual(OIDC.validate(dict(good, client_secret=''), v)['client_secret'], 'x' * 20)  # empty keeps the saved one
        for bad in ({'issuer': 'http://example.okta.com'}, {'issuer': 'https://example.okta.com/?x=1'}, {'client_id': ''},
                    {'scopes': 'profile email'}, {'scopes': 'openid bad"scope'}, {'group_claim': 'gro ups'},
                    {'groups': [{'value': 'G', 'role': 'owner'}]}, {'ca_pem': 'not a certificate'}, {'provider': 'nope'}):
            with self.assertRaises(ValueError, msg=bad):
                OIDC.validate(dict(good, **bad), {})
        with self.assertRaises(ValueError):
            OIDC.validate(dict(good, client_secret=''), {})

    def test_save_is_private_and_public_hides_secret(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(OIDC, 'PATH', pathlib.Path(d) / 'x' / 'oidc.json'):
            OIDC.save(cfg())
            self.assertEqual(stat.S_IMODE(OIDC.PATH.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(OIDC.PATH.parent.stat().st_mode), 0o700)
            pub = OIDC.public(OIDC.load(), 'https://rmm.example.com')
            self.assertNotIn('client_secret', pub)
            self.assertNotIn(SECRET, json.dumps(pub))
            self.assertTrue(pub['has_client_secret'])
            self.assertEqual(pub['redirect_uri'], 'https://rmm.example.com/auth/sso/oidc/callback')
            self.assertEqual(pub['button'], 'Sign in with Keycloak')


class Tokens(unittest.TestCase):
    def setUp(self):
        self.p = Provider()
        self.patches = self.p.patch()
        for x in self.patches:
            x.start()

    def tearDown(self):
        for x in self.patches:
            x.stop()

    def test_rs256_signature(self):
        c = cfg()
        tok = sign(claims())
        self.assertEqual(OIDC.verify_signature(tok, c, META), 'checked')
        h, p, s = tok.split('.')
        forged = h + '.' + b64(json.dumps(claims(sub='someone-else')).encode()) + '.' + s
        with self.assertRaises(OIDC.Denied):
            OIDC.verify_signature(forged, c, META)
        with self.assertRaises(OIDC.Denied):                   # unknown key ID, even after fetching the keys again
            OIDC.verify_signature(sign(claims(), kid='other'), c, META)

    def test_hs256_none_and_tls_only(self):
        c = cfg()
        self.assertEqual(OIDC.verify_signature(sign(claims(), 'HS256'), c, META), 'checked')
        with self.assertRaises(OIDC.Denied):
            OIDC.verify_signature(sign(claims(), 'HS256', key='wrong-secret'), c, META)
        for alg in ('none', 'None', ''):
            with self.assertRaises(OIDC.Denied):
                OIDC.verify_signature(sign(claims(), alg), c, META)
        self.assertEqual(OIDC.verify_signature(sign(claims(), 'ES256'), c, META), 'tls')

    def test_claims(self):
        c, now = cfg(), time.time()
        OIDC.check_claims(c, META, sign(claims()), 'n1', now)
        for bad, nonce in ((claims(iss='https://evil.example.com'), 'n1'), (claims(aud='other-app'), 'n1'),
                           (claims(aud=[CLIENT, 'other'], azp='other'), 'n1'), (claims(exp=now - 3600), 'n1'),
                           (claims(nbf=now + 3600), 'n1'), (claims(), 'n2'), (claims(sub=''), 'n1')):
            with self.assertRaises(OIDC.Denied, msg=bad):
                OIDC.check_claims(c, META, sign(bad), nonce, now)
        OIDC.check_claims(c, META, sign(claims(aud=[CLIENT, 'other'], azp=CLIENT)), 'n1', now)

    def test_roles(self):
        c = cfg()
        self.assertEqual(OIDC.role_of(c, claims(groups=['HyperX RMM Read-only']))[0], 'viewer')
        self.assertEqual(OIDC.role_of(c, claims(groups=['HyperX RMM Read-only', 'HyperX RMM Administrators']))[0], 'admin')
        self.assertEqual(OIDC.role_of(c, claims(groups=['/HyperX RMM Read-only']))[0], 'viewer')   # Keycloak full path
        self.assertEqual(OIDC.role_of(c, claims(groups='HyperX RMM Read-only'))[0], 'viewer')      # a single string
        self.assertIsNone(OIDC.role_of(c, claims(groups=['Staff']))[0])
        k = cfg(group_claim='realm_access.roles', groups=[{'value': 'rmm-admin', 'name': 'rmm-admin', 'role': 'admin'}])
        self.assertEqual(OIDC.role_of(k, claims(realm_access={'roles': ['rmm-admin']}))[0], 'admin')
        u = cfg(group_claim='https://example.com/groups')                                          # a URL claim name with dots
        self.assertEqual(OIDC.role_of(u, {'https://example.com/groups': ['HyperX RMM Administrators']})[0], 'admin')

    def test_multifactor(self):
        self.assertTrue(OIDC.multifactor({'amr': ['mfa']}))
        self.assertTrue(OIDC.multifactor({'amr': ['pwd', 'otp']}))
        self.assertFalse(OIDC.multifactor({'amr': ['pwd']}))
        self.assertFalse(OIDC.multifactor({'amr': ['pwd', 'pin']}))
        self.assertFalse(OIDC.multifactor({}))

    def test_redeem(self):
        c = cfg()
        info = OIDC.redeem(c, 'code-123', 'https://rmm.example.com/auth/sso/oidc/callback', 'v', 'n1')
        self.assertEqual((info['role'], info['upn'], info['sam'], info['groups']), ('admin', 'alice@example.com', 'alice', ['Admins']))
        self.assertTrue(info['external'].endswith(':' + claims()['sub']))
        self.assertEqual(self.p.forms[-1]['code_verifier'], 'v')
        # Groups only in the user info answer (some providers): read from there, but only for the same person.
        self.p.claims = claims(groups=None)
        del self.p.claims['groups']
        self.p.userinfo = {'sub': claims()['sub'], 'groups': ['HyperX RMM Read-only']}
        self.assertEqual(OIDC.redeem(c, 'code-123', 'r', 'v', 'n1')['role'], 'viewer')
        self.p.userinfo = {'sub': 'another-person', 'groups': ['HyperX RMM Administrators']}
        with self.assertRaises(OIDC.Denied) as e:
            OIDC.redeem(c, 'code-123', 'r', 'v', 'n1')
        self.assertTrue(e.exception.external.endswith(':' + claims()['sub']))
        # Multifactor required: refused without amr, accepted with it.
        self.p.claims = claims()
        with self.assertRaises(OIDC.Denied):
            OIDC.redeem(cfg(require_mfa=True), 'code-123', 'r', 'v', 'n1')
        self.p.claims = claims(amr=['pwd', 'otp'])
        self.assertEqual(OIDC.redeem(cfg(require_mfa=True), 'code-123', 'r', 'v', 'n1')['role'], 'admin')

    def test_discovery_issuer_must_match(self):
        self.p.meta = dict(META, issuer='https://other.example.com')
        with self.assertRaises(OIDC.Denied):
            OIDC.discover(cfg(), fresh=True)
        self.p.meta = dict(META, issuer=ISSUER + '/')       # a trailing slash is the same issuer
        self.assertEqual(OIDC.discover(cfg(), fresh=True)['issuer'], ISSUER + '/')
        self.p.meta = dict(META, token_endpoint='http://sso.example.com/token')
        with self.assertRaises(OIDC.Denied):
            OIDC.discover(cfg(), fresh=True)

    def test_connection_test(self):
        self.p.token_error = 'unauthorized_client'          # grant refused, credentials accepted
        self.assertTrue(OIDC.test(cfg())['ok'])
        self.p.token_error = 'invalid_client'
        r = OIDC.test(cfg())
        self.assertFalse(r['ok'])
        self.assertIn('client ID and secret', r['error'])
        self.p.token_error = None
        self.p.meta = dict(META, code_challenge_methods_supported=['plain'])
        self.assertFalse(OIDC.test(cfg())['ok'])

    def test_command_line(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(OIDC, 'PATH', pathlib.Path(d) / 'oidc.json'), \
                mock.patch.object(sys, 'stdin', io.StringIO(SECRET + '\n')), redirect_stdout(io.StringIO()) as out:
            self.p.token_error = 'unauthorized_client'
            rc = OIDC.main(['set', '--provider', 'keycloak', '--issuer', ISSUER, '--client-id', CLIENT,
                            '--map', 'HyperX RMM Administrators=admin', '--map', 'HyperX RMM Read-only=viewer', '--enable'])
            self.assertEqual(rc, 0, out.getvalue())
            c = OIDC.load()
            self.assertTrue(c['enabled'])
            self.assertEqual(c['client_secret'], SECRET)
            self.assertEqual([g['role'] for g in c['groups']], ['admin', 'viewer'])
            self.assertNotIn(SECRET, out.getvalue())
            self.assertEqual(OIDC.main(['disable']), 0)
            self.assertFalse(OIDC.load()['enabled'])
            with redirect_stderr(io.StringIO()):
                self.p.token_error = 'invalid_client'
                with mock.patch.object(sys, 'stdin', io.StringIO('wrong-secret\n')):
                    self.assertEqual(OIDC.main(['set', '--issuer', ISSUER, '--client-id', CLIENT]), 1)
            self.assertEqual(OIDC.load()['client_secret'], SECRET)   # a failed test saves nothing


@unittest.skipUnless(aiohttp, 'aiohttp not installed')
class SignIn(unittest.IsolatedAsyncioTestCase):
    """The Identity service end to end with a simulated OpenID Connect provider."""

    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = pathlib.Path(self.tmp.name)
        helpers.load_settings({'ops_url': 'https://ops.example.com', 'admin_networks': ['192.0.2.0/24']})
        (t / 'private.json').write_text(json.dumps({'admin_ipv4': ['192.0.2.0/24']}))
        sys.modules.pop('identity', None)
        import identity
        self.idm = identity
        self.p = Provider()
        self.patches = [mock.patch.object(identity, 'P', t), mock.patch.object(identity, 'PRIVATE', t / 'private.json'),
                        mock.patch.object(identity.shared, 'STATE', t / 'sessions.json'),
                        mock.patch.object(DIR, 'PATH', t / 'directory' / 'directory.json'),
                        mock.patch.object(OIDC, 'PATH', t / 'directory' / 'oidc.json')] + self.p.patch()
        for x in self.patches:
            x.start()
        (t / 'users.json').write_text(json.dumps({'admin': identity.password_record('x' * 20)}))
        (t / 'sessions.json').write_text('{}')
        self.store = identity.Store()
        self.client = TestClient(TestServer(self.store.app()))
        await self.client.start_server()

    async def asyncTearDown(self):
        await self.client.close()
        for x in self.patches:
            x.stop()
        self.tmp.cleanup()

    def headers(self, cookie=None):
        h = {'Host': 'ops.example.com', 'X-HX-Client': '192.0.2.10', 'X-HX-Transport': '192.0.2.10', 'Origin': 'https://ops.example.com'}
        if cookie:
            h['Cookie'] = identity_session.COOKIE + '=' + cookie
        return h

    def users(self):
        return json.loads((pathlib.Path(self.tmp.name) / 'users.json').read_text())

    def session(self, token):
        return json.loads((pathlib.Path(self.tmp.name) / 'sessions.json').read_text())[hashlib.sha256(token.encode()).hexdigest()]

    async def sso(self, groups=('HyperX RMM Administrators',)):
        r = await self.client.get('/auth/sso/oidc/start', headers=self.headers(), allow_redirects=False)
        self.assertEqual(r.status, 302, await r.text())
        loc = r.headers['Location']
        self.assertTrue(loc.startswith(META['authorization_endpoint'] + '?'), loc)
        q = dict(x.split('=', 1) for x in loc.split('?', 1)[1].split('&'))
        self.assertEqual((q['code_challenge_method'], q['client_id']), ('S256', CLIENT))
        self.p.claims = claims(q['nonce'], groups=list(groups))
        h = dict(self.headers(), Cookie='__Host-hxsso=' + r.cookies['__Host-hxsso'].value)
        return await self.client.get('/auth/sso/oidc/callback', params={'code': 'c' * 20, 'state': q['state']}, headers=h, allow_redirects=False)

    async def test_off_by_default(self):
        r = await self.client.get('/auth/api/options', headers=self.headers())
        self.assertIsNone((await r.json())['oidc'])
        r = await self.client.get('/auth/sso/oidc/start', headers=self.headers(), allow_redirects=False)
        self.assertEqual(r.status, 303)
        self.assertIn('turned+off', r.headers['Location'].replace('%20', '+'))

    async def test_sign_in_roles_and_refusal(self):
        OIDC.save(cfg())
        r = await self.client.get('/auth/api/options', headers=self.headers())
        self.assertEqual((await r.json())['oidc'], 'Sign in with Keycloak')
        ok = await self.sso()
        self.assertEqual(ok.status, 200, await ok.text())
        tok = ok.cookies[identity_session.COOKIE].value
        s = self.session(tok)
        self.assertEqual((s['user'], s['role'], s['source']), ('alice', 'admin', 'oidc'))
        self.assertNotIn('salt', self.users()['alice'])
        # Moved to the Read-only group: the next sign-in carries the new role, and the old session ends.
        ok = await self.sso(['HyperX RMM Read-only'])
        tok2 = ok.cookies[identity_session.COOKIE].value
        self.assertEqual(self.session(tok2)['role'], 'viewer')
        with self.assertRaises(KeyError):
            self.session(tok)
        # Removed from every group: refused, and open sessions end.
        bad = await self.sso(['Staff'])
        self.assertEqual(bad.status, 303)
        self.assertIn('not+in+a+HyperX+RMM+group', bad.headers['Location'].replace('%20', '+'))
        with self.assertRaises(KeyError):
            self.session(tok2)
        # No password sign-in for an OpenID Connect account, and the local break-glass account still works.
        self.store.fail_until = 0
        r = await self.client.post('/auth/api/login', json={'username': 'alice', 'password': 'anything'}, headers=self.headers())
        self.assertEqual(r.status, 401)
        self.store.fail_until = 0
        r = await self.client.post('/auth/api/login', json={'username': 'admin', 'password': 'x' * 20}, headers=self.headers())
        self.assertEqual(r.status, 200)

    async def test_callback_needs_matching_start(self):
        OIDC.save(cfg())
        r = await self.client.get('/auth/sso/entra/start', headers=self.headers(), allow_redirects=False)
        self.assertEqual(r.status, 303)  # Entra ID is off; no attempt is started
        r = await self.client.get('/auth/sso/oidc/callback', params={'code': 'c' * 20, 'state': 'x'}, headers=self.headers(), allow_redirects=False)
        self.assertEqual(r.status, 303)
        self.assertNotIn(identity_session.COOKIE, r.cookies)

    async def test_wizard_api(self):
        # Sign in the local administrator through the provider-less path: create a session directly.
        name, row = 'admin', self.users()['admin']
        sessions = {}
        tok = 'A' * 43
        sessions[hashlib.sha256(tok.encode()).hexdigest()] = {'user': name, 'expires': time.time() + 600, 'mfa': True, 'role': 'admin', 'source': 'local'}
        view = 'B' * 43
        sessions[hashlib.sha256(view.encode()).hexdigest()] = {'user': 'viewer1', 'expires': time.time() + 600, 'mfa': True, 'role': 'viewer', 'source': 'local'}
        (pathlib.Path(self.tmp.name) / 'sessions.json').write_text(json.dumps(sessions))
        form = {'provider': 'keycloak', 'issuer': ISSUER, 'client_id': CLIENT, 'client_secret': SECRET,
                'groups': [{'value': 'HyperX RMM Administrators', 'role': 'admin'}]}
        r = await self.client.post('/auth/api/directory', json={'action': 'oidc_save', 'enabled': True, 'settings': form}, headers=self.headers(view))
        self.assertEqual(r.status, 403)                                     # Read-only cannot change sign-in settings
        self.p.token_error = 'invalid_client'
        r = await self.client.post('/auth/api/directory', json={'action': 'oidc_save', 'enabled': True, 'settings': form}, headers=self.headers(tok))
        d = await r.json()
        self.assertFalse(d['ok'])
        self.assertNotIn('saved', d)                                         # a failed test saves nothing
        self.assertFalse(OIDC.PATH.exists())
        self.p.token_error = 'unauthorized_client'
        r = await self.client.post('/auth/api/directory', json={'action': 'oidc_save', 'enabled': True, 'settings': dict(form, groups=[])}, headers=self.headers(tok))
        self.assertEqual(r.status, 400)                                      # turning on needs a mapped group
        r = await self.client.post('/auth/api/directory', json={'action': 'oidc_save', 'enabled': True, 'settings': form}, headers=self.headers(tok))
        d = await r.json()
        self.assertTrue(d['saved'] and d['oidc']['enabled'])
        self.assertNotIn(SECRET, json.dumps(d))
        self.assertEqual(stat.S_IMODE(OIDC.PATH.stat().st_mode), 0o600)
        r = await self.client.get('/auth/api/directory', headers=self.headers(tok))
        d = await r.json()
        self.assertTrue(d['oidc']['has_client_secret'])
        self.assertNotIn(SECRET, json.dumps(d))
        self.assertIn('entra', d)                                            # the Entra ID / AD wizards still get theirs
        r = await self.client.post('/auth/api/directory', json={'action': 'oidc_off'}, headers=self.headers(tok))
        self.assertFalse((await r.json())['oidc']['enabled'])
        r = await self.client.get('/auth/oidc.js', headers=self.headers(tok))
        self.assertEqual(r.status, 200)


class Page(unittest.TestCase):
    def test_wizard_ids_exist(self):
        html = (ROOT / 'src/identity/users.html').read_text()
        js = (ROOT / 'src/identity/oidc.js').read_text()
        import re
        for i in set(re.findall(r"\$\('([a-z0-9-]+)'\)", js)):
            self.assertIn('id="%s"' % i, html, i)
        for p in OIDC.PROVIDERS:
            self.assertIn('value="%s"' % p, html)
            self.assertIn('data-prov="%s"' % p, html)
        self.assertIn('oidc.js', html)
        login = (ROOT / 'src/identity/login.html').read_text()
        self.assertIn('/auth/sso/oidc/start', login)


if __name__ == '__main__':
    unittest.main()
