"""HX ACCOUNT SECURITY 1.0: your own account from the menu under your name (src/identity/security.html, security.js and
the Identity service): more than one authenticator app, passkeys and hardware security keys, new recovery codes, your own
password and signing out everywhere else."""
import json, pathlib, re, sys, tempfile, time, unittest
from unittest import mock
import helpers

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'src' / 'identity'))
import hx_totp, identity_session  # noqa: E402
import hx_webauthn as WA  # noqa: E402
try:
    import aiohttp  # noqa: F401
    from aiohttp.test_utils import TestClient, TestServer
except ImportError:
    aiohttp = None
try:
    from test_passkeys import Authenticator, ec
except ImportError:
    ec = None

RP, ORIGIN = 'ops.example.com', 'https://ops.example.com'
PW = 'correct horse battery staple'


def now_code(secret, offset=0):
    return hx_totp.code_at(secret, int(time.time() // 30) + offset)


class Options(unittest.TestCase):
    def test_security_key_and_device_hints(self):
        key = WA.creation_options('c', RP, 'alice', [], 'key')
        self.assertEqual(key['authenticatorSelection']['authenticatorAttachment'], 'cross-platform')
        self.assertEqual(key['hints'], ['security-key'])
        dev = WA.creation_options('c', RP, 'alice', [], 'device')
        self.assertNotIn('authenticatorAttachment', dev['authenticatorSelection'])
        self.assertEqual(dev['hints'], ['client-device', 'hybrid'])
        self.assertNotIn('hints', WA.creation_options('c', RP, 'alice', []))


@unittest.skipUnless(aiohttp, 'aiohttp not installed')
class OwnAccount(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        import hxdirectory as DIR
        self.tmp = tempfile.TemporaryDirectory(); t = self.dir = pathlib.Path(self.tmp.name)
        helpers.load_settings({'ops_url': ORIGIN, 'admin_networks': ['192.0.2.0/24']})
        (t / 'private.json').write_text(json.dumps({'admin_ipv4': ['192.0.2.0/24']}))
        sys.modules.pop('identity', None)
        import identity
        self.idm = identity
        self.patches = [mock.patch.object(identity, 'P', t), mock.patch.object(identity, 'PRIVATE', t / 'private.json'),
                        mock.patch.object(identity.shared, 'STATE', t / 'sessions.json'), mock.patch.object(DIR, 'PATH', t / 'directory' / 'directory.json'),
                        mock.patch.object(identity, 'HOST', RP), mock.patch.object(identity, 'ORIGIN', ORIGIN)]
        for p in self.patches: p.start()
        viewer = identity.password_record(PW); viewer['role'] = 'viewer'
        (t / 'users.json').write_text(json.dumps({'admin': identity.password_record('x' * 20), 'vic': viewer}))
        (t / 'sessions.json').write_text('{}')
        self.store = identity.Store(); self.client = TestClient(TestServer(self.store.app())); await self.client.start_server()
        self.cookie = await self.enroll('vic', PW)

    async def asyncTearDown(self):
        await self.client.close()
        for p in self.patches: p.stop()
        self.tmp.cleanup()

    def users(self): return json.loads((self.dir / 'users.json').read_text())

    def put_users(self, u): (self.dir / 'users.json').write_text(json.dumps(u))

    def fresh(self, user='vic'):
        """A code from the first app, with its replay guard cleared (tests sign in several times within 30 seconds)."""
        u = self.users(); u[user]['totp']['last'] = -1
        for a in u[user].get('totp_more', []): a['last'] = -1
        self.put_users(u); self.store.code_fail.clear(); self.store.fail_until = 0
        return now_code(u[user]['totp']['secret'])

    def headers(self, cookie=None):
        h = {'Host': RP, 'X-HX-Client': '192.0.2.10', 'X-HX-Transport': '192.0.2.10', 'Origin': ORIGIN}
        if cookie: h['Cookie'] = identity_session.COOKIE + '=' + cookie
        return h

    async def post(self, path, data, cookie=None):
        self.store.fail_until = 0
        r = await self.client.post('/auth/api/' + path, json=data, headers=self.headers(cookie))
        return r.status, (await r.json() if r.content_type == 'application/json' else await r.text()), r

    async def get(self, path, cookie=None):
        r = await self.client.get('/auth/api/' + path, headers=self.headers(cookie))
        return r.status, (await r.json() if r.content_type == 'application/json' else await r.text())

    async def enroll(self, user, password):
        st, d, _ = await self.post('login', {'username': user, 'password': password})
        st, d, r = await self.post('enroll', {'ticket': d['ticket'], 'code': now_code(d['secret'])})
        self.assertEqual(st, 200, d)
        return r.cookies[identity_session.COOKIE].value

    async def test_overview_for_a_read_only_account(self):
        st, d = await self.get('account', self.cookie)
        self.assertEqual(st, 200, d)
        self.assertEqual((d['user'], d['source'], d['own_factors'], d['password'], d['two_factor']), ('vic', 'local', True, True, True))
        self.assertEqual([a['id'] for a in d['apps']], ['primary']); self.assertEqual(d['recovery_left'], 10)
        self.assertEqual((d['passkeys'], d['sessions']), ([], 1))
        self.assertNotIn('secret', json.dumps(d))
        st, _ = await self.get('account')
        self.assertEqual(st, 401)
        r = await self.client.get('/auth/security.html', headers=self.headers(self.cookie))
        self.assertEqual(r.status, 200)
        r = await self.client.get('/auth/security.html', headers=self.headers())
        self.assertEqual(r.status, 401)

    async def test_second_authenticator_app(self):
        st, d, _ = await self.post('account/app/begin', {'code': '000000'}, self.cookie)
        self.assertEqual(st, 401); self.assertIn('code did not work', d)
        st, d, _ = await self.post('account/app/begin', {'code': self.fresh()}, self.cookie)
        self.assertEqual(st, 200, d)
        secret = d['secret']; self.assertTrue(d['uri'].startswith('otpauth://totp/HX%20RMM:vic?'))
        st, d, _ = await self.post('account/app/finish', {'name': 'Spare phone', 'code': '123456' if now_code(secret) != '123456' else '654321'}, self.cookie)
        self.assertEqual(st, 400)   # a wrong code keeps the setup open
        st, d, _ = await self.post('account/app/finish', {'name': 'Spare phone', 'code': now_code(secret)}, self.cookie)
        self.assertEqual(st, 200, d)
        u = self.users()['vic']; self.assertEqual([a['name'] for a in u['totp_more']], ['Spare phone'])
        st, d, _ = await self.post('account/app/finish', {'name': 'Again', 'code': now_code(secret)}, self.cookie)
        self.assertEqual(st, 400)   # the setup is used up
        # a code from the new app signs in, and cannot be used twice
        u = self.users(); u['vic']['totp_more'][0]['last'] = -1; self.put_users(u)
        st, d, _ = await self.post('login', {'username': 'vic', 'password': PW, 'code': now_code(secret)})
        self.assertEqual(st, 200, d)
        st, d, _ = await self.post('login', {'username': 'vic', 'password': PW, 'code': now_code(secret)})
        self.assertEqual(st, 401)
        self.store.code_fail.clear()
        # removing the first app moves the next one up, with the recovery codes
        recovery = self.users()['vic']['totp']['recovery']
        st, d, _ = await self.post('account/app/remove', {'id': 'primary'}, self.cookie)
        self.assertEqual(st, 200, d)
        u = self.users()['vic']
        self.assertEqual((u['totp']['secret'], u['totp']['name'], u['totp']['recovery']), (secret, 'Spare phone', recovery))
        self.assertNotIn('totp_more', u); self.assertNotIn('id', u['totp'])
        st, d, _ = await self.post('account/app/remove', {'id': 'primary'}, self.cookie)
        self.assertEqual(st, 400); self.assertIn('only authenticator app', d)
        st, d = await self.get('account', self.cookie)
        self.assertEqual([a['name'] for a in d['apps']], ['Spare phone'])

    async def test_app_limit(self):
        u = self.users(); u['vic']['totp_more'] = [{'id': '%016x' % i, 'name': 'T%d' % i, 'secret': hx_totp.new_secret(), 'last': -1} for i in range(4)]
        self.put_users(u)
        st, d, _ = await self.post('account/app/begin', {'code': self.fresh()}, self.cookie)
        self.assertEqual(st, 400); self.assertIn('Up to 5', d)

    async def test_new_recovery_codes(self):
        old = self.users()['vic']['totp']['recovery']
        st, d, _ = await self.post('account/recovery', {'code': self.fresh()}, self.cookie)
        self.assertEqual(st, 200, d); self.assertEqual(len(d['recovery']), 10)
        self.assertNotEqual(self.users()['vic']['totp']['recovery'], old)
        st, d2, _ = await self.post('login', {'username': 'vic', 'password': PW, 'code': d['recovery'][0]})
        self.assertEqual(st, 200, d2); self.assertEqual(d2['recovery_left'], 9)

    async def test_change_own_password_ends_other_sessions(self):
        st, d, r = await self.post('login', {'username': 'vic', 'password': PW, 'code': self.fresh()})
        other = r.cookies[identity_session.COOKIE].value
        st, d = await self.get('account', self.cookie); self.assertEqual(d['sessions'], 2)
        st, d, _ = await self.post('account/password', {'current': 'wrong password here!', 'password': 'n' * 20}, self.cookie)
        self.assertEqual(st, 400)
        st, d, _ = await self.post('account/password', {'current': PW, 'password': 'short'}, self.cookie)
        self.assertEqual(st, 400); self.assertIn('16', d)
        st, d, _ = await self.post('account/password', {'current': PW, 'password': 'n' * 20}, self.cookie)
        self.assertEqual(st, 200, d); self.assertEqual(d['ended'], 1)
        self.assertEqual((await self.get('account', other))[0], 401)
        self.assertEqual((await self.get('account', self.cookie))[0], 200)
        u = self.users()['vic']; self.assertEqual(u['role'], 'viewer'); self.assertIn('totp', u)
        st, d, _ = await self.post('login', {'username': 'vic', 'password': 'n' * 20, 'code': self.fresh()})
        self.assertEqual(st, 200, d)

    async def test_sign_out_everywhere_else(self):
        await self.post('login', {'username': 'vic', 'password': PW, 'code': self.fresh()})
        admin = await self.enroll('admin', 'x' * 20)
        st, d, _ = await self.post('account/sessions/end', {}, self.cookie)
        self.assertEqual((st, d['ended']), (200, 1))
        self.assertEqual((await self.get('account', self.cookie))[0], 200)
        self.assertEqual((await self.get('account', admin))[0], 200)   # other people keep their sessions

    async def test_directory_and_sso_accounts(self):
        u = self.users(); u['sso'] = {'source': 'oidc', 'external': 'abc', 'enabled': True, 'role': 'viewer'}; self.put_users(u)
        tok = self.store.issue(mock.Mock(headers={}), 'sso', u['sso'])
        st, d = await self.get('account', tok)
        self.assertEqual((d['own_factors'], d['password']), (False, False))
        st, d, _ = await self.post('account/app/begin', {'code': '123456'}, tok)
        self.assertEqual(st, 400); self.assertIn('sign-in provider', d)
        st, d, _ = await self.post('account/password', {'current': 'a', 'password': 'n' * 20}, tok)
        self.assertEqual(st, 400)

    async def test_admin_password_reset_keeps_second_factors(self):
        admin = await self.enroll('admin', 'x' * 20)
        u = self.users(); u['vic']['passkeys'] = [{'id': 'AAAA', 'name': 'Key', 'key': 'k', 'alg': -7, 'sign_count': 0}]
        u['vic']['totp_more'] = [{'id': '1' * 16, 'name': 'Spare', 'secret': hx_totp.new_secret(), 'last': -1}]; self.put_users(u)
        st, d, _ = await self.post('change', {'action': 'reset', 'username': 'vic', 'password': 'r' * 20}, admin)
        self.assertEqual(st, 200, d)
        u = self.users()['vic']
        self.assertEqual((len(u['passkeys']), len(u['totp_more']), u['role']), (1, 1, 'viewer'))
        # resetting two-factor removes every second factor
        st, d, _ = await self.post('change', {'action': 'reset2fa', 'username': 'vic'}, admin)
        self.assertEqual(st, 200, d)
        self.assertFalse({'totp', 'totp_more', 'passkeys'} & set(self.users()['vic']))

    @unittest.skipUnless(ec, 'python3-cryptography not installed')
    async def test_security_key(self):
        st, d, _ = await self.post('passkey/begin', {'code': self.fresh(), 'kind': 'key'}, self.cookie)
        self.assertEqual(st, 200, d); self.assertEqual(d['options']['hints'], ['security-key'])
        a = Authenticator()
        st, d, _ = await self.post('passkey/finish', {'name': 'YubiKey', 'credential': a.create(d['options'])}, self.cookie)
        self.assertEqual(st, 200, d)
        st, d = await self.get('account', self.cookie)
        self.assertEqual([(k['name'], k['kind']) for k in d['passkeys']], [('YubiKey', 'key')])
        self.assertNotIn('key', [k for p in d['passkeys'] for k in p if k != 'kind'])


    async def add_key(self, user='vic', cookie=None, discoverable=True):
        st, d, _ = await self.post('passkey/begin', {'code': self.fresh(user), 'kind': 'device'}, cookie or self.cookie)
        self.assertEqual(st, 200, d)
        self.assertEqual(d['options']['authenticatorSelection']['residentKey'], 'preferred')
        self.assertTrue(d['options']['extensions']['credProps'])
        a = Authenticator()
        st, d, _ = await self.post('passkey/finish', {'name': 'Laptop', 'credential': a.create(d['options']), 'discoverable': discoverable}, cookie or self.cookie)
        self.assertEqual(st, 200, d)
        return a

    async def passwordless(self, a, flags=None):
        st, o, _ = await self.post('passkey/signin/begin', {})
        self.assertEqual(st, 200, o)
        self.assertEqual((o['allowCredentials'], o['userVerification']), ([], 'required'))
        answer = a.get(o) if flags is None else a.get(o, flags=flags)
        st, d, r = await self.post('passkey/signin/finish', {'credential': answer})
        return st, d, r, answer

    @unittest.skipUnless(ec, 'python3-cryptography not installed')
    async def test_sign_in_with_a_passkey_alone(self):
        a = await self.add_key()
        st, d = await self.get('account', self.cookie)
        self.assertEqual((d['passwordless'], d['passkeys'][0]['discoverable']), (True, True))
        st, d, r, answer = await self.passwordless(a)
        self.assertEqual(st, 200, d); self.assertEqual(d['user'], 'vic')
        tok = r.cookies[identity_session.COOKIE].value
        st, me = await self.get('me', tok)
        self.assertEqual((st, me['user'], me['read_only']), (200, 'vic', True))
        # the same answer again: its request is used up
        st, d, _ = await self.post('passkey/signin/finish', {'credential': answer})
        self.assertEqual(st, 401); self.assertIn('expired', d)
        # a passkey that did not check the person (no fingerprint, face or PIN) is refused
        st, d, _, _ = await self.passwordless(a, flags=WA.UP)
        self.assertEqual(st, 401); self.assertIn('PIN', d)
        self.store.code_fail.clear()
        # an unknown passkey, and a disabled account
        st, d, _, _ = await self.passwordless(self.other_key())
        self.assertEqual(st, 401); self.assertIn('not registered', d)
        u = self.users(); u['vic']['enabled'] = False; self.put_users(u)
        st, d, _, _ = await self.passwordless(a)
        self.assertEqual(st, 403); self.assertIn('disabled', d)

    def other_key(self):
        k = Authenticator(); k.cred = bytes(range(100, 133)); return k

    @unittest.skipUnless(ec, 'python3-cryptography not installed')
    async def test_directory_accounts_still_need_their_password(self):
        a = await self.add_key()
        u = self.users(); u['vic'].update(source='ad', external='S-1-5-21-0-0-0-1001'); self.put_users(u)
        st, d, _, _ = await self.passwordless(a)
        self.assertEqual(st, 403); self.assertIn('password first', d)

    async def test_requests_cannot_crowd_out_others(self):
        for _ in range(100):
            st, _, _ = await self.post('passkey/signin/begin', {})
            self.assertEqual(st, 200)
        self.assertLessEqual(sum(k.startswith('signin:') for k in self.store.pk), 64)


class Pages(unittest.TestCase):
    def test_ids_exist(self):
        page = (ROOT / 'src/identity/security.html').read_text()
        for i in set(re.findall(r"\$\('([a-z0-9-]+)'\)", (ROOT / 'src/identity/security.js').read_text())):
            self.assertIn('id="%s"' % i, page, i)

    def test_menu_under_your_name(self):
        index = (ROOT / 'src/ops/web/index.html').read_text()
        menu = index[index.index('id="hx-account"'):index.index('</div></div>', index.index('id="hx-account-menu"'))]
        self.assertIn('href="#security"', menu); self.assertIn('id="hx-auth-logout"', menu)
        self.assertIn('data-tab="security"', index)   # so the dashboard routes to the page
        self.assertIn("'/auth/security.html'", (ROOT / 'src/ops/web/app.js').read_text())


if __name__ == '__main__':
    unittest.main()
