"""HX RMM DIRECTORY 1.0.0: Active Directory and Entra ID sign-in, roles and the Read-only role.

The sign-in tests run the real Identity service (aiohttp) against temporary state. Active Directory is replaced by a
stub here; set HXRMM_TEST_AD='ldaps://host|base-dn|bind-user|bind-password|user|user-password|group-dn' to also run
against a real domain controller (the project tests against a Samba AD DC)."""
import asyncio, base64, datetime, hashlib, json, os, pathlib, sys, tempfile, time, unittest
from unittest import mock
import helpers

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'src' / 'identity'))
import hxldap, hxdirectory as DIR, hx_totp, identity_session  # noqa: E402

try:
    import aiohttp  # noqa: F401
    from aiohttp.test_utils import TestClient, TestServer
except ImportError:
    aiohttp = None

TENANT = '11111111-2222-3333-4444-555555555555'
CLIENT = '66666666-7777-8888-9999-000000000000'
OID = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
ADMINS = '0f0f0f0f-0000-0000-0000-000000000001'


def jwt(claims):
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b'=').decode()
    return enc({'alg': 'RS256', 'typ': 'JWT'}) + '.' + enc(claims) + '.c2ln'


def entra_cfg(**kw):
    d = {'enabled': True, 'tenant_id': TENANT, 'client_id': CLIENT, 'client_secret': 'a-secret-value~x',
         'secret_expires': '', 'groups': [{'id': ADMINS, 'name': 'HyperX RMM Administrators', 'role': 'admin'},
                                          {'id': 'HyperXRMM.ReadOnly', 'name': 'Read-only app role', 'role': 'viewer'}]}
    d.update(kw)
    return d


class Ldap(unittest.TestCase):
    def test_filter_encoding_is_structural(self):
        f = ('and', [('eq', 'sAMAccountName', 'a*)(|(cn=*'), ('not', ('ext', hxldap.BIT_AND, 'userAccountControl', '2'))])
        raw = hxldap.encode_filter(f)
        tag, body, end = hxldap.parse(raw)
        self.assertEqual((tag, end), (0xa0, len(raw)))
        eq, neg = hxldap.children(body)
        self.assertEqual(eq[0], 0xa3)
        self.assertEqual(hxldap.children(eq[1])[1][1], b'a*)(|(cn=*')  # a value stays a value
        self.assertEqual(neg[0], 0xa2)

    def test_lengths_and_integers(self):
        for n in (0, 5, 127, 128, 255, 256, 70000):
            tag, body, _ = hxldap.parse(hxldap.octets(b'x' * n))
            self.assertEqual(len(body), n)
        for n in (0, 1, 127, 128, 255, 256, -1, 2 ** 31 - 1):
            self.assertEqual(hxldap.to_int(hxldap.parse(hxldap.integer(n))[1]), n)

    def test_truncated(self):
        with self.assertRaises(hxldap.Error):
            hxldap.parse(hxldap.octets(b'abc')[:-1])

    def test_urls(self):
        self.assertEqual(hxldap.parse_url('ldaps://DC01.example.com'), ('ldaps', 'dc01.example.com', 636))
        self.assertEqual(hxldap.parse_url('ldap://dc01.example.com'), ('ldap', 'dc01.example.com', 389))
        for bad in ('http://dc01.example.com', 'ldaps://u:p@dc01.example.com', 'ldaps://dc01.example.com/x?y'):
            with self.assertRaises(ValueError):
                hxldap.parse_url(bad)

    def test_guid(self):
        raw = bytes.fromhex('3ac5ecb22c43f643aeb7c07f8afdb844')
        self.assertEqual(hxldap.guid(raw), 'b2ecc53a-432c-43f6-aeb7-c07f8afdb844')


class Settings(unittest.TestCase):
    AD = {'servers': 'dc01.example.com ldap://dc02.example.com', 'base_dn': 'DC=example,DC=com',
          'bind_user': 'svc-hxrmm@example.com', 'bind_password': 'pw',
          'groups': [{'dn': 'CN=HyperX RMM Administrators,OU=Groups,DC=example,DC=com', 'role': 'admin'}]}

    def test_ad(self):
        a = DIR.validate_ad(dict(self.AD), {})
        self.assertEqual(a['servers'], ['ldaps://dc01.example.com', 'ldap://dc02.example.com'])
        self.assertEqual(a['groups'][0]['name'], 'HyperX RMM Administrators')
        saved = {'bind_password': 'old', 'ca_pem': '', 'pin': 'AB' * 32, 'servers': a['servers'], 'bind_user': 'svc-hxrmm@example.com'}
        kept = DIR.validate_ad(dict(self.AD, bind_password=''), saved)
        self.assertEqual((kept['bind_password'], kept['pin']), ('old', 'AB' * 32))
        # A saved password is never sent to another domain controller or used for another account.
        for moved in ({'servers': 'ldaps://dc.attacker.example.net'}, {'bind_user': 'other@example.com'}):
            with self.assertRaises(ValueError, msg=moved):
                DIR.validate_ad(dict(self.AD, bind_password='', **moved), saved)
        for change in ({'servers': ''}, {'base_dn': 'example.com'}, {'bind_user': 'svc'}, {'bind_password': ''},
                       {'groups': [{'dn': 'x', 'role': 'admin'}]}, {'groups': [{'dn': 'CN=x,DC=example,DC=com', 'role': 'root'}]},
                       {'servers': 'https://dc01.example.com'}, {'ca_pem': 'not a certificate'}):
            with self.assertRaises(ValueError, msg=change):
                DIR.validate_ad(dict(self.AD, **change), {})

    def test_entra(self):
        e = DIR.validate_entra(dict(entra_cfg(), tenant_id=TENANT.upper()), {})
        self.assertEqual(e['tenant_id'], TENANT)
        self.assertEqual(DIR.validate_entra(dict(entra_cfg(), client_secret=''), {'client_secret': 'kept-secret'})['client_secret'], 'kept-secret')
        for change in ({'tenant_id': 'common'}, {'client_id': 'x'}, {'client_secret': OID}, {'secret_expires': '12/2028'},
                       {'groups': [{'id': ADMINS, 'role': 'owner'}]}):
            with self.assertRaises(ValueError, msg=change):
                DIR.validate_entra(dict(entra_cfg(), **change), {})

    def test_public_hides_secrets(self):
        cfg = json.loads(json.dumps(DIR.DEFAULT))
        cfg['ad'].update(bind_password='pw')
        cfg['entra'].update(entra_cfg())
        p = DIR.public(cfg, 'https://ops.example.com')
        self.assertNotIn('pw', json.dumps(p))
        self.assertNotIn('a-secret-value', json.dumps(p))
        self.assertTrue(p['ad']['has_bind_password'] and p['entra']['has_client_secret'])
        self.assertEqual(p['entra']['redirect_uri'], 'https://ops.example.com/auth/sso/entra/callback')

    def test_save_load_mode(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(DIR, 'PATH', pathlib.Path(d) / 'x' / 'directory.json'):
            cfg = DIR.load()
            cfg['entra'].update(entra_cfg())
            DIR.save(cfg)
            self.assertEqual(DIR.PATH.stat().st_mode & 0o777, 0o600)
            self.assertEqual(DIR.load()['entra']['tenant_id'], TENANT)

    def test_secret_warning(self):
        today = datetime.date(2027, 1, 1)
        self.assertIsNone(DIR.secret_warning('2027-06-01', today))
        self.assertIn('20 days', DIR.secret_warning('2027-01-21', today))
        self.assertIn('expired', DIR.secret_warning('2026-12-01', today))

    def test_names_and_roles(self):
        self.assertEqual(DIR.local_name('Alice.Smith'), 'alice.smith')
        self.assertEqual(DIR.local_name('9 J O$hn'), 'john')
        with self.assertRaises(DIR.Denied):
            DIR.local_name('42')
        self.assertEqual(DIR.best(['viewer', 'admin']), 'admin')
        self.assertIsNone(DIR.best([]))


class Claims(unittest.TestCase):
    def claims(self, **kw):
        c = {'iss': 'https://login.microsoftonline.com/%s/v2.0' % TENANT, 'tid': TENANT, 'aud': CLIENT, 'oid': OID,
             'exp': time.time() + 600, 'nbf': time.time() - 5, 'nonce': 'n1', 'preferred_username': 'alice@example.com',
             'name': 'Alice', 'groups': [ADMINS.upper()]}
        c.update(kw)
        return c

    def test_valid(self):
        c = DIR.check_claims(entra_cfg(), jwt(self.claims()), 'n1')
        self.assertEqual(DIR.entra_role(entra_cfg(), c), ('admin', ['HyperX RMM Administrators']))

    def test_rejects(self):
        for change in ({'iss': 'https://login.microsoftonline.com/other/v2.0'}, {'tid': OID}, {'aud': OID},
                       {'exp': time.time() - 1000}, {'nonce': 'other'}, {'oid': 'x'}, {'nbf': time.time() + 1000}):
            with self.assertRaises(DIR.Denied, msg=change):
                DIR.check_claims(entra_cfg(), jwt(self.claims(**change)), 'n1')
        with self.assertRaises(DIR.Denied):
            DIR.check_claims(entra_cfg(), 'garbage', 'n1')

    def test_roles(self):
        self.assertEqual(DIR.entra_role(entra_cfg(), self.claims(groups=[], roles=['HyperXRMM.ReadOnly']))[0], 'viewer')
        self.assertEqual(DIR.entra_role(entra_cfg(), self.claims(groups=['x']))[0], None)
        with self.assertRaises(DIR.Denied):
            DIR.entra_role(entra_cfg(), self.claims(groups=None, _claim_names={'groups': 'src1'}))

    def test_redeem_sends_pkce_and_maps(self):
        sent = {}

        def post(url, form):
            sent.update(form)
            return {'id_token': jwt(self.claims())}
        with mock.patch.object(DIR, '_post', post):
            info = DIR.entra_redeem(entra_cfg(), 'c' * 20, 'https://ops.example.com/auth/sso/entra/callback', 'verifier', 'n1')
        self.assertEqual((info['role'], info['external'], info['sam']), ('admin', OID, 'alice'))
        self.assertEqual((sent['code_verifier'], sent['grant_type']), ('verifier', 'authorization_code'))

    def test_authorize_url(self):
        v, ch = DIR.pkce()
        self.assertEqual(ch, base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b'=').decode())
        u = DIR.authorize_url(entra_cfg(), 'https://ops.example.com/auth/sso/entra/callback', 's', 'n', ch)
        self.assertTrue(u.startswith('https://login.microsoftonline.com/%s/oauth2/v2.0/authorize?' % TENANT))
        self.assertIn('code_challenge_method=S256', u)


class Sessions(unittest.TestCase):
    def test_read_only(self):
        self.assertFalse(identity_session.read_only({'user': 'a'}))       # sessions from before roles
        self.assertFalse(identity_session.read_only({'user': 'a', 'role': 'admin'}))
        self.assertTrue(identity_session.read_only({'user': 'a', 'role': 'viewer'}))
        self.assertTrue(identity_session.read_only(None))

    def test_copies_identical(self):
        src = (ROOT / 'src/identity/identity_session.py').read_text()
        for d in ('command', 'ops', 'remote', 'update-center'):
            self.assertEqual((ROOT / 'src' / d / 'identity_session.py').read_text(), src, d)

    def test_services_enforce_read_only(self):
        for f in ('src/ops/ops4.py', 'src/command/command.py', 'src/update-center/update_center.py', 'src/remote/broker.py'):
            self.assertIn('hxrbac.gate(', (ROOT / f).read_text(), f)   # HX RMM ROLES 1.0.0: Read-only is refused there too


@unittest.skipUnless(aiohttp, 'aiohttp not installed')
class SignIn(unittest.IsolatedAsyncioTestCase):
    """The Identity service end to end: local break-glass admin, Read-only role, AD and Entra ID sign-in."""

    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = pathlib.Path(self.tmp.name)
        helpers.load_settings({'ops_url': 'https://ops.example.com', 'admin_networks': ['192.0.2.0/24']})
        (t / 'private.json').write_text(json.dumps({'admin_ipv4': ['192.0.2.0/24']}))
        sys.modules.pop('identity', None)
        import identity
        self.idm = identity
        self.patches = [mock.patch.object(identity, 'P', t), mock.patch.object(identity, 'PRIVATE', t / 'private.json'),
                        mock.patch.object(identity.shared, 'STATE', t / 'sessions.json'),
                        mock.patch.object(DIR, 'PATH', t / 'directory' / 'directory.json')]
        for p in self.patches:
            p.start()
        rec = identity.password_record('x' * 20)
        (t / 'users.json').write_text(json.dumps({'admin': rec}))
        (t / 'sessions.json').write_text('{}')
        self.store = identity.Store()
        self.client = TestClient(TestServer(self.store.app()))
        await self.client.start_server()
        self.cookies = {}

    async def asyncTearDown(self):
        await self.client.close()
        for p in self.patches:
            p.stop()
        self.tmp.cleanup()

    def headers(self, cookie=None):
        h = {'Host': 'ops.example.com', 'X-HX-Client': '192.0.2.10', 'X-HX-Transport': '192.0.2.10', 'Origin': 'https://ops.example.com'}
        if cookie:
            h['Cookie'] = identity_session.COOKIE + '=' + cookie
        return h

    async def post(self, path, data, cookie=None):
        self.store.fail_until = 0
        r = await self.client.post('/auth/api/' + path, json=data, headers=self.headers(cookie))
        return r.status, (await r.json() if r.content_type == 'application/json' else await r.text()), r

    def users(self):
        return json.loads((pathlib.Path(self.tmp.name) / 'users.json').read_text())

    def session(self, token):
        return json.loads((pathlib.Path(self.tmp.name) / 'sessions.json').read_text())[hashlib.sha256(token.encode()).hexdigest()]

    async def sign_in(self, user, password):
        """Password, authenticator enrollment, then a session token."""
        st, d, _ = await self.post('login', {'username': user, 'password': password})
        self.assertEqual(st, 200, d)
        if d.get('need') == 'enroll':
            code = hx_totp.code_at(d['secret'], int(time.time() // 30))
            st, d, r = await self.post('enroll', {'ticket': d['ticket'], 'code': code})
        else:
            users, name = self.users(), user.split('\\')[-1]
            users[name]['totp']['last'] = -1  # the test signs in several times within one 30-second step
            (pathlib.Path(self.tmp.name) / 'users.json').write_text(json.dumps(users))
            st, d, r = await self.post('login', {'username': user, 'password': password, 'code': hx_totp.code_at(users[name]['totp']['secret'], int(time.time() // 30))})
        self.assertEqual(st, 200, d)
        return r.cookies[identity_session.COOKIE].value

    async def test_local_viewer_and_break_glass(self):
        admin = await self.sign_in('admin', 'x' * 20)
        self.assertEqual(self.session(admin)['role'], 'admin')
        st, d, _ = await self.post('change', {'action': 'create', 'username': 'viewer1', 'password': 'y' * 20, 'role': 'viewer'}, admin)
        self.assertEqual(st, 200, d)
        viewer = await self.sign_in('viewer1', 'y' * 20)
        s = self.session(viewer)
        self.assertEqual(s['role'], 'viewer')
        self.assertTrue(identity_session.read_only(s))
        st, d, _ = await self.post('change', {'action': 'create', 'username': 'sneaky', 'password': 'z' * 20}, viewer)
        self.assertEqual(st, 403)
        r = await self.client.get('/auth/api/directory', headers=self.headers(viewer))
        self.assertEqual(r.status, 403)
        r = await self.client.get('/auth/api/users', headers=self.headers(viewer))
        self.assertEqual(r.status, 200)  # Read-only may look
        # The last enabled local administrator can be neither disabled nor demoted.
        st, d, _ = await self.post('change', {'action': 'role', 'username': 'admin', 'role': 'viewer'}, admin)
        self.assertEqual(st, 400)
        st, d, _ = await self.post('change', {'action': 'role', 'username': 'viewer1', 'role': 'admin'}, admin)
        self.assertEqual(st, 200)
        self.assertEqual(self.users()['viewer1']['role'], 'admin')

    async def test_active_directory(self):
        admin = await self.sign_in('admin', 'x' * 20)
        cfg = DIR.load()
        cfg['ad'].update(enabled=True, servers=['ldaps://dc01.example.com'], base_dn='DC=example,DC=com', bind_user='svc@example.com',
                         bind_password='pw', groups=[{'dn': 'CN=G,DC=example,DC=com', 'name': 'G', 'role': 'viewer'}])
        DIR.save(cfg)
        person = {'external': 'b2ecc53a-432c-43f6-aeb7-c07f8afdb844', 'sam': 'Alice', 'upn': 'alice@example.com', 'display': 'Alice', 'email': '', 'role': 'viewer', 'groups': ['G']}

        def ad_login(ad, user, pw):
            if pw != 'right':
                raise DIR.BadCredentials()
            if person['role'] is None:
                e = DIR.Denied('Your account is not in a HyperX RMM group.')
                e.external = person['external']
                raise e
            return dict(person)
        with mock.patch.object(DIR, 'ad_login', ad_login):
            st, d, _ = await self.post('login', {'username': 'example\\alice', 'password': 'wrong'})
            self.assertEqual(st, 401)
            tok = await self.sign_in('example\\alice', 'right')       # directory password + HyperX authenticator
            self.assertEqual(self.session(tok)['role'], 'viewer')
            self.assertEqual(self.users()['alice']['source'], 'ad')
            tok = await self.sign_in('alice', 'right')                  # second sign-in: same account, code only
            person['role'] = 'admin'                                    # promoted in AD: role follows at next sign-in
            tok2 = await self.sign_in('alice', 'right')
            self.assertEqual(self.session(tok2)['role'], 'admin')
            with self.assertRaises(KeyError):
                self.session(tok)                                       # the old Read-only session ended with the role change
            person['role'] = None                                       # removed from every group: refused, sessions end
            st, d, _ = await self.post('login', {'username': 'alice', 'password': 'right'})
            self.assertEqual(st, 403)
            with self.assertRaises(KeyError):
                self.session(tok2)
            # Directory accounts have no local password to reset.
            st, d, _ = await self.post('change', {'action': 'reset', 'username': 'alice', 'password': 'q' * 20}, admin)
            self.assertEqual(st, 400)

    async def test_entra(self):
        cfg = DIR.load()
        cfg['entra'].update(entra_cfg())
        DIR.save(cfg)
        r = await self.client.get('/auth/sso/entra/start', headers=self.headers(), allow_redirects=False)
        self.assertEqual(r.status, 302)
        loc = r.headers['Location']
        self.assertTrue(loc.startswith('https://login.microsoftonline.com/%s/' % TENANT))
        q = dict(x.split('=', 1) for x in loc.split('?', 1)[1].split('&'))
        sso = r.cookies['__Host-hxsso'].value
        claims = {'iss': 'https://login.microsoftonline.com/%s/v2.0' % TENANT, 'tid': TENANT, 'aud': CLIENT, 'oid': OID,
                  'exp': time.time() + 600, 'nonce': q['nonce'], 'preferred_username': 'admin@example.com', 'name': 'Alice', 'groups': [ADMINS]}
        with mock.patch.object(DIR, '_post', lambda url, form: {'id_token': jwt(claims)}):
            h = dict(self.headers(), Cookie='__Host-hxsso=' + sso)
            bad = await self.client.get('/auth/sso/entra/callback', params={'code': 'c' * 20, 'state': 'wrong'}, headers=h, allow_redirects=False)
            self.assertEqual(bad.status, 303)                           # state mismatch; the attempt is used up
            r = await self.client.get('/auth/sso/entra/start', headers=self.headers(), allow_redirects=False)
            q = dict(x.split('=', 1) for x in r.headers['Location'].split('?', 1)[1].split('&'))
            claims['nonce'] = q['nonce']
            h = dict(self.headers(), Cookie='__Host-hxsso=' + r.cookies['__Host-hxsso'].value)
            ok = await self.client.get('/auth/sso/entra/callback', params={'code': 'c' * 20, 'state': q['state']}, headers=h, allow_redirects=False)
            self.assertEqual(ok.status, 200, await ok.text())
            tok = ok.cookies[identity_session.COOKIE].value
        s = self.session(tok)
        # "admin" is the local break-glass account, so the Entra user gets a different name.
        self.assertEqual((s['user'], s['role'], s['source']), ('admin-entra', 'admin', 'entra'))
        self.assertNotIn('salt', self.users()['admin-entra'])
        self.assertIn('salt', self.users()['admin'])
        st, d, _ = await self.post('login', {'username': 'admin-entra', 'password': 'anything'})
        self.assertEqual(st, 401)                                       # no password sign-in for Entra accounts


@unittest.skipUnless(os.environ.get('HXRMM_TEST_AD'), 'set HXRMM_TEST_AD to test against a domain controller')
class RealDirectory(unittest.TestCase):
    def setUp(self):
        url, base, user, pw, self.person, self.pw, group = os.environ['HXRMM_TEST_AD'].split('|', 6)
        self.ad = {'enabled': True, 'servers': [url], 'base_dn': base, 'bind_user': user, 'bind_password': pw, 'ca_pem': '',
                   'pin': '', 'groups': [{'dn': group, 'name': 'G', 'role': 'admin'}]}
        t = DIR.ad_test(self.ad)
        if t.get('untrusted'):
            self.ad['pin'] = t['untrusted']['sha256']

    def test_flow(self):
        self.assertTrue(DIR.ad_test(self.ad)['ok'])
        u = DIR.ad_login(self.ad, self.person, self.pw)
        self.assertEqual(u['role'], 'admin')
        with self.assertRaises(DIR.BadCredentials):
            DIR.ad_login(self.ad, self.person, self.pw + 'x')
        with self.assertRaises(DIR.BadCredentials):
            DIR.ad_login(self.ad, self.person, '')
        self.assertTrue(DIR.ad_check_user(self.ad, self.person)['found'])
        self.assertEqual(DIR.ad_find_group(self.ad, 'G-does-not-exist'), [])


if __name__ == '__main__':
    unittest.main()
