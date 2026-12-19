"""HX CLOUDFLARE TUNNEL 1.0: the Cloudflare Access check every service makes, the proxy rules and the root job."""
import base64, importlib, json, os, pathlib, re, shutil, subprocess, sys, tempfile, time, unittest
import helpers
import npm_api

TEMPLATES = helpers.ROOT / 'packaging' / 'npm'
TEAM, AUD, HOST = 'example', 'a' * 64, 'rmm.example.com'
OPENSSL = shutil.which('openssl')


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def fake_token():
    return base64.b64encode(json.dumps({'a': 'f' * 32, 't': '00000000-0000-4000-8000-000000000000', 's': 'c2VjcmV0' * 6}).encode()).decode()


class Ok:
    returncode, stdout, stderr = 0, '', ''


def load(etc):
    os.environ['HXRMM_ETC'] = str(etc)
    os.environ['HXRMM_VAR'] = str(etc / 'var')
    sys.modules.pop('hxtunnel', None)
    return importlib.import_module('hxtunnel')


@unittest.skipUnless(OPENSSL, 'openssl is needed to sign test tokens')
class Tunnel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = pathlib.Path(tempfile.mkdtemp())
        cls.key = cls.dir / 'key.pem'
        subprocess.run([OPENSSL, 'genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048', '-out', str(cls.key)],
                       check=True, capture_output=True)
        mod = subprocess.run([OPENSSL, 'rsa', '-in', str(cls.key), '-noout', '-modulus'], check=True, capture_output=True, text=True).stdout
        n = int(mod.strip().split('=', 1)[1], 16)
        cls.jwks = {'keys': [{'kid': 'k1', 'kty': 'RSA', 'alg': 'RS256', 'use': 'sig', 'e': 'AQAB',
                              'n': b64(n.to_bytes((n.bit_length() + 7) // 8, 'big'))}]}

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, ignore_errors=True)
        for k in ('HXRMM_ETC', 'HXRMM_VAR'):
            os.environ.pop(k, None)
        sys.modules.pop('hxtunnel', None)

    def setUp(self):
        self.etc = pathlib.Path(tempfile.mkdtemp())
        self.t = load(self.etc)

    def tearDown(self):
        shutil.rmtree(self.etc, ignore_errors=True)

    def sign(self, claims=None, kid='k1', **over):
        now = int(time.time())
        c = {'iss': f'https://{TEAM}.cloudflareaccess.com', 'aud': [AUD], 'exp': now + 600, 'nbf': now - 5, 'iat': now - 5,
             'email': 'admin@example.com', 'type': 'app'}
        c.update(claims or {})
        signing = b64(json.dumps({'alg': 'RS256', 'kid': kid, 'typ': 'JWT'}).encode()) + '.' + b64(json.dumps(c).encode())
        sig = subprocess.run([OPENSSL, 'dgst', '-sha256', '-sign', str(self.key)], input=signing.encode(), check=True,
                             capture_output=True).stdout
        return signing + '.' + b64(sig)

    def turn_on(self, portal_open=False):
        (self.etc / 'tunnel').mkdir(exist_ok=True)
        (self.etc / 'tunnel.json').write_text(json.dumps({'enabled': True, 'team': TEAM, 'aud': AUD, 'portal_open': portal_open}))
        (self.etc / 'tunnel' / 'keys.json').write_text(json.dumps({'team': TEAM, 'fetched': 1, **self.jwks}))

    def headers(self, jwt=None, **over):
        h = {'Host': HOST, 'X-HX-Transport': '127.0.0.1', 'X-HX-Client': '198.51.100.7', 'CF-Connecting-IP': '198.51.100.7'}
        if jwt:
            h['Cf-Access-Jwt-Assertion'] = jwt
        h.update(over)
        return h

    # ---- the Access token ------------------------------------------------------------------------------------
    def test_valid_token(self):
        keys = self.t._keys(self.jwks)
        self.assertEqual(self.t.verify(self.sign(), keys, TEAM, AUD)['email'], 'admin@example.com')

    def test_refused_tokens(self):
        keys = self.t._keys(self.jwks)
        now = int(time.time())
        bad = {'other application': self.sign({'aud': ['b' * 64]}),
               'other team': self.sign({'iss': 'https://other.cloudflareaccess.com'}),
               'expired': self.sign({'exp': now - 600}),
               'not yet valid': self.sign({'nbf': now + 600}),
               'unknown key': self.sign(kid='k2')}
        good = self.sign()
        h, p, s = good.split('.')
        bad['changed claims'] = h + '.' + b64(json.dumps({'iss': f'https://{TEAM}.cloudflareaccess.com', 'aud': [AUD], 'exp': now + 9999}).encode()) + '.' + s
        bad['changed signature'] = h + '.' + p + '.' + b64(bytes(256))
        bad['alg none'] = b64(b'{"alg":"none","kid":"k1"}') + '.' + p + '.'
        bad['garbage'] = 'not-a-token'
        for why, token in bad.items():
            with self.subTest(why):
                self.assertIsNone(self.t.verify(token, keys, TEAM, AUD))

    # ---- which requests a service accepts --------------------------------------------------------------------
    def test_off_by_default(self):
        self.assertIsNone(self.t.edge_client('127.0.0.1', self.headers(self.sign()), '127.0.0.1', HOST))

    def test_tunnel_with_access(self):
        self.turn_on()
        self.assertEqual(self.t.edge_client('127.0.0.1', self.headers(self.sign()), '127.0.0.1', HOST), '198.51.100.7')

    def test_tunnel_refusals(self):
        self.turn_on()
        jwt = self.sign()
        cases = {'no Access token': ('127.0.0.1', self.headers()),
                 'not from the proxy': ('192.0.2.10', self.headers(jwt)),
                 'not from cloudflared': ('127.0.0.1', self.headers(jwt, **{'X-HX-Transport': '192.0.2.10'})),
                 'other host': ('127.0.0.1', self.headers(jwt, Host='other.example.com')),
                 'client differs from Cloudflare': ('127.0.0.1', self.headers(jwt, **{'CF-Connecting-IP': '198.51.100.8'})),
                 'bad address': ('127.0.0.1', self.headers(jwt, **{'X-HX-Client': 'x', 'CF-Connecting-IP': 'x'}))}
        for why, (peer, h) in cases.items():
            with self.subTest(why):
                self.assertIsNone(self.t.edge_client(peer, h, '127.0.0.1', HOST))
        # The portal needs Access too, unless the administrator opened it.
        self.assertIsNone(self.t.edge_client('127.0.0.1', self.headers(), '127.0.0.1', HOST, portal=True))

    def test_open_portal(self):
        self.turn_on(portal_open=True)
        self.assertEqual(self.t.edge_client('127.0.0.1', self.headers(), '127.0.0.1', HOST, portal=True), '198.51.100.7')
        self.assertIsNone(self.t.edge_client('127.0.0.1', self.headers(), '127.0.0.1', HOST))   # the console still needs it

    def test_without_access(self):
        (self.etc / 'tunnel.json').write_text(json.dumps({'enabled': True, 'access': False}))
        for portal in (False, True):
            self.assertEqual(self.t.edge_client('127.0.0.1', self.headers(), '127.0.0.1', HOST, portal=portal), '198.51.100.7')
        # Still only from cloudflared on this server, for this host, with Cloudflare's client address.
        self.assertIsNone(self.t.edge_client('127.0.0.1', self.headers(**{'X-HX-Transport': '192.0.2.10'}), '127.0.0.1', HOST))
        self.assertIsNone(self.t.edge_client('192.0.2.10', self.headers(), '127.0.0.1', HOST))
        self.assertIsNone(self.t.edge_client('127.0.0.1', self.headers(Host='other.example.com'), '127.0.0.1', HOST))
        self.assertIsNone(self.t.edge_client('127.0.0.1', self.headers(**{'CF-Connecting-IP': '198.51.100.8'}), '127.0.0.1', HOST))

    # ---- proxy rules -----------------------------------------------------------------------------------------
    def render(self):
        return npm_api.render(TEMPLATES, HOST, '127.0.0.1', ['192.0.2.0/24'], ['192.0.2.0/24'], tunnel=self.t.nginx_values())

    def test_rules_off(self):
        conf = self.render()
        self.assertNotIn('{{', conf)
        self.assertNotIn('127.0.0.1;', conf.replace('proxy_pass', ''))   # no "allow 127.0.0.1;"
        self.assertEqual(conf.count('if ($http_cf_ray != "") { return 403; }'), 10)
        self.assertNotIn('hx_edge', conf)

    def test_rules_on(self):
        self.turn_on()
        conf = self.render()
        self.assertNotIn('{{', conf)
        self.assertEqual(conf.count('{'), conf.count('}'))
        self.assertEqual(conf.count('allow 127.0.0.1;'), 7)
        self.assertEqual(conf.count('if ($hx_edge = "ex") { return 403; }'), 7)
        # Agent downloads, updates and relays never take Cloudflare requests.
        for loc in ('/deploy/', '/agents/stable/', '/agents/relay/link'):
            block = conf[conf.index(loc):]
            block = block[:block.index('\n}')]
            self.assertIn('if ($http_cf_ray != "") { return 403; }', block, loc)
            self.assertNotIn('127.0.0.1;', block.replace('proxy_pass', ''), loc)

    # ---- settings and the root job ---------------------------------------------------------------------------
    def test_inputs(self):
        self.assertEqual(self.t.team_name('https://Example.cloudflareaccess.com/'), 'example')
        self.assertEqual(self.t.aud_tag(AUD.upper()), AUD)
        token = fake_token()
        self.assertEqual(self.t.tunnel_token('sudo cloudflared service install ' + token), token)
        for bad in ('', 'abc', 'x' * 80):
            with self.assertRaises(self.t.Invalid):
                self.t.tunnel_token(bad)
        with self.assertRaises(self.t.Invalid):
            self.t.team_name('bad_team!')

    def test_job_keeps_the_token_out_of_its_record(self):
        launched = []
        job = self.t.start_job('setup', {'team': TEAM, 'aud': AUD, 'token': fake_token()}, 'admin', '192.0.2.5',
                               launch=lambda cmd, **kw: launched.append(cmd) or Ok())
        path = self.t.job_path(job['id'])
        self.assertNotIn(fake_token(), path.read_text())
        self.assertEqual(path.with_suffix('.token').read_text(), fake_token())
        self.assertEqual(oct(path.with_suffix('.token').stat().st_mode & 0o777), '0o600')
        self.assertIn('hyperx-rmm-tunnel-setup-' + job['id'], ' '.join(launched[0]))

        calls, published = [], []

        def runner(cmd, **kw):
            calls.append(cmd)
            r = Ok()
            if cmd[-1] == '--version':
                r.stdout = 'cloudflared version 2025.11.1'
            return r

        def fetch(url, **kw):
            if url.endswith('/ready'):
                return b'{}'
            self.assertEqual(url, f'https://{TEAM}.cloudflareaccess.com/cdn-cgi/access/certs')
            return json.dumps(self.jwks).encode()
        orig = shutil.which
        self.t.shutil.which = lambda name: '/usr/bin/cloudflared'
        try:
            done = self.t.run_job(job['id'], runner=runner, fetch=fetch, publish=lambda: published.append(1))
        finally:
            self.t.shutil.which = orig
        self.assertEqual(done['state'], 'done', done['error'])
        self.assertFalse(path.with_suffix('.token').exists())
        self.assertEqual((self.etc / 'tunnel' / 'token.env').read_text(), 'TUNNEL_TOKEN=' + fake_token() + '\n')
        self.assertEqual(oct((self.etc / 'tunnel' / 'token.env').stat().st_mode & 0o777), '0o600')
        self.assertEqual(published, [1])
        self.assertIn(['systemctl', 'restart', 'hyperx-rmm-tunnel.service'], calls)
        self.assertTrue(self.t.settings())

        off = self.t.start_job('disable', {}, 'admin', '192.0.2.5', launch=lambda cmd, **kw: Ok())
        done = self.t.run_job(off['id'], runner=runner, publish=lambda: published.append(2))
        self.assertEqual(done['state'], 'done', done['error'])
        self.assertFalse((self.etc / 'tunnel' / 'token.env').exists())
        self.assertIsNone(self.t.settings())
        self.assertEqual(published, [1, 2])

    def test_setup_without_access(self):
        job = self.t.start_job('setup', {'access': False, 'token': fake_token()}, 'admin', '192.0.2.5', launch=lambda cmd, **kw: Ok())
        calls = []

        def runner(cmd, **kw):
            calls.append(cmd)
            r = Ok()
            r.stdout = 'cloudflared version 2025.11.1' if cmd[-1] == '--version' else ''
            return r
        orig = shutil.which
        self.t.shutil.which = lambda name: '/usr/bin/cloudflared'
        try:
            done = self.t.run_job(job['id'], runner=runner, fetch=lambda url, **kw: b'{}' if url.endswith('/ready') else self.fail(url),
                                  publish=lambda: None)
        finally:
            self.t.shutil.which = orig
        self.assertEqual(done['state'], 'done', done['error'])
        self.assertEqual(self.t.settings()['access'], False)
        self.assertIn(['systemctl', 'disable', '--now', 'hyperx-rmm-tunnel-keys.timer'], calls)

    def test_setup_needs_a_token(self):
        with self.assertRaises(self.t.Invalid):
            self.t.start_job('setup', {'team': TEAM, 'aud': AUD}, 'admin', '192.0.2.5', launch=lambda cmd, **kw: Ok())


class Services(unittest.TestCase):
    """Every web service that the tunnel may reach asks hxtunnel; agent downloads and relays never do."""
    def test_services_ask_hxtunnel(self):
        for f in ('src/identity/identity.py', 'src/command/command.py', 'src/remote/broker.py', 'src/update-center/update_center.py',
                  'src/ops/ops4.py', 'src/ops/api/hxapi_server.py', 'src/ops/portal/hxportal_server.py'):
            with self.subTest(f):
                self.assertIn('hxtunnel.edge_client(', (helpers.ROOT / f).read_text())
        for f in ('src/agent-release/server.py', 'src/command/relay_hub.py'):
            self.assertNotIn('hxtunnel', (helpers.ROOT / f).read_text())

    def test_page(self):
        html = (helpers.ROOT / 'src/ops/web/index.html').read_text()
        self.assertIn('<section id="int-cloudflare"', html)
        self.assertIn('href="#int-cloudflare"', html)
        self.assertIn("FILES['/tunnel.js']", (helpers.ROOT / 'src/ops/ops4.py').read_text())


if __name__ == '__main__':
    unittest.main()
