"""REST API tokens, approval requests and the /api/v1 service (src/common/hxapi.py, src/ops/api/hxapi_server.py)."""
import hashlib, http.client, json, pathlib, sys, tempfile, threading, time, unittest
import helpers
from helpers import ROOT

sys.path.insert(0, str(ROOT / 'src' / 'ops' / 'api'))
import hxapi, hxaudit, hxgroups

NETS = ['192.0.2.0/24']
FLEET = {'schema': 1, 'sampled': 1, 'agents': [
    {'name': 'FS01', 'kind': 'windows', 'os': 'Windows Server 2022', 'enrolled': True, 'online': True, 'reported_version': '1.8.2'},
    {'name': 'WEB01', 'kind': 'linux', 'os': 'Debian 13', 'enrolled': True, 'online': False},
    {'name': 'DC01', 'kind': 'windows', 'os': 'Windows Server 2022', 'enrolled': True, 'online': True}]}
U1, U2 = 'a' * 32, 'b' * 32
PATCHES = {'sampled': 5, 'hosts': [{'name': 'FS01', 'pending': [U1]}, {'name': 'DC01', 'pending': [U2]}],
           'updates': [{'id': U1, 'kb': 'KB1', 'hosts': ['FS01']}, {'id': U2, 'kb': 'KB2', 'hosts': ['DC01']}],
           'runs': [{'id': 'c' * 32, 'host': 'DC01', 'state': 'succeeded'}, {'id': 'd' * 32, 'host': 'FS01', 'state': 'failed'}]}


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        hxapi.DB = self.dir / 'api.sqlite3'
        hxapi.PATCHES = self.dir / 'patches.json'
        hxapi.PATCHES.write_text(json.dumps(PATCHES))
        hxgroups.DB = self.dir / 'groups.sqlite3'
        hxgroups.FLEET = self.dir / 'agent-fleet.json'
        hxgroups.FLEET.write_text(json.dumps(FLEET))
        self.gid = hxgroups.apply('group_save', {'name': 'File servers', 'kind': 'static', 'members': ['FS01']}, 'admin')['id']

    def token(self, role='read', scope=None, days=30, networks=None, name='Reporting'):
        return hxapi.create_token({'name': name, 'role': role, 'days': days, 'scope': scope or {'all': True}, 'networks': networks}, 'admin', NETS)


class Tokens(Base):
    def test_only_a_hash_is_kept_and_the_secret_is_shown_once(self):
        t, secret = self.token()
        self.assertRegex(secret, hxapi.TOKEN)
        raw = hxapi.DB.read_bytes()
        self.assertNotIn(secret.encode(), raw)
        self.assertIn(hashlib.sha256(secret.encode()).hexdigest().encode(), raw)
        self.assertNotIn('hash', hxapi.tokens()[0])
        self.assertEqual(t['networks'], NETS)

    def test_authenticate(self):
        t, secret = self.token(networks='192.0.2.0/25')
        ok, why = hxapi.authenticate('Bearer ' + secret, '192.0.2.10')
        self.assertEqual((ok['id'], why), (t['id'], None))
        self.assertEqual(hxapi.authenticate('Bearer ' + secret, '192.0.2.200'), (None, 'network'))
        self.assertEqual(hxapi.authenticate('Bearer ' + secret[:-1] + ('A' if secret[-1] != 'A' else 'B'), '192.0.2.10'), (None, 'unknown'))
        self.assertEqual(hxapi.authenticate('Basic abc', '192.0.2.10'), (None, 'missing'))
        self.assertEqual(hxapi.authenticate('Bearer nope', '192.0.2.10'), (None, 'malformed'))
        self.assertEqual(hxapi.authenticate('Bearer ' + secret, '192.0.2.10', now=time.time() + 31 * 86400), (None, 'expired'))
        hxapi.revoke_token(t['id'], 'admin')
        self.assertEqual(hxapi.authenticate('Bearer ' + secret, '192.0.2.10'), (None, 'revoked'))

    def test_validation(self):
        for bad in ({'days': 0}, {'days': 366}, {'role': 'admin'}, {'scope': {'groups': []}}, {'networks': ['not-a-net']}, {'name': ''}):
            d = {'name': 'X', 'role': 'read', 'days': 5, 'scope': {'all': True}}
            d.update(bad)
            with self.assertRaises(hxapi.Error):
                hxapi.create_token(d, 'admin', NETS)
        self.token()
        with self.assertRaises(hxapi.Error):
            self.token()   # the same name twice

    def test_scope(self):
        self.assertIsNone(hxapi.scope_hosts({'all': True}))
        self.assertEqual(hxapi.scope_hosts({'groups': [self.gid]}), {'FS01'})
        self.assertEqual(hxapi.scope_hosts({'groups': [999]}), set())   # a deleted group covers nothing


class Requests(Base):
    def test_read_tokens_cannot_ask(self):
        t, _ = self.token()
        with self.assertRaises(hxapi.Error):
            hxapi.create_request(t, {'kind': 'patch.reboot', 'params': {'host': 'FS01'}}, '192.0.2.10', None, PATCHES)

    def test_scope_is_enforced(self):
        t, _ = self.token('request', {'groups': [self.gid]})
        allowed = hxapi.scope_hosts(t['scope'])
        with self.assertRaises(hxapi.Error):
            hxapi.create_request(t, {'kind': 'patch.reboot', 'params': {'host': 'DC01'}}, '192.0.2.10', allowed, PATCHES)
        with self.assertRaises(hxapi.Error):
            hxapi.create_request(t, {'kind': 'patch.approve', 'params': {'ids': [U2]}}, '192.0.2.10', allowed, PATCHES)
        r = hxapi.create_request(t, {'kind': 'patch.approve', 'params': {'ids': [U1]}, 'reason': 'Patch Tuesday'}, '192.0.2.10', allowed, PATCHES)
        self.assertEqual((r['state'], r['hosts']), ('pending', ['FS01']))

    def test_decide(self):
        t, _ = self.token('request')
        r = hxapi.create_request(t, {'kind': 'patch.install', 'params': {'hosts': ['FS01'], 'reboot': 'never'}}, '192.0.2.10', None, PATCHES)
        calls = []
        done = hxapi.decide(r['id'], True, 'admin @ 192.0.2.5', lambda k, p, a: calls.append((k, p, a)) or {'ok': True})
        self.assertEqual(done['state'], 'approved')
        self.assertEqual(calls[0][0:2], ('patch.install', {'hosts': ['FS01'], 'updates': None, 'reboot': 'never'}))
        self.assertIn('admin @ 192.0.2.5', calls[0][2])
        with self.assertRaises(hxapi.Error):
            hxapi.decide(r['id'], True, 'admin', lambda *a: {})   # runs at most once
        r2 = hxapi.create_request(t, {'kind': 'patch.reboot', 'params': {'host': 'FS01'}}, '192.0.2.10', None, PATCHES)
        self.assertEqual(hxapi.decide(r2['id'], False, 'admin', None)['state'], 'rejected')

    def test_refused_action_is_failed(self):
        t, _ = self.token('request')
        r = hxapi.create_request(t, {'kind': 'patch.reboot', 'params': {'host': 'FS01'}}, '192.0.2.10', None, PATCHES)

        def refuse(*a):
            raise ValueError('A run is in progress on this host')
        done = hxapi.decide(r['id'], True, 'admin', refuse)
        self.assertEqual((done['state'], done['result']['error']), ('failed', 'A run is in progress on this host'))

    def test_revoking_cancels_and_blocks_approval(self):
        t, _ = self.token('request')
        r = hxapi.create_request(t, {'kind': 'patch.reboot', 'params': {'host': 'FS01'}}, '192.0.2.10', None, PATCHES)
        hxapi.revoke_token(t['id'], 'admin')
        self.assertEqual(hxapi.get_request(r['id'])['state'], 'canceled')

    def test_scope_is_checked_again_when_approved(self):
        t, _ = self.token('request', {'groups': [self.gid]})
        r = hxapi.create_request(t, {'kind': 'patch.reboot', 'params': {'host': 'FS01'}}, '192.0.2.10', {'FS01'}, PATCHES)
        hxgroups.apply('group_save', {'id': self.gid, 'name': 'File servers', 'kind': 'static', 'members': []}, 'admin')
        done = hxapi.decide(r['id'], True, 'admin', lambda *a: self.fail('must not run'))
        self.assertEqual(done['state'], 'failed')

    def test_expiry(self):
        t, _ = self.token('request')
        r = hxapi.create_request(t, {'kind': 'patch.reboot', 'params': {'host': 'FS01'}}, '192.0.2.10', None, PATCHES, now=time.time() - 8 * 86400)
        self.assertEqual(hxapi.get_request(r['id'])['state'], 'expired')


class Server(Base):
    """The HTTP service, in-process, behind a pretend Nginx Proxy Manager (127.0.0.1)."""
    def setUp(self):
        super().setUp()
        helpers.load_settings({'ops_url': 'https://ops.example.com', 'admin_networks': ['192.0.2.0/24']})
        sys.modules.pop('hxapi_server', None)
        import hxapi_server
        self.m = hxapi_server
        self.ops = self.dir / 'ops'; self.ops.mkdir()
        (self.ops / 'agent-fleet.json').write_text(json.dumps(FLEET))
        (self.ops / 'sentinel.json').write_text(json.dumps({'sampled': 1, 'incidents': [
            {'key': 'agent:FS01', 'subject': 'FS01', 'level': 'critical', 'message': 'Agent offline', 'state': 'open'},
            {'key': 'DC01:cpu', 'subject': 'DC01 cpu', 'level': 'warning', 'message': '95%', 'state': 'open'},
            {'key': 'cluster:quorum', 'subject': 'Cluster quorum', 'level': 'critical', 'message': 'No quorum', 'state': 'open'}]}))
        (self.ops / 'vulnerabilities.json').write_text(json.dumps({'enabled': True, 'sampled': 2, 'cves': [
            {'cve': 'CVE-2026-0001', 'level': 'high', 'hosts': [{'host': 'FS01'}, {'host': 'DC01'}]},
            {'cve': 'CVE-2026-0002', 'level': 'low', 'hosts': [{'host': 'DC01'}]}]}))
        self.m.OPS = self.ops
        self.audit = []
        self._record = hxaudit.record
        hxaudit.record = lambda *a, **k: self.audit.append(a)
        self.m.LIMITS = self.m.Limits()
        self.srv = self.m.Server(('127.0.0.1', 0), self.m.Handler)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self):
        self.srv.shutdown(); self.srv.server_close()
        hxaudit.record = self._record

    def call(self, path, token=None, body=None, client='192.0.2.10', headers=None):
        c = http.client.HTTPConnection('127.0.0.1', self.srv.server_address[1], timeout=5)
        h = {'Host': 'ops.example.com', 'X-HX-Client': client, 'X-HX-Transport': client}
        if token: h['Authorization'] = 'Bearer ' + token
        if body is not None: h['Content-Type'] = 'application/json'
        h.update(headers or {})
        c.request('POST' if body is not None else 'GET', path, body=json.dumps(body) if body is not None else None, headers=h)
        r = c.getresponse(); d = json.loads(r.read() or b'{}'); c.close()
        return r.status, d

    def test_openapi_description(self):
        """HX API 1.2: GET /api/v1/openapi.json describes every endpoint the server answers, and docs/openapi.json is
        the same document."""
        import openapi
        _, secret = self.token()
        st, d = self.call('/api/v1/openapi.json', secret)
        self.assertEqual(st, 200)
        self.assertEqual(d['openapi'], '3.1.0')
        self.assertEqual(sorted(openapi.endpoints(d)), sorted(self.m.ENDPOINTS))
        self.assertEqual(d['components']['schemas']['NewRequest']['properties']['kind']['enum'], list(hxapi.KINDS))
        self.assertEqual(json.loads((helpers.ROOT / 'docs/openapi.json').read_text()), d,
                         'docs/openapi.json is out of date: cd src/ops/api && python3 openapi.py > ../../../docs/openapi.json')

    def test_needs_a_token_and_records_every_call(self):
        self.assertEqual(self.call('/api/v1/devices')[0], 401)
        _, secret = self.token()
        self.assertEqual(self.call('/api/v1/devices', secret)[0], 200)
        actions = [a[1] for a in self.audit]
        self.assertEqual(actions, ['v1.auth', 'v1.devices.list'])
        self.assertIn('token:Reporting (hxr_', self.audit[1][2])
        self.assertEqual(self.audit[0][5], 'refused')

    def test_outside_the_admin_networks(self):
        _, secret = self.token()
        self.assertEqual(self.call('/api/v1/', secret, client='198.51.100.7')[0], 403)
        self.assertEqual(self.call('/api/v1/', secret, headers={'Host': 'other.example.com'})[0], 403)
        self.assertEqual(self.call('/api/v1/', secret, headers={'CF-Ray': 'x'})[0], 403)

    def test_cookie_is_not_a_credential(self):
        self.assertEqual(self.call('/api/v1/devices', headers={'Cookie': '__Host-hxops=' + 'a' * 43})[0], 401)

    def test_scoped_reads(self):
        _, secret = self.token(scope={'groups': [self.gid]})
        st, d = self.call('/api/v1/devices', secret)
        self.assertEqual([x['name'] for x in d['items']], ['FS01'])
        self.assertEqual(d['items'][0]['groups'], [{'id': self.gid, 'name': 'File servers'}])
        self.assertEqual(self.call('/api/v1/devices/DC01', secret)[0], 404)
        self.assertEqual(self.call('/api/v1/devices/fs01', secret)[1]['name'], 'FS01')
        _, v = self.call('/api/v1/vulnerabilities', secret)
        self.assertEqual([(c['cve'], [h['host'] for h in c['hosts']]) for c in v['items']], [('CVE-2026-0001', ['FS01'])])
        _, i = self.call('/api/v1/incidents', secret)
        self.assertEqual([x['key'] for x in i['items']], ['agent:FS01'])
        _, p = self.call('/api/v1/patches', secret)
        self.assertEqual(([h['name'] for h in p['hosts']], [u['id'] for u in p['updates']], [r['host'] for r in p['runs']]), (['FS01'], [U1], ['FS01']))

    def test_every_device(self):
        _, secret = self.token()
        self.assertEqual(self.call('/api/v1/devices', secret)[1]['total'], 3)
        self.assertEqual(len(self.call('/api/v1/incidents', secret)[1]['items']), 3)
        self.assertEqual([c['cve'] for c in self.call('/api/v1/vulnerabilities?level=high', secret)[1]['items']], ['CVE-2026-0001'])

    def test_alerts(self):   # HX API ACCESS 1.1.0
        (self.ops / 'sentinel.json').write_text(json.dumps({'sampled': 1, 'incidents': [
            {'key': 'agent:FS01', 'subject': 'FS01', 'level': 'critical', 'message': 'offline / stale', 'first': 10, 'group': 'FS01',
             'ack': {'by': 'admin @ 192.0.2.10', 'at': 20, 'note': 'On it'}, 'flapping': False},
            {'key': 'FS01:cpu', 'subject': 'FS01 cpu', 'level': 'warning', 'message': '95%', 'first': 30, 'cause': 'agent:FS01'},
            {'key': 'DC01:cpu', 'subject': 'DC01 cpu', 'level': 'warning', 'message': '95%', 'first': 40, 'observation': 'maintenance'},
            {'key': 'WEB01:disk:/', 'subject': 'WEB01 /', 'level': 'warning', 'message': '85%', 'first': 50, 'flapping': True},
            {'key': 'cluster:quorum', 'subject': 'Cluster quorum', 'level': 'critical', 'message': 'No quorum', 'first': 5}]}))
        _, every = self.token()
        st, d = self.call('/api/v1/alerts', every)
        self.assertEqual(st, 200)
        self.assertEqual([a['key'] for a in d['items']], ['agent:FS01', 'cluster:quorum', 'WEB01:disk:/', 'FS01:cpu'])   # worst, newest first; maintenance left out
        self.assertEqual((d['critical'], d['unacknowledged']), (2, 3))
        a = d['items'][0]
        self.assertEqual((a['device'], a['acknowledged'], a['ack']['note']), ('FS01', True, 'On it'))
        self.assertEqual(d['items'][3]['cause'], 'agent:FS01')
        self.assertTrue(d['items'][2]['flapping'])
        self.assertEqual(len(self.call('/api/v1/alerts?maintenance=true', every)[1]['items']), 5)
        self.assertEqual([a['key'] for a in self.call('/api/v1/alerts?level=critical', every)[1]['items']], ['agent:FS01', 'cluster:quorum'])
        self.assertEqual([a['key'] for a in self.call('/api/v1/alerts?acknowledged=false&device=fs01', every)[1]['items']], ['FS01:cpu'])
        self.assertEqual(self.call('/api/v1/alerts?level=info', every)[0], 400)
        self.assertEqual(self.call('/api/v1/alerts?acknowledged=maybe', every)[0], 400)
        _, files = self.token(scope={'groups': [self.gid]}, name='Files')
        self.assertEqual([a['key'] for a in self.call('/api/v1/alerts', files)[1]['items']], ['agent:FS01', 'FS01:cpu'])
        self.assertEqual([a['key'] for a in self.call('/api/v1/devices/FS01/alerts', files)[1]['items']], ['agent:FS01', 'FS01:cpu'])
        self.assertEqual(self.call('/api/v1/devices/DC01/alerts', files)[0], 404)
        self.assertIn('v1.alerts', [x[1] for x in self.audit])

    def test_groups_and_clients(self):   # HX API ACCESS 1.1.0
        import hxclients
        hxgroups.apply('group_save', {'name': 'Domain controllers', 'kind': 'static', 'members': ['DC01']}, 'admin')
        _, every = self.token()
        st, g = self.call('/api/v1/groups', every)
        self.assertEqual(st, 200)
        self.assertEqual(sorted((x['name'], tuple(x['members'])) for x in g['items']), [('Domain controllers', ('DC01',)), ('File servers', ('FS01',))])
        _, files = self.token(scope={'groups': [self.gid]}, name='Files')
        self.assertEqual([x['name'] for x in self.call('/api/v1/groups', files)[1]['items']], ['File servers'])
        st, c = self.call('/api/v1/clients', every)
        self.assertEqual(st, 200)
        default = next(x for x in c['items'] if x['id'] == hxclients.DEFAULT)
        self.assertEqual(sorted(default['devices']), ['DC01', 'FS01', 'WEB01'])
        self.assertEqual(self.call('/api/v1/clients', files)[1]['items'][0]['devices'], ['FS01'])
        self.assertIn('GET /api/v1/alerts', self.call('/api/v1/', every)[1]['endpoints'])

    def test_requests_only_ask(self):
        _, ro = self.token()
        self.assertEqual(self.call('/api/v1/requests', ro, {'kind': 'patch.reboot', 'params': {'host': 'FS01'}})[0], 400)
        _, rw = self.token('request', name='Automation')
        st, r = self.call('/api/v1/requests', rw, {'kind': 'patch.reboot', 'params': {'host': 'FS01'}, 'reason': 'After hours'})
        self.assertEqual((st, r['state']), (202, 'pending'))
        self.assertEqual(self.call('/api/v1/requests/' + r['id'], rw)[1]['state'], 'pending')
        self.assertEqual(self.call('/api/v1/requests/' + r['id'], ro)[0], 404)   # another token's request
        for path in ('/api/v1/devices', '/api/v1/tokens', '/api/v1/requests/' + r['id']):
            self.assertEqual(self.call(path, rw, {'x': 1})[0], 405)

    def test_rate_limit_for_refused_tokens(self):
        for _ in range(self.m.BAD_AUTH):
            self.call('/api/v1/', 'hxr_' + '0' * 12 + '_' + 'A' * 43)
        self.assertEqual(self.call('/api/v1/')[0], 429)


class ThroughPatchManagement(Base):
    """An approved request runs through Patch management's own checks, as the administrator who approved it."""
    def setUp(self):
        super().setUp()
        import importlib
        from test_patching_actions import fake_command
        for m in ('patch_center', 'api_access'):
            sys.modules.pop(m, None)
        self.pc = importlib.import_module('patch_center')
        self.pc.C = fake_command(self.dir); self.pc.setup(self.dir / 'patches.sqlite3')
        self.ax = importlib.import_module('api_access')
        self.ax.PC = self.pc
        inv = dict(available=True, ok=True, scanned=int(time.time()), total=1, updates=[dict(i=U1, k='KB5000001', t='Feature update', c='Upgrades', s='')])
        with self.pc.db() as c:
            self.pc.store_inventory(c, 'FS01', self.pc.normalize_inventory(inv), time.time())

    def test_export_and_approve(self):
        hxapi.PATCHES.unlink()
        self.assertTrue(self.ax.export())
        view = hxapi.patches()
        self.assertEqual([u['id'] for u in view['updates']], [U1])
        self.assertEqual(view['updates'][0]['approval'], 'unreviewed')   # upgrades are never auto-approved
        t, _ = self.token('request')
        r = hxapi.create_request(t, {'kind': 'patch.approve', 'params': {'ids': [U1]}}, '192.0.2.10', None, view)
        hxapi.decide(r['id'], True, 'admin @ 192.0.2.5', self.ax.run_request)
        with self.pc.db() as c:
            a = c.execute('SELECT state, actor FROM approvals WHERE id=?', (U1,)).fetchone()
        self.assertEqual(a['state'], 'approved')
        self.assertTrue(a['actor'].startswith('admin @ 192.0.2.5 (API request '))

    def test_refused_by_patch_management(self):
        t, _ = self.token('request')
        r = hxapi.create_request(t, {'kind': 'patch.install', 'params': {'hosts': ['FS01']}}, '192.0.2.10', None, PATCHES)
        done = hxapi.decide(r['id'], True, 'admin', self.ax.run_request)
        self.assertEqual(done['state'], 'failed')   # nothing approved yet: Patch management refuses


class Roles(Base):
    def test_permissions(self):
        import hxrbac
        t, _ = self.token('request')
        r = hxapi.create_request(t, {'kind': 'patch.reboot', 'params': {'host': 'FS01'}}, '192.0.2.10', None, PATCHES)
        p = '/updates/command/api-access/api/'
        self.assertEqual(hxrbac.classify('command', p + 'decide', {'id': r['id'], 'approve': True}), ('restart', ['FS01']))
        self.assertEqual(hxrbac.classify('command', p + 'token_create', {'name': 'x'}), ('admin', []))
        self.assertEqual(hxrbac.classify('command', p + 'webhook_save', {}), ('admin', []))
        self.assertEqual(hxrbac.classify('command', p + 'decide', {'id': 'nope'}), ('settings', []))


class Packaging(unittest.TestCase):
    def test_dynamic_users_do_not_clash_with_groups(self):
        # A unit with DynamicUser=yes and no User= runs as a user named after the unit. Debian 13's systemd refuses
        # that name when only a group has it, so such a name needs a static user of its own (the API failed to start).
        import provision
        for unit in sorted((ROOT / 'packaging/systemd').glob('*.service')):
            text = unit.read_text()
            if 'DynamicUser=yes' not in text:
                continue
            users = [l.split('=', 1)[1].strip() for l in text.splitlines() if l.startswith('User=')]
            name = users[0] if users else unit.stem
            if name in provision.GROUPS:
                self.assertIn(name, provision.USERS, unit.name)

    def test_wired(self):
        import provision, setup, npm_api
        self.assertIn('hxapi.service', provision.SERVICES)
        self.assertIn('hxrmm-webhooks.timer', provision.SERVICES)
        self.assertEqual(provision.DIRS[provision.VAR / 'api'], ('root', 'hxapi', 0o2770))
        self.assertEqual(provision.DIRS[provision.VAR / 'webhooks'], ('root', 'root', 0o700))
        self.assertIn('api', npm_api.TEMPLATES)
        self.assertEqual(setup.PORTS['API'], 8450)
        unit = (ROOT / 'packaging/systemd/hxapi.service').read_text()
        self.assertIn('DynamicUser=yes', unit)
        self.assertIn('-/var/lib/hxrmm/webhooks', unit)   # webhook secrets are out of the API's reach
        tmpl = (ROOT / 'packaging/npm/api.conf.tmpl').read_text()
        self.assertIn('proxy_set_header Cookie "";', tmpl)
        self.assertIn('{{ALLOW_ADMIN_NETWORKS}}', tmpl)
        for name in ('hxsentinel.service', 'hxrmm-vuln.service', 'hxcommand.service'):
            self.assertIn('-/var/lib/hxrmm/webhooks', (ROOT / 'packaging/systemd' / name).read_text(), name)

    def test_dashboard(self):
        html = (ROOT / 'src/ops/web/index.html').read_text()
        self.assertIn('data-tab="api"', html)
        self.assertEqual(html.count('<section id="api"'), 1)
        self.assertEqual(html.count('<nav '), 1)
        self.assertEqual(html.count('data-tab="api"'), 1)
        ops = (ROOT / 'src/ops/ops4.py').read_text()
        self.assertIn("FILES['/api.js']", ops)


if __name__ == '__main__':
    unittest.main()
