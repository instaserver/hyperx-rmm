"""HX RMM PUSH 1.0.0: the Approvals page (Command) and the step-up that every decision needs (Identity)."""
import hashlib, json, pathlib, sys, tempfile, time, unittest
from unittest import mock
import helpers
from test_patching_actions import fake_command

ROOT = helpers.ROOT
sys.path.insert(0, str(ROOT / 'src' / 'identity'))
import hx_totp, identity_session  # noqa: E402
import approvals as A  # noqa: E402

try:
    import aiohttp  # noqa: F401
    from aiohttp.test_utils import TestClient, TestServer
except ImportError:
    aiohttp = None

ADMIN = {'user': 'alice', 'role': 'admin'}


class Handler:
    """Enough of hxcommand's request handler for approvals.web()."""

    def __init__(self, headers, body=None):
        self.headers = headers; self.body = body; self.hx_body = None; self.out = None

    def data(self):
        self.hx_body = self.body; return self.body

    def reply(self, status, obj):
        self.out = (status, obj)


class PatchApprovals(unittest.TestCase):
    def setUp(self):
        import importlib
        sys.modules.pop('patch_center', None)
        self.pc = importlib.import_module('patch_center')
        self.root = pathlib.Path(tempfile.mkdtemp())
        self.pc.C = fake_command(self.root); self.pc.setup(self.root / 'patches.sqlite3')
        A.PROVIDERS.clear(); A.register('patch', 'Patch Center', *A.patch_provider(self.pc))
        inv = dict(available=True, ok=True, scanned=int(time.time()), total=2, updates=[
            dict(i='1' * 32, k='KB5000001', t='Security update', c='Security Updates', s='Critical'),
            dict(i='2' * 32, k='KB5000002', t='Feature update to Windows 11', c='Upgrades', r=1)])
        self.sent = []
        with mock.patch.object(self.pc, 'announce_new', lambda host, new: self.sent.append((host, [u['id'] for u in new]))), self.pc.db() as c:
            self.pc.store_inventory(c, 'FS01', self.pc.normalize_inventory(inv), time.time())
            self.pc.store_inventory(c, 'FS02', self.pc.normalize_inventory(inv), time.time())

    def test_new_unapproved_updates_are_announced_once(self):
        # The security update is auto-approved; the feature upgrade waits, and is announced only when first seen.
        self.assertEqual(self.sent, [('FS01', ['2' * 32])])

    def test_pending_lists_what_waits(self):
        items, problems = A.pending()
        self.assertEqual(problems, [])
        self.assertEqual([i['id'] for i in items], ['2' * 32])
        it = items[0]
        self.assertEqual((it['source'], it['title']), ('patch', 'KB5000002 Feature update to Windows 11'))
        self.assertIn('2 devices: FS01, FS02', it['detail']); self.assertIn('restart', it['detail'])

    def test_decide_needs_step_up(self):
        with self.assertRaises(A.StepUp): A.decide('patch', '2' * 32, 'approve', ADMIN)
        with self.assertRaises(A.StepUp): A.decide('patch', '2' * 32, 'approve', dict(ADMIN, stepup=time.time() - 1))
        it, result = A.decide('patch', '2' * 32, 'approve', dict(ADMIN, stepup=time.time() + 60))
        self.assertIn('Approved', result)
        with self.pc.db() as c:
            row = c.execute('SELECT * FROM approvals WHERE id=?', ('2' * 32,)).fetchone()
        self.assertEqual((row['state'], row['actor']), ('approved', 'alice (Approvals page)'))
        self.assertEqual(A.pending()[0], [])
        with self.assertRaises(A.Error):  # decided already
            A.decide('patch', '2' * 32, 'decline', dict(ADMIN, stepup=time.time() + 60))

    def test_decline(self):
        A.decide('patch', '2' * 32, 'decline', dict(ADMIN, stepup=time.time() + 60))
        with self.pc.db() as c:
            self.assertEqual(c.execute('SELECT state FROM approvals WHERE id=?', ('2' * 32,)).fetchone()[0], 'declined')

    def test_bad_requests(self):
        up = dict(ADMIN, stepup=time.time() + 60)
        for src, item, dec in (('nope', '2' * 32, 'approve'), ('patch', '../x', 'approve'), ('patch', '2' * 32, 'maybe'), ('patch', '9' * 32, 'approve')):
            with self.assertRaises(A.Error): A.decide(src, item, dec, up)

    def test_failing_source_does_not_hide_others(self):
        A.register('broken', 'Broken', lambda: 1 / 0, lambda *a: '')
        items, problems = A.pending()
        self.assertEqual(len(items), 1); self.assertEqual(problems, ['Broken: could not be read (ZeroDivisionError)'])

    def web(self, post, sub, body=None, actor=ADMIN, origin='https://ops.example.com'):
        h = Handler({'X-HX-Approval': '1', 'Origin': origin, 'X-HX-Client': '192.0.2.10'}, body)
        A.web(h, post, '/updates/command/approvals/' + sub, actor, '/updates/command/', 'ops.example.com')
        return h

    def test_web(self):
        h = self.web(False, 'api/pending')
        self.assertEqual(h.out[0], 200); self.assertEqual(len(h.out[1]['items']), 1); self.assertIsNone(h.out[1]['stepup_until'])
        self.assertFalse(self.web(False, 'api/pending', actor={'user': 'vic', 'role': 'viewer'}).out[1]['can_decide'])
        body = {'source': 'patch', 'id': '2' * 32, 'decision': 'approve'}
        h = self.web(True, 'api/decide', body)
        self.assertEqual(h.out, (403, {'error': 'Confirm it is you first', 'need': 'stepup'}))
        with self.assertRaises(A.Error): self.web(True, 'api/decide', body, dict(ADMIN, stepup=time.time() + 60), 'https://evil.example.com')
        h = self.web(True, 'api/decide', body, dict(ADMIN, stepup=time.time() + 60))
        self.assertEqual(h.out[0], 200)
        # What the audit log records for the request: the decision, on what, and that it was confirmed.
        self.assertEqual(h.hx_body['name'], 'KB5000002 Feature update to Windows 11')
        self.assertEqual((h.hx_body['decision'], h.hx_body['confirmed_with']), ('approve', 'step-up'))
        with self.assertRaises(A.Error):
            A.web(Handler({}, body), True, '/updates/command/approvals/api/decide', ADMIN, '/updates/command/', 'ops.example.com')


    def test_decide_many(self):
        """HX APPROVALS 1.1: one step-up, each request decided on its own, one failure never stops the others."""
        A.register('requests', 'Four-eyes requests', lambda: [{'id': '7', 'title': 'Run script on FS01'}],
                   lambda item, decision, session: (_ for _ in ()).throw(A.Error('Someone else must decide')))
        items = [{'source': 'patch', 'id': '2' * 32}, {'source': 'requests', 'id': '7'}, {'source': 'patch', 'id': '9' * 32}]
        with self.assertRaises(A.StepUp):
            A.decide_many(items, 'approve', ADMIN)
        for bad in ([], [{'source': 'patch'}], items[:1] * 2, [{'source': 'patch', 'id': str(i)} for i in range(51)]):
            with self.assertRaises(A.Error):
                A.decide_many(bad, 'approve', dict(ADMIN, stepup=time.time() + 60))
        h = self.web(True, 'api/decide_many', {'items': items, 'decision': 'approve'}, dict(ADMIN, stepup=time.time() + 60))
        status, body = h.out
        self.assertEqual(status, 200)
        self.assertFalse(body['ok'])
        res = {r['id']: r for r in body['results']}
        self.assertIn('Approved', res['2' * 32]['result'])
        self.assertEqual(res['7']['error'], 'Someone else must decide')
        self.assertIn('no longer waiting', res['9' * 32]['error'])
        self.assertEqual((h.hx_body['count'], h.hx_body['confirmed_with']), (3, 'step-up'))
        self.assertEqual([x['ok'] for x in h.hx_body['items']], [True, False, False])
        h = self.web(True, 'api/decide_many', {'items': items[:1], 'decision': 'approve'})
        self.assertEqual(h.out[1]['need'], 'stepup')

    def test_command_lets_the_source_decide(self):
        cmd = (ROOT / 'src/command/command.py').read_text()
        self.assertIn("not in (PREFIX+'approvals/api/decide',PREFIX+'approvals/api/decide_many')", cmd)


class FourEyes(unittest.TestCase):
    """hxapprovals requests on the Approvals page, through a stand-in store with the same interface."""

    def setUp(self):
        class Store:
            Error = type('Error', (ValueError,), {})
            def __init__(self): self.reqs = {7: {'id': 7, 'created': 100.0, 'requester': 'bob', 'permission': 'scripts', 'hosts': ['FS01'], 'summary': 'Run script Cleanup on FS01'}}; self.calls = []
            def pending(self): return list(self.reqs.values())
            def decide(self, rid, decision, session, note=''):
                if self.reqs[rid]['requester'] == session['user']: raise self.Error('Someone else must decide on your own request')
                self.calls.append((rid, decision, session['user'], note)); del self.reqs[rid]
        self.store = Store()
        A.PROVIDERS.clear(); A.register('requests', 'Four-eyes requests', *A.four_eyes_provider(self.store))

    def test_listed_and_decided_with_the_session(self):
        items, _ = A.pending()
        self.assertEqual((items[0]['id'], items[0]['title'], items[0]['requested_by']), ('7', '#7 Run script Cleanup on FS01', 'bob'))
        with self.assertRaises(A.Error):
            A.decide('requests', '7', 'approve', {'user': 'bob', 'role': 'admin', 'stepup': time.time() + 60})
        A.decide('requests', '7', 'approve', dict(ADMIN, stepup=time.time() + 60))
        self.assertEqual(self.store.calls, [(7, 'approve', 'alice', 'Approvals page')])

    def test_read_only_cannot_decide(self):
        h = Handler({'X-HX-Approval': '1', 'Origin': 'https://ops.example.com'}, {'source': 'requests', 'id': '7', 'decision': 'approve'})
        A.web(h, True, '/updates/command/approvals/api/decide', {'user': 'vic', 'role': 'viewer', 'stepup': time.time() + 60}, '/updates/command/', 'ops.example.com')
        self.assertEqual(h.out[0], 403); self.assertEqual(self.store.calls, [])


@unittest.skipUnless(aiohttp, 'aiohttp not installed')
class StepUp(unittest.IsolatedAsyncioTestCase):
    """Identity's /auth/api/stepup against temporary state."""

    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory(); t = self.t = pathlib.Path(self.tmp.name)
        helpers.load_settings({'ops_url': 'https://ops.example.com', 'admin_networks': ['192.0.2.0/24']})
        (t / 'private.json').write_text(json.dumps({'admin_ipv4': ['192.0.2.0/24']}))
        sys.modules.pop('identity', None)
        import identity
        self.idm = identity
        self.patches = [mock.patch.object(identity, 'P', t), mock.patch.object(identity, 'PRIVATE', t / 'private.json'),
                        mock.patch.object(identity.shared, 'STATE', t / 'sessions.json')]
        for p in self.patches: p.start()
        self.secret = hx_totp.new_secret()
        users = {'alice': dict(identity.password_record('x' * 20), totp={'secret': self.secret, 'last': -1, 'recovery': [], 'created': 1}),
                 'vic': dict(identity.password_record('y' * 20), role='viewer', totp={'secret': self.secret, 'last': -1, 'recovery': [], 'created': 1}),
                 'sso': {'source': 'oidc', 'external': 'e1', 'enabled': True, 'role': 'admin'}}
        (t / 'users.json').write_text(json.dumps(users))
        now = time.time()
        self.tokens = {n: 't' * 42 + str(i) for i, n in enumerate(('alice', 'vic', 'sso', 'oldsso'))}
        sess = {hashlib.sha256(tok.encode()).hexdigest(): {'user': 'sso' if n == 'oldsso' else n, 'expires': now + 3600, 'mfa': True,
                'role': 'viewer' if n == 'vic' else 'admin', 'source': 'oidc' if 'sso' in n else 'local', 'issued': now - (3600 if n == 'oldsso' else 60)}
                for n, tok in self.tokens.items()}
        (t / 'sessions.json').write_text(json.dumps(sess))
        self.store = identity.Store()
        self.client = TestClient(TestServer(self.store.app())); await self.client.start_server()

    async def asyncTearDown(self):
        await self.client.close()
        for p in self.patches: p.stop()
        self.tmp.cleanup()

    async def stepup(self, who, code=None):
        self.store.fail_until = 0
        h = {'Host': 'ops.example.com', 'X-HX-Client': '192.0.2.10', 'X-HX-Transport': '192.0.2.10', 'Origin': 'https://ops.example.com',
             'Cookie': identity_session.COOKIE + '=' + self.tokens[who]}
        r = await self.client.post('/auth/api/stepup', json={'code': code}, headers=h)
        return r.status, (await r.json() if r.content_type == 'application/json' else await r.text())

    def session(self, who):
        return json.loads((self.t / 'sessions.json').read_text())[hashlib.sha256(self.tokens[who].encode()).hexdigest()]

    async def test_code(self):
        code = hx_totp.code_at(self.secret, int(time.time() // 30))
        st, d = await self.stepup('alice', '000000' if code != '000000' else '111111')
        self.assertEqual(st, 401); self.assertNotIn('stepup', self.session('alice'))
        st, d = await self.stepup('alice', code)
        self.assertEqual(st, 200, d); self.assertEqual(d['method'], 'two-factor code')
        self.assertGreater(self.session('alice')['stepup'], time.time() + 200)
        self.assertTrue(A.stepped_up(identity_session.identity({'Cookie': identity_session.COOKIE + '=' + self.tokens['alice']})))
        st, d = await self.stepup('alice', code)  # a code works once
        self.assertEqual(st, 401)

    async def test_read_only_refused(self):
        st, d = await self.stepup('vic', hx_totp.code_at(self.secret, int(time.time() // 30)))
        self.assertEqual(st, 403)

    async def test_single_sign_on_needs_a_recent_sign_in(self):
        st, d = await self.stepup('sso')
        self.assertEqual(st, 200, d); self.assertEqual(d['method'], 'recent single sign-on')
        st, d = await self.stepup('oldsso')
        self.assertEqual((st, d['need']), (401, 'signin'))


if __name__ == '__main__':
    unittest.main()
