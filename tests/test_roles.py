"""HX RMM ROLES 1.0.0: custom roles, device-group scope and four-eyes approval (hxrbac, hxapprovals, identity)."""
import hashlib, json, os, pathlib, re, secrets, sys, tempfile, time, unittest
from unittest import mock
import helpers
from helpers import ROOT

sys.path.insert(0, str(ROOT / 'src' / 'identity'))
import hxrbac, hxapprovals, hxaudit, hxgroups, identity_session  # noqa: E402

try:
    import aiohttp  # noqa: F401
    from aiohttp.test_utils import TestClient, TestServer
except ImportError:
    aiohttp = None

FLEET = {'schema': 1, 'agents': [{'name': n, 'kind': 'windows', 'os': 'Windows Server 2022'} for n in ('FS01', 'FS02', 'DC01', 'WS-101')]}
SCOPE = {1: ['FS01', 'FS02'], 2: ['DC01']}
resolve = lambda g: SCOPE[g] if g in SCOPE else (_ for _ in ()).throw(ValueError('Unknown group'))


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        self.patches = [mock.patch.object(hxrbac, 'ROLES_FILE', self.dir / 'roles.json'),
                        mock.patch.object(hxapprovals, 'DB', self.dir / 'approvals' / 'approvals.sqlite3'),
                        mock.patch.object(__import__('importlib').import_module('hxaudit'), 'record', self.audit)]
        for p in self.patches:
            p.start()
        self.records = []

    def tearDown(self):
        for p in self.patches:
            p.stop()

    def audit(self, service, action, actor='', client='', target='', result='ok', detail=None, wait=False):
        self.records.append((service, action, actor, target, result))

    def save(self, **roles):
        d = {'roles': roles, 'admin_approval': roles.pop('_admin', [])} if '_admin' in roles else {'roles': roles, 'admin_approval': []}
        hxrbac.ROLES_FILE.write_text(json.dumps(d))

    @staticmethod
    def role(perms, groups=None, approval=()):
        return {'name': 'R' + secrets.token_hex(3), 'description': '', 'permissions': list(perms), 'groups': groups, 'approval': list(approval)}


class Roles(Base):
    def test_builtin_roles(self):
        admin, viewer = {'user': 'ann', 'role': 'admin'}, {'user': 'vic', 'role': 'viewer'}
        self.assertTrue(all(hxrbac.can(admin, p, ['FS01']) for p in hxrbac.PERMISSIONS))
        self.assertFalse(any(hxrbac.can(viewer, p, ['FS01']) for p in hxrbac.PERMISSIONS))
        self.assertTrue(hxrbac.can({'user': 'old'}, 'settings'))           # sessions from before roles are Administrator
        self.assertFalse(hxrbac.can(admin, 'no-such-permission'))
        self.assertFalse(hxrbac.can(None, 'settings'))

    def test_custom_role_and_scope(self):
        self.save(c00000001=self.role(['remote', 'scripts'], groups=[1]), c00000002=self.role(['settings', 'commands']))
        helpdesk = {'user': 'hd', 'role': 'custom', 'role_id': 'c00000001'}
        ops = {'user': 'op', 'role': 'custom', 'role_id': 'c00000002'}
        self.assertTrue(hxrbac.can(helpdesk, 'scripts', ['FS01', 'fs02'], resolve))
        self.assertFalse(hxrbac.can(helpdesk, 'scripts', ['FS01', 'DC01'], resolve))   # one device outside the scope
        self.assertFalse(hxrbac.can(helpdesk, 'scripts', [], resolve))                 # a scoped role needs named devices
        self.assertFalse(hxrbac.can(helpdesk, 'commands', ['FS01'], resolve))
        self.assertTrue(hxrbac.can(ops, 'commands', [], resolve))
        self.assertTrue(hxrbac.can(ops, 'settings'))
        self.assertFalse(hxrbac.can(ops, 'remote', ['FS01']))
        self.assertFalse(hxrbac.read_only(helpdesk))
        self.assertFalse(identity_session.read_only(helpdesk))

    def test_unknown_or_deleted_role_is_read_only(self):
        self.save(c00000001=self.role(['settings']))
        for s in ({'user': 'x', 'role': 'custom', 'role_id': 'c0000000f'}, {'user': 'x', 'role': 'custom'}, {'user': 'x', 'role': 'owner'}):
            self.assertFalse(hxrbac.can(s, 'settings'))
            self.assertTrue(hxrbac.read_only(s))
            self.assertTrue(identity_session.read_only(s))
        hxrbac.ROLES_FILE.write_text('not json')   # damaged file: fail closed
        self.assertFalse(hxrbac.can({'user': 'x', 'role': 'custom', 'role_id': 'c00000001'}, 'settings'))
        self.assertEqual(hxrbac.gate({'user': 'ann', 'role': 'admin'}, 'command', '/updates/command/api/enable', {}).status, 403)

    def test_deleted_group_grants_nothing(self):
        self.save(c00000001=self.role(['remote'], groups=[9]))
        self.assertFalse(hxrbac.can({'user': 'x', 'role': 'custom', 'role_id': 'c00000001'}, 'remote', ['FS01'], resolve))

    def test_scope_reads_device_groups(self):
        hxgroups.DB = self.dir / 'groups.sqlite3'; hxgroups.FLEET = self.dir / 'fleet.json'
        hxgroups.FLEET.write_text(json.dumps(FLEET))
        gid = hxgroups.apply('group_save', {'name': 'File servers', 'kind': 'dynamic',
                                            'rules': {'match': 'all', 'conditions': [{'field': 'name', 'op': 'matches', 'value': 'FS*'}]}}, 'ann')['id']
        self.save(c00000001=self.role(['remote'], groups=[gid]))
        s = {'user': 'x', 'role': 'custom', 'role_id': 'c00000001'}
        self.assertTrue(hxrbac.can(s, 'remote', ['FS02']))
        self.assertFalse(hxrbac.can(s, 'remote', ['DC01']))

    def test_validate(self):
        ok = hxrbac.validate({'name': ' Help  desk ', 'permissions': ['scripts', 'remote'], 'groups': [2, 1], 'approval': ['scripts', 'restart']}, {})
        self.assertEqual(ok, {'name': 'Help desk', 'description': '', 'permissions': ['remote', 'scripts'], 'groups': [1, 2], 'clients': None, 'approval': ['scripts']})
        bad = [({'name': 'Administrator', 'permissions': []}, 'exists'),
               ({'name': 'X', 'permissions': ['root']}, 'Unknown permission'),
               ({'name': 'X', 'permissions': ['settings'], 'groups': [1]}, 'only hold device permissions'),
               ({'name': 'X', 'permissions': ['remote'], 'groups': [7]}, 'Unknown device group'),
               ({'name': 'X', 'permissions': ['remote'], 'groups': []}, '1 to 50'),
               ({'name': 'X', 'permissions': ['remote'], 'approval': ['remote']}, 'Four-eyes'),
               ({'name': '', 'permissions': []}, 'required')]
        for d, why in bad:
            with self.assertRaisesRegex(ValueError, why):
                hxrbac.validate(d, {'c00000001': {'name': 'Taken'}}, group_ids={1, 2})
        with self.assertRaisesRegex(ValueError, 'exists'):
            hxrbac.validate({'name': 'taken', 'permissions': []}, {'c00000001': {'name': 'Taken'}})
        hxrbac.validate({'name': 'Taken', 'permissions': []}, {'c00000001': {'name': 'Taken'}}, rid='c00000001')   # renaming itself

    def test_directory_best_role(self):
        self.save(c00000001=self.role([]), c00000002=self.role([]))
        self.assertEqual(hxrbac.best(['viewer', 'c00000002', 'c00000001']), 'c00000002')
        self.assertEqual(hxrbac.best(['c00000001', 'admin']), 'admin')
        self.assertEqual(hxrbac.best(['viewer', 'c0000000f']), 'viewer')
        self.assertIsNone(hxrbac.best(['c0000000f']))

    def test_session_validation(self):
        st = self.dir / 'sessions.json'
        tok = secrets.token_urlsafe(32); h = hashlib.sha256(tok.encode()).hexdigest()
        with mock.patch.object(identity_session, 'STATE', st):
            for s, ok in (({'role': 'custom', 'role_id': 'c0123abcd'}, True), ({'role': 'custom'}, False),
                          ({'role': 'custom', 'role_id': '../x'}, False), ({'role': 'root'}, False), ({'role': 'viewer'}, True)):
                st.write_text(json.dumps({h: dict(s, user='bob', expires=time.time() + 60)}))
                self.assertEqual(bool(identity_session.identity({'Cookie': identity_session.COOKIE + '=' + tok})), ok, s)

    def test_service_copies_match(self):
        want = (ROOT / 'src/identity/identity_session.py').read_text()
        for d in ('command', 'ops', 'remote', 'update-center'):
            self.assertEqual((ROOT / 'src' / d / 'identity_session.py').read_text(), want, d)


class Routes(Base):
    """Every changing route maps to a permission, and a limited role is refused everything else."""

    def routes(self):
        out = []
        cmd = (ROOT / 'src/command/command.py').read_text()
        out += [('command', '/updates/command/' + m) for m in re.findall(r"post and p(?:==| in \()PREFIX\+'(api/[a-z/]+)'", cmd)]
        out += [('command', '/updates/command/' + m) for m in re.findall(r"PREFIX\+'(api/enrollment/(?:enable|disable))'", cmd)]
        out.append(('command', '/updates/command/api/compliance/endpoints'))
        pc = (ROOT / 'src/command/patch_center.py').read_text()
        ops = re.findall(r"path == '([a-z_]+)'", pc[pc.index('def api('):]) + ['action', 'action_delete', 'action_test', 'action_retry', 'action_resolve']
        ops = sorted(set(ops))
        self.assertGreaterEqual(len(ops), 13)
        for op in ops:
            self.assertIn(op, hxrbac.PATCH, 'Patch Center route without a permission: ' + op)
            out.append(('command', '/updates/command/patches/api/' + op))
        out += [('command', '/updates/command/maintenance/api/x'), ('command', '/updates/command/integrations/api/x')]
        sl = (ROOT / 'src/remote/script_library.py').read_text()
        posts = re.findall(r"\('([a-z/]+)', (?:save_script|delete_script|save_group|delete_group|start|cancel|restore|import_starter)\)", sl)
        self.assertEqual(len(posts), 8)
        for x in posts:
            self.assertIn(x, hxrbac.SCRIPTS)
            out.append(('remote', '/updates/remote/scripts/api/' + x))
        out += [('remote', '/updates/remote/scripts/api/vault'), ('remote', '/updates/remote/scripts/api/vault/delete'), ('ops', '/api/docs'),
                ('ops', '/api/docs/upload?host=FS01'), ('ops', '/api/automation')]
        out += [('remote', '/updates/remote/ws'), ('remote', '/updates/remote/desktop/ws'), ('ops', '/api/groups'), ('ops', '/api/proxmox'),
                ('update-center', '/updates/api/backup'), ('update-center', '/updates/api/notifications'), ('identity', '/auth/api/change')]
        return out

    def test_limited_role_walk(self):
        self.save(c00000001=self.role(['scripts'], groups=[1]))
        s = {'user': 'hd', 'role': 'custom', 'role_id': 'c00000001'}
        allowed = []
        for service, path in self.routes():
            body = {'host': 'FS01', 'hosts': ['FS01'], 'script': '0123456789abcdef'}
            r = hxrbac.gate(s, service, path, body, query={'host': 'FS01'}, resolve=resolve)
            perm = hxrbac.classify(service, path, body)[0]
            self.assertIn(perm, list(hxrbac.PERMISSIONS) + ['admin'])
            if r is None:
                allowed.append(path)
            else:
                self.assertEqual(r.status, 403, (path, r))
        self.assertEqual(sorted(allowed), ['/updates/command/patches/api/action_resolve', '/updates/command/patches/api/action_retry',
                                           '/updates/command/patches/api/action_test',
                                           '/updates/remote/scripts/api/run', '/updates/remote/scripts/api/run/cancel'])
        # Cancelling a run needs the permission but names no devices.
        self.assertIsNone(hxrbac.gate(s, 'remote', '/updates/remote/scripts/api/run/cancel', {'run': 'x'}, resolve=resolve))
        self.assertEqual(hxrbac.gate(s, 'command', '/updates/command/patches/api/cancel', {'run': 'x'}, resolve=resolve).status, 403)
        # Outside its device groups, or without naming devices, the same role is refused.
        self.assertEqual(hxrbac.gate(s, 'remote', '/updates/remote/scripts/api/run', {'hosts': ['DC01']}, resolve=resolve).status, 403)
        self.assertEqual(hxrbac.gate(s, 'remote', '/updates/remote/scripts/api/run', {}, resolve=resolve).status, 403)

    def test_viewer_and_admin_walk(self):
        for service, path in self.routes():
            self.assertEqual(hxrbac.gate({'user': 'v', 'role': 'viewer'}, service, path, {}).status, 403)
            self.assertIsNone(hxrbac.gate({'user': 'a', 'role': 'admin'}, service, path, {'hosts': ['FS01']}))

    def test_unknown_route_needs_settings(self):
        self.assertEqual(hxrbac.classify('command', '/updates/command/api/new-thing', {}), ('settings', []))
        self.assertEqual(hxrbac.classify('remote', '/updates/remote/scripts/api/new', {}), ('settings', []))
        self.assertEqual(hxrbac.classify('mystery', '/x', {}), ('settings', []))

    def test_command_and_patch_hosts(self):
        self.assertEqual(hxrbac.classify('command', '/updates/command/api/run', {'host': 'FS01', 'action': 'diagnostics'}), ('commands', ['FS01']))
        self.assertEqual(hxrbac.classify('command', '/updates/command/patches/api/install', {'hosts': ['FS01', 'FS02']}), ('patch.install', ['FS01', 'FS02']))
        self.assertEqual(hxrbac.classify('command', '/updates/command/patches/api/reboot', {'host': 'FS01'}), ('restart', ['FS01']))
        self.assertEqual(hxrbac.classify('command', '/updates/command/patches/api/approve', {'hosts': ['FS01']}), ('patch.approve', []))
        self.assertEqual(hxrbac.classify('remote', '/updates/remote/ws', None, {'host': 'FS01'}), ('remote', ['FS01']))


class FourEyes(Base):
    RUN = '/updates/remote/scripts/api/run'

    def setUp(self):
        super().setUp()
        self.save(c00000001=self.role(['scripts'], groups=[1], approval=['scripts']), c00000002=self.role(['scripts'], groups=[2]),
                  c00000003=self.role(['scripts']), _admin=[])
        self.req = {'user': 'hd', 'role': 'custom', 'role_id': 'c00000001'}
        self.other_scope = {'user': 'dc', 'role': 'custom', 'role_id': 'c00000002'}
        self.approver = {'user': 'lead', 'role': 'custom', 'role_id': 'c00000003'}
        self.body = {'script': '0123456789abcdef', 'hosts': ['FS01'], 'timeout': 60, 'confirm': True}

    def gate(self, s, body=None):
        return hxrbac.gate(s, 'remote', self.RUN, body or self.body, client='192.0.2.10', resolve=resolve)

    def can(self, s, perm, hosts):
        return hxrbac.can(s, perm, hosts, resolve)

    def test_flow(self):
        r = self.gate(self.req)
        self.assertEqual(r.status, 409); rid = r.approval
        self.assertIn('#%d' % rid, r.message)
        self.assertEqual(self.gate(self.req).approval, rid)                    # asking again files nothing new
        self.assertEqual(len(hxapprovals.pending()), 1)
        p = hxapprovals.pending()[0]
        self.assertEqual((p['requester'], p['permission'], p['hosts'], p['client']), ('hd', 'scripts', ['FS01'], '192.0.2.10'))
        with self.assertRaisesRegex(hxapprovals.Error, 'Someone else'):
            hxapprovals.decide(rid, 'approve', self.req, can=self.can)          # not your own request
        with self.assertRaisesRegex(hxapprovals.Error, 'does not allow'):
            hxapprovals.decide(rid, 'approve', self.other_scope, can=self.can)  # FS01 is outside their scope
        with self.assertRaisesRegex(hxapprovals.Error, 'does not allow'):
            hxapprovals.decide(rid, 'approve', {'user': 'v', 'role': 'viewer'}, can=self.can)
        with self.assertRaisesRegex(hxapprovals.Error, 'Only the person'):
            hxapprovals.decide(rid, 'withdraw', self.approver, can=self.can)
        self.assertEqual(hxapprovals.decide(rid, 'approve', self.approver, can=self.can)['state'], 'approved')
        with self.assertRaisesRegex(hxapprovals.Error, 'already approved'):
            hxapprovals.decide(rid, 'decline', {'user': 'admin', 'role': 'admin'}, can=self.can)
        # A different body (another device, another script) does not use the approval.
        self.assertEqual(self.gate(self.req, dict(self.body, hosts=['FS02'])).status, 409)
        self.assertIsNone(self.gate(self.req))                                  # runs once
        self.assertEqual(self.gate(self.req).status, 409)                       # and needs a new approval after that
        self.assertEqual(hxapprovals.listing(10)[-1]['state'], 'used')
        actions = [x[1] for x in self.records]
        for a in ('approval.request', 'approval.approve', 'approval.use'):
            self.assertIn(a, actions)

    def test_other_user_cannot_use_it(self):
        rid = self.gate(self.req).approval
        hxapprovals.decide(rid, 'approve', self.approver, can=self.can)
        twin = {'user': 'hd2', 'role': 'custom', 'role_id': 'c00000001'}
        self.assertEqual(self.gate(twin).status, 409)
        self.assertNotEqual(self.gate(twin).approval, rid)

    def test_decline_and_expiry(self):
        rid = self.gate(self.req).approval
        self.assertEqual(hxapprovals.decide(rid, 'decline', self.approver, 'not today', can=self.can)['note'], 'not today')
        self.assertNotEqual(self.gate(self.req).approval, rid)                # a fresh request
        rid2 = self.gate(self.req).approval
        hxapprovals.decide(rid2, 'approve', self.approver, can=self.can)
        with hxapprovals.db() as c:
            c.execute('UPDATE requests SET decided_at=decided_at-? WHERE id=?', (hxapprovals.APPROVED_TTL + 5, rid2))
        self.assertEqual(self.gate(self.req).status, 409)                       # the approval ran out
        self.assertEqual({r['id']: r['state'] for r in hxapprovals.listing()}[rid2], 'expired')

    def test_admin_four_eyes(self):
        self.save(_admin=['patch.install'])
        a, b = {'user': 'ann', 'role': 'admin'}, {'user': 'bo', 'role': 'admin'}
        path, body = '/updates/command/patches/api/install', {'hosts': ['FS01'], 'confirm': True, 'reboot': 'never'}
        r = hxrbac.gate(a, 'command', path, body)
        self.assertEqual(r.status, 409)
        self.assertIsNone(hxrbac.gate(a, 'command', '/updates/command/patches/api/reboot', {'host': 'FS01', 'confirm': True}))   # restart is not on the list
        hxapprovals.decide(r.approval, 'approve', b)
        self.assertIsNone(hxrbac.gate(a, 'command', path, body))

    def test_store_unreachable_fails_closed(self):
        class Broken:
            def use(*a): raise OSError('read-only file system')
        self.assertEqual(hxrbac.gate(self.req, 'remote', self.RUN, self.body, resolve=resolve, approvals=Broken).status, 503)


@unittest.skipUnless(aiohttp, 'aiohttp not installed')
class IdentityApi(unittest.IsolatedAsyncioTestCase):
    """Users > Roles and Users > Approvals through the identity service."""

    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory(); t = self.t = pathlib.Path(self.tmp.name)
        helpers.load_settings({'ops_url': 'https://ops.example.com', 'admin_networks': ['192.0.2.0/24']})
        (t / 'private.json').write_text(json.dumps({'admin_ipv4': ['192.0.2.0/24']}))
        sys.modules.pop('identity', None)
        import identity, hxdirectory as DIR, hxoidc as OIDC
        self.idm = identity
        self.records = []
        self.patches = [mock.patch.object(identity, 'P', t), mock.patch.object(identity, 'PRIVATE', t / 'private.json'),
                        mock.patch.object(identity.shared, 'STATE', t / 'sessions.json'),
                        mock.patch.object(DIR, 'PATH', t / 'directory' / 'directory.json'),
                        mock.patch.object(OIDC, 'PATH', t / 'directory' / 'oidc.json'),
                        mock.patch.object(hxrbac, 'ROLES_FILE', t / 'roles.json'),
                        mock.patch.object(hxapprovals, 'DB', t / 'approvals.sqlite3'),
                        mock.patch.object(hxgroups, 'DB', t / 'groups.sqlite3'), mock.patch.object(hxgroups, 'FLEET', t / 'fleet.json'),
                        mock.patch.object(identity.hxaudit, 'record', lambda *a, **k: self.records.append(a[:5]))]
        for x in self.patches:
            x.start()
        (t / 'fleet.json').write_text(json.dumps(FLEET))
        self.gid = hxgroups.apply('group_save', {'name': 'File servers', 'kind': 'static', 'members': ['FS01', 'FS02']}, 'ann')['id']
        rec = identity.password_record('x' * 20)
        (t / 'users.json').write_text(json.dumps({'ann': dict(rec, role='admin'), 'bo': dict(rec, role='viewer'), 'cy': dict(rec, role='viewer')}))
        (t / 'sessions.json').write_text('{}')
        self.tokens = {}
        for u, role in (('ann', 'admin'), ('bo', 'viewer'), ('cy', 'viewer')):
            self.login(u, {'role': role})
        self.store = identity.Store()
        self.client = TestClient(TestServer(self.store.app()))
        await self.client.start_server()

    async def asyncTearDown(self):
        await self.client.close()
        for x in self.patches:
            x.stop()
        self.tmp.cleanup()

    def login(self, user, role):
        s = json.loads((self.t / 'sessions.json').read_text())
        tok = secrets.token_urlsafe(32); self.tokens[user] = tok
        s[hashlib.sha256(tok.encode()).hexdigest()] = dict(role, user=user, expires=time.time() + 600, mfa=True, source='local')
        (self.t / 'sessions.json').write_text(json.dumps(s))

    def h(self, user):
        return {'Host': 'ops.example.com', 'X-HX-Client': '192.0.2.10', 'X-HX-Transport': '192.0.2.10', 'Origin': 'https://ops.example.com',
                'Cookie': identity_session.COOKIE + '=' + self.tokens[user]}

    async def post(self, user, path, d):
        r = await self.client.post('/auth/api/' + path, json=d, headers=self.h(user))
        return r.status, (await r.json() if r.status == 200 else await r.text())

    async def test_roles_and_approvals(self):
        role = {'name': 'Help desk', 'permissions': ['remote', 'scripts'], 'groups': [self.gid], 'approval': ['scripts']}
        st, body = await self.post('bo', 'roles', {'action': 'save', 'role': role})
        self.assertEqual(st, 403)                                             # only an Administrator manages roles
        st, body = await self.post('ann', 'roles', {'action': 'save', 'role': role})
        self.assertEqual(st, 200, body)
        rid = next(iter(hxrbac.load()['roles']))
        self.assertIn(('identity', 'role.create', 'ann', '192.0.2.10', 'Help desk'), self.records)
        r = await self.client.get('/auth/api/roles', headers=self.h('bo'))
        d = await r.json()
        self.assertFalse(d['can_edit'])
        self.assertEqual(d['groups'][0]['name'], 'File servers')
        self.assertEqual([x['name'] for x in d['roles']], ['Administrator', 'Read-only', 'Help desk'])
        # Give bo the role: the role change ends bo's sessions; bo signs in again with the custom role.
        st, body = await self.post('ann', 'change', {'username': 'bo', 'action': 'role', 'role': rid})
        self.assertEqual(st, 200, body)
        self.assertEqual(json.loads((self.t / 'users.json').read_text())['bo']['role'], rid)
        r = await self.client.get('/auth/api/me', headers=self.h('bo'))
        self.assertEqual(r.status, 401)
        self.login('bo', {'role': 'custom', 'role_id': rid})
        me = await (await self.client.get('/auth/api/me', headers=self.h('bo'))).json()
        self.assertEqual((me['role_name'], me['permissions'], me['read_only'], me['admin']), ('Help desk', ['remote', 'scripts'], False, False))
        # A custom role is not an Administrator: users, roles and sign-in stay refused.
        self.assertEqual((await self.post('bo', 'change', {'username': 'cy', 'action': 'role', 'role': 'admin'}))[0], 403)
        self.assertEqual((await self.client.get('/auth/api/directory', headers=self.h('bo'))).status, 403)
        # A script run by bo waits for approval; cy (Read-only) cannot approve it, ann can.
        sess = identity_session.identity(self.h('bo'))
        refusal = hxrbac.gate(sess, 'remote', '/updates/remote/scripts/api/run', {'script': 'a' * 16, 'hosts': ['FS01']})
        self.assertEqual(refusal.status, 409)
        lst = await (await self.client.get('/auth/api/approvals', headers=self.h('cy'))).json()
        self.assertFalse(lst['requests'][0]['can_decide'])
        self.assertEqual((await self.post('cy', 'approvals', {'id': refusal.approval, 'decision': 'approve'}))[0], 400)
        self.assertEqual((await self.post('bo', 'approvals', {'id': refusal.approval, 'decision': 'approve'}))[0], 400)
        lst = await (await self.client.get('/auth/api/approvals', headers=self.h('ann'))).json()
        self.assertTrue(lst['requests'][0]['can_decide'])
        st, body = await self.post('ann', 'approvals', {'id': refusal.approval, 'decision': 'approve'})
        self.assertEqual((st, body['request']['state']), (200, 'approved'))
        self.assertIsNone(hxrbac.gate(sess, 'remote', '/updates/remote/scripts/api/run', {'script': 'a' * 16, 'hosts': ['FS01']}))
        # Changing what the role allows ends the sessions of its people.
        st, body = await self.post('ann', 'roles', {'action': 'save', 'id': rid, 'role': dict(role, permissions=['remote'], approval=[])})
        self.assertEqual(st, 200, body)
        self.assertEqual((await self.client.get('/auth/api/me', headers=self.h('bo'))).status, 401)
        self.assertTrue(any(x[1] == 'role.update' for x in self.records))
        # A role in use cannot be deleted.
        st, body = await self.post('ann', 'roles', {'action': 'delete', 'id': rid})
        self.assertEqual(st, 400); self.assertIn('bo', body)
        await self.post('ann', 'change', {'username': 'bo', 'action': 'role', 'role': 'viewer'})
        self.assertEqual((await self.post('ann', 'roles', {'action': 'delete', 'id': rid}))[0], 200)
        self.assertEqual(hxrbac.load()['roles'], {})

    async def test_scoped_role_refuses_server_permissions(self):
        st, body = await self.post('ann', 'roles', {'action': 'save', 'role': {'name': 'X', 'permissions': ['settings'], 'groups': [self.gid]}})
        self.assertEqual(st, 400); self.assertIn('device permissions', body)
        st, body = await self.post('ann', 'roles', {'action': 'save', 'role': {'name': 'X', 'permissions': ['remote'], 'groups': [999]}})
        self.assertEqual(st, 400); self.assertIn('Unknown device group', body)


if __name__ == '__main__':
    unittest.main()
