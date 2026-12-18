"""HX LOCAL ADMIN PASSWORDS 1.0.0: local administrator password rotation (LAPS-style).

The password store (hxlaps), the policy, the permissions, the broker routes end to end (the Linux device program
really runs, with stand-ins for chpasswd and useradd), the order of a change (stored before the device is asked; a
change the device did not confirm is kept as unconfirmed), the automatic round, and the Windows program under
PowerShell with a stand-in for the local accounts (when pwsh is installed).
"""
import asyncio, base64, json, os, pathlib, re, secrets, shutil, sqlite3, subprocess, sys, tempfile, time, unittest
from unittest import mock
import helpers
from helpers import ROOT

sys.path.insert(0, str(ROOT / 'src' / 'remote'))
import hxrbac, hxapprovals, hxvault, hxlaps  # noqa: E402

try:
    import aiohttp  # noqa: F401
    from aiohttp import web
    from aiohttp.test_utils import TestClient, TestServer
    import device_tools as DT
    import local_admin as LA
except ImportError:
    aiohttp = None

PWSH = shutil.which('pwsh') or ('/opt/pwsh/pwsh' if os.path.exists('/opt/pwsh/pwsh') else None)
API = '/updates/remote/laps/api/'
ME = 'ann @ 192.0.2.10'


class Store(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        self.patches = [mock.patch.object(hxvault, 'KEY', self.dir / 'vault.key'), mock.patch.object(hxlaps, 'DB', self.dir / 'vault' / 'laps.sqlite3')]
        for p in self.patches:
            p.start()
        hxvault.KEY.write_text(secrets.token_hex(32) + '\n')
        self.reads = []

    def tearDown(self):
        for p in self.patches:
            p.stop()
        shutil.rmtree(self.dir, ignore_errors=True)

    def audit(self, actor, client, host, detail):
        self.reads.append((actor, client, host, detail))
        return True

    def test_generate(self):
        seen = set()
        for n in (14, 20, 64):
            for _ in range(50):
                pw = hxlaps.generate(n)
                self.assertEqual(len(pw), n)
                self.assertTrue(any(c.islower() for c in pw) and any(c.isupper() for c in pw) and any(c.isdigit() for c in pw))
                self.assertTrue(any(c in hxlaps.SYMBOLS for c in pw))
                self.assertFalse(set(pw) & set('0O1lIo:\'"`$\\ \n'))
                seen.add(pw)
        self.assertEqual(len(seen), 150)
        for bad in (13, 65, '20', None):
            with self.assertRaises(hxlaps.Error):
                hxlaps.generate(bad)

    def test_change_is_stored_first_then_confirmed(self):
        pw1, pw2 = hxlaps.generate(), hxlaps.generate()
        r1 = hxlaps.begin('fs01', 'windows', '', pw1, 'system', 'first')
        self.assertNotIn(pw1.encode(), hxlaps.DB.read_bytes())
        self.assertEqual(hxlaps.value_of('FS01', r1), pw1)
        with self.assertRaisesRegex(hxlaps.Error, 'already running'):
            hxlaps.begin('FS01', 'windows', '', pw2, 'system', 'manual')
        self.assertIsNone(hxlaps.current('FS01'))
        hxlaps.confirm('FS01', r1, 'Admin')
        cur = hxlaps.current('FS01')
        self.assertEqual((cur['id'], cur['account'], cur['state']), (r1, 'Admin', 'current'))
        self.assertFalse(set(cur) & {'password', 'ct', 'salt', 'mac'})
        r2 = hxlaps.begin('FS01', 'windows', '', pw2, ME, 'manual')
        hxlaps.confirm('FS01', r2)
        states = {r['id']: r['state'] for r in hxlaps.listing()}
        self.assertEqual(states, {r1: 'previous', r2: 'current'})
        with self.assertRaisesRegex(hxlaps.Error, 'not found'):
            hxlaps.value_of('FS01', r2)   # only a pending password is handed to a device program
        got = hxlaps.reveal('FS01', r1, ME, '192.0.2.10', audit=self.audit)
        self.assertEqual(got['password'], pw1)
        self.assertEqual(self.reads, [(ME, '192.0.2.10', 'FS01', {'id': r1, 'account': 'Admin', 'state': 'previous'})])
        self.assertEqual(hxlaps.listing()[1]['reveals'], 1)
        with self.assertRaisesRegex(hxlaps.Error, 'audit log'):
            hxlaps.reveal('FS01', r2, ME, '', audit=lambda *a: False)
        with self.assertRaisesRegex(hxlaps.Error, 'not found'):
            hxlaps.reveal('WS-101', r2, ME, '', audit=self.audit)   # another device's id
        with self.assertRaisesRegex(hxlaps.Error, 'cannot be deleted'):
            hxlaps.delete('FS01', r2)
        hxlaps.delete('FS01', r1)
        self.assertEqual([r['id'] for r in hxlaps.listing()], [r2])

    def test_failed_and_unconfirmed_changes(self):
        old, new, lost = hxlaps.generate(), hxlaps.generate(), hxlaps.generate()
        r1 = hxlaps.begin('FS01', 'linux', 'root', old, 'system', 'first')
        hxlaps.confirm('FS01', r1)
        r2 = hxlaps.begin('FS01', 'linux', 'root', new, 'system', 'schedule')
        hxlaps.failed('FS01', r2, 'chpasswd failed')
        self.assertEqual([r['id'] for r in hxlaps.listing()], [r1])   # the device said no: the new password is gone
        self.assertFalse(hxlaps.devices()['FS01']['ok'])
        r3 = hxlaps.begin('FS01', 'linux', 'root', lost, 'system', 'schedule')
        hxlaps.unconfirmed('FS01', r3, 'No answer from the device within 180 seconds')
        states = {r['id']: r['state'] for r in hxlaps.listing()}
        self.assertEqual(states, {r1: 'current', r3: 'unconfirmed'})   # both kept: either may be in use
        self.assertEqual(hxlaps.reveal('FS01', r3, ME, '', audit=self.audit)['password'], lost)
        r4 = hxlaps.begin('FS01', 'linux', 'root', hxlaps.generate(), 'system', 'manual')
        self.assertEqual(hxlaps.recover(), 1)   # the service stopped during a change
        self.assertEqual({r['id']: r['state'] for r in hxlaps.listing()}[r4], 'unconfirmed')
        r5 = hxlaps.begin('FS01', 'linux', 'root', hxlaps.generate(), 'system', 'manual')
        hxlaps.confirm('FS01', r5)
        states = {r['id']: r['state'] for r in hxlaps.listing()}
        self.assertEqual(states, {r1: 'previous', r3: 'previous', r4: 'previous', r5: 'current'})

    def test_seal_binds_device_and_row(self):
        a = hxlaps.begin('FS01', 'linux', 'root', hxlaps.generate(), 'system', 'first')
        b = hxlaps.begin('FS02', 'linux', 'root', hxlaps.generate(), 'system', 'first')
        hxlaps.confirm('FS01', a); hxlaps.confirm('FS02', b)
        c = sqlite3.connect(hxlaps.DB)
        c.execute('UPDATE passwords SET host=? WHERE id=?', ('FS02', a)); c.commit(); c.close()
        with self.assertRaisesRegex(hxlaps.Error, 'damaged'):
            hxlaps.reveal('FS02', a, ME, '', audit=self.audit)
        self.assertEqual(len(hxlaps.check()), 1)
        hxvault.KEY.write_text(secrets.token_hex(32))
        self.assertIn('does not belong', hxlaps.status()['problem'])
        self.assertIn('does not belong', hxlaps.pair_problem())

    def test_policy(self):
        self.assertEqual(hxlaps.policy(), hxlaps.DEFAULTS)
        self.assertFalse(hxlaps.DEFAULTS['enabled'])   # nothing changes on devices until an Administrator turns it on
        p = hxlaps.save_policy({'enabled': True, 'days': 14, 'groups': [3, 1, 3], 'windows_account': 'hxadmin', 'platforms': ['linux', 'windows']}, ME)
        self.assertEqual((p['days'], p['groups'], p['platforms'], p['linux_account']), (14, [1, 3], ['windows', 'linux'], 'root'))
        self.assertEqual(hxlaps.policy(), p)
        self.assertEqual(hxlaps.policy_saved()['saved_by'], ME)
        for bad in ({'days': 0}, {'length': 12}, {'platforms': ['macos']}, {'windows_account': 'a' * 21}, {'windows_account': 'x"; rm'},
                    {'linux_account': 'Root'}, {'linux_account': ''}, {'enabled': 'yes'}, {'after_reveal_hours': 200}, {'groups': ['1']}, {'script': 1}):
            with self.assertRaises(hxlaps.Error, msg=bad):
                hxlaps.policy_of(bad)
        self.assertEqual(hxlaps.policy_of({'windows_account': ''})['windows_account'], '')

    def test_due(self):
        pol = dict(hxlaps.DEFAULTS, enabled=True, days=30, after_reveal_hours=24)
        now = time.time()
        self.assertEqual(hxlaps.due('FS01', pol, now), 'first')
        self.assertIsNone(hxlaps.due('FS01', dict(pol, enabled=False), now))
        self.assertIsNone(hxlaps.due('FS01', pol, now, managed=False))
        r = hxlaps.begin('FS01', 'windows', '', hxlaps.generate(), 'system', 'first', now=now - 31 * 86400)
        hxlaps.confirm('FS01', r, now=now - 31 * 86400)
        self.assertEqual(hxlaps.due('FS01', pol, now), 'schedule')
        self.assertIsNone(hxlaps.due('FS01', pol, now - 2 * 86400))
        hxlaps.reveal('FS01', r, ME, '', audit=self.audit, now=now - 25 * 3600)
        self.assertEqual(hxlaps.due('FS01', dict(pol, enabled=False), now), 'after_reveal')   # applies with the schedule off too
        self.assertIsNone(hxlaps.due('FS01', dict(pol, enabled=False, after_reveal_hours=0), now))
        hxlaps.failed('FS01', None, 'Offline', now=now - 3600)
        self.assertIsNone(hxlaps.due('FS01', pol, now))                 # failed an hour ago: wait
        self.assertEqual(hxlaps.due('FS01', pol, now + 6 * 3600), 'after_reveal')
        hxlaps.failed('WS-101', None, 'domain controller', skipped=True, now=now - 86400)
        self.assertIsNone(hxlaps.due('WS-101', pol, now))
        self.assertEqual(hxlaps.due('WS-101', pol, now + 7 * 86400), 'first')

    def test_cli_never_prints_passwords(self):
        pw = hxlaps.generate()
        hxlaps.confirm('FS01', hxlaps.begin('FS01', 'linux', 'root', pw, 'system', 'first'))
        import io, contextlib
        for cmd in (['status'], ['list'], ['check']):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(hxlaps.main(cmd), 0)
            self.assertNotIn(pw, out.getvalue())
        self.assertIn('FS01', out.getvalue() + hxlaps.listing()[0]['host'])


class Permissions(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        self.patches = [mock.patch.object(hxrbac, 'ROLES_FILE', self.dir / 'roles.json'), mock.patch.object(hxapprovals, 'DB', self.dir / 'approvals.sqlite3'),
                        mock.patch.object(hxrbac, 'scope_hosts', lambda groups, resolve=None: {'FS01'})]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_classify(self):
        c = lambda path, body: hxrbac.classify('remote', API + path, body)
        self.assertEqual(c('status', {'host': 'FS01'}), ('laps', ['FS01']))
        self.assertEqual(c('rotate', {'host': 'FS01'}), ('laps.rotate', ['FS01']))
        self.assertEqual(c('reveal', {'host': 'FS01', 'id': 1}), ('laps.reveal', ['FS01']))
        self.assertEqual(c('list', {}), ('laps', hxrbac.STOP))
        for admin in ('policy', 'delete', 'nope'):
            self.assertEqual(c(admin, {'host': 'FS01'}), ('admin', []), admin)
        for p in ('laps', 'laps.rotate', 'laps.reveal'):
            self.assertEqual(hxrbac.PERMISSIONS[p][1], 'device')
        self.assertIn('laps.rotate', hxrbac.APPROVABLE)
        self.assertIn('laps.reveal', hxrbac.APPROVABLE)
        self.assertNotIn('laps', hxrbac.APPROVABLE)

    def test_gate(self):
        role = lambda perms, approval=(), groups=None: {'name': 'R' + perms[0], 'description': '', 'permissions': perms, 'groups': groups, 'clients': None, 'approval': list(approval)}
        (self.dir / 'roles.json').write_text(json.dumps({'roles': {'c00000001': role(['laps']), 'c00000002': role(['laps', 'laps.reveal'], ['laps.reveal']),
                                                                   'c00000003': role(['laps', 'laps.rotate'], groups=[1])}, 'admin_approval': []}))
        look = {'user': 'lou', 'role': 'custom', 'role_id': 'c00000001'}
        keys = {'user': 'kim', 'role': 'custom', 'role_id': 'c00000002'}
        site = {'user': 'sam', 'role': 'custom', 'role_id': 'c00000003'}
        self.assertIsNone(hxrbac.gate(look, 'remote', API + 'status', {'host': 'FS01'}))
        self.assertIn('Change local admin passwords', hxrbac.gate(look, 'remote', API + 'rotate', {'host': 'FS01'}).message)
        self.assertIn('Show local admin passwords', hxrbac.gate(look, 'remote', API + 'reveal', {'host': 'FS01', 'id': 1}).message)
        self.assertEqual(hxrbac.gate(keys, 'remote', API + 'reveal', {'host': 'FS01', 'id': 1}).status, 409)   # four-eyes
        self.assertEqual(hxrbac.gate(keys, 'remote', API + 'policy', {'policy': {}}).status, 403)
        self.assertIsNone(hxrbac.gate(site, 'remote', API + 'rotate', {'host': 'FS01'}))
        self.assertEqual(hxrbac.gate(site, 'remote', API + 'rotate', {'host': 'FS02'}).status, 403)   # outside its groups
        self.assertIsNone(hxrbac.gate({'user': 'a', 'role': 'admin'}, 'remote', API + 'policy', {'policy': {}}))
        self.assertEqual(hxrbac.gate({'user': 'v', 'role': 'viewer'}, 'remote', API + 'status', {'host': 'FS01'}).status, 403)

    def test_wiring(self):
        b = (ROOT / 'src/remote/broker.py').read_text()
        self.assertIn('local_admin.routes(a,PREFIX,self,globals(),lib)', b)
        self.assertIn("elif sub.startswith('laps/api/'):ok=True", b)
        ops = (ROOT / 'src/ops/ops4.py').read_text()
        self.assertIn("FILES['/laps.js']", ops)
        self.assertIn("FILES['/laps.css']", ops)
        html = (ROOT / 'src/ops/web/index.html').read_text()
        self.assertIn('<div id="hd-endsec"></div><div id="hd-laps"></div>', html)
        self.assertIn('<section id="local-admin" class="page" hidden>', html)
        self.assertIn('src="/laps.js', html)
        # In the sidebar's Security group, and the page has one header only.
        group = re.search(r'<div class="hx-group-content" id="hx-group-protection">(.*?)</div></div></div>', html).group(1)
        self.assertIn('<a href="#local-admin" data-tab="local-admin"><span>Local admin passwords</span></a>', group)
        page = re.search(r'<section id="local-admin".*?</section>', html).group(0)
        self.assertEqual(page.count('class="pagehead"'), 1)
        self.assertEqual(page.count('<h1>'), 1)
        self.assertTrue(os.access(ROOT / 'packaging/bin/hxlaps', os.X_OK))
        self.assertIn('hxlaps.pair_problem', (ROOT / 'src/common/hxbackup.py').read_text())
        self.assertTrue((ROOT / 'docs/LOCAL-ADMIN-PASSWORDS.md').exists())

    def test_frontend_shows_device_text_as_text(self):
        js = (ROOT / 'src/ops/web/laps.js').read_text()
        for bad in ('innerHTML', 'insertAdjacentHTML', 'outerHTML', 'eval('):
            self.assertNotIn(bad, js)
        self.assertIn("'/updates/remote/laps/api/'", js)
        self.assertIn('data-hx-change', js)
        self.assertFalse(re.search(r"call\('[a-z]+', \{[^}]*password", js))   # the browser never sends a password


def local_linux_args(size, timeout):
    return ['/bin/bash', '-c', 'f=$(mktemp) || exit 125; head -c %d >"$f"; timeout %d /bin/bash "$f" </dev/null 2>&1; rc=$?; rm -f "$f"; exit $rc' % (size, timeout)]


class FakeLib:
    def __init__(self, kind='linux', online=('FS01',)):
        self.kind, self.online = kind, online

    def fleet(self, now):
        return {'agents': []}, [{'name': 'FS01', 'kind': self.kind}, {'name': 'FS02', 'kind': 'linux'}, {'name': 'WS-101', 'kind': 'windows'},
                                {'name': 'MAC-01', 'kind': 'macos'}]

    def status(self, host, kind, data, now):
        return ({'linux': 'bash', 'windows': 'powershell', 'macos': 'bash'}[kind], None) if host in self.online else (None, 'Offline or not reporting')

    def route(self, host):
        return {'linux': 'bash', 'windows': 'powershell'}.get(self.kind) if host in self.online else None

    def linux_args(self, host, size, timeout):
        return local_linux_args(size, timeout)

    def linux_path(self, host):
        return 'ssh'


class FakeBroker:
    def session(self, r):
        return ('t', (0, 'ann'))


@unittest.skipIf(aiohttp is None, 'aiohttp not installed')
class Routes(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        self.bin = self.dir / 'bin'; self.bin.mkdir()
        self.shadow = self.dir / 'shadow'
        self.shadow.write_text('root:!:19000:0:99999:7:::\n')
        self.patches = [mock.patch.object(hxvault, 'KEY', self.dir / 'vault.key'), mock.patch.object(hxlaps, 'DB', self.dir / 'laps.sqlite3'),
                        mock.patch.object(LA, 'DISABLED', self.dir / 'off'), mock.patch.object(hxrbac, 'ROLES_FILE', self.dir / 'roles.json'),
                        mock.patch.object(hxlaps, '_audit', lambda *a: True), mock.patch.object(LA, 'group_names', lambda: {1: 'Servers'})]
        for p in self.patches:
            p.start()
        hxvault.KEY.write_text(secrets.token_hex(32))
        self.program = LA.program
        today = int(time.time() // 86400)
        # chpasswd stand-in: keeps what it was given (to check it) and records the change in the shadow file.
        self.fake('chpasswd', 'IFS= read -r line; printf "%%s" "$line" > %s; n=${line%%%%:*}; sed -i "s/^$n:[^:]*:[0-9]*:/$n:\\$y\\$x:%d:/" %s' % (self.dir / 'got', today, self.shadow))
        self.fake('useradd', 'echo "$@" > %s; for a; do n=$a; done; echo "$n:!:%d:0:99999:7:::" >> %s' % (self.dir / 'useradd', today - 400, self.shadow))

    def tearDown(self):
        for p in self.patches:
            p.stop()
        shutil.rmtree(self.dir, ignore_errors=True)

    def fake(self, name, body):
        f = self.bin / name
        f.write_text('#!/bin/sh\n' + body + '\n')
        f.chmod(0o755)

    def local_program(self, kind, args):
        """The real Linux program with its PATH and shadow file moved into the test folder."""
        p = self.program(kind, args)
        p = p.replace("'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'", "'PATH': %r" % (str(self.bin) + ':/usr/bin:/bin'))
        return p.replace("SHADOW = '/etc/shadow'", 'SHADOW = %r' % str(self.shadow))

    def call(self, steps, lib=None, session=None, hook=None):
        async def go():
            app = web.Application(client_max_size=4096)
            g = {'HOME': self.dir, 'ops_identity': lambda h: session or {'user': 'ann', 'role': 'admin'}, 'HX_LAPS_LOOP': False}
            with mock.patch.object(LA, 'program', self.local_program):
                laps = LA.routes(app, '/updates/remote/', FakeBroker(), g, lib or FakeLib())
                if hook:
                    hook(laps)
                async with TestClient(TestServer(app)) as c:
                    out = []
                    for method, path, body in steps:
                        r = await (c.get(API + path) if method == 'GET' else c.post(API + path, json=body))
                        out.append((r.status, await r.json()))
                    return out
        return asyncio.run(go())

    def test_state(self):
        (s, d), (s2, d2), (s3, d3) = self.call([('GET', 'state?host=FS01', None), ('GET', 'state?host=FS02', None), ('GET', 'state?host=MAC-01', None)])
        self.assertEqual(s, 200, d)
        self.assertTrue(d['available'] and d['supported'] and d['can_view'] and d['can_rotate'] and d['can_reveal'] and d['can_delete'])
        self.assertEqual((d['account'], d['managed'], d['passwords']), ('root', True, []))
        self.assertFalse(d2['available'])
        self.assertIn('Offline', d2['reason'])
        self.assertFalse(d3['supported'])
        (self.dir / 'off').write_text('')
        (s, d), = self.call([('GET', 'state?host=FS01', None)])
        self.assertFalse(d['available'])
        self.assertIn('turned off', d['reason'])
        (s, d), = self.call([('GET', 'state?host=FS01', None)], session={'user': 'v', 'role': 'viewer'})
        self.assertFalse(d['can_view'])
        self.assertIsNone(d['policy'])

    @unittest.skipIf(not os.path.exists('/proc/self/stat'), 'needs Linux')
    def test_linux_rotation_end_to_end(self):
        res = self.call([('POST', 'status', {'host': 'FS01'}), ('POST', 'rotate', {'host': 'FS01'}), ('POST', 'status', {'host': 'FS01'}),
                         ('POST', 'rotate', {'host': 'FS01'}), ('POST', 'list', {}), ('POST', 'reveal', {'host': 'FS01', 'id': 2}),
                         ('POST', 'rotate', {'host': 'FS02'}), ('POST', 'rotate', {'host': 'FS01', 'password': 'mine'})])
        (s, st), (s2, r1), (s3, st2), (s4, r2), (s5, lst), (s6, shown), (s7, off), (s8, extra) = res
        self.assertEqual(s, 200, st)
        self.assertEqual((st['account']['name'], st['account']['exists'], st['account']['locked']), ('root', True, True))
        self.assertEqual(s2, 200, r1)
        self.assertIn('stored and set', r1['message'])
        self.assertEqual(st2['account']['locked'], False)
        self.assertGreater(st2['account']['last_set'], time.time() - 2 * 86400)
        self.assertEqual(s4, 200, r2)
        got = (self.dir / 'got').read_text()
        self.assertEqual(shown['password'], got.split(':', 1)[1])
        self.assertEqual(got.split(':', 1)[0], 'root')
        self.assertNotIn(shown['password'], json.dumps([st, r1, st2, r2, lst]))
        fs01 = next(x for x in lst['devices'] if x['host'] == 'FS01')
        self.assertEqual((fs01['current']['id'], fs01['previous'], fs01['account'], fs01['kind']), (2, 1, 'root', 'linux'))
        self.assertEqual({x['host'] for x in lst['devices']}, {'FS01', 'FS02', 'WS-101', 'MAC-01'})
        self.assertEqual(lst['groups'], [{'id': 1, 'name': 'Servers'}])
        self.assertEqual(s7, 400)
        self.assertIn('Offline', off['error'])
        self.assertEqual(len(hxlaps.listing()), 2)   # an offline device stores nothing
        self.assertIn('Unknown field', extra['error'])

    @unittest.skipIf(not os.path.exists('/proc/self/stat'), 'needs Linux')
    def test_linux_missing_account(self):
        hxlaps.save_policy({'linux_account': 'hxadmin'}, ME)
        (s, r), = self.call([('POST', 'rotate', {'host': 'FS01'})])
        self.assertEqual(s, 400)
        self.assertIn('no account named hxadmin', r['error'])
        self.assertEqual(hxlaps.listing(), [])   # the device said no: nothing kept
        self.assertFalse(hxlaps.devices()['FS01']['ok'])
        hxlaps.save_policy({'linux_account': 'hxadmin', 'create_account': True}, ME)
        (s, r), = self.call([('POST', 'rotate', {'host': 'FS01'})])
        self.assertEqual(s, 200, r)
        self.assertIn('the account was created', r['message'])
        self.assertIn('--groups sudo', (self.dir / 'useradd').read_text())
        self.assertTrue((self.dir / 'got').read_text().startswith('hxadmin:'))

    def test_rotation_order_with_a_stand_in_device(self):
        """The password is stored before the device sees it; what the device answers decides what is kept."""
        device = {'pw': None, 'mode': 'ok', 'seen_stored': []}

        async def run(host, args, timeout, operator=''):
            if args['action'] == 'set':
                # By the time the device is asked, the password it gets is already stored as pending.
                pend = [r for r in hxlaps.listing([host]) if r['state'] == 'pending']
                device['seen_stored'].append(len(pend) == 1 and hxlaps.value_of(host, pend[0]['id']) == args['password'])
                if device['mode'] == 'timeout':
                    raise DT.Refused('No answer from the device within 180 seconds')
                if device['mode'] == 'refused':
                    return {'set': False, 'reason': 'The password does not meet the password policy requirements'}
                if device['mode'] == 'dc':
                    return {'set': False, 'skip': True, 'reason': 'This device is a domain controller'}
                device['pw'] = args['password']
                return {'set': True, 'account': 'Admin', 'enabled': False}
            return {}

        def step(mode, host='FS01'):
            device['mode'] = mode
            return self.call([('POST', 'rotate', {'host': host})], lib=FakeLib('windows'), hook=lambda laps: setattr(laps, 'run', run))[0]

        s, r = step('ok')
        self.assertEqual(s, 200, r)
        self.assertIn('Admin', r['message'])
        self.assertIn('disabled', r['message'])
        first = device['pw']
        s, r = step('refused')
        self.assertIn('password policy', r['error'])
        self.assertEqual([x['state'] for x in hxlaps.listing()], ['current'])
        s, r = step('timeout')
        self.assertEqual(s, 400)
        self.assertIn('unconfirmed', r['error'])
        self.assertEqual(sorted(x['state'] for x in hxlaps.listing()), ['current', 'unconfirmed'])
        s, r = step('ok')
        self.assertEqual(s, 200, r)
        self.assertEqual(sorted(x['state'] for x in hxlaps.listing()), ['current', 'previous', 'previous'])
        cur = hxlaps.current('FS01')
        self.assertEqual(hxlaps.reveal('FS01', cur['id'], ME, '', audit=lambda *a: True)['password'], device['pw'])
        self.assertNotEqual(device['pw'], first)
        self.assertTrue(all(device['seen_stored']))
        s, r = step('dc')
        self.assertTrue(hxlaps.devices()['FS01']['skipped'])
        self.assertEqual(len(device['seen_stored']), 5)

    def test_policy_and_delete_routes(self):
        res = self.call([('POST', 'policy', {'policy': {'enabled': True, 'days': 7}}), ('POST', 'policy', {'policy': {'days': 0}}),
                         ('POST', 'policy', {'policy': {}, 'x': 1}), ('POST', 'list', {})])
        (s, ok), (s2, bad), (s3, extra), (s4, lst) = res
        self.assertEqual(s, 200, ok)
        self.assertTrue(ok['policy']['enabled'])
        self.assertIn('1 to 365', bad['error'])
        self.assertIn('Unknown field', extra['error'])
        self.assertEqual(lst['policy']['days'], 7)
        self.assertTrue(lst['can_policy'])
        r1 = hxlaps.begin('FS01', 'linux', 'root', hxlaps.generate(), 'system', 'first'); hxlaps.confirm('FS01', r1)
        r2 = hxlaps.begin('FS01', 'linux', 'root', hxlaps.generate(), 'system', 'manual'); hxlaps.confirm('FS01', r2)
        (s, d1), (s2, d2) = self.call([('POST', 'delete', {'host': 'FS01', 'id': r2}), ('POST', 'delete', {'host': 'FS01', 'id': r1})])
        self.assertIn('cannot be deleted', d1['error'])
        self.assertEqual(s2, 200, d2)

    def test_list_leaves_out_devices_outside_the_role(self):
        hxlaps.confirm('FS02', hxlaps.begin('FS02', 'linux', 'root', hxlaps.generate(), 'system', 'first'))
        (self.dir / 'roles.json').write_text(json.dumps({'roles': {'c00000001': {'name': 'Site', 'description': '', 'permissions': ['laps', 'laps.reveal'], 'groups': [1], 'clients': None, 'approval': []}}, 'admin_approval': []}))
        with mock.patch.object(hxrbac, 'scope_hosts', lambda groups, resolve=None: {'FS01'}):
            (s, d), = self.call([('POST', 'list', {})], session={'user': 'sam', 'role': 'custom', 'role_id': 'c00000001'})
        self.assertEqual([x['host'] for x in d['devices']], ['FS01'])
        self.assertFalse(d['devices'][0]['can_rotate'])
        self.assertTrue(d['devices'][0]['can_reveal'])
        self.assertFalse(d['can_policy'])

    def test_sweep(self):
        calls = []

        async def run(host, args, timeout, operator=''):
            calls.append((host, operator))
            return {'set': True}

        async def sweep(lib, now=None):
            laps = LA.LocalAdmin(FakeBroker(), {'HOME': self.dir}, lib)
            laps.run = run
            laps.audit = lambda *a: None
            return await laps.sweep(now)

        lib = FakeLib('linux', online=('FS01', 'FS02', 'WS-101', 'MAC-01'))
        lib.route = lambda host: 'bash'
        self.assertEqual(asyncio.run(sweep(lib)), 0)   # the schedule is off by default
        hxlaps.save_policy({'enabled': True, 'per_round': 2}, ME)
        self.assertEqual(asyncio.run(sweep(lib)), 2)
        self.assertEqual(calls, [('FS01', 'system'), ('FS02', 'system')])   # sorted, at most per_round, never the Mac
        self.assertEqual(asyncio.run(sweep(lib)), 1)
        self.assertEqual(calls[-1][0], 'WS-101')
        self.assertEqual(asyncio.run(sweep(lib)), 0)   # nothing due
        self.assertEqual({r['reason'] for r in hxlaps.listing()}, {'first'})
        self.assertEqual(asyncio.run(sweep(lib, time.time() + 31 * 86400)), 2)
        hxlaps.save_policy({'enabled': True, 'platforms': ['windows'], 'groups': [1]}, ME)
        with mock.patch.object(hxrbac, 'scope_hosts', lambda groups, resolve=None: {'FS01', 'WS-101'}):
            n = asyncio.run(sweep(lib, time.time() + 62 * 86400))
        self.assertEqual((n, calls[-1][0]), (1, 'WS-101'))   # only Windows devices in the group
        (self.dir / 'off').write_text('')
        self.assertEqual(asyncio.run(sweep(lib, time.time() + 400 * 86400)), 0)


@unittest.skipIf(aiohttp is None, 'aiohttp not installed')
class Programs(unittest.TestCase):
    def test_arguments_are_data(self):
        args = {'tool': 'laps', 'action': 'set', 'account': "x'; Remove-Item -Recurse C:\\ #", 'password': "a'b\"c$(x)"}
        ps, env = LA.program('windows', args)   # HX SEALED HAND-OVER 1.0: the password is never script text
        self.assertTrue(ps.startswith("$hxA = [Environment]::GetEnvironmentVariable('HX_TOOL_ARGS', 'Process')"))
        self.assertNotIn(env['HX_TOOL_ARGS'], ps)
        self.assertNotIn("a'b", ps)
        for bad in ('Invoke-Expression', 'iex ', 'Start-Transcript', 'Out-File', 'Set-Content'):
            self.assertNotIn(bad, ps)
        lx = LA.program('linux', {'tool': 'laps', 'action': 'status'})
        self.assertTrue(lx.startswith("exec /usr/bin/env python3 -I - <<'HXTOOLEOF'\nHX_ARGS = '"))
        self.assertEqual(lx.count('HXTOOLEOF'), 2)
        src = (ROOT / 'src/remote/local_admin_linux.py').read_text()
        self.assertNotIn('shell=True', src)
        for f in ('src/remote/local_admin.py', 'src/remote/local_admin_linux.py', 'src/remote/local_admin_windows.ps1', 'src/common/hxlaps.py'):
            self.assertIn('HX LOCAL ADMIN PASSWORDS 1.0.0', (ROOT / f).read_text())


# Stand-ins for the local accounts (ADSI is Windows-only): the program's own helpers that touch ADSI are swapped out.
FAKE_ADSI = r'''
$global:Users = New-Object Collections.ArrayList
$global:Admins = New-Object Collections.ArrayList
$global:DC = $false
function global:MkUser($name, $sid, $flags, $age) {
    $u = [pscustomobject]@{ Name = $name; SchemaClassName = 'User'; Path = "WinNT://PC/$name,user"; Sid = $sid; Pw = $null
        Properties = @{ UserFlags = @{ Value = $flags }; PasswordAge = @{ Value = $age } } }
    $u | Add-Member ScriptMethod SetPassword { param($p) if ($p.StartsWith('Weak')) { throw 'The password does not meet the password policy requirements' } $this.Pw = $p; $this.Properties.PasswordAge = @{ Value = 0 } }
    $u | Add-Member ScriptMethod SetInfo { }
    $u | Add-Member ScriptMethod RefreshCache { }
    $u | Add-Member ScriptMethod Put { param($k, $v) $this.Properties[$k] = @{ Value = $v } }
    $u
}
[void]$global:Users.Add((MkUser 'Gast' 'S-1-5-21-1-2-3-501' 0x203 5000))
[void]$global:Users.Add((MkUser 'LocalBoss' 'S-1-5-21-1-2-3-500' 0x203 9000000))
[void]$global:Admins.Add('WinNT://PC/LocalBoss,user')
function global:Computer { $c = [pscustomobject]@{ Children = $global:Users }; $c | Add-Member ScriptMethod Create { param($cls, $n) $u = MkUser $n 'S-1-5-21-1-2-3-1001' 0x201 $null; [void]$global:Users.Add($u); $u }; $c }
function global:SidOf($u) { $u.Sid }
function global:AdminGroup { $g = [pscustomobject]@{}; $g | Add-Member ScriptMethod Add { param($p) [void]$global:Admins.Add($p) }; $g }
function global:IsAdmin($u) { $global:Admins -contains $u.Path }
function global:DomainController { $global:DC }
'''
SWAPPED = ('DomainController', 'Computer', 'SidOf', 'AdminGroup', 'IsAdmin')


def without_adsi(src):
    """The program without its ADSI helpers (each runs from 'function Name' to the next top-level line)."""
    out, skip = [], False
    for line in src.splitlines():
        m = re.match(r'function (\w+)', line)
        if m:
            skip = m.group(1) in SWAPPED
        elif line and not line[0].isspace() and not line.startswith('}'):
            skip = False
        if not skip:
            out.append(line)
    return '\n'.join(out) + '\n'


@unittest.skipIf(PWSH is None, 'PowerShell (pwsh) not installed')
class WindowsProgram(unittest.TestCase):
    def run_ps(self, steps, prelude=''):
        src = without_adsi((ROOT / 'src/remote/local_admin_windows.ps1').read_text())
        with tempfile.NamedTemporaryFile('w', suffix='.ps1', delete=False) as prog:
            prog.write(src)
        body = FAKE_ADSI + prelude
        for args in steps:
            if isinstance(args, str):
                body += args + '\n'
                continue
            body += "$hxA = '" + base64.b64encode(json.dumps(args).encode()).decode() + "'\n& { . '" + prog.name + "' }\n"
        body += "Write-Output ('@@STATE@@' + (ConvertTo-Json -Compress -Depth 4 @{ users = @($global:Users | ForEach-Object { @{ name = $_.Name; pw = $_.Pw } }); admins = @($global:Admins) }))\n"
        with tempfile.NamedTemporaryFile('w', suffix='.ps1', delete=False) as f:
            f.write(body)
        try:
            out = subprocess.run([PWSH, '-NoProfile', '-NonInteractive', '-File', f.name], capture_output=True, text=True, timeout=180).stdout
        finally:
            os.unlink(f.name)
            os.unlink(prog.name)
        answers = [json.loads(x[len('@@HXTOOL@@'):]) for x in out.splitlines() if x.startswith('@@HXTOOL@@')]
        n = sum(1 for s in steps if not isinstance(s, str))
        self.assertEqual(len(answers), n, out[-3000:])
        state = json.loads(next(x for x in out.splitlines() if x.startswith('@@STATE@@'))[len('@@STATE@@'):])
        return answers, state, out

    def test_parses(self):
        p = subprocess.run([PWSH, '-NoProfile', '-NonInteractive', '-Command',
                            "$e=$null;$t=$null;[void][System.Management.Automation.Language.Parser]::ParseFile('%s',[ref]$t,[ref]$e);$e.Count" % (ROOT / 'src/remote/local_admin_windows.ps1')],
                           capture_output=True, text=True, timeout=120)
        self.assertEqual(p.stdout.strip(), '0', p.stderr)
        self.assertNotIn('function ' + SWAPPED[0], without_adsi((ROOT / 'src/remote/local_admin_windows.ps1').read_text()))

    def test_builtin_named_created_and_refused(self):
        S = lambda action, **kw: dict(tool='laps', action=action, **kw)
        pw1, pw2 = hxlaps.generate(), hxlaps.generate()
        answers, state, out = self.run_ps([
            S('status', account=''), S('set', account='', password=pw1, create=False), S('set', account='hxadmin', password=pw2, create=False),
            S('set', account='hxadmin', password=pw2, create=True), S('set', account='', password='Weak-password-123', create=False),
            '$global:DC = $true', S('set', account='', password=pw1, create=False), S('format')])
        status, builtin, missing, created, weak, dc, unknown = answers
        acc = status['account']
        self.assertEqual((acc['name'], acc['exists'], acc['builtin'], acc['enabled'], acc['administrator']), ('LocalBoss', True, True, False, True))
        self.assertEqual((builtin['set'], builtin['account'], builtin['enabled']), (True, 'LocalBoss', False))   # the renamed built-in one
        self.assertEqual(missing['set'], False)
        self.assertIn('no local account named hxadmin', missing['reason'])
        self.assertEqual((created['set'], created['created'], created['account'], created['administrator']), (True, True, 'hxadmin', True))
        self.assertEqual(weak['set'], False)
        self.assertIn('password policy', weak['reason'])
        self.assertEqual((dc['set'], dc['skip']), (False, True))
        self.assertIn('not available on Windows', unknown['error'])
        pws = {u['name']: u['pw'] for u in state['users']}
        self.assertEqual(pws, {'Gast': None, 'LocalBoss': pw1, 'hxadmin': pw2})
        self.assertIn('WinNT://PC/hxadmin,user', state['admins'])
        for line in out.splitlines():
            if line.startswith('@@HXTOOL@@'):
                self.assertNotIn(pw1, line)
                self.assertNotIn(pw2, line)


if __name__ == '__main__':
    unittest.main()
