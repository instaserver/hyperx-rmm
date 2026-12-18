"""HX ENDPOINT SECURITY 1.0.0: antivirus actions and disk encryption recovery keys.

The recovery key store (hxrecovery), the permissions, the broker routes end to end (the Linux device program really
runs, as in test_device_tools), BitLocker escrow and rotation against a stand-in device, and the Windows program
under PowerShell with a stand-in BitLocker provider (when pwsh is installed).
"""
import asyncio, base64, json, os, pathlib, random, secrets, shutil, sqlite3, stat, subprocess, sys, tempfile, unittest
from unittest import mock
import helpers
from helpers import ROOT

sys.path.insert(0, str(ROOT / 'src' / 'remote'))
import hxrbac, hxapprovals, hxvault, hxrecovery  # noqa: E402

try:
    import aiohttp  # noqa: F401
    from aiohttp import web
    from aiohttp.test_utils import TestClient, TestServer
    import device_tools as DT
    import endpoint_security as ES
except ImportError:
    aiohttp = None

PWSH = shutil.which('pwsh') or ('/opt/pwsh/pwsh' if os.path.exists('/opt/pwsh/pwsh') else None)
API = '/updates/remote/security/api/'
ME = 'ann @ 192.0.2.10'


def bitlocker_key(rng=random):
    return '-'.join('%06d' % (11 * rng.randrange(0, 65536)) for _ in range(8))


def guid():
    h = secrets.token_hex(16).upper()
    return '{%s-%s-%s-%s-%s}' % (h[:8], h[8:12], h[12:16], h[16:20], h[20:])


class Store(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        self.patches = [mock.patch.object(hxvault, 'KEY', self.dir / 'vault.key'), mock.patch.object(hxrecovery, 'DB', self.dir / 'vault' / 'recovery.sqlite3')]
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

    def test_keys_are_encrypted_listed_without_values_and_revealed_audited(self):
        k = bitlocker_key()
        pid = guid()
        r = hxrecovery.escrow('fs01', [{'volume': 'C:', 'protector': pid, 'key': k}], 'system')
        self.assertEqual((r['new'], r['found']), (1, 1))
        self.assertNotIn(k.encode(), hxrecovery.DB.read_bytes())
        row, = hxrecovery.listing()
        self.assertEqual((row['host'], row['kind'], row['volume'], row['protector'], row['current'], row['source']), ('FS01', 'bitlocker', 'C:', pid, True, 'device'))
        self.assertFalse(set(row) & {'key', 'ct', 'salt', 'mac', 'fp'})
        got = hxrecovery.reveal('FS01', row['id'], ME, '192.0.2.10', audit=self.audit)
        self.assertEqual(got['key'], k)
        self.assertEqual(self.reads, [(ME, '192.0.2.10', 'FS01', {'id': row['id'], 'kind': 'bitlocker', 'volume': 'C:', 'protector': pid})])
        self.assertEqual(hxrecovery.listing()[0]['reveals'], 1)
        with self.assertRaisesRegex(hxrecovery.Error, 'audit log'):
            hxrecovery.reveal('FS01', row['id'], ME, '', audit=lambda *a: False)
        with self.assertRaisesRegex(hxrecovery.Error, 'not found'):
            hxrecovery.reveal('WS-101', row['id'], ME, '', audit=self.audit)   # another device's id

    def test_escrow_keeps_previous_keys(self):
        a, b, c = bitlocker_key(), bitlocker_key(), bitlocker_key()
        pa, pb, pc = guid(), guid(), guid()
        hxrecovery.escrow('FS01', [{'volume': 'C:', 'protector': pa, 'key': a}, {'volume': 'D:', 'protector': pb, 'key': b}], 'system')
        r = hxrecovery.escrow('FS01', [{'volume': 'C:', 'protector': pc, 'key': c}, {'volume': 'D:', 'protector': pb, 'key': b}], 'system')
        self.assertEqual((r['new'], r['kept'], r['retired']), (1, 1, 1))
        state = {x['protector']: x['current'] for x in hxrecovery.listing()}
        self.assertEqual(state, {pa: False, pb: True, pc: True})
        self.assertTrue(hxrecovery.stored('FS01', pc, c))
        self.assertFalse(hxrecovery.stored('FS01', pa, a))   # previous, not current
        rows, escrow = hxrecovery.summary()
        self.assertEqual(rows['FS01']['current'], 2)
        self.assertEqual(rows['FS01']['previous'], 1)
        self.assertTrue(escrow['FS01']['ok'])

    def test_escrow_due(self):
        self.assertTrue(hxrecovery.escrow_due('FS01', 7))
        hxrecovery.escrow_failed('FS01', 'offline', now=1000)
        self.assertFalse(hxrecovery.escrow_due('FS01', 7, now=1000 + 3600))
        self.assertTrue(hxrecovery.escrow_due('FS01', 7, now=1000 + 6 * 3600))
        hxrecovery.escrow('FS01', [{'volume': 'C:', 'protector': guid(), 'key': bitlocker_key()}], 'system', now=2000)
        self.assertFalse(hxrecovery.escrow_due('FS01', 7, now=2000 + 6 * 86400))
        self.assertTrue(hxrecovery.escrow_due('FS01', 7, now=2000 + 7 * 86400))

    def test_typed_in_keys(self):
        fv = 'abcd-efgh-ijkl-mnop-qrst-uvwx'
        r = hxrecovery.add('MAC-01', 'filevault', 'Macintosh HD', '', 'From the setup sheet', fv, ME)
        self.assertTrue(r['created'])
        self.assertFalse(hxrecovery.add('MAC-01', 'filevault', 'Macintosh HD', '', '', fv.upper(), ME)['created'])   # the same key once
        self.assertEqual(hxrecovery.reveal('MAC-01', r['id'], ME, '', audit=self.audit)['key'], fv.upper())
        hxrecovery.add('FS02', 'luks', '/dev/sda3', '', '', 'correct horse battery staple', ME)
        for kind, value in (('bitlocker', '123456-123456'), ('bitlocker', '-'.join(['000001'] * 8)), ('filevault', 'ABCD'), ('luks', ''), ('nope', 'x')):
            with self.assertRaises(hxrecovery.Error, msg=(kind, value)):
                hxrecovery.add('FS02', kind, '', '', '', value, ME)
        with self.assertRaises(hxrecovery.Error):
            hxrecovery.add('../etc', 'luks', '', '', '', 'x', ME)
        with self.assertRaises(hxrecovery.Error):
            hxrecovery.add('FS02', 'bitlocker', 'C:', 'not-a-guid', '', bitlocker_key(), ME)

    def test_seal_binds_key_to_its_device_and_volume(self):
        k = bitlocker_key()
        hxrecovery.escrow('FS01', [{'volume': 'C:', 'protector': guid(), 'key': k}], 'system')
        c = sqlite3.connect(hxrecovery.DB)
        c.execute("UPDATE keys SET host='WS-101'")
        c.commit(); c.close()
        row, = hxrecovery.listing()
        with self.assertRaisesRegex(hxrecovery.Error, 'damaged'):
            hxrecovery.reveal('WS-101', row['id'], ME, '', audit=self.audit)
        self.assertEqual(len(hxrecovery.check()), 1)

    def test_wrong_vault_key_is_named(self):
        hxrecovery.add('FS02', 'luks', '', '', '', 'secret passphrase', ME)
        self.assertEqual(hxrecovery.pair_problem(hxvault.KEY, hxrecovery.DB), '')
        other = self.dir / 'other.key'
        other.write_text(secrets.token_hex(32))
        self.assertIn('does not belong', hxrecovery.pair_problem(other, hxrecovery.DB))
        hxvault.KEY.write_text(secrets.token_hex(32))
        self.assertIn('does not belong', hxrecovery.status()['problem'])
        with self.assertRaisesRegex(hxrecovery.Error, 'does not belong'):
            hxrecovery.add('FS02', 'luks', '', '', '', 'another', ME)

    def test_delete(self):
        r = hxrecovery.add('FS02', 'luks', '', '', '', 'pass phrase', ME)
        with self.assertRaises(hxrecovery.Error):
            hxrecovery.delete('FS01', r['id'])
        hxrecovery.delete('FS02', r['id'])
        self.assertEqual(hxrecovery.listing(), [])


class Permissions(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        self.patches = [mock.patch.object(hxrbac, 'ROLES_FILE', self.dir / 'roles.json'), mock.patch.object(hxapprovals, 'DB', self.dir / 'approvals.sqlite3')]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()

    def test_classify(self):
        c = lambda path, body: hxrbac.classify('remote', API + path, body)
        self.assertEqual(c('status', {'host': 'FS01'}), ('security', ['FS01']))
        for act in ('scan_quick', 'scan_full', 'update_signatures', 'realtime_on', 'remove_threats', 'escrow', 'rotate', 'status', 'whatever'):
            self.assertEqual(c('action', {'host': 'FS01', 'action': act}), ('security.manage', ['FS01']), act)
        self.assertEqual(c('keys/add', {'host': 'MAC-01'}), ('security.manage', ['MAC-01']))
        self.assertEqual(c('keys/reveal', {'host': 'FS01', 'id': 1}), ('security.keys', ['FS01']))
        self.assertEqual(c('keys/list', {}), ('security', hxrbac.STOP))
        self.assertEqual(c('keys/delete', {'host': 'FS01', 'id': 1}), ('admin', []))
        self.assertEqual(c('nope', {'host': 'FS01'}), ('admin', []))
        for p in ('security', 'security.manage', 'security.keys'):
            self.assertEqual(hxrbac.PERMISSIONS[p][1], 'device')
        self.assertIn('security.manage', hxrbac.APPROVABLE)
        self.assertIn('security.keys', hxrbac.APPROVABLE)
        self.assertNotIn('security', hxrbac.APPROVABLE)

    def test_gate(self):
        role = lambda perms, approval=(): {'name': 'R' + perms[0], 'description': '', 'permissions': perms, 'groups': None, 'clients': None, 'approval': list(approval)}
        (self.dir / 'roles.json').write_text(json.dumps({'roles': {'c00000001': role(['security']), 'c00000002': role(['security', 'security.keys'], ['security.keys'])}, 'admin_approval': []}))
        look = {'user': 'lou', 'role': 'custom', 'role_id': 'c00000001'}
        keys = {'user': 'kim', 'role': 'custom', 'role_id': 'c00000002'}
        self.assertIsNone(hxrbac.gate(look, 'remote', API + 'status', {'host': 'FS01'}))
        self.assertIn('Antivirus and encryption actions', hxrbac.gate(look, 'remote', API + 'action', {'host': 'FS01', 'action': 'scan_full'}).message)
        self.assertIn('Show recovery keys', hxrbac.gate(look, 'remote', API + 'keys/reveal', {'host': 'FS01', 'id': 1}).message)
        self.assertEqual(hxrbac.gate(keys, 'remote', API + 'keys/reveal', {'host': 'FS01', 'id': 1}).status, 409)   # four-eyes
        self.assertEqual(hxrbac.gate(keys, 'remote', API + 'keys/delete', {'host': 'FS01', 'id': 1}).status, 403)
        self.assertIsNone(hxrbac.gate({'user': 'a', 'role': 'admin'}, 'remote', API + 'keys/delete', {'host': 'FS01', 'id': 1}))
        self.assertEqual(hxrbac.gate({'user': 'v', 'role': 'viewer'}, 'remote', API + 'status', {'host': 'FS01'}).status, 403)

    def test_wiring(self):
        b = (ROOT / 'src/remote/broker.py').read_text()
        self.assertIn('endpoint_security.routes(a,PREFIX,self,globals(),lib)', b)
        self.assertIn("elif sub.startswith('security/api/'):ok=True", b)
        self.assertIn("FILES['/endsec.js']", (ROOT / 'src/ops/ops4.py').read_text())
        html = (ROOT / 'src/ops/web/index.html').read_text()
        self.assertIn('<div id="hdx-security"></div><div id="hd-endsec"></div>', html)
        self.assertIn('<section id="recovery-keys" class="page" hidden>', html)
        self.assertIn('data-tab="recovery-keys"', html)
        self.assertIn('src="/endsec.js', html)
        self.assertTrue(os.access(ROOT / 'packaging/bin/hxrecovery', os.X_OK))
        self.assertIn('hxrecovery.pair_problem', (ROOT / 'src/common/hxbackup.py').read_text())

    def test_frontend_shows_device_text_as_text(self):
        js = (ROOT / 'src/ops/web/endsec.js').read_text()
        for bad in ('innerHTML', 'insertAdjacentHTML', 'outerHTML', 'eval('):
            self.assertNotIn(bad, js)
        self.assertIn("'/updates/remote/security/api/'", js)
        self.assertIn('data-hx-change', js)
        self.assertIn("type: 'password'", js)   # a typed-in key is not shown while typing


def local_linux_args(size, timeout):
    return ['/bin/bash', '-c', 'f=$(mktemp) || exit 125; head -c %d >"$f"; timeout %d /bin/bash "$f" </dev/null 2>&1; rc=$?; rm -f "$f"; exit $rc' % (size, timeout)]


class FakeLib:
    def __init__(self, kind='linux'):
        self.kind = kind

    def fleet(self, now):
        return {'agents': []}, [{'name': 'FS01', 'kind': self.kind}, {'name': 'WS-101', 'kind': 'windows'}]

    def status(self, host, kind, data, now):
        return ('bash' if kind == 'linux' else 'powershell', None) if host == 'FS01' else (None, 'Offline or not reporting')

    def route(self, host):
        return ('bash' if self.kind == 'linux' else 'powershell') if host == 'FS01' else None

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
        self.patches = [mock.patch.object(hxvault, 'KEY', self.dir / 'vault.key'), mock.patch.object(hxrecovery, 'DB', self.dir / 'recovery.sqlite3'),
                        mock.patch.object(ES, 'DISABLED', self.dir / 'off'), mock.patch.object(ES, 'SETTINGS', self.dir / 'endpoint-security.json'),
                        mock.patch.object(ES, 'POSTURE', self.dir / 'posture.json'), mock.patch.object(ES, 'FLEET', self.dir / 'fleet.json'),
                        mock.patch.object(hxrbac, 'ROLES_FILE', self.dir / 'roles.json'), mock.patch.object(hxrecovery, '_audit', lambda *a: True)]
        for p in self.patches:
            p.start()
        hxvault.KEY.write_text(secrets.token_hex(32))
        self.program = ES.program

    def tearDown(self):
        for p in self.patches:
            p.stop()
        shutil.rmtree(self.dir, ignore_errors=True)

    def fake(self, name, body):
        f = self.bin / name
        f.write_text('#!/bin/sh\n' + body + '\n')
        f.chmod(0o755)

    def local_program(self, kind, args):
        """The real Linux program with its PATH and log moved into the test folder."""
        p = self.program(kind, args)
        p = p.replace("'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'", "'PATH': %r" % (str(self.bin) + ':/usr/bin:/bin'))
        return p.replace("LOG = '/var/log/hyperx-av-scan.log'", 'LOG = %r' % str(self.dir / 'scan.log'))

    def call(self, steps, lib=None, session=None, sec_hook=None):
        async def go():
            app = web.Application(client_max_size=4096)
            g = {'HOME': self.dir, 'ops_identity': lambda h: session or {'user': 'ann', 'role': 'admin'}, 'HX_ESCROW_LOOP': False}
            with mock.patch.object(ES, 'program', self.local_program):
                sec = ES.routes(app, '/updates/remote/', FakeBroker(), g, lib or FakeLib())
                if sec_hook:
                    sec_hook(sec)
                async with TestClient(TestServer(app)) as c:
                    out = []
                    for method, path, body in steps:
                        r = await (c.get(API + path) if method == 'GET' else c.post(API + path, json=body))
                        out.append((r.status, await r.json()))
                    return out
        return asyncio.run(go())

    def test_state(self):
        (s, d), (s2, d2) = self.call([('GET', 'state?host=FS01', None), ('GET', 'state?host=WS-101', None)])
        self.assertEqual(s, 200, d)
        self.assertTrue(d['available'] and d['can_view'] and d['can_act'] and d['can_reveal'] and d['can_delete'])
        self.assertEqual(d['actions'], sorted(a for a, spec in ES.ACTIONS.items() if 'linux' in spec[1]))
        self.assertNotIn('escrow', d['actions'])
        self.assertFalse(d2['available'])
        self.assertIn('escrow', d2['actions'])
        (self.dir / 'off').write_text('')
        (s, d), = self.call([('GET', 'state?host=FS01', None)])
        self.assertFalse(d['available'])
        self.assertIn('turned off', d['reason'])
        (s, d), = self.call([('GET', 'state?host=FS01', None)], session={'user': 'v', 'role': 'viewer'})
        self.assertFalse(d['can_view'])
        self.assertEqual(d['keys'], [])

    @unittest.skipIf(not os.path.exists('/proc/self/stat'), 'needs Linux')
    def test_linux_status_and_scan(self):
        self.fake('clamscan', 'if [ "$1" = --version ]; then echo "ClamAV 1.0.7/27480/Tue Dec 16 09:31:02 2026"; exit 0; fi\necho "/srv/eicar.com: Eicar-Signature FOUND"\necho "Scanned files: 12"\necho "Infected files: 1"')
        self.fake('systemd-run', 'while [ "$1" != /bin/sh ]; do shift; done\n"$@"')
        self.fake('freshclam', 'exit 0')
        res = self.call([('POST', 'status', {'host': 'FS01'}), ('POST', 'action', {'host': 'FS01', 'action': 'scan_quick'}),
                         ('POST', 'status', {'host': 'FS01'}), ('POST', 'action', {'host': 'FS01', 'action': 'update_signatures'}),
                         ('POST', 'action', {'host': 'FS01', 'action': 'escrow'}), ('POST', 'action', {'host': 'FS01', 'action': 'format'}),
                         ('POST', 'action', {'host': 'FS01', 'action': 'scan_quick', 'paths': ['/']}), ('POST', 'status', {'host': 'WS-101'})])
        (s, st), (s2, scan), (s3, after), (s4, upd), (s5, esc), (s6, unknown), (s7, extra), (s8, off) = res
        self.assertEqual(s, 200, st)
        self.assertEqual((st['clamav']['version'], st['clamav']['signature_version']), ('1.0.7', '27480'))
        self.assertIsInstance(st['clamav']['signature_updated'], int)
        self.assertIsNone(st['mdatp'])
        self.assertIn('volumes', st['luks'])
        self.assertEqual(s2, 200, scan)
        self.assertEqual((scan['started'], scan['engine']), ('quick', 'clamscan'))
        self.assertEqual(after['last_scan']['infected'], ['/srv/eicar.com: Eicar-Signature'])
        self.assertEqual(after['last_scan']['summary']['Scanned files'], '12')
        self.assertEqual(s4, 200, upd)
        self.assertIn('ClamAV', upd['message'])
        self.assertIn('not available on Linux', esc['error'])
        self.assertIn('Unknown action', unknown['error'])
        self.assertIn('Unknown field', extra['error'])
        self.assertIn('Offline', off['error'])

    def test_linux_without_antivirus(self):
        (s, d), = self.call([('POST', 'action', {'host': 'FS01', 'action': 'scan_quick'})])
        self.assertEqual(s, 400)
        self.assertIn('ClamAV', d['error'])

    def test_keys_routes(self):
        (self.dir / 'fleet.json').write_text(json.dumps({'agents': [{'name': 'FS01'}, {'name': 'MAC-01', 'kind': 'macos'}]}))
        fv = 'ABCD-EFGH-IJKL-MNOP-QRST-UVWX'
        res = self.call([('POST', 'keys/add', {'host': 'MAC-01', 'kind': 'filevault', 'volume': 'Macintosh HD', 'recovery_key': fv}),
                         ('POST', 'keys/add', {'host': 'GHOST', 'kind': 'luks', 'recovery_key': 'x'}),
                         ('POST', 'keys/add', {'host': 'MAC-01', 'kind': 'filevault', 'recovery_key': fv, 'script': 'x'}),
                         ('GET', 'state?host=MAC-01', None), ('POST', 'keys/list', {}),
                         ('POST', 'keys/reveal', {'host': 'MAC-01', 'id': 1}), ('POST', 'keys/delete', {'host': 'MAC-01', 'id': 1}),
                         ('POST', 'keys/list', {})])
        (s, add), (s2, ghost), (s3, extra), (s4, state), (s5, lst), (s6, shown), (s7, gone), (s8, empty) = res
        self.assertEqual(s, 200, add)
        self.assertIn('not found', ghost['error'])
        self.assertIn('Unknown field', extra['error'])
        self.assertIsNone(state['kind'])          # a Mac: no live state, keys still listed
        self.assertEqual(len(state['keys']), 1)
        self.assertNotIn(fv, json.dumps(state))
        self.assertNotIn(fv, json.dumps(lst))
        self.assertEqual(lst['keys'][0]['host'], 'MAC-01')
        self.assertEqual(shown['key'], fv)
        self.assertEqual((s7, empty['keys']), (200, []))

    def test_keys_list_leaves_out_devices_outside_the_role(self):
        hxrecovery.add('FS01', 'luks', '', '', '', 'one passphrase', ME)
        hxrecovery.add('FS02', 'luks', '', '', '', 'two passphrase', ME)
        (self.dir / 'roles.json').write_text(json.dumps({'roles': {'c00000001': {'name': 'Site', 'description': '', 'permissions': ['security'], 'groups': [1], 'clients': None, 'approval': []}}, 'admin_approval': []}))
        with mock.patch.object(hxrbac, 'scope_hosts', lambda groups, resolve=None: {'FS01'}):
            (s, d), = self.call([('POST', 'keys/list', {})], session={'user': 'sam', 'role': 'custom', 'role_id': 'c00000001'})
        self.assertEqual([k['host'] for k in d['keys']], ['FS01'])
        self.assertFalse(d['can_delete'])

    def test_escrow_rotation_and_sweep_with_a_stand_in_device(self):
        """BitLocker steps run against a stand-in for the Windows program: the store must confirm the new key before
        the old one is removed, and keys of other volumes stay current."""
        old_c, old_d, new_c = bitlocker_key(), bitlocker_key(), bitlocker_key()
        pc, pd, pn = guid(), guid(), guid()
        device = {'C:': {pc: old_c}, 'D:': {pd: old_d}}
        calls = []

        def keys(vol=None):
            return [{'volume': v, 'protector': p, 'key': k} for v, ps in device.items() if vol in (None, v) for p, k in ps.items()]

        async def run(host, args, timeout, operator=''):
            calls.append(args['action'])
            DT.need(host == 'FS01', 'Offline or not reporting')
            if args['action'] == 'escrow':
                return {'keys': keys(), 'without_recovery_password': []}
            if args['action'] == 'rotate_add':
                device[args['volume']][pn] = new_c
                return {'added': pn, 'keys': keys(args['volume'])}
            if args['action'] == 'rotate_remove':
                for p in args['protectors']:
                    device[args['volume']].pop(p, None)
                return {'ok': True, 'removed': args['protectors'], 'keys': keys(args['volume'])}
            return {'ok': True}

        hook = lambda sec: setattr(sec, 'run', run)
        res = self.call([('POST', 'action', {'host': 'FS01', 'action': 'escrow'}), ('POST', 'action', {'host': 'FS01', 'action': 'rotate', 'volume': 'C:'}),
                         ('POST', 'action', {'host': 'FS01', 'action': 'rotate', 'volume': 'C:\\Windows'})], lib=FakeLib('windows'), sec_hook=hook)
        (s, esc), (s2, rot), (s3, bad) = res
        self.assertEqual(s, 200, esc)
        self.assertIn('2 recovery keys stored', esc['message'])
        self.assertEqual(s2, 200, rot)
        self.assertEqual(rot['removed'], [pc])
        self.assertEqual(calls, ['escrow', 'rotate_add', 'rotate_remove'])
        self.assertIn('volume such as C:', bad['error'])
        state = {k['protector']: k['current'] for k in hxrecovery.listing()}
        self.assertEqual(state, {pc: False, pd: True, pn: True})

        # The automatic round: only BitLocker devices from Security posture, only when due, failures remembered.
        (self.dir / 'posture.json').write_text(json.dumps({'hosts': [
            {'name': 'FS01', 'kind': 'windows', 'checks': {'encryption': {'level': 'healthy', 'text': 'BitLocker on (C:, D:)', 'detail': ['C: Windows volume: protection on']}}},
            {'name': 'WS-101', 'kind': 'windows', 'checks': {'encryption': {'level': 'healthy', 'text': 'BitLocker on (C:)', 'detail': []}}},
            {'name': 'WS-102', 'kind': 'windows', 'checks': {'encryption': {'level': 'warning', 'text': 'BitLocker not installed', 'detail': []}}},
            {'name': 'FS02', 'kind': 'linux', 'checks': {'encryption': {'level': 'healthy', 'text': 'LUKS', 'detail': []}}}]}))
        self.assertEqual(ES.bitlocker_hosts(), ['FS01', 'WS-101'])

        async def sweep():
            sec = ES.Security(FakeBroker(), {'HOME': self.dir}, FakeLib('windows'))
            sec.run = run
            sec.audit = lambda *a: None
            n1 = await sec.sweep()
            hxrecovery.escrow_failed('WS-101', 'Offline')   # what a failed try records
            n2 = await sec.sweep()
            (self.dir / 'endpoint-security.json').write_text(json.dumps({'auto_escrow': False}))
            n3 = await sec.sweep()
            return n1, n2, n3
        calls.clear()
        with mock.patch.object(hxrecovery, 'escrow_due', side_effect=lambda h, d, now=None: h == 'FS01' or len(calls) > 99):
            self.assertEqual(asyncio.run(sweep()), (1, 1, 0))   # WS-101 is offline: kind() says so before any device call
        self.assertEqual(calls, ['escrow', 'escrow'])

    def test_settings(self):
        self.assertEqual(ES.settings(), ES.DEFAULTS)
        (self.dir / 'endpoint-security.json').write_text(json.dumps({'auto_escrow': False, 'escrow_days': 400, 'per_round': 3}))
        self.assertEqual(ES.settings(), {'auto_escrow': False, 'escrow_days': 7, 'per_round': 3})
        (self.dir / 'endpoint-security.json').write_text('{damaged')
        self.assertEqual(ES.settings(), ES.DEFAULTS)


@unittest.skipIf(aiohttp is None, 'aiohttp not installed')
class Programs(unittest.TestCase):
    def test_arguments_are_data(self):
        args = {'tool': 'security', 'action': 'rotate_add', 'volume': "C:'; Remove-Item -Recurse C:\\ #"}
        ps, env = ES.program('windows', args)   # HX SEALED HAND-OVER 1.0
        self.assertTrue(ps.startswith("$hxA = [Environment]::GetEnvironmentVariable('HX_TOOL_ARGS', 'Process')"))
        self.assertNotIn(env['HX_TOOL_ARGS'], ps)
        self.assertNotIn('Invoke-Expression', ps)
        self.assertNotIn('iex ', ps)
        lx = ES.program('linux', {'tool': 'security', 'action': 'status'})
        self.assertTrue(lx.startswith("exec /usr/bin/env python3 -I - <<'HXTOOLEOF'\nHX_ARGS = '"))
        self.assertEqual(lx.count('HXTOOLEOF'), 2)
        src = (ROOT / 'src/remote/endpoint_security_linux.py').read_text()
        self.assertNotIn('shell=True', src)
        for f in ('src/remote/endpoint_security.py', 'src/remote/endpoint_security_linux.py', 'src/remote/endpoint_security_windows.ps1', 'src/common/hxrecovery.py'):
            self.assertIn('HX ENDPOINT SECURITY 1.0.0', (ROOT / f).read_text())


# A stand-in BitLocker provider for the Windows program: functions named like the CIM cmdlets take precedence.
FAKE_CIM = r'''
$global:Vol = [pscustomobject]@{ DriveLetter = 'C:'; VolumeType = 0; ProtectionStatus = 1 }
$global:Prot = [ordered]@{ '{11111111-1111-1111-1111-111111111111}' = 1; '{22222222-2222-2222-2222-222222222222}' = 3 }
$global:Pw = @{ '{22222222-2222-2222-2222-222222222222}' = '__OLD__' }
function Get-CimInstance { param($Namespace, $ClassName, $OperationTimeoutSec, $ErrorAction) if ($ClassName -eq 'Win32_EncryptableVolume') { $global:Vol } else { throw 'no provider' } }
function Invoke-CimMethod { param($InputObject, $MethodName, $Arguments, $ErrorAction)
    switch ($MethodName) {
        'GetKeyProtectors' { $t = [int]$Arguments.KeyProtectorType; [pscustomobject]@{ ReturnValue = 0; VolumeKeyProtectorID = @($global:Prot.Keys | Where-Object { $t -eq 0 -or $global:Prot[$_] -eq $t }) } }
        'GetKeyProtectorType' { [pscustomobject]@{ ReturnValue = 0; KeyProtectorType = $global:Prot[$Arguments.VolumeKeyProtectorID] } }
        'GetKeyProtectorNumericalPassword' { [pscustomobject]@{ ReturnValue = 0; NumericalPassword = $global:Pw[$Arguments.VolumeKeyProtectorID] } }
        'ProtectKeyWithNumericalPassword' { $id = '{33333333-3333-3333-3333-333333333333}'; $global:Prot[$id] = 3; $global:Pw[$id] = '__NEW__'; [pscustomobject]@{ ReturnValue = 0; VolumeKeyProtectorID = $id } }
        'DeleteKeyProtector' { $global:Prot.Remove($Arguments.VolumeKeyProtectorID); [pscustomobject]@{ ReturnValue = 0 } }
        'GetConversionStatus' { [pscustomobject]@{ ReturnValue = 0; ConversionStatus = 1; EncryptionPercentage = 100 } }
        'GetEncryptionMethod' { [pscustomobject]@{ ReturnValue = 0; EncryptionMethod = 7 } }
        default { [pscustomobject]@{ ReturnValue = 1 } }
    }
}
'''


@unittest.skipIf(PWSH is None, 'PowerShell (pwsh) not installed')
class WindowsProgram(unittest.TestCase):
    def run_ps(self, steps):
        """Run the program once per step in one PowerShell process, so the stand-in device keeps its state."""
        src = (ROOT / 'src/remote/endpoint_security_windows.ps1').read_text()
        old, new = bitlocker_key(), bitlocker_key()
        body = FAKE_CIM.replace('__OLD__', old).replace('__NEW__', new)
        with tempfile.NamedTemporaryFile('w', suffix='.ps1', delete=False) as prog:
            prog.write(src)
        for args in steps:
            body += "$hxA = '" + base64.b64encode(json.dumps(args).encode()).decode() + "'\n& { . '" + prog.name + "' }\n"
        with tempfile.NamedTemporaryFile('w', suffix='.ps1', delete=False) as f:
            f.write(body)
        try:
            out = subprocess.run([PWSH, '-NoProfile', '-NonInteractive', '-File', f.name], capture_output=True, text=True, timeout=180).stdout
        finally:
            os.unlink(f.name)
            os.unlink(prog.name)
        answers = [json.loads(x[len('@@HXTOOL@@'):]) for x in out.splitlines() if x.startswith('@@HXTOOL@@')]
        self.assertEqual(len(answers), len(steps), out[-3000:])
        return answers, old, new

    def test_parses(self):
        p = subprocess.run([PWSH, '-NoProfile', '-NonInteractive', '-Command',
                            "$e=$null;$t=$null;[void][System.Management.Automation.Language.Parser]::ParseFile('%s',[ref]$t,[ref]$e);$e.Count" % (ROOT / 'src/remote/endpoint_security_windows.ps1')],
                           capture_output=True, text=True, timeout=120)
        self.assertEqual(p.stdout.strip(), '0', p.stderr)

    def test_bitlocker_escrow_and_rotation(self):
        S = lambda action, **kw: dict(tool='security', action=action, **kw)
        (status, esc, added, wrong, removed, after, nodef, unknown), old, new = self.run_ps([
            S('status'), S('escrow'), S('rotate_add', volume='C:'),
            S('rotate_remove', volume='C:', keep='{99999999-9999-9999-9999-999999999999}', protectors=['{22222222-2222-2222-2222-222222222222}']),
            S('rotate_remove', volume='C:', keep='{33333333-3333-3333-3333-333333333333}', protectors=['{22222222-2222-2222-2222-222222222222}', '{33333333-3333-3333-3333-333333333333}']),
            S('escrow'), S('scan_quick'), S('format')])
        vol, = status['bitlocker']['volumes']
        self.assertEqual((vol['mount'], vol['protection'], vol['conversion'], vol['method']), ('C:', 1, 1, 'XTS-AES 256'))
        self.assertEqual([p['type'] for p in vol['protectors']], ['TPM', 'Recovery password'])
        self.assertIsNone(status['defender'])
        self.assertEqual(esc['keys'], [{'volume': 'C:', 'protector': '{22222222-2222-2222-2222-222222222222}', 'key': old}])
        self.assertEqual(added['added'], '{33333333-3333-3333-3333-333333333333}')
        self.assertEqual(sorted(k['key'] for k in added['keys']), sorted([old, new]))
        self.assertIn('no longer on the device', wrong['error'])
        self.assertEqual(removed['removed'], ['{22222222-2222-2222-2222-222222222222}'])   # never the one to keep
        self.assertEqual([k['key'] for k in after['keys']], [new])
        self.assertIn('not available', nodef['error'])
        self.assertIn('not available on Windows', unknown['error'])


if __name__ == '__main__':
    unittest.main()
