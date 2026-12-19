"""HX DEVICE TOOLS 1.0.0: the device page's Tools tab (files, services, processes, event logs, registry, tasks).

The Linux device program really runs here: the broker's program is fed to bash exactly as the managed SSH trust would
run it on a device (a local stand-in for linux_args), and the answers are checked end to end through the HTTP routes.
"""
import asyncio, base64, hashlib, json, os, pathlib, re, shutil, subprocess, sys, tempfile, time, unittest
from unittest import mock
import helpers
from helpers import ROOT

sys.path.insert(0, str(ROOT / 'src' / 'remote'))
import hxrbac, hxapprovals  # noqa: E402

try:
    import aiohttp  # noqa: F401
    from aiohttp import web
    from aiohttp.test_utils import TestClient, TestServer
    import device_tools as DT
except ImportError:
    aiohttp = None

PWSH = shutil.which('pwsh') or ('/opt/pwsh/pwsh' if os.path.exists('/opt/pwsh/pwsh') else None)
TOOLS = '/updates/remote/tools/api/'


class Permissions(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        self.patches = [mock.patch.object(hxrbac, 'ROLES_FILE', self.dir / 'roles.json'),
                        mock.patch.object(hxapprovals, 'DB', self.dir / 'approvals.sqlite3')]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()

    def roles(self, **roles):
        (self.dir / 'roles.json').write_text(json.dumps({'roles': roles, 'admin_approval': []}))

    def test_looking_and_changing_are_separate_permissions(self):
        for tool, action in (('files', 'list'), ('services', 'list'), ('processes', 'list'), ('events', 'list'),
                             ('registry', 'list'), ('tasks', 'list')):
            self.assertEqual(hxrbac.classify('remote', TOOLS + tool, {'host': 'FS01', 'action': action}), ('tools', ['FS01']))
        for tool, action in (('files', 'delete'), ('files', 'rename'), ('services', 'stop'), ('processes', 'kill'), ('registry', 'set'),
                             ('tasks', 'create'), ('tasks', 'run'), ('files', 'whatever'), ('nope', 'list'),
                             ('files', 'download')):   # a download reads any file as root or SYSTEM (HX SECURITY REVIEW 1.5.0)
            self.assertEqual(hxrbac.classify('remote', TOOLS + tool, {'host': 'FS01', 'action': action})[0], 'tools.change', (tool, action))
        # An upload names its device in the URL; the broker hands the query to the gate as the body.
        self.assertEqual(hxrbac.classify('remote', TOOLS + 'files/upload', {'host': 'FS02', 'path': '/srv', 'sha256': 'ab'}), ('tools.change', ['FS02']))
        self.assertIn('tools.change', hxrbac.APPROVABLE)
        self.assertNotIn('tools', hxrbac.APPROVABLE)
        self.assertEqual(hxrbac.PERMISSIONS['tools'][1], 'device')
        self.assertEqual(hxrbac.PERMISSIONS['tools.change'][1], 'device')

    def test_gate(self):
        role = lambda perms, approval=(), clients=None: {'name': 'R' + perms[0], 'description': '', 'permissions': perms, 'groups': None, 'clients': clients, 'approval': list(approval)}
        self.roles(c00000001=role(['tools']), c00000002=role(['tools', 'tools.change'], ['tools.change']), c00000003=role(['tools', 'tools.change'], clients=[]))
        look, change, other = ({'user': u, 'role': 'custom', 'role_id': r} for u, r in (('lou', 'c00000001'), ('cam', 'c00000002'), ('cli', 'c00000003')))
        listing = {'host': 'FS01', 'action': 'list', 'path': '/'}
        delete = {'host': 'FS01', 'action': 'delete', 'path': '/srv/old'}
        self.assertIsNone(hxrbac.gate(look, 'remote', TOOLS + 'files', listing))
        r = hxrbac.gate(look, 'remote', TOOLS + 'files', delete)
        self.assertEqual(r.status, 403)
        self.assertIn('Change with remote tools', r.message)
        self.assertEqual(hxrbac.gate({'user': 'v', 'role': 'viewer'}, 'remote', TOOLS + 'files', listing).status, 403)
        self.assertIsNone(hxrbac.gate({'user': 'a', 'role': 'admin'}, 'remote', TOOLS + 'files', delete))
        # Four-eyes: the change waits for someone else, then runs once with exactly the same request.
        r = hxrbac.gate(change, 'remote', TOOLS + 'files', delete, client='192.0.2.10')
        self.assertEqual(r.status, 409)
        self.assertIsNone(hxrbac.gate(change, 'remote', TOOLS + 'files', listing))   # looking never waits
        # A role limited to clients only reaches its own clients' devices (none here).
        with mock.patch.object(hxrbac, 'client_hosts', lambda ids: set()):
            self.assertEqual(hxrbac.gate(other, 'remote', TOOLS + 'files', listing).status, 403)

    def test_broker_wiring(self):
        b = (ROOT / 'src/remote/broker.py').read_text()
        self.assertIn('device_tools.routes(a,PREFIX,self,globals(),lib)', b)
        self.assertIn("if r.path==PREFIX+'tools/api/files/upload':body=dict(r.query)", b)
        self.assertIn("elif sub.startswith('tools/api/'):ok=True", b)
        ops = (ROOT / 'src/ops/ops4.py').read_text()
        self.assertIn("FILES['/tools.js']", ops)
        html = (ROOT / 'src/ops/web/index.html').read_text()
        self.assertIn('data-hd-tab="tools"', html)
        self.assertIn('<div data-hd-panel="tools" hidden><div id="hd-tools"></div>', html)
        self.assertIn('src="/tools.js', html)

    @unittest.skipIf(aiohttp is None, 'aiohttp not installed')
    def test_actions_agree_with_hxrbac(self):
        for tool, actions in DT.ACTIONS.items():
            for action, (perm, platforms, seconds) in actions.items():
                self.assertEqual(hxrbac.classify('remote', TOOLS + tool, {'host': 'FS01', 'action': action})[0], perm, (tool, action))
                self.assertTrue(set(platforms) <= {'linux', 'windows'} and 30 <= seconds <= 600)
        self.assertEqual(set(DT.ACTIONS), set(hxrbac.TOOLS))


@unittest.skipIf(aiohttp is None, 'aiohttp not installed')
class Arguments(unittest.TestCase):
    def test_only_known_fields(self):
        self.assertEqual(DT.arguments('files', {'host': 'FS01', 'action': 'list', 'path': '/etc'}), {'tool': 'files', 'action': 'list', 'path': '/etc'})
        for bad in ({'action': 'list', 'script': 'rm -rf /'}, {'action': 'format'}, {'action': 'list', 'path': 7}, {'action': 'list', 'path': 'a\nb'},
                    {'action': 'kill', 'pid': '12'}, {'action': 'list', 'count': 99999}, [], None):
            tool = 'processes' if isinstance(bad, dict) and bad.get('action') == 'kill' else 'files'
            with self.assertRaises(DT.Refused):
                DT.arguments(tool, bad)
        self.assertEqual(DT.arguments('registry', {'action': 'set', 'path': 'HKLM\\SOFTWARE\\Example', 'name': 'x', 'kind': 'MultiString', 'data': ['a', 'b']})['data'], ['a', 'b'])

    def test_parse(self):
        self.assertEqual(DT.parse(b'noise\n@@HXTOOL@@{"ok":true}\n'), {'ok': True})
        self.assertEqual(DT.parse('@@HXTOOL@@{"a":1}\r\n'), {'a': 1})
        for bad in (b'nothing', b'@@HXTOOL@@not json', b'@@HXTOOL@@[1]'):
            with self.assertRaises(DT.Refused):
                DT.parse(bad)

    def test_programs_carry_arguments_as_data(self):
        args = {'tool': 'files', 'action': 'list', 'path': "/tmp/'; rm -rf / #"}
        prog = DT.linux_program(args)
        self.assertTrue(prog.startswith("exec /usr/bin/env python3 -I - <<'HXTOOLEOF'\nHX_ARGS = '"))
        self.assertNotIn('rm -rf', prog.split('\n')[1])
        self.assertTrue(prog.rstrip().endswith('HXTOOLEOF'))
        self.assertEqual(prog.count('HXTOOLEOF'), 2)
        ps, env = DT.windows_program(args)   # HX SEALED HAND-OVER 1.0: the arguments travel sealed, not as text
        self.assertTrue(ps.startswith("$hxA = [Environment]::GetEnvironmentVariable('HX_TOOL_ARGS', 'Process')"))
        self.assertEqual(json.loads(base64.b64decode(env['HX_TOOL_ARGS'])), args)
        self.assertNotIn(env['HX_TOOL_ARGS'], ps)
        self.assertNotIn('Invoke-Expression', ps)
        self.assertNotIn('iex ', ps)


def local_linux_args(size, timeout):
    """What linux_args does on a device, here: read the program from stdin and run it with bash."""
    return ['/bin/bash', '-c', 'f=$(mktemp) || exit 125; head -c %d >"$f"; timeout %d /bin/bash "$f" </dev/null 2>&1; rc=$?; rm -f "$f"; exit $rc' % (size, timeout)]


class FakeLib:
    def __init__(self, kind='linux', ready=True):
        self.kind = kind; self.ready = ready

    def fleet(self, now):
        return {'agents': []}, [{'name': 'FS01', 'kind': self.kind}, {'name': 'WS-101', 'kind': 'windows'}]

    def status(self, host, kind, data, now):
        return ('bash' if kind == 'linux' else 'powershell', None) if self.ready and host == 'FS01' else (None, 'Offline or not reporting')

    def route(self, host):
        return ('bash' if self.kind == 'linux' else 'powershell') if self.ready and host == 'FS01' else None

    def linux_args(self, host, size, timeout):
        return local_linux_args(size, timeout)

    def linux_path(self, host):
        return 'ssh'


class FakeBroker:
    def session(self, r):
        return ('t', (0, 'ann'))


@unittest.skipIf(aiohttp is None, 'aiohttp not installed')
@unittest.skipIf(not shutil.which('python3') or not os.path.exists('/proc/self/stat'), 'needs Linux with python3')
class LinuxEndToEnd(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        (self.dir / 'a.txt').write_text('hello')
        (self.dir / 'sub').mkdir()
        self.disabled = mock.patch.object(DT, 'DISABLED', self.dir / 'off')
        self.disabled.start()
        self.roles = mock.patch.object(hxrbac, 'ROLES_FILE', self.dir / 'roles.json')
        self.roles.start()

    def tearDown(self):
        self.disabled.stop(); self.roles.stop()
        shutil.rmtree(self.dir, ignore_errors=True)

    def call(self, steps, lib=None):
        async def go():
            app = web.Application(client_max_size=4096)
            DT.routes(app, '/updates/remote/', FakeBroker(), {'HOME': self.dir, 'ops_identity': lambda h: {'user': 'ann', 'role': 'admin'}}, lib or FakeLib())
            async with TestClient(TestServer(app)) as c:
                out = []
                for method, path, body in steps:
                    if method == 'GET':
                        r = await c.get(TOOLS + path)
                    elif isinstance(body, (bytes, bytearray)):
                        r = await c.post(TOOLS + path, data=body, headers={'Content-Type': 'application/octet-stream'})
                    else:
                        r = await c.post(TOOLS + path, json=body)
                    out.append((r.status, await r.json()))
                return out
        return asyncio.run(go())

    def test_state(self):
        (s, d), (s2, d2) = self.call([('GET', 'state?host=FS01', None), ('GET', 'state?host=WS-101', None)])
        self.assertEqual(s, 200)
        self.assertTrue(d['available'] and d['can_view'] and d['can_change'])
        self.assertEqual([t['key'] for t in d['tools']], ['files', 'services', 'processes', 'events', 'tasks'])   # no registry on Linux
        self.assertEqual(d['upload_limit'], DT.UPLOAD['linux'])
        self.assertFalse(d2['available'])
        self.assertIn('registry', [t['key'] for t in d2['tools']])
        (DT.DISABLED).write_text('')
        (s, d), = self.call([('GET', 'state?host=FS01', None)])
        self.assertFalse(d['available'])
        self.assertIn('turned off', d['reason'])

    def test_files(self):
        d = str(self.dir)
        data = b'\x00binary\xffdata' * 100
        q = '?' + '&'.join('%s=%s' % kv for kv in {'host': 'FS01', 'path': d, 'name': 'up.bin', 'size': len(data), 'sha256': hashlib.sha256(data).hexdigest()}.items())
        res = self.call([
            ('POST', 'files', {'host': 'FS01', 'action': 'list', 'path': d}),
            ('POST', 'files', {'host': 'FS01', 'action': 'download', 'path': d + '/a.txt'}),
            ('POST', 'files', {'host': 'FS01', 'action': 'mkdir', 'path': d, 'name': 'new'}),
            ('POST', 'files', {'host': 'FS01', 'action': 'rename', 'path': d + '/a.txt', 'name': 'b.txt'}),
            ('POST', 'files/upload' + q, data),
            ('POST', 'files/upload' + q, data),                                             # exists, no overwrite
            ('POST', 'files', {'host': 'FS01', 'action': 'delete', 'path': d + '/sub'}),
            ('POST', 'files', {'host': 'FS01', 'action': 'delete', 'path': '/usr'}),
            ('POST', 'files', {'host': 'FS01', 'action': 'list', 'path': 'relative/path'}),
            ('POST', 'files', {'host': 'WS-101', 'action': 'list', 'path': 'C:\\'}),        # offline
            ('POST', 'files', {'host': 'FS01', 'action': 'list', 'path': d}),
        ])
        (s, listing), (s2, dl), (s3, _), (s4, _), (s5, up), (s6, again), (s7, _), (s8, sysdir), (s9, rel), (s10, off), (s11, after) = res
        self.assertEqual(s, 200, listing)
        self.assertEqual({e['name']: e['type'] for e in listing['entries']}, {'a.txt': 'file', 'sub': 'dir'})
        self.assertEqual(base64.b64decode(dl['data']), b'hello')
        self.assertEqual((s3, s4, s5, s7), (200, 200, 200, 200), res)
        self.assertEqual(up['size'], len(data))
        self.assertEqual((self.dir / 'up.bin').read_bytes(), data)
        self.assertEqual(s6, 400)
        self.assertIn('exists', again['error'])
        self.assertEqual(s8, 400)
        self.assertIn('system folder', sysdir['error'])
        self.assertIn('full path', rel['error'])
        self.assertIn('Offline', off['error'])
        self.assertEqual(sorted(e['name'] for e in after['entries']), ['b.txt', 'new', 'up.bin'])

    def test_upload_checks(self):
        data = b'x' * 10
        good = {'host': 'FS01', 'path': str(self.dir), 'name': 'c.txt', 'size': '10', 'sha256': hashlib.sha256(data).hexdigest()}
        enc = lambda d: '?' + '&'.join(f'{k}={v}' for k, v in d.items())
        res = self.call([('POST', 'files/upload' + enc(dict(good, sha256='0' * 64)), data),
                         ('POST', 'files/upload' + enc(dict(good, size=str(DT.UPLOAD['linux'] + 1))), data),
                         ('POST', 'files/upload' + enc(dict(good, name='../escape')), data),
                         ('POST', 'files/upload' + enc(good), {'not': 'bytes'})])
        self.assertEqual([s for s, _ in res], [400, 400, 400, 400])
        self.assertIn('incomplete', res[0][1]['error'])
        self.assertIn('remote session', res[1][1]['error'])
        self.assertIn('Invalid name', res[2][1]['error'])
        self.assertFalse((self.dir / 'c.txt').exists())

    def test_processes(self):
        p = subprocess.Popen(['sleep', '60'])
        try:
            (s, d), (s2, wrong), (s3, ended) = self.call([
                ('POST', 'processes', {'host': 'FS01', 'action': 'list'}),
                ('POST', 'processes', {'host': 'FS01', 'action': 'kill', 'pid': p.pid, 'name': 'bash'}),
                ('POST', 'processes', {'host': 'FS01', 'action': 'kill', 'pid': p.pid, 'name': 'sleep'})])
            self.assertEqual(s, 200, d)
            me = [x for x in d['processes'] if x['pid'] == p.pid]
            self.assertEqual(me[0]['name'], 'sleep')
            self.assertIn('sleep 60', me[0]['command'])
            self.assertEqual(s2, 400)
            self.assertIn('changed since', wrong['error'])
            self.assertEqual(s3, 200, ended)
            self.assertEqual(p.wait(5), -15)
        finally:
            if p.poll() is None:
                p.kill()

    def test_services_and_logs_report_what_is_missing(self):
        res = self.call([('POST', 'services', {'host': 'FS01', 'action': 'list'}), ('POST', 'events', {'host': 'FS01', 'action': 'list', 'level': 3, 'hours': 24}),
                         ('POST', 'tasks', {'host': 'FS01', 'action': 'list'}), ('POST', 'registry', {'host': 'FS01', 'action': 'list'}),
                         ('POST', 'services', {'host': 'FS01', 'action': 'stop', 'name': 'ssh; reboot'})])
        for s, d in res[:3]:   # real data where systemd and the journal exist, a plain message where they do not
            self.assertIn(s, (200, 400), d)
            if s == 400:
                self.assertTrue(d['error'] and 'Traceback' not in d['error'], d)
        self.assertEqual(res[3][0], 400)
        self.assertIn('not available on Linux', res[3][1]['error'])
        self.assertIn('Invalid unit name', res[4][1]['error'])


@unittest.skipIf(aiohttp is None, 'aiohttp not installed')
class AgentFolderFence(unittest.TestCase):
    """The agent's own folders (its SSH key, its signed code) are never read, listed or changed through Remote tools."""
    def run_prog(self, fence, args):
        prog = DT.linux_program(args)
        self.assertIn("FENCED = ('/opt/hxagent', '/opt/hyperx-agent', '/etc/hxsentinel-agent', '/var/lib/hxhelp', '/var/lib/hyperx-help')", prog)
        prog = prog.replace("FENCED = ('/opt/hxagent', '/opt/hyperx-agent', '/etc/hxsentinel-agent', '/var/lib/hxhelp', '/var/lib/hyperx-help')", 'FENCED = (%r,)' % fence)
        return DT.parse(subprocess.run(['bash', '-c', prog], capture_output=True, timeout=60).stdout)

    def test_linux(self):
        root = pathlib.Path(tempfile.mkdtemp()); agent = root / 'agent'; agent.mkdir(); (agent / 'id_ed25519').write_text('secret')
        (root / 'link').symlink_to(agent)
        try:
            for args in ({'action': 'download', 'path': str(agent / 'id_ed25519')}, {'action': 'download', 'path': str(root / 'link' / 'id_ed25519')},
                         {'action': 'list', 'path': str(agent)}, {'action': 'delete', 'path': str(root), 'recursive': True},
                         {'action': 'rename', 'path': str(agent), 'name': 'x'}, {'action': 'mkdir', 'path': str(agent), 'name': 'x'}):
                self.assertIn('agent', self.run_prog(str(agent), dict(args, tool='files')).get('error', ''), args)
            self.assertTrue((agent / 'id_ed25519').exists())
            listing = self.run_prog(str(agent), {'tool': 'files', 'action': 'list', 'path': str(root)})
            self.assertEqual(sorted(e['name'] for e in listing['entries']), ['agent', 'link'])   # the name shows, the contents do not
        finally:
            shutil.rmtree(root, ignore_errors=True)

@unittest.skipIf(PWSH is None, 'PowerShell (pwsh) not installed')
class WindowsProgram(unittest.TestCase):
    def run_ps(self, args):
        src = (ROOT / 'src/remote/device_tools_windows.ps1').read_text()
        with tempfile.NamedTemporaryFile('w', suffix='.ps1', delete=False) as f:
            f.write("$hxA = '" + base64.b64encode(json.dumps(args).encode()).decode() + "'\n" + src)
        try:
            out = subprocess.run([PWSH, '-NoProfile', '-NonInteractive', '-File', f.name], capture_output=True, text=True, timeout=120).stdout
        finally:
            os.unlink(f.name)
        line = [x for x in out.splitlines() if x.startswith('@@HXTOOL@@')]
        self.assertTrue(line, out[-2000:])
        return json.loads(line[-1][len('@@HXTOOL@@'):])

    def test_agent_folder_is_fenced(self):
        src = (ROOT / 'src/remote/device_tools_windows.ps1').read_text()
        for fn in ('Files-List', 'Files-Download', 'Files-Upload', 'Files-Mkdir', 'Files-Rename', 'Files-Delete'):
            body = src[src.index('function ' + fn):].split('\n}\n', 1)[0]
            self.assertIn('Unfenced', body, fn)

    def test_parses_and_answers(self):
        for f in ('device_tools_windows.ps1', 'device_tools_runner.ps1'):
            p = subprocess.run([PWSH, '-NoProfile', '-NonInteractive', '-Command',
                                "$e=$null;$t=$null;[void][System.Management.Automation.Language.Parser]::ParseFile('%s',[ref]$t,[ref]$e);$e.Count" % (ROOT / 'src/remote' / f)],
                               capture_output=True, text=True, timeout=120)
            self.assertEqual(p.stdout.strip(), '0', (f, p.stdout, p.stderr))
        self.assertEqual(self.run_ps({'tool': 'registry', 'action': 'list'})['keys'], ['HKLM', 'HKU', 'HKCR', 'HKCC'])
        self.assertIn('not available on Windows', self.run_ps({'tool': 'nope', 'action': 'x'})['error'])
        self.assertIn('full path', self.run_ps({'tool': 'files', 'action': 'list', 'path': 'relative'})['error'])
        self.assertIn('HKU', self.run_ps({'tool': 'registry', 'action': 'list', 'path': 'HKCU\\Software'})['error'])
        for key in ('HKLM\\SAM', 'hklm\\security\\Policy\\Secrets', 'HKEY_LOCAL_MACHINE\\Security'):   # HX SECURITY REVIEW 1.5.0
            self.assertIn('hold passwords', self.run_ps({'tool': 'registry', 'action': 'list', 'path': key})['error'], key)
        self.assertIn('cannot be ended', self.run_ps({'tool': 'processes', 'action': 'kill', 'pid': 4, 'name': 'System'})['error'])
        drives = self.run_ps({'tool': 'files', 'action': 'list'})
        self.assertEqual(drives['separator'], '\\')
        self.assertIsInstance(drives['entries'], list)


class Frontend(unittest.TestCase):
    def test_tab_shows_device_text_as_text(self):
        js = (ROOT / 'src/ops/web/tools.js').read_text()
        self.assertNotIn('innerHTML', js)
        self.assertNotIn('insertAdjacentHTML', js)
        self.assertIn("'/updates/remote/tools/api/'", js)
        self.assertIn('data-hx-change', js)
        for f in ('src/remote/device_tools_linux.py', 'src/remote/device_tools.py'):
            self.assertIn('HX DEVICE TOOLS 1.0.0', (ROOT / f).read_text())


if __name__ == '__main__':
    unittest.main()
