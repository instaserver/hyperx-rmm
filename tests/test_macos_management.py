"""macOS management (HX MACOS MANAGEMENT 1.0): the Mac agent's signed command channel, Patch Center, launchd services,
processes and Script Library streams, and the server side that issues and accepts them."""
import asyncio, base64, hashlib, importlib, json, os, pathlib, shutil, socket, subprocess, sys, tempfile, threading, time, unittest
from unittest import mock
from helpers import ROOT, load_settings

AGENT = ROOT / 'src/agent-release/macos-agent.py'
SOFTWAREUPDATE = '''Software Update Tool

Finding available software
Software Update found the following new or updated software:
* Label: macOS Sequoia 15.2-24C101
\tTitle: macOS Sequoia 15.2, Version: 15.2, Size: 2850123KiB, Recommended: YES, Action: restart,
* Label: Safari18.2VenturaAuto-18.2
\tTitle: Safari, Version: 18.2, Size: 190000KiB, Recommended: YES,
* Label: macOS Tahoe 26.1-25B78
\tTitle: macOS Tahoe 26.1, Version: 26.1, Size: 9000000KiB, Recommended: YES, Action: restart,
* Label: Background Security Improvement 15.2 (a)-24C101a
\tTitle: Background Security Improvement 15.2 (a) \u2013 test, Version: 15.2 (a), Size: 1000KiB, Recommended: YES, Action: restart,
* Label: bad;label`x`
\tTitle: Odd, Version: 1, Size: 1KiB,
'''


def agent(base=None):
    g = {'__name__': 'macos_agent_test'}
    exec(compile(AGENT.read_text(), 'macos-agent.py', 'exec'), g)
    if base:
        g['BASE'] = pathlib.Path(base)
    return g


class Actions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.a = agent()

    def test_only_fixed_actions(self):
        ok = self.a['valid_action']
        h = 'a' * 64
        for action in ('diagnostics', 'service_inventory', 'process_inventory', 'patch_inventory', 'patch_status', 'agent_status', 'force_update',
                       'service_restart:com.example.syncd', 'service_stop:org.example.sync', f'process_stop:1234:{h}:Slack',
                       'script_open:' + '0' * 32, 'patch_install:' + '0' * 32 + ':r1:' + '1' * 32 + ',' + '2' * 32, 'patch_reboot:' + '0' * 32):
            self.assertTrue(ok(action), action)
        for action in ('rm -rf /', 'shell_open:' + '0' * 32, 'desktop_open:' + '0' * 32, 'service_restart:com.apple.WindowServer',
                       'service_restart:com.hyperx.agent.command', 'service_stop:com.openssh.sshd', f'process_stop:1:{h}:Slack', f'process_stop:9:{h}:zsh',
                       f'process_stop:9:{h}:python3', 'script_open:XYZ', 'patch_install:' + '0' * 32 + ':r2:' + '1' * 32, 'sw_install:x', 'pve_plan:' + '0' * 32,
                       'consent_ask:30:0:alice', None, 5):
            self.assertFalse(ok(action), action)

    def test_protected_host_takes_no_changes(self):
        a = agent(); a['PROTECTED_HOST'] = r'(?:MAC0[1-3])\Z'; a['HOST'] = 'MAC02'
        self.assertFalse(a['valid_action']('patch_reboot:' + '0' * 32))
        self.assertFalse(a['valid_action']('service_restart:com.example.syncd'))
        self.assertTrue(a['valid_action']('diagnostics'))

    def test_launchctl_list(self):
        rows = self.a['parse_launchctl_list']('PID\tStatus\tLabel\n123\t0\tcom.example.agent\n-\t78\tcom.example.broken\n-\t0\tcom.apple.foo\n-\t0\tbad label\n')
        self.assertEqual([(r['name'], r['state'], r['pid'], r['last_exit']) for r in rows],
                         [('com.example.agent', 'running', 123, 0), ('com.example.broken', 'stopped', None, 78), ('com.apple.foo', 'stopped', None, 0)])

    def test_process_identity(self):
        rows = self.a['parse_ps']('  812   501   0.3  12345 Tue Dec 17 10:00:00 2026     /Applications/Slack.app/Contents/MacOS/Slack\n'
                                  '    1     0   0.0   9000 Tue Dec 17 09:00:00 2026     /sbin/launchd\n')
        self.assertEqual([(r['pid'], r['uid'], r['started']) for r in rows], [(812, 501, 'Tue Dec 17 10:00:00 2026'), (1, 0, 'Tue Dec 17 09:00:00 2026')])
        name, ident = self.a['process_identity'](rows[0], 1.8e9)
        self.assertEqual(name, 'Slack')
        self.assertNotEqual(ident, self.a['process_identity'](dict(rows[0], started='Tue Dec 17 10:00:01 2026'), 1.8e9)[1])  # a reused PID differs
        with self.assertRaises(ValueError):
            self.a['process_identity'](rows[1], 1.8e9)   # root and system processes are never offered


class Patching(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.d, True)
        self.a = agent(self.d)

    def test_rows(self):
        rows = {r['label']: r for r in self.a['patch_rows'](SOFTWAREUPDATE, '15.1')}
        self.assertNotIn('bad;label`x`', rows)   # a label that could be anything but a label is never offered
        self.assertEqual(rows['macOS Sequoia 15.2-24C101']['c'], 'Updates')
        self.assertEqual(rows['macOS Tahoe 26.1-25B78']['c'], 'Upgrades')       # a new major version: never auto-approved
        sec = rows['Background Security Improvement 15.2 (a)-24C101a']
        self.assertEqual((sec['c'], sec['s'], sec['r']), ('Security Updates', 'Security', 1))
        self.assertTrue(all(32 <= ord(ch) < 127 for ch in sec['t']), sec['t'])
        self.assertEqual(rows['Safari18.2VenturaAuto-18.2']['t'], 'Safari 18.2')
        self.assertEqual(rows['macOS Sequoia 15.2-24C101']['t'], 'macOS Sequoia 15.2')
        self.assertEqual(len({r['i'] for r in rows.values()}), 4)

    def test_inventory_is_what_patch_center_reads(self):
        load_settings({'ops_url': 'https://ops.example.com', 'server_ip': '192.0.2.2'})
        sys.path.insert(0, str(ROOT / 'src/command'))
        PC = importlib.import_module('patch_center')
        self.a['boot_epoch'] = lambda: 1000
        self.a['patch_record'](SOFTWAREUPDATE, True)
        inv = self.a['patch_inventory']()
        n = PC.normalize_inventory(inv)
        self.assertEqual(len(n['updates']), 4)
        self.assertIn('macos', PC.KINDS)
        self.assertTrue(n['updates'][0]['classification'] == 'Security Updates')

    def test_install_runs_only_the_approved_labels(self):
        self.a['boot_epoch'] = lambda: 1000
        self.a['patch_record'](SOFTWAREUPDATE, True)
        rows = {r['label']: r for r in json.loads((pathlib.Path(self.d) / 'patch-inventory.json').read_text())['rows']}
        want = [rows['Safari18.2VenturaAuto-18.2']['i'], rows['macOS Sequoia 15.2-24C101']['i'], '9' * 32]
        started = []
        self.a['spawn'] = lambda *args: started.append(args)
        dep = 'd' * 32
        out = self.a['patch_install']('patch_install:%s:r1:%s' % (dep, ','.join(want)))
        self.assertEqual((out['install'], out['updates'], started), ('started', 3, [('patchinstall', dep)]))
        calls = []

        def fake_run(args, **kw):
            calls.append(args)
            if args[:2] == ['/usr/sbin/softwareupdate', '--install'] and args[2].startswith('macOS'):
                return subprocess.CompletedProcess(args, 1, '', 'Error: macOS updates require the volume owner. Use --user and --stdinpass.')
            return subprocess.CompletedProcess(args, 0, SOFTWAREUPDATE if '--list' in args else 'Done.', '')
        with mock.patch.object(subprocess, 'run', fake_run):
            self.a['patch_install_run'](dep)
        installs = [c[2] for c in calls if c[:2] == ['/usr/sbin/softwareupdate', '--install']]
        self.assertEqual(installs, ['Safari18.2VenturaAuto-18.2', 'macOS Sequoia 15.2-24C101'])
        st = json.loads((pathlib.Path(self.d) / 'patch-install.json').read_text())
        self.assertEqual([r['result'] for r in st['results']], ['succeeded', 'failed', 'not_applicable'])
        self.assertEqual(st['state'], 'partial')
        self.assertIn('volume owner', st['error'])
        self.assertFalse(any(c[0] == '/sbin/shutdown' for c in calls))   # nothing that needs a restart was installed

    def test_disabled(self):
        (pathlib.Path(self.d) / 'patches.disabled').touch()
        with self.assertRaises(RuntimeError):
            self.a['patch_install']('patch_install:%s:r0:%s' % ('d' * 32, '1' * 32))


@unittest.skipUnless(shutil.which('openssl'), 'openssl not installed')
class Signed(unittest.TestCase):
    """The Mac agent accepts only manifests signed by the server's Command key, for itself, for a short time."""
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp()
        cls.key = pathlib.Path(cls.d) / 'k.pem'
        subprocess.run(['openssl', 'genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:3072', '-out', str(cls.key)], check=True, capture_output=True)
        cls.pub = subprocess.run(['openssl', 'pkey', '-in', str(cls.key), '-pubout'], check=True, capture_output=True).stdout

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.d, True)

    def env(self, **over):
        now = int(time.time())
        m = dict(schema='hx-command-v1', id='a' * 32, host='MAC01', kind='macos', action='diagnostics', issued=now, expires=now + 60); m.update(over)
        raw = json.dumps(m).encode()
        sig = subprocess.run(['openssl', 'dgst', '-sha256', '-sign', str(self.key)], input=raw, check=True, capture_output=True).stdout
        return {'manifest': base64.b64encode(raw).decode(), 'signature': base64.b64encode(sig).decode()}

    def test_verify(self):
        a = agent(self.d); a['HOST'] = 'MAC01'; a['COMMAND_PUB'] = base64.b64encode(self.pub).decode()
        if not os.path.exists('/usr/bin/openssl'):
            self.skipTest('/usr/bin/openssl missing')
        self.assertEqual(a['verify_command'](self.env(), time.time())['action'], 'diagnostics')
        for bad in (dict(kind='linux'), dict(host='MAC02'), dict(action='shell_open:' + '0' * 32), dict(expires=int(time.time()) + 3600)):
            with self.assertRaises(ValueError, msg=bad):
                a['verify_command'](self.env(**bad), time.time())
        e = self.env(); m = json.loads(base64.b64decode(e['manifest'])); m['action'] = 'agent_status'
        e['manifest'] = base64.b64encode(json.dumps(m).encode()).decode()
        with self.assertRaises(subprocess.CalledProcessError):   # changed after signing
            a['verify_command'](e, time.time())


@unittest.skipUnless(os.path.exists('/bin/bash'), 'bash not installed')
class ScriptStream(unittest.TestCase):
    """The agent side (script_receive / script_execute) against the broker side (script_library.MacSession)."""
    def setUp(self):
        try:
            import aiohttp  # noqa: F401 (script_library needs it)
        except ImportError:
            self.skipTest('aiohttp not installed')
        sys.path.insert(0, str(ROOT / 'src/remote'))
        import script_library as SL
        self.SL = SL
        self.d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.d, True)
        self.a = agent(self.d); self.a['SCRIPT_HOME'] = self.d

    def run_pair(self, body, timeout=60, stop_after=None, corrupt=False):
        a, b = socket.socketpair()
        agent_side = {}

        def device():
            f = a.makefile('rb'); lock = threading.Lock(); stopped = threading.Event()

            def send(data, kind=0):
                with lock:
                    a.sendall(self.a['frame'](kind, data))
            try:
                got, limit = self.a['script_receive'](f)
                def watch():
                    try:
                        self.a['read_frame'](f)
                    except Exception:
                        pass
                    stopped.set()
                threading.Thread(target=watch, daemon=True).start()
                state, code = self.a['script_execute'](got, limit, send, stopped)
                send(json.dumps(dict(state=state, code=code, message='')).encode(), 4)
            except Exception as e:
                agent_side['error'] = str(e)
                send(json.dumps(dict(state='error', code=None, message=str(e))).encode(), 4)
            finally:
                a.close()
        t = threading.Thread(target=device, daemon=True); t.start()

        async def broker():
            reader, writer = await asyncio.open_connection(sock=b)
            frame = lambda k, p=b'': __import__('struct').pack('>BH', k, len(p)) + p
            s = self.SL.MacSession(reader, writer, frame)
            data = body.encode()
            if corrupt:   # a header whose SHA-256 does not match the body
                writer.write(b'HXSCRIPT1\n' + frame(3, json.dumps({'size': len(data), 'timeout': timeout, 'sha256': '0' * 64}).encode()) + frame(0, data))
                await writer.drain()
                while True:
                    kind, payload = await s.read_frame()
                    if kind == 4:
                        writer.close(); return dict(json.loads(payload), output=b'')
            task = asyncio.create_task(s.run(data, timeout))
            if stop_after:
                await asyncio.sleep(stop_after); await s.stop()
            out = await asyncio.wait_for(task, 30)
            await s.close()
            return out
        out = asyncio.run(broker())
        t.join(10)
        return out, agent_side

    def test_success_output_and_exit_code(self):
        out, _ = self.run_pair('echo "HX_RESULT who=$(id -un)"; echo to-stderr >&2; echo "$PATH"; exit 3\n')
        self.assertEqual((out['state'], out['code']), ('failed', 3))
        self.assertIn(b'to-stderr', out['output'])
        self.assertIn(b'/usr/bin:/bin:/usr/sbin:/sbin\n', out['output'])   # no account-owned folders in root's PATH
        self.assertEqual(self.SL.results_of(out['output']).get('who') is not None, True)
        self.assertFalse(list((pathlib.Path(self.d) / 'scripts').glob('.hx-script-*')), 'the script file is removed')

    def test_timeout_stops_the_script(self):
        # The agent accepts 30 s at the least; run the device side directly with a 1 s limit instead.
        started = time.monotonic()
        stopped = threading.Event(); chunks = []
        state, code = self.a['script_execute'](b'echo start; sleep 60 & wait; echo never\n', 1, chunks.append, stopped)
        self.assertEqual((state, code), ('timeout', None))
        self.assertLess(time.monotonic() - started, 20)
        self.assertNotIn(b'never', b''.join(chunks))

    def test_stop_from_the_broker(self):
        out, _ = self.run_pair('echo start; sleep 30; echo never\n', stop_after=1)
        self.assertEqual(out['state'], 'cancelled')
        self.assertIn(b'start', out['output']); self.assertNotIn(b'never', out['output'])

    def test_checksum_mismatch_is_refused(self):
        out, side = self.run_pair('touch ran\n', corrupt=True)
        self.assertEqual(out['state'], 'error')
        self.assertIn('checksum', side.get('error', ''))
        self.assertFalse((pathlib.Path(self.d) / 'ran').exists())

    def test_header_limits(self):
        f = lambda h: __import__('io').BytesIO(b'HXSCRIPT1\n' + self.a['frame'](3, json.dumps(h).encode()))
        for h in (dict(size=0, timeout=60, sha256='0' * 64), dict(size=10, timeout=5, sha256='0' * 64), dict(size=10 ** 7, timeout=60, sha256='0' * 64),
                  dict(size=10, timeout=60, sha256='0' * 64, run='x')):
            with self.assertRaises(ValueError, msg=h):
                self.a['script_receive'](f(h))


class Server(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        load_settings({'ops_url': 'https://ops.example.com', 'server_ip': '192.0.2.2'})
        sys.path[:0] = [str(ROOT / 'src/command'), str(ROOT / 'src/ops/sentinel')]
        cls.C = importlib.import_module('command')
        cls.M = importlib.import_module('macos_scripts')

    def policy(self, d, hosts='all', enabled=True):
        p = pathlib.Path(d) / 'macos-scripts.json'; p.write_text(json.dumps({'enabled': enabled, 'hosts': hosts})); os.chmod(p, 0o644)
        return p

    def test_policy(self):
        if os.geteuid() != 0:
            self.skipTest('policy files must be owned by root')
        with tempfile.TemporaryDirectory() as d:
            off = pathlib.Path(d) / 'off'
            self.assertTrue(self.M.allowed('MAC01', self.policy(d), off))
            self.assertFalse(self.M.allowed('MAC01', self.policy(d, ['MAC02']), off))
            self.assertFalse(self.M.allowed('MAC01', self.policy(d, enabled=False), off))
            self.policy(d); off.touch()
            self.assertFalse(self.M.allowed('MAC01', pathlib.Path(d) / 'macos-scripts.json', off))

    def test_mutations(self):
        C = self.C
        with mock.patch.object(C.macos_scripts, 'allowed', lambda h: True):
            self.assertTrue(C.mutation_allowed('MAC01', 'macos', 'script_open:' + '0' * 32))
            self.assertFalse(C.mutation_allowed('WS01', 'windows', 'script_open:' + '0' * 32))
            self.assertFalse(C.mutation_allowed('FS01', 'linux', 'script_open:' + '0' * 32))
        with mock.patch.object(C.macos_scripts, 'allowed', lambda h: False):
            self.assertFalse(C.mutation_allowed('MAC01', 'macos', 'script_open:' + '0' * 32))
        self.assertFalse(C.mutation_allowed('MAC01', 'macos', 'shell_open:' + '0' * 32))
        self.assertTrue(C.service_allowed('com.example.syncd', 'macos'))
        for bad in ('com.apple.WindowServer', 'com.example.sshd', 'com.hyperx.agent.command'):
            self.assertFalse(C.service_allowed(bad, 'macos'), bad)

    def test_script_ticket_and_attach(self):
        C = self.C
        token = 'b' * 32; job = 'c' * 32
        conn = mock.Mock()
        p = {'host': 'MAC01', 'kind': 'macos', 'job': job, 'action': 'script_open:' + token, 'expires': time.time() + 60, 'conn': conn, 'done': threading.Event()}
        row = {'state': 'running'}
        cursor = mock.Mock(); cursor.execute.return_value.fetchone.return_value = row

        class DB:
            def __enter__(s): return cursor
            def __exit__(s, *a): return False
        req = mock.Mock()
        with mock.patch.object(C, 'db', DB), mock.patch.object(C, 'registered', lambda: {'MAC01': 'macos', 'WS01': 'windows'}), \
                mock.patch.object(C.macos_scripts, 'allowed', lambda h: True), mock.patch.object(C.socket, 'send_fds') as send:
            C.SHELL_PENDING[token] = dict(p)
            bad = dict(mode='shell_attach', host='MAC01', kind='macos', token=token, agent_version='1.3.0')
            with self.assertRaises(C.Error):   # too old to take scripts
                C.shell_attach('MAC01', 'macos', bad, req)
            with self.assertRaises(C.Error):   # a Windows agent cannot present a Mac's ticket
                C.shell_attach('WS01', 'windows', dict(bad, host='WS01', kind='windows', agent_version='1.4.0'), req)
            C.shell_attach('MAC01', 'macos', dict(bad, agent_version='1.4.0'), req)
            send.assert_called_once()
            self.assertNotIn(token, C.SHELL_PENDING)
            self.assertTrue(p['done'] is not None)
        C.HANDED.discard(req)

    def test_wired(self):
        rec = (ROOT / 'src/ops/sentinel/receiver.py').read_text()
        self.assertIn("kind in ('windows','macos','linux')", rec)   # HX LINUX AGENT CHANNEL 1.0 added Linux
        cmd = (ROOT / 'src/command/command.py').read_text()
        self.assertIn("kind in ('linux','windows','macos'),'Invalid identity'", cmd)
        broker = (ROOT / 'src/remote/broker.py').read_text()
        self.assertIn("def request_mac_script(host,actor):", broker)
        prov = (ROOT / 'installer/provision.py').read_text()
        self.assertIn("('macos-scripts.json', {'enabled': True, 'hosts': 'all'})", prov)
        self.assertEqual((ROOT / 'src/command/macos_scripts.py').read_text(), (ROOT / 'src/remote/macos_scripts.py').read_text())


class Broker(unittest.TestCase):
    def test_ready_needs_a_fresh_channel(self):
        try:
            import aiohttp  # noqa: F401
        except ImportError:
            self.skipTest('aiohttp not installed')
        load_settings({'ops_url': 'https://ops.example.com', 'server_ip': '192.0.2.2'})
        sys.path[:0] = [str(ROOT / 'src/remote'), str(ROOT / 'src/ops')]
        B = importlib.import_module('broker')
        data = {'agents': [{'name': 'MAC01', 'kind': 'macos', 'reported_version': '1.4.0'}]}
        with tempfile.TemporaryDirectory() as d:
            caps = pathlib.Path(d) / 'caps.json'
            with mock.patch.object(B, 'MAC_CAPS', caps), mock.patch.object(B.macos_scripts, 'allowed', lambda h: True):
                self.assertFalse(B.mac_script_ready('MAC01', data, 1000))
                caps.write_text(json.dumps({'hosts': {'MAC01': 990}}))
                self.assertTrue(B.mac_script_ready('MAC01', data, 1000))
                self.assertFalse(B.mac_script_ready('MAC01', data, 2000))   # the agent stopped waiting long ago


if __name__ == '__main__':
    unittest.main()
