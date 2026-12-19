"""HX LINUX AGENT CHANNEL 1.0: the remote terminal, Script Library runs and device tools reach a Linux device through
its agent (a signed shell_open / script_open ticket and a stream over the agent's own SSH identity) when the device
has no SSH trust for the broker, for example because sshd refuses root logins."""
import asyncio, hashlib, importlib, json, os, pathlib, socket, struct, sys, tempfile, threading, time, unittest
from unittest import mock
from helpers import ROOT, load_settings

AGENT = ROOT / 'src/agent-release/linux-agent.py'
TOKEN = 'a' * 32


def agent(base):
    g = {'__name__': 'linux_agent_test'}
    exec(compile(AGENT.read_text(), 'linux-agent.py', 'exec'), g)
    g['BASE'] = pathlib.Path(base)
    return g


def frame(kind, payload=b''):
    return struct.pack('>BH', kind, len(payload)) + payload


class FakeSSH:
    """What stream_connect returns: an ssh process whose pipes are one end of a socket pair."""

    def __init__(self):
        self.ours, theirs = socket.socketpair()
        self.stdin = theirs.makefile('wb', buffering=0)
        self.stdout = theirs.makefile('rb', buffering=0)
        self._sock = theirs

    def wait(self, timeout=None):
        return 0

    def kill(self):
        pass


def read_exact(sock, n):
    b = b''
    while len(b) < n:
        c = sock.recv(n - len(b))
        if not c:
            raise EOFError
        b += c
    return b


class Agent(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.a = agent(self.dir)

    def test_tickets_are_fixed_format(self):
        ok = self.a['valid_action']
        self.assertTrue(ok('shell_open:' + TOKEN))
        self.assertTrue(ok('script_open:' + TOKEN))
        for bad in ('shell_open:' + 'A' * 32, 'shell_open:' + TOKEN + ';id', 'script_open:abc', 'desktop_open:' + TOKEN):
            self.assertFalse(ok(bad), bad)
        (pathlib.Path(self.dir) / 'remote-shell.disabled').touch()
        self.assertFalse(ok('shell_open:' + TOKEN))
        self.assertTrue(ok('script_open:' + TOKEN))
        (pathlib.Path(self.dir) / 'scripts.disabled').touch()
        self.assertFalse(ok('script_open:' + TOKEN))

    def test_capabilities_are_reported(self):
        src = AGENT.read_text()
        self.assertIn("'shell_capable':not stream_disabled('shell'),'script_capable':not stream_disabled('script')", src)

    def test_script_stream_runs_through_a_pipe(self):
        fake = FakeSSH()
        body = b'echo "from $0"; echo err >&2; ls /dev/fd >/dev/null; exit 3\n'
        with mock.patch.dict(self.a, {'stream_connect': lambda kind, token: fake}):
            t = threading.Thread(target=self.a['script_stream'], args=(TOKEN,)); t.start()
            fake.ours.sendall(b'HXSCRIPT1\n' + frame(3, json.dumps({'size': len(body), 'timeout': 30, 'sha256': hashlib.sha256(body).hexdigest()}).encode())
                              + frame(0, body))
            out, end = b'', None
            while end is None:
                k, n = struct.unpack('>BH', read_exact(fake.ours, 3)); data = read_exact(fake.ours, n)
                if k == 0:
                    out += data
                else:
                    end = json.loads(data)
            t.join(10)
        self.assertEqual(end, {'state': 'done', 'code': 3, 'message': ''})
        self.assertIn(b'from /dev/fd/', out)        # never a file on the disk
        self.assertIn(b'err', out)
        self.assertEqual([p.name for p in (pathlib.Path(self.dir) / 'streams').iterdir() if not p.name.startswith('slot-')], [])

    def test_script_checksum_and_stop(self):
        fake = FakeSSH()
        body = b'sleep 30\n'
        with mock.patch.dict(self.a, {'stream_connect': lambda kind, token: fake}):
            t = threading.Thread(target=self.a['script_stream'], args=(TOKEN,)); t.start()
            fake.ours.sendall(b'HXSCRIPT1\n' + frame(3, json.dumps({'size': len(body), 'timeout': 30, 'sha256': hashlib.sha256(body).hexdigest()}).encode())
                              + frame(0, body))
            time.sleep(0.5)
            started = time.monotonic()
            fake.ours.sendall(frame(2))
            k, n = struct.unpack('>BH', read_exact(fake.ours, 3))
            self.assertEqual((k, json.loads(read_exact(fake.ours, n))['state']), (4, 'cancelled'))
            self.assertLess(time.monotonic() - started, 10)
            t.join(10)
        fake = FakeSSH()
        with mock.patch.dict(self.a, {'stream_connect': lambda kind, token: fake}):
            t = threading.Thread(target=lambda: self.assertRaises(ValueError, self.a['script_stream'], TOKEN)); t.start()
            fake.ours.sendall(b'HXSCRIPT1\n' + frame(3, json.dumps({'size': 3, 'timeout': 30, 'sha256': '0' * 64}).encode()) + frame(0, b'id\n'))
            k, n = struct.unpack('>BH', read_exact(fake.ours, 3))
            self.assertIn('checksum', json.loads(read_exact(fake.ours, n))['message'])
            t.join(10)

    @unittest.skipUnless(os.path.exists('/bin/bash'), 'bash not installed')
    def test_shell_stream_is_a_terminal(self):
        fake = FakeSSH()
        env = dict(self.a['stream_env']())
        with mock.patch.dict(self.a, {'stream_connect': lambda kind, token: fake, 'stream_env': lambda: dict(env, HOME=self.dir)}):
            t = threading.Thread(target=self.a['shell_stream'], args=(TOKEN,)); t.start()
            fake.ours.sendall(b'HXSHELL1\n' + frame(1, struct.pack('>HH', 132, 40)) + frame(0, b'stty size; tty; echo HX-$((6*7))\n'))
            out = b''; fake.ours.settimeout(10)
            while b'HX-42' not in out:
                out += fake.ours.recv(4096)
            fake.ours.sendall(frame(0, b'sleep 0.3; stty size\n'))
            while out.count(b'40 132') < 2 and b'\n40 132' not in out:
                out += fake.ours.recv(4096)
            fake.ours.sendall(frame(2))
            t.join(15)
        self.assertFalse(t.is_alive())
        self.assertIn(b'/dev/pts/', out)
        self.assertIn(b'40 132', out)

    def test_shell_needs_the_server_hello(self):
        fake = FakeSSH()
        with mock.patch.dict(self.a, {'stream_connect': lambda kind, token: fake}):
            fake.ours.sendall(b'NOPE\n'); fake.ours.close()
            with self.assertRaises(RuntimeError):
                self.a['shell_stream'](TOKEN)

    def test_session_limit(self):
        slots = [self.a['stream_slot']() for _ in range(4)]
        with self.assertRaises(RuntimeError):
            self.a['stream_slot']()
        for s in slots:
            s.close()


class Server(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        load_settings({'ops_url': 'https://ops.example.com', 'server_ip': '192.0.2.2'})
        sys.path[:0] = [str(ROOT / 'src/command'), str(ROOT / 'src/ops/sentinel')]
        cls.C = importlib.import_module('command')

    def test_policy_files_match_and_default_on(self):
        self.assertEqual((ROOT / 'src/command/linux_agent.py').read_text(), (ROOT / 'src/remote/linux_agent.py').read_text())
        self.assertIn("('linux-agent.json', {'enabled': True, 'hosts': 'all'})", (ROOT / 'installer/provision.py').read_text())
        self.assertIn("kind in ('windows','macos','linux') and p.enrolled()", (ROOT / 'src/ops/sentinel/receiver.py').read_text())

    def test_policy(self):
        L = self.C.linux_agent
        if os.geteuid() != 0:
            self.skipTest('policy files must be owned by root')
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / 'linux-agent.json'; off = pathlib.Path(d) / 'off'
            p.write_text(json.dumps({'enabled': True, 'hosts': ['FS01']})); os.chmod(p, 0o644)
            self.assertTrue(L.allowed('FS01', p, off))
            self.assertFalse(L.allowed('FS02', p, off))
            off.touch()
            self.assertFalse(L.allowed('FS01', p, off))
        self.assertFalse(L.agent_version_ok('1.8.9'))
        self.assertTrue(L.agent_version_ok('1.9.0'))

    def test_mutations(self):
        C = self.C
        with mock.patch.object(C.linux_agent, 'allowed', lambda h: True):
            self.assertTrue(C.mutation_allowed('FS01', 'linux', 'shell_open:' + TOKEN))
            self.assertTrue(C.mutation_allowed('FS01', 'linux', 'script_open:' + TOKEN))
            self.assertFalse(C.mutation_allowed('FS01', 'linux', 'desktop_open:' + TOKEN))
            self.assertFalse(C.mutation_allowed('FS01', 'linux', 'shell_open:' + TOKEN + 'x'))
        with mock.patch.object(C.linux_agent, 'allowed', lambda h: False):
            self.assertFalse(C.mutation_allowed('FS01', 'linux', 'shell_open:' + TOKEN))
        self.assertIs(C.attach_policy('linux', 'shell_open:' + TOKEN), C.linux_agent)
        self.assertIsNone(C.attach_policy('linux', 'desktop_open:' + TOKEN))

    def test_attach_needs_the_ticket_and_version(self):
        C = self.C
        token = 'b' * 32; job = 'c' * 32
        conn = mock.Mock()
        p = {'host': 'FS01', 'kind': 'linux', 'job': job, 'action': 'shell_open:' + token, 'expires': time.time() + 60, 'conn': conn, 'done': threading.Event()}
        cursor = mock.Mock(); cursor.execute.return_value.fetchone.return_value = {'state': 'running'}

        class DB:
            def __enter__(s): return cursor
            def __exit__(s, *a): return False
        req = mock.Mock()
        with mock.patch.object(C, 'db', DB), mock.patch.object(C, 'registered', lambda: {'FS01': 'linux', 'WS01': 'windows'}), \
                mock.patch.object(C.linux_agent, 'allowed', lambda h: True), mock.patch.object(C.socket, 'send_fds') as send:
            C.SHELL_PENDING[token] = dict(p)
            r = dict(mode='shell_attach', host='FS01', kind='linux', token=token, agent_version='1.8.0')
            with self.assertRaises(C.Error):   # an agent older than 1.9.0 never takes these tickets
                C.shell_attach('FS01', 'linux', r, req)
            with self.assertRaises(C.Error):   # another device cannot present this device's ticket
                C.shell_attach('WS01', 'windows', dict(r, host='WS01', kind='windows', agent_version='1.9.0'), req)
            C.shell_attach('FS01', 'linux', dict(r, agent_version='1.9.0'), req)
            send.assert_called_once()
            self.assertNotIn(token, C.SHELL_PENDING)
        C.HANDED.discard(req)

    def test_request_checks_policy_channel_and_capability(self):
        C = self.C
        conn = mock.Mock()
        cursor = mock.Mock(); cursor.execute.return_value.fetchone.return_value = [0]

        class DB:
            def __enter__(s): return cursor
            def __exit__(s, *a): return False
        base = [mock.patch.object(C, 'db', DB), mock.patch.object(C, 'registered', lambda: {'FS01': 'linux'}), mock.patch.object(C, 'clean', lambda c, n: None),
                mock.patch.object(C, 'available', lambda: True), mock.patch.object(C, 'channel_ready', lambda h, k: True)]
        for x in base:
            x.start(); self.addCleanup(x.stop)
        C.CHANNEL_VERSIONS[('FS01', 'linux')] = '1.9.0'
        C.SHELL_CAPS[('FS01', 'linux')] = False
        with mock.patch.object(C.linux_agent, 'allowed', lambda h: True):
            C.linux_shell_request(conn, 'FS01', 'admin')
        self.assertIn(b'does not take terminal sessions', conn.sendall.call_args[0][0])
        conn.reset_mock()
        with mock.patch.object(C.linux_agent, 'allowed', lambda h: False):
            C.mac_script_request(conn, 'FS01', 'admin')
        self.assertIn(b'not enabled for this host', conn.sendall.call_args[0][0])

    def test_capabilities_published_for_the_broker(self):
        C = self.C
        with tempfile.TemporaryDirectory() as d:
            caps = pathlib.Path(d) / 'linux-agent.json'
            with mock.patch.object(C, 'LINUX_CAPS', caps), mock.patch.object(C, 'SHELL_DIR', pathlib.Path(d)), \
                    mock.patch.object(C, 'SHELL_GID', os.getgid()), mock.patch.object(C.os, 'chown'):
                C.LINUX_SEEN.clear()
                C.linux_caps_publish('FS01', True, False)
                v = json.loads(caps.read_text())['hosts']['FS01']
                self.assertEqual((v['shell'], v['script']), (True, False))
                C.linux_caps_publish('FS01', False, False)
                self.assertNotIn('FS01', json.loads(caps.read_text())['hosts'])


class Broker(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            import aiohttp  # noqa: F401
        except ImportError:
            raise unittest.SkipTest('aiohttp not installed')
        load_settings({'ops_url': 'https://ops.example.com', 'server_ip': '192.0.2.2'})
        sys.path[:0] = [str(ROOT / 'src/remote'), str(ROOT / 'src/ops')]
        cls.B = importlib.import_module('broker')

    def test_agent_route_only_without_ssh_trust(self):
        B = self.B
        data = {'agents': [{'name': 'FS01', 'kind': 'linux', 'reported_version': '1.9.0'}]}
        with tempfile.TemporaryDirectory() as d:
            caps = pathlib.Path(d) / 'caps.json'
            with mock.patch.object(B, 'LINUX_CAPS', caps), mock.patch.object(B.linux_agent, 'allowed', lambda h: True), \
                    mock.patch.object(B, 'read', lambda p, *a: data if p == B.FLEET else json.loads(pathlib.Path(p).read_text())), \
                    mock.patch.object(B, 'eligible', lambda h, d, n, k='linux': k == 'linux'):
                self.assertFalse(B.linux_agent_ready('FS01', data, 'shell', 1000))
                caps.write_text(json.dumps({'hosts': {'FS01': {'at': 990, 'shell': True, 'script': False}}}))
                self.assertTrue(B.linux_agent_ready('FS01', data, 'shell', 1000))
                self.assertFalse(B.linux_agent_ready('FS01', data, 'script', 1000))
                self.assertFalse(B.linux_agent_ready('FS01', data, 'shell', 2000))   # the agent stopped waiting long ago
                old = {'agents': [{'name': 'FS01', 'kind': 'linux', 'reported_version': '1.8.0'}]}
                self.assertFalse(B.linux_agent_ready('FS01', old, 'shell', 1000))
                with mock.patch.object(B, 'trust_ready', lambda h, n: True):
                    self.assertEqual(B.connection('FS01', 1000), ('linux', None))      # SSH trust stays the first way
                with mock.patch.object(B, 'trust_ready', lambda h, n: False):
                    self.assertEqual(B.connection('FS01', 1000), ('linux-agent', None))
        self.assertTrue(B.same_route(('linux', None), ('linux-agent', None)))
        self.assertFalse(B.same_route(('linux-agent', None), None))
        self.assertFalse(B.same_route(('windows-agent', None), ('linux-agent', None)))

    def test_terminal_and_audit_wiring(self):
        src = (ROOT / 'src/remote/broker.py').read_text()
        self.assertIn("if route[0] in ('windows-agent','linux-agent'):return await self.agent_ws(r,host,route,sess)", src)
        self.assertIn("consent=session_policy.consent('linux_terminal' if lin else 'windows_terminal')", src)
        self.assertIn("session_audit.end(sid,skind,", src)
        self.assertIn("'agent-bash': 'Linux terminal (agent)'", (ROOT / 'src/remote/session_audit.py').read_text())

    def test_tool_answers_are_kept_whole(self):
        import device_tools, script_library

        class R:
            def __init__(s, data): s.data = data

            async def readexactly(s, n):
                if len(s.data) < n:
                    raise asyncio.IncompleteReadError(s.data, n)
                b, s.data = s.data[:n], s.data[n:]; return b

        class W:
            def write(s, b): pass
            async def drain(s): pass
            def close(s): pass
        big = b'x' * 60000
        stream = b''.join(frame(0, big) for _ in range(10)) + frame(4, json.dumps({'state': 'done', 'code': 0}).encode())
        out = asyncio.run(device_tools.AgentToolSession(R(stream), W(), frame).run(b'true\n', 30))
        self.assertEqual(len(out['output']), 600000)                     # a script run keeps head and tail only
        trimmed = asyncio.run(script_library.MacSession(R(stream), W(), frame).run(b'true\n', 30))
        self.assertLess(len(trimmed['output']), 600000)
        small = type('S', (device_tools.AgentToolSession,), {'LIMIT': 100000})
        with self.assertRaises(script_library.MacError):
            asyncio.run(small(R(stream), W(), frame).run(b'true\n', 30))


class ToolsThroughTheAgent(unittest.TestCase):
    """A real device tool (Files) on this machine, through the agent's script stream instead of SSH."""

    def test_files_list_and_upload(self):
        try:
            import test_device_tools as T
            from aiohttp import web
            from aiohttp.test_utils import TestClient, TestServer
        except ImportError:
            self.skipTest('aiohttp not installed')
        import hxrbac
        d = pathlib.Path(tempfile.mkdtemp()); (d / 'a.txt').write_text('hello')
        a = agent(tempfile.mkdtemp())
        a['stream_env'] = lambda: {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'HOME': str(d), 'LANG': 'C.UTF-8'}
        streams = []

        def request(host, actor):
            ours, theirs = socket.socketpair()
            fake = FakeSSH.__new__(FakeSSH)
            fake.stdin = theirs.makefile('wb', buffering=0); fake.stdout = theirs.makefile('rb', buffering=0); fake._sock = theirs
            t = threading.Thread(target=lambda: mock.patch.dict(a, {'stream_connect': lambda k, tok: fake})(a['script_stream'])('c' * 32), daemon=True)
            t.start(); streams.append((host, actor))
            return ours

        class Lib(T.FakeLib):
            def linux_path(self, host):
                return 'agent'

            def linux_args(self, host, size, timeout):
                raise AssertionError('SSH must not be used')
        data = b'\x00bin\xffary' * 50
        q = '?' + '&'.join('%s=%s' % kv for kv in {'host': 'FS01', 'path': str(d), 'name': 'up.bin', 'size': len(data), 'sha256': hashlib.sha256(data).hexdigest()}.items())

        async def go():
            app = web.Application(client_max_size=4096)
            g = {'HOME': d, 'ops_identity': lambda h: {'user': 'ann', 'role': 'admin'}, 'request_mac_script': request,
                 'AgentShellError': RuntimeError, 'frame': frame}
            T.DT.routes(app, '/updates/remote/', T.FakeBroker(), g, Lib())
            async with TestClient(TestServer(app)) as c:
                r1 = await c.post(T.TOOLS + 'files', json={'host': 'FS01', 'action': 'list', 'path': str(d)})
                r2 = await c.post(T.TOOLS + 'files/upload' + q, data=data, headers={'Content-Type': 'application/octet-stream'})
                return (r1.status, await r1.json()), (r2.status, await r2.json())
        with mock.patch.object(T.DT, 'DISABLED', d / 'off'), mock.patch.object(hxrbac, 'ROLES_FILE', d / 'roles.json'):
            (s1, listing), (s2, up) = asyncio.run(go())
        self.assertEqual(s1, 200, listing)
        self.assertIn('a.txt', json.dumps(listing))
        self.assertEqual(s2, 200, up)
        self.assertEqual((d / 'up.bin').read_bytes(), data)
        self.assertEqual([h for h, _ in streams], ['FS01', 'FS01'])
        self.assertTrue(all(x.endswith('(tools)') for _, x in streams))


if __name__ == '__main__':
    unittest.main()
