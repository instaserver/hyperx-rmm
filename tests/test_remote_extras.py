"""Remote access extras: session recording, end-user consent, Wake-on-LAN through a peer agent, monitor picker."""
import asyncio, importlib, json, os, pathlib, re, socket, struct, sys, tempfile, threading, time, unittest
from unittest import mock
from helpers import ROOT, load_settings

sys.path.insert(0, str(ROOT / 'src' / 'remote'))
sys.path.insert(0, str(ROOT / 'src' / 'ops' / 'sentinel'))
import session_policy as P
import session_record as R
import hxwake

AGENT_WIN = (ROOT / 'src/agent-release/windows-agent.ps1').read_text()


def linux_agent():
    g = {'__name__': 'agent_test', '__file__': '/tmp/agent.py'}
    exec(compile((ROOT / 'src/agent-release/linux-agent.py').read_text(), 'linux-agent.py', 'exec'), g)
    return g


class Policy(unittest.TestCase):
    def test_defaults_are_off(self):
        d = P.load(pathlib.Path(tempfile.mkdtemp()) / 'missing.json')
        self.assertFalse(d['recording']['enabled'])
        self.assertFalse(d['consent']['windows_desktop'] or d['consent']['linux_terminal'])

    def test_validate(self):
        d = P.validate({'recording': {'enabled': True, 'retention_days': 7}, 'consent': {'windows_desktop': True, 'unattended': 'deny'}})
        self.assertEqual(d['recording']['retention_days'], 7)
        self.assertTrue(d['recording']['terminal'])
        self.assertEqual(d['consent']['timeout'], 30)
        for bad in ({'recording': {'enabled': 1}}, {'recording': {'retention_days': 0}}, {'consent': {'timeout': 91}},
                    {'consent': {'unattended': 'maybe'}}, {'other': {}}, {'recording': {'path': '/tmp'}}, []):
            with self.assertRaises(ValueError):
                P.validate(bad)

    def test_broken_policy_never_records_and_always_asks(self):
        p = pathlib.Path(tempfile.mkdtemp()) / 'sessions.json'
        p.write_text('{"recording": {"enabled": true}}')
        os.chmod(p, 0o666)  # unsafe (world-writable, and not root-owned outside CI root runs)
        self.assertFalse(P.recording('desktop', p))
        self.assertEqual(P.consent('windows_desktop', p), {'timeout': 30, 'unattended': 'deny'})
        self.assertEqual(P.consent('linux_terminal', p)['unattended'], 'deny')
        self.assertFalse(P.summary(p)['valid'])

    @unittest.skipUnless(os.geteuid() == 0, 'policy files must be owned by root')
    def test_root_policy(self):
        p = pathlib.Path(tempfile.mkdtemp()) / 'sessions.json'
        p.write_text(json.dumps({'recording': {'enabled': True, 'desktop': False}, 'consent': {'linux_terminal': True}}))
        os.chmod(p, 0o644)
        self.assertFalse(P.recording('desktop', p))
        self.assertTrue(P.recording('terminal', p))
        self.assertIsNone(P.consent('windows_desktop', p))
        self.assertEqual(P.consent('linux_terminal', p), {'timeout': 30, 'unattended': 'allow'})


def policy(**rec):
    d = P.defaults()
    d['recording'].update(enabled=True, **rec)
    return d


class Recording(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())

    def records(self, sid):
        raw = (self.dir / (sid + '.hxrec')).read_bytes()
        self.assertTrue(raw.startswith(R.MAGIC))
        head, rest = raw[len(R.MAGIC):].split(b'\n', 1)
        out = []
        while rest:
            ms, t, n = struct.unpack('>IBI', rest[:9])
            out.append((t, rest[9:9 + n]))
            rest = rest[9 + n:]
        return json.loads(head), out

    def test_off_unless_enabled(self):
        self.assertIsNone(R.start('0123456789abcdef', 'desktop', 'WS01', 'admin', P.defaults()))
        self.assertIsNone(R.start('0123456789abcdef', 'desktop', 'WS01', 'admin', policy(desktop=False)))

    def test_write_list_delete(self):
        r = R.Recorder('0123456789abcdef', 'terminal', 'FS01', 'admin', 10, self.dir)
        r.add(R.SIZE, b'{"cols":100,"rows":28}')
        r.add(R.OUTPUT, b'root@FS01:~# ')
        self.assertEqual(R.info('0123456789abcdef', self.dir)['result'], 'recording')
        self.assertFalse(R.delete('0123456789abcdef', self.dir))   # never while it is written
        meta = r.close('ended')
        self.assertEqual((meta['host'], meta['kind'], meta['truncated']), ('FS01', 'terminal', False))
        head, recs = self.records('0123456789abcdef')
        self.assertEqual(head['operator'], 'admin')
        self.assertEqual(recs, [(65, b'{"cols":100,"rows":28}'), (64, b'root@FS01:~# ')])
        self.assertEqual(oct((self.dir / '0123456789abcdef.hxrec').stat().st_mode & 0o777), '0o600')
        self.assertEqual([x['id'] for x in R.listing(self.dir)], ['0123456789abcdef'])
        self.assertTrue(R.delete('0123456789abcdef', self.dir))
        self.assertEqual(R.listing(self.dir), [])

    def test_bad_ids(self):
        for sid in ('../etc/passwd', '0123', 'ABCDEF0123456789', None):
            self.assertIsNone(R.info(sid, self.dir))
            self.assertIsNone(R.path(sid, self.dir))
            self.assertFalse(R.delete(sid, self.dir))
        with self.assertRaises(ValueError):
            R.Recorder('../x', 'desktop', 'WS01', 'admin', 10, self.dir)

    def test_size_limit_cuts_the_recording_not_the_session(self):
        r = R.Recorder('00000000000000aa', 'desktop', 'WS01', 'admin', 10, self.dir)
        for _ in range(30):
            r.add(2, b'\0' * 8 + b'x' * 500000)
        meta = r.close('ended')
        self.assertTrue(meta['truncated'])
        self.assertLessEqual(meta['bytes'], 10 * 1024 * 1024)

    def test_retention(self):
        now = time.time()
        for i, age in enumerate((40, 20, 1)):
            r = R.Recorder('%016x' % (i + 1), 'terminal', 'FS01', 'admin', 10, self.dir)
            r.add(R.OUTPUT, b'x' * 1000)
            r.close()
            m = json.loads((self.dir / ('%016x.json' % (i + 1))).read_text())
            m['start'] = now - age * 86400
            (self.dir / ('%016x.json' % (i + 1))).write_text(json.dumps(m))
        gone = R.prune(policy(retention_days=30), now, self.dir)
        self.assertEqual(gone, ['%016x' % 1])
        self.assertEqual(sorted(x['id'] for x in R.listing(self.dir)), ['%016x' % 2, '%016x' % 3])


class WakeOnLan(unittest.TestCase):
    NICS = {
        'WS01': [{'name': 'Ethernet', 'mac': '00:11:22:33:44:55', 'ipv4': ['192.0.2.20/24']}],
        'FS01': [{'name': 'eth0', 'mac': '00:11:22:33:44:66', 'ipv4': ['192.0.2.10/24']}],
        'WS02': [{'name': 'Ethernet', 'mac': '00:11:22:33:44:77', 'ipv4': ['192.0.2.30/24']}],
        'DC01': [{'name': 'eth0', 'mac': '00:11:22:33:44:88', 'ipv4': ['198.51.100.10/24']}],
    }

    def lookup(self, host):
        return self.NICS.get(host, [])

    def test_plan_prefers_a_linux_peer_on_the_same_network(self):
        peers = [{'name': 'WS02', 'kind': 'windows'}, {'name': 'DC01', 'kind': 'linux'}, {'name': 'FS01', 'kind': 'linux'}]
        p = hxwake.plan('WS01', peers, self.lookup)
        self.assertEqual(p, {'peer': 'FS01', 'peer_kind': 'linux', 'mac': '00:11:22:33:44:55', 'broadcast': '192.0.2.255', 'network': '192.0.2.0/24'})
        self.assertEqual(hxwake.plan('WS01', [{'name': 'WS02', 'kind': 'windows'}], self.lookup)['peer'], 'WS02')

    def test_no_peer_or_no_report(self):
        self.assertIn('No online agent on the same network', hxwake.plan('WS01', [{'name': 'DC01', 'kind': 'linux'}], self.lookup)['reason'])
        self.assertIn('has not reported its network adapters', hxwake.plan('XX01', [], self.lookup)['reason'])
        self.assertIn('No online agent', hxwake.plan('WS01', [{'name': 'WS01', 'kind': 'windows'}], self.lookup)['reason'])

    def test_wire_and_packet(self):
        self.assertEqual(hxwake.wire('00:11:22:33:44:55', '192.0.2.255'), 'wake_on_lan:001122334455:192.0.2.255')
        with self.assertRaises(ValueError):
            hxwake.wire('00:11:22:33:44', '192.0.2.255')
        pkt = hxwake.packet('00:11:22:33:44:55')
        self.assertEqual((len(pkt), pkt[:6], pkt[6:12]), (102, b'\xff' * 6, bytes.fromhex('001122334455')))

    def test_heartbeat_adapters_are_validated(self):
        import protocol
        rows = protocol.validate_nics([
            {'name': 'eth0', 'mac': '00:11:22:33:44:55', 'ipv4': ['192.0.2.10/24', 'nonsense']},
            {'name': 'bad', 'mac': '01:00:5e:00:00:01', 'ipv4': []},      # multicast
            {'name': 'bad', 'mac': 'zz', 'ipv4': []}, 'junk'])
        self.assertEqual(rows, [{'name': 'eth0', 'mac': '00:11:22:33:44:55', 'ipv4': ['192.0.2.10/24']}])
        self.assertEqual(protocol.validate_nics('junk'), [])

    def test_linux_agent(self):
        g = linux_agent()
        ok = g['valid_action']
        self.assertTrue(ok('wake_on_lan:001122334455:192.0.2.255'))
        self.assertFalse(ok('wake_on_lan:001122334455:192.0.2.255;reboot'))
        self.assertTrue(ok('consent_ask:30:1:admin'))
        self.assertFalse(ok('consent_ask:5:1:admin'))
        self.assertFalse(ok('consent_ask:30:1:Admin Name'))
        g['nics'] = lambda: [{'name': 'eth0', 'mac': '00:11:22:33:44:66', 'ipv4': ['192.0.2.10/24']}]
        sent = []

        class Sock:
            def __init__(self, *a): pass
            def __enter__(self): return self
            def __exit__(self, *a): pass
            def setsockopt(self, *a): pass
            def sendto(self, data, addr): sent.append((data, addr))
        with mock.patch.object(g['socket'], 'socket', Sock):
            out = g['wake_on_lan']('wake_on_lan:001122334455:192.0.2.255')
            with self.assertRaises(ValueError):   # never another network or a single host
                g['wake_on_lan']('wake_on_lan:001122334455:198.51.100.255')
            with self.assertRaises(ValueError):
                g['wake_on_lan']('wake_on_lan:001122334455:192.0.2.20')
        self.assertEqual(out['broadcast'], '192.0.2.255')
        self.assertEqual([a for _, a in sent], [('192.0.2.255', 9), ('192.0.2.255', 7)])
        self.assertEqual(sent[0][0], hxwake.packet('00:11:22:33:44:55'))

    def test_linux_consent_nobody(self):
        g = linux_agent()
        g['consent_sessions'] = lambda: []
        self.assertEqual(g['consent_ask']('consent_ask:30:0:admin'), {'answer': 'nobody'})
        g['consent_sessions'] = lambda: [{'Type': 'x11', 'Name': 'user', 'User': '1000', 'LockedHint': 'yes'}]
        self.assertEqual(g['consent_ask']('consent_ask:30:0:admin')['answer'], 'nobody')

    def test_windows_agent(self):
        self.assertIn("wake_on_lan:[0-9a-f]{12}:(?:[0-9]{1,3}\\.){3}[0-9]{1,3}$'){return $true}", AGENT_WIN)
        self.assertIn('function Send-HxWakeOnLan', AGENT_WIN)
        self.assertIn("if($local -notcontains $target){throw 'Broadcast address is not on a local network'}", AGENT_WIN)
        self.assertIn('$r.nics=@(Get-HxNics)', AGENT_WIN)

    def test_web(self):
        html = (ROOT / 'src/ops/web/index.html').read_text()
        self.assertIn('id="hd-wake"', html)
        self.assertIn('data-hx-change hidden>Wake up</button>', html)
        self.assertIn("/updates/command/api/wake", (ROOT / 'src/ops/web/app.js').read_text())


class WindowsConsentSource(unittest.TestCase):
    def test_capture_asks_before_streaming(self):
        self.assertIn('if (consentNeeded && !consentDone) {', AGENT_WIN)
        self.assertIn('return AgentDesktop.Declined;', AGENT_WIN)
        self.assertIn('if (code == Declined) {', AGENT_WIN)
        self.assertIn('AcceptButton = deny; CancelButton = deny;', AGENT_WIN)
        # The helper does not ask again in a session that already allowed it, and blocks Ctrl+Alt+Del and files meanwhile.
        self.assertIn('static byte[] OperatorFrameFor(uint session)', AGENT_WIN)
        self.assertIn('&& awaitingConsent) { }', AGENT_WIN)

    def test_monitor_picker(self):
        js = (ROOT / 'src/remote/desktop.js').read_text()
        self.assertIn("const MON_KEY='hx-rd-monitor:'+host;", js)
        self.assertIn('function monitorMap(d)', js)
        self.assertIn('id="monmap"', (ROOT / 'src/remote/desktop.html').read_text())


try:
    import aiohttp  # noqa: F401
    from aiohttp import web
    from aiohttp.test_utils import TestClient, TestServer
except ImportError:
    aiohttp = None


@unittest.skipUnless(aiohttp, 'aiohttp not installed')
class BrokerDesktop(unittest.TestCase):
    """The broker withholds the screen and all input until the agent reports the user's answer."""

    def setUp(self):
        load_settings({})
        sys.modules.pop('broker', None)
        self.broker = importlib.import_module('broker')
        self.rec_dir = tempfile.mkdtemp()

    def run_session(self, consent, answer, rec=False):
        b = self.broker
        agent, ours = socket.socketpair()
        seen = {}

        def fake_agent():
            f = agent.makefile('rb')
            seen['hello'] = f.readline()
            h = f.read(3)
            seen['op'] = f.read(int.from_bytes(h[1:], 'big'))
            tile = struct.pack('>HHHH', 0, 0, 1, 1) + b'JPEG'
            agent.sendall(b'\x02' + len(tile).to_bytes(4, 'big') + tile)     # before consent: must be dropped
            if answer:
                agent.sendall(b'\x09' + (1).to_bytes(4, 'big') + bytes([answer]))
                agent.sendall(b'\x02' + len(tile).to_bytes(4, 'big') + tile)
            time.sleep(0.5)
            agent.close()
        threading.Thread(target=fake_agent, daemon=True).start()
        pol = P.defaults()
        pol['recording']['enabled'] = rec
        audit = []
        patches = [mock.patch.object(b, 'private', lambda *a: True),
                   mock.patch.object(b, 'desktop_route', lambda *a: True),
                   mock.patch.object(b, 'desktop_features', lambda *a: None),
                   mock.patch.object(b, 'request_agent_shell', lambda *a: ours),
                   mock.patch.object(b, 'ops_read_only', lambda *a: False), mock.patch.object(b.hxrbac, 'gate', lambda *a, **k: None),
                   mock.patch.object(b.Broker, 'session', lambda self, r: ('t', (time.monotonic() + 600, 'admin'))),
                   mock.patch.object(b.windows_desktop, 'banner', lambda *a: True),
                   mock.patch.object(b.session_policy, 'safe', lambda *a: pol),
                   mock.patch.object(b.session_policy, 'consent', lambda *a: consent),
                   mock.patch.object(b.session_record, 'DIR', pathlib.Path(self.rec_dir)),
                   mock.patch.object(b.session_audit, 'start', lambda *a, **k: audit.append(('start', k))),
                   mock.patch.object(b.session_audit, 'end', lambda *a, **k: audit.append(('end', a[6:], k)))]
        for p in patches:
            p.start()
        self.addCleanup(lambda: [p.stop() for p in patches])

        async def go():
            async with TestClient(TestServer(b.Broker().app())) as c:
                ws = await c.ws_connect('/updates/remote/desktop/ws?host=WS01', headers={'Origin': b.ORIGIN})
                await ws.send_str(json.dumps({'t': 'cad'}))
                got = []
                async for m in ws:
                    got.append(m.data)
                return got
        return asyncio.run(go()), seen, audit

    def test_consent_allowed(self):
        got, seen, audit = self.run_session({'timeout': 45, 'unattended': 'deny'}, 1)
        self.assertEqual(seen['hello'], b'HXDESK1\n')
        self.assertEqual(seen['op'][:2], bytes([1 | 2, 45]))           # banner + consent, no unattended, timeout
        self.assertEqual(seen['op'][2:], b'admin')
        self.assertEqual(json.loads(got[0][1:]), {'recording': False, 'consent': True, 'timeout': 45})
        tiles = [g for g in got if g[0] == 2]
        self.assertEqual(len(tiles), 1)                                   # only the one after Allow
        self.assertIn(b'Allowed by the signed-in user', b''.join(g for g in got if g[0] == 4))
        self.assertEqual(audit[-1][2]['consent'], 'allowed')

    def test_consent_declined(self):
        got, seen, audit = self.run_session({'timeout': 30, 'unattended': 'allow'}, 2)
        self.assertEqual(seen['op'][:2], bytes([1 | 2 | 4, 30]))
        self.assertEqual([g for g in got if g[0] == 2], [])
        self.assertEqual(audit[-1][1][0], 'refused')
        self.assertEqual(audit[-1][2]['consent'], 'declined')

    def test_no_consent_records(self):
        got, seen, audit = self.run_session(None, 0, rec=True)
        self.assertEqual(seen['op'], bytes([1 | 8]) + b'admin')
        self.assertEqual(len([g for g in got if g[0] == 2]), 1)
        self.assertTrue(audit[0][1]['recorded'])
        rows = R.listing(self.rec_dir)
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]['host'], rows[0]['kind']), ('WS01', 'desktop'))

    def test_consent_answers(self):
        b = self.broker
        allow, deny = {'timeout': 30, 'unattended': 'allow'}, {'timeout': 30, 'unattended': 'deny'}
        self.assertTrue(b.consent_allows('allowed', deny))
        self.assertTrue(b.consent_allows('nobody', allow))
        self.assertFalse(b.consent_allows('nobody', deny))
        self.assertFalse(b.consent_allows('unavailable', deny))
        for a in ('declined', 'timeout', 'error', None):
            self.assertFalse(b.consent_allows(a, allow))


class CommandRelay(unittest.TestCase):
    """Command queues the consent prompt and the wake job, and hands back the agent's answer."""

    def setUp(self):
        load_settings({})
        sys.path.insert(0, str(ROOT / 'src' / 'command'))
        sys.modules.pop('command', None)
        self.c = importlib.import_module('command')
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        agents = [dict(name='WS01', kind='windows', online=False, ready=False), dict(name='FS01', kind='linux', online=True, ready=True),
                  dict(name='WS02', kind='windows', online=True, ready=True)]
        nics = WakeOnLan.NICS
        self.patches = [mock.patch.object(self.c, 'ROOT', self.tmp), mock.patch.object(self.c, 'available', lambda: True),
                        mock.patch.object(self.c, 'registered', lambda: {'FS01': 'linux', 'WS01': 'windows', 'WS02': 'windows'}),
                        mock.patch.object(self.c, 'channel_ready', lambda *a: True), mock.patch.object(self.c, 'fleet', lambda: agents),
                        mock.patch.object(self.c.hxwake, 'nics', lambda h: nics.get(h, [])),
                        mock.patch.object(self.c.hxwake, 'DISABLED', self.tmp / 'off'),
                        mock.patch.object(self.c.hxaudit, 'record', lambda *a, **k: None)]
        for p in self.patches:
            p.start()
        self.addCleanup(lambda: [p.stop() for p in self.patches])
        self.c.setup()

    def job(self, host):
        with self.c.db() as db:
            return db.execute('SELECT * FROM jobs WHERE host=?', (host,)).fetchone()

    def test_consent_answer(self):
        a, b = socket.socketpair()

        def agent():
            for _ in range(100):
                row = self.job('FS01')
                if row:
                    self.assertEqual(row['action'], 'consent_ask:30:1:admin')
                    with self.c.db() as db:
                        db.execute("UPDATE jobs SET state='completed',result=? WHERE id=?", (json.dumps({'answer': 'declined'}), row['id']))
                    return
                time.sleep(0.05)
        t = threading.Thread(target=agent); t.start()
        self.c.consent_request(a, {'op': 'consent', 'host': 'FS01', 'actor': 'admin', 'timeout': 30, 'recorded': True})
        t.join()
        self.assertEqual(json.loads(b.recv(4096)), {'answer': 'declined'})
        with self.assertRaises(self.c.Error):   # a name that is not a HyperX user name never reaches the agent
            self.c.consent_request(a, {'op': 'consent', 'host': 'FS01', 'actor': 'x; reboot', 'timeout': 30, 'recorded': True})

    def test_wake(self):
        self.assertTrue(self.c.wake_plan('FS01')['online'])
        p = self.c.wake_plan('WS01')
        self.assertEqual((p['possible'], p['peer']), (True, 'FS01'))
        out = self.c.wake('WS01', True, 'admin', '192.0.2.50')
        row = self.job('FS01')
        self.assertEqual((row['action'], row['kind'], row['state']), ('wake_on_lan:001122334455:192.0.2.255', 'linux', 'queued'))
        self.assertTrue(self.c.mutation_allowed('FS01', 'linux', row['action']))
        self.assertEqual(out['peer'], 'FS01')
        with self.assertRaises(self.c.Error):    # the peer is busy now
            self.c.wake('WS01', True, 'admin', '192.0.2.50')
        (self.tmp / 'off').touch()
        self.assertFalse(self.c.mutation_allowed('FS01', 'linux', row['action']))
        with self.assertRaises(self.c.Error):
            self.c.wake_plan('WS01')


class Roles(unittest.TestCase):
    def test_classification(self):
        import hxrbac
        self.assertEqual(hxrbac.classify('remote', '/updates/remote/recordings/0123456789abcdef/delete', {}, {}), ('admin', []))
        self.assertEqual(hxrbac.classify('command', '/updates/command/api/wake', {'host': 'WS01'}, {}), ('commands', ['WS01']))


class Docs(unittest.TestCase):
    def test_documented(self):
        doc = (ROOT / 'docs/REMOTE-ACCESS.md').read_text()
        for word in ('hxremote-session record on', 'hxremote-session consent windows-desktop on', 'Wake-on-LAN', 'wake-on-lan.disabled'):
            self.assertIn(word, doc)
        self.assertTrue(os.access(ROOT / 'packaging/bin/hxremote-session', os.X_OK))


if __name__ == '__main__':
    unittest.main()
