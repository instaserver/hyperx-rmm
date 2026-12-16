"""High availability: fallback server addresses, agent relays (hub and agent end to end), the warm standby."""
import asyncio, base64, io, json, os, pathlib, shutil, socket, sqlite3, subprocess, sys, tempfile, threading, time, unittest
from unittest import mock
from helpers import ROOT, load_settings

TMP = pathlib.Path(tempfile.mkdtemp())
os.environ['HX_HA_CONFIG'] = str(TMP / 'etc/ha/ha.json')
os.environ['HX_HA_DB'] = str(TMP / 'var/ha/ha.db')
os.environ['HX_STANDBY_HOME'] = str(TMP / 'hxstandby')
os.environ['HX_STANDBY_ETC'] = str(TMP / 'standby-etc')
os.environ['HX_STANDBY_STATE'] = str(TMP / 'standby-state')
os.environ['HX_BACKUP_ETC'] = str(TMP / 'backup-etc')
os.environ['HX_BACKUP_STATE'] = str(TMP / 'backup-state')
load_settings({'ops_url': 'https://ops.example.com', 'server_address': 'ops.example.com'})
sys.path.insert(0, str(ROOT / 'src' / 'command'))
import hxha as H            # noqa: E402
import hxstandby as S       # noqa: E402
import hxbackup as B        # noqa: E402
import relay_hub            # noqa: E402
import high_availability as HA  # noqa: E402

KEYGEN = shutil.which('ssh-keygen')
PWSH = shutil.which('pwsh') or ('/opt/pwsh/pwsh' if pathlib.Path('/opt/pwsh/pwsh').exists() else None)


def reset():
    for p in (TMP / 'etc', TMP / 'var', TMP / 'hxstandby', TMP / 'standby-etc', TMP / 'standby-state'):
        shutil.rmtree(p, ignore_errors=True)


def linux_agent(base):
    g = {'__name__': 'agent_test', '__file__': '/tmp/agent.py'}
    exec(compile((ROOT / 'src/agent-release/linux-agent.py').read_text(), 'linux-agent.py', 'exec'), g)
    g['HOST'] = 'GW01'; g['BASE'] = base; g['SERVERS'] = base / 'servers.json'; g['SERVERS_STATE'] = base / 'servers-state.json'
    return g


class Settings(unittest.TestCase):
    def setUp(self):
        reset()

    def test_defaults_and_validation(self):
        d = H.load()
        self.assertEqual(d['fallback_servers'], [])
        self.assertEqual(d['primary_port'], 22)
        d = H.save({'fallback_servers': [{'address': 'Standby.Example.com.', 'port': 22}], 'standby_max_age_hours': 48})
        self.assertEqual(d['fallback_servers'], [{'address': 'standby.example.com', 'port': 22}])
        self.assertEqual(H.load()['standby_max_age_hours'], 48)
        for bad in ({'fallback_servers': [{'address': '-oProxyCommand=x'}]}, {'fallback_servers': [{'address': '127.0.0.1'}]},
                    {'fallback_servers': [{'address': 'a.example.com', 'port': 0}]}, {'standby_max_age_hours': 1},
                    {'fallback_servers': [{'address': 'a%d.example.com' % i} for i in range(5)]}):
            with self.assertRaises(H.Invalid):
                H.normalize(bad)

    def test_relay_wire(self):
        self.assertEqual(H.relay_wire(8022, '192.0.2.0/24, 172.16.0.0/16'), 'relay_on:8022:192.0.2.0/24,172.16.0.0/16')
        self.assertTrue(H.wire_ok('relay_on:8022:192.0.2.0/24'))
        self.assertTrue(H.wire_ok('relay_off'))
        for bad in ('relay_on:22:192.0.2.0/24', 'relay_on:8022:8.8.8.0/24', 'relay_on:8022:192.0.2.1/24', 'relay_on:8022:172.16.0.0/4',
                    'relay_on:8022:192.0.2.0/24;rm', 'relay_onx'):
            self.assertFalse(H.wire_ok(bad), bad)
        with self.assertRaises(H.Invalid):
            H.networks('203.0.113.0/24, 8.8.8.0/24')

    def test_servers_for(self):
        H.save({'fallback_servers': [{'address': 'standby.example.com', 'port': 22}]})
        self.assertEqual([(e['host'], e['via']) for e in H.servers_for('FS01')],
                         [('ops.example.com', 'primary'), ('standby.example.com', 'fallback')])
        H.put_relay({'host': 'GW01', 'address': '192.0.2.10', 'port': 8022, 'networks': ['192.0.2.0/24'], 'agents': ['FS01']}, 'on', None, 'admin')
        self.assertEqual([(e['host'], e['port']) for e in H.servers_for('FS01')],
                         [('192.0.2.10', 8022), ('ops.example.com', 22), ('standby.example.com', 22)])
        self.assertEqual(H.servers_for('GW01')[0]['via'], 'primary')        # a relay never relays itself
        H.set_state('GW01', 'disabling')
        self.assertEqual(H.servers_for('FS01')[0]['via'], 'primary')
        H.save({'primary': 'standby.example.com', 'fallback_servers': []})  # after repoint
        self.assertEqual([e['host'] for e in H.servers_for('FS01')], ['standby.example.com'])

    def test_one_relay_per_agent(self):
        r = {'host': 'GW01', 'address': '192.0.2.10', 'port': 8022, 'networks': ['192.0.2.0/24'], 'agents': ['FS01', 'FS02']}
        H.put_relay(r, 'on', None, 'admin')
        H.put_relay(dict(r, host='GW02', agents=['FS02']), 'on', None, 'admin')
        self.assertEqual(H.relay('GW01')['agents'], ['FS01'])
        v = H.validate_relay({'host': 'GW01', 'address': 'gw01.example.com', 'networks': '192.0.2.0/24', 'agents': ['FS01', 'GW01']},
                             {'GW01'}, {'GW01', 'FS01'})
        self.assertEqual((v['port'], v['agents']), (8022, ['FS01']))
        with self.assertRaises(H.Invalid):
            H.validate_relay(dict(v, host='WIN01'), {'GW01'}, {'GW01', 'WIN01'})

    def test_standby_health(self):
        now = 1_800_000_000
        self.assertIsNone(H.standby_health({}, None, now, []))
        self.assertEqual(H.standby_health({}, None, now, ['SB01'])[0], 'warning')
        rep = {'name': 'SB01', 'reported': now - 600, 'ok': True, 'restored_created': now - 5 * 3600}
        self.assertEqual(H.standby_health(rep, None, now, ['SB01']), ('healthy', 'Standby SB01 is 5 hours behind'))
        self.assertIn('behind', H.standby_health(dict(rep, restored_created=now - 40 * 3600), None, now, ['SB01'])[1])
        self.assertEqual(H.standby_health(dict(rep, restored_created=now - 40 * 3600), None, now, ['SB01'])[0], 'warning')
        self.assertIn('failed', H.standby_health(dict(rep, ok=False, error='disk full'), None, now, ['SB01'])[1])
        self.assertIn('not been heard', H.standby_health(dict(rep, reported=now - 50 * 3600), None, now, ['SB01'])[1])

    def test_relay_health(self):
        now = time.time()
        rows = [{'host': 'GW01', 'state': 'on', 'link_up': now - 60, 'link_seen': now - 10, 'changed': now - 999, 'streams': 2},
                {'host': 'GW02', 'state': 'on', 'link_up': None, 'link_seen': now - 900, 'changed': now - 999},
                {'host': 'GW03', 'state': 'on', 'link_up': None, 'link_seen': None, 'changed': now - 30},
                {'host': 'GW04', 'state': 'off'}]
        got = {k: lev for k, _, lev, _ in H.relay_health(rows, now)}
        self.assertEqual(got, {'rmm:relay:GW01': 'healthy', 'rmm:relay:GW02': 'warning'})

    def test_roles(self):
        import hxrbac
        self.assertEqual(hxrbac.classify('command', '/updates/command/ha/api/request', {}), ('settings', []))


class FakeCommand:
    """Just enough of hxcommand for the High availability page."""
    import secrets
    PREFIX = '/updates/command/'; HOST = 'ops.example.com'; APP = ROOT / 'src/command'

    def __init__(self, path):
        self.path = path; self.LOCK = threading.RLock(); self.WAKE = threading.Condition(self.LOCK)
        with self.db() as c:
            c.execute('CREATE TABLE jobs(id TEXT PRIMARY KEY,host TEXT,kind TEXT,action TEXT,created REAL,expires REAL,actor TEXT,state TEXT,issued REAL,finished REAL,result TEXT)')
        self.agents = [dict(name='GW01', kind='linux', ready=True, online=True), dict(name='FS01', kind='windows', ready=True, online=True)]

    def db(self):
        import contextlib

        @contextlib.contextmanager
        def cm():
            c = sqlite3.connect(self.path, isolation_level=None); c.row_factory = sqlite3.Row
            try:
                yield c
            finally:
                c.close()
        return cm()

    def fleet(self): return self.agents
    def available(self): return True
    def clean(self, c, now): pass
    def ops_read_only(self, actor): return False


class Page(unittest.TestCase):
    def setUp(self):
        reset()
        HA.C = self.C = FakeCommand(TMP / ('jobs-%s.sqlite3' % time.time_ns()))

    def jobs(self):
        with self.C.db() as c:
            return [dict(r) for r in c.execute('SELECT * FROM jobs ORDER BY created')]

    def test_relay_on_off(self):
        r = HA.request({'action': 'relay_on', 'relay': {'host': 'GW01', 'address': '192.0.2.10', 'port': 8022, 'networks': '192.0.2.0/24',
                                                         'agents': ['FS01']}}, {'user': 'admin'}, 'admin @ 192.0.2.5')
        self.assertTrue(r['queued'])
        (job,) = self.jobs()
        self.assertEqual((job['host'], job['action'], job['state']), ('GW01', 'relay_on:8022:192.0.2.0/24', 'queued'))
        self.assertTrue(HA.allowed('GW01', 'linux', job['action']))
        self.assertFalse(HA.allowed('GW01', 'windows', job['action']))
        self.assertFalse(HA.allowed('FS02', 'linux', job['action']))           # no relay record: never delivered
        HA.finished(dict(job), 'completed', {'relay': 'on'})
        self.assertEqual(H.relay('GW01')['state'], 'on')
        self.assertFalse(HA.allowed('GW01', 'linux', job['action']))          # done: a replay is refused
        # Changing only the agents queues nothing.
        r = HA.request({'action': 'relay_on', 'relay': {'host': 'GW01', 'address': '192.0.2.10', 'port': 8022, 'networks': '192.0.2.0/24',
                                                         'agents': []}}, {'user': 'admin'}, 'admin')
        self.assertFalse(r['queued']); self.assertEqual(len(self.jobs()), 1)
        with self.C.db() as c:
            c.execute("UPDATE jobs SET state='completed'")
        HA.request({'action': 'relay_off', 'host': 'GW01'}, {'user': 'admin'}, 'admin')
        off = self.jobs()[-1]
        self.assertEqual(off['action'], 'relay_off')
        HA.finished(dict(off), 'completed', {'relay': 'off'})
        self.assertEqual(H.relay('GW01')['state'], 'off')
        HA.request({'action': 'relay_forget', 'host': 'GW01'}, {'user': 'admin'}, 'admin')
        self.assertIsNone(H.relay('GW01'))

    def test_busy_agent_leaves_no_record(self):
        with self.C.db() as c:
            c.execute("INSERT INTO jobs VALUES('x','GW01','linux','diagnostics',0,9e9,'a','running',0,NULL,NULL)")
        with self.assertRaisesRegex(HA.Error, 'busy'):
            HA.request({'action': 'relay_on', 'relay': {'host': 'GW01', 'address': '192.0.2.10', 'networks': '192.0.2.0/24'}}, {'user': 'a'}, 'a')
        self.assertIsNone(H.relay('GW01'))

    def test_view_and_settings(self):
        HA.request({'action': 'settings', 'fallback_servers': [{'address': 'standby.example.com', 'port': 22}]}, {'user': 'a'}, 'a')
        v = HA.view({'user': 'a'})
        self.assertEqual(v['settings']['effective_primary'], 'ops.example.com')
        self.assertEqual(v['settings']['fallback_servers'], [{'address': 'standby.example.com', 'port': 22}])
        self.assertIsNone(v['standby']['health'])


class Endpoints(unittest.TestCase):
    def setUp(self):
        self.base = pathlib.Path(tempfile.mkdtemp()); self.g = linux_agent(self.base)

    def test_default_and_list(self):
        g = self.g
        self.assertEqual(g['endpoints'](), [('__HX_SERVER__', 22)])
        g['handle_servers']({'servers': [{'host': '192.0.2.10', 'port': 8022, 'via': 'relay'}, {'host': 'ops.example.com', 'port': 22}]})
        self.assertEqual(g['endpoints'](), [('192.0.2.10', 8022), ('ops.example.com', 22)])
        for bad in ([{'host': '-oProxyCommand=sh', 'port': 22}], [{'host': 'a b', 'port': 22}], [{'host': 'x.example.com', 'port': '22'}]):
            with self.assertRaises(ValueError):
                g['handle_servers']({'servers': bad})
        g['handle_servers']({'servers': 'nonsense'})                         # ignored
        self.assertEqual(len(g['endpoints']()), 2)

    def test_fallback_on_255_and_sticky(self):
        g = self.g
        g['handle_servers']({'servers': [{'host': 'ops.example.com', 'port': 22}, {'host': 'standby.example.com', 'port': 22}]})
        calls = []

        def fake(args, **kw):
            calls.append(args[-1])
            self.assertIn('HostKeyAlias=__HX_SERVER__', args)
            return subprocess.CompletedProcess(args, 255 if args[-1].endswith('@ops.example.com') else 0, b'{"ok":true}', b'')
        with mock.patch.object(g['subprocess'], 'run', fake):
            self.assertEqual(g['ssh_call'](self.base / 'k', b'{}'), b'{"ok":true}')
            self.assertEqual(calls, ['hxsentinel@ops.example.com', 'hxsentinel@standby.example.com'])
            calls.clear(); g['ssh_call'](self.base / 'k', b'{}')
            self.assertEqual(calls, ['hxsentinel@standby.example.com'])     # the address that answered is tried first
        st = json.loads((self.base / 'servers-state.json').read_text()); st['at'] -= 700
        (self.base / 'servers-state.json').write_text(json.dumps(st))
        self.assertEqual(g['endpoints']()[0], ('ops.example.com', 22))       # ten minutes later the primary again

    def test_server_error_is_not_retried(self):
        g = self.g
        g['handle_servers']({'servers': [{'host': 'ops.example.com', 'port': 22}, {'host': 'standby.example.com', 'port': 22}]})
        with mock.patch.object(g['subprocess'], 'run', lambda args, **kw: subprocess.CompletedProcess(args, 1, b'', b'rejected')):
            with self.assertRaises(subprocess.CalledProcessError):
                g['ssh_call'](self.base / 'k', b'{}')

    def test_relay_actions_are_validated(self):
        g = self.g
        self.assertTrue(g['valid_action']('relay_on:8022:192.0.2.0/24'))
        self.assertTrue(g['valid_action']('relay_off'))
        for bad in ('relay_on:80:192.0.2.0/24', 'relay_on:8022:8.8.8.0/24', 'relay_on:8022:192.0.2.0/24,'):
            self.assertFalse(g['valid_action'](bad), bad)


@unittest.skipUnless(PWSH, 'PowerShell is not installed')
class WindowsEndpoints(unittest.TestCase):
    def test_list_fallback_and_validation(self):
        s = (ROOT / 'src/agent-release/windows-agent.ps1').read_text()

        def fn(name):
            i = s.index('function ' + name); j = s.index('{', i); d = 0
            for k in range(j, len(s)):
                d += {'{': 1, '}': -1}.get(s[k], 0)
                if d == 0:
                    return s[i:k + 1]
        base = pathlib.Path(tempfile.mkdtemp())
        script = base / 't.ps1'
        script.write_text('$ErrorActionPreference="Stop";$base="%s"\n' % base + '\n'.join(fn(n) for n in (
            'Test-HxEndpoint', 'Get-HxEndpoints', 'Set-HxEndpointUsed', 'Get-HxSshTarget', 'Invoke-HxServersHint', 'Write-HxCommandJson')) + r'''
$r=Get-HxEndpoints; "A "+$r.list[0].h
Invoke-HxServersHint ('{"servers":[{"host":"192.0.2.10","port":8022},{"host":"ops.example.com","port":22}]}'|ConvertFrom-Json)
$r=Get-HxEndpoints; "B "+(($r.list|%{$_.h+":"+$_.p}) -join ",")
Set-HxEndpointUsed $r.list[1] $r.preferred
$r=Get-HxEndpoints; "C "+(($r.list|%{$_.h+":"+$_.p}) -join ",")
"D "+((Get-HxSshTarget $r.list[0]) -join " ")
try{Invoke-HxServersHint ('{"servers":[{"host":"-oProxyCommand=x","port":22}]}'|ConvertFrom-Json);"E accepted"}catch{"E refused"}
''')
        p = subprocess.run([PWSH, '-NoProfile', '-NonInteractive', '-File', str(script)], capture_output=True, text=True, timeout=120)
        self.assertEqual(p.stdout.split('\n')[:5], ['A __HX_SERVER__', 'B 192.0.2.10:8022,ops.example.com:22',
                                                    'C ops.example.com:22,192.0.2.10:8022',
                                                    'D -o HostKeyAlias=__HX_SERVER__ -p 22 hxsentinel@ops.example.com', 'E refused'], p.stderr)


@unittest.skipUnless(KEYGEN, 'ssh-keygen is not installed')
class RelayEndToEnd(unittest.TestCase):
    """A Linux agent relay and the hub, over a local socket: site connection -> relay -> link -> hub -> 'SSH server'."""

    def setUp(self):
        reset()
        self.dir = pathlib.Path(tempfile.mkdtemp())
        subprocess.run([KEYGEN, '-q', '-t', 'ed25519', '-N', '', '-f', str(self.dir / 'id_ed25519')], check=True)
        self.pub = (self.dir / 'id_ed25519.pub').read_text().split()[1]
        H.put_relay({'host': 'GW01', 'address': '192.0.2.10', 'port': 8022, 'networks': ['127.0.0.0/8'], 'agents': ['FS01']}, 'on', None, 'a')

    def run_hub(self, key, fenced=True):
        loop = asyncio.new_event_loop(); ready = threading.Event(); box = {}

        async def echo(r, w):           # stands in for sshd
            while True:
                b = await r.read(4096)
                if not b:
                    break
                w.write(b'echo:' + b); await w.drain()
            w.close()

        async def start():
            e = await asyncio.start_server(echo, '127.0.0.1', 0)
            h = await asyncio.start_server(lambda r, w: relay_hub.handle(r, w, key_of=lambda host: key, ssh_port=e.sockets[0].getsockname()[1],
                                                                             ssh_host='127.0.0.1', fenced=lambda: fenced),
                                           '127.0.0.1', 0)
            box['port'] = h.sockets[0].getsockname()[1]; box['servers'] = (e, h); ready.set()
        threading.Thread(target=lambda: (loop.run_until_complete(start()), loop.run_forever()), daemon=True).start()
        ready.wait(5)
        self.addCleanup(loop.call_soon_threadsafe, loop.stop)
        return box['port']

    def agent(self, hub_port, stop):
        g = linux_agent(self.dir)
        ls = socket.socket(); ls.bind(('127.0.0.1', 0)); ls.listen(8)
        t = threading.Thread(target=lambda: g['relay_serve']({'port': 0, 'networks': ['127.0.0.0/8']}, self.dir / 'id_ed25519',
                                                             connect=lambda addr, t: socket.create_connection(('127.0.0.1', hub_port), 5),
                                                             listener=ls, stop=stop), daemon=True)
        t.start()
        return ls.getsockname()[1]

    def test_streams_flow_and_link_is_recorded(self):
        stop = threading.Event(); self.addCleanup(stop.set)
        port = self.agent(self.run_hub(self.pub), stop)
        for i in range(2):             # two site agents at once, each its own stream
            c = socket.create_connection(('127.0.0.1', port), 5); c.settimeout(5)
            c.sendall(b'hello%d' % i)
            got = b''
            while len(got) < 11:
                got += c.recv(100)
            self.assertEqual(got, b'echo:hello%d' % i)
            c.close()
        time.sleep(0.2)
        r = H.relay('GW01')
        self.assertTrue(r['link_up']); self.assertEqual(r['clients'], ['127.0.0.1']); self.assertGreaterEqual(r['total_streams'], 2)

    def test_wrong_key_is_refused(self):
        other = pathlib.Path(tempfile.mkdtemp()) / 'k'
        subprocess.run([KEYGEN, '-q', '-t', 'ed25519', '-N', '', '-f', str(other)], check=True)
        hub = self.run_hub(other.with_suffix('.pub').read_text().split()[1])
        g = linux_agent(self.dir)
        with self.assertRaises((ConnectionError, OSError, ValueError)):
            g['relay_link'](self.dir / 'id_ed25519', connect=lambda addr, t: socket.create_connection(('127.0.0.1', hub), 5))
        self.assertFalse(H.relay('GW01')['link_up'])

    def test_relay_turned_off_is_refused(self):
        H.set_state('GW01', 'off')
        hub = self.run_hub(self.pub)
        g = linux_agent(self.dir)
        with self.assertRaisesRegex(ConnectionError, '403'):
            g['relay_link'](self.dir / 'id_ed25519', connect=lambda addr, t: socket.create_connection(('127.0.0.1', hub), 5))


    def test_hub_refuses_links_until_sshd_is_fenced(self):
        # HX SECURITY REVIEW 1.4.0: without the sshd drop-in, a relay would open the server's whole sshd to its site.
        hub = self.run_hub(self.pub, fenced=False)
        g = linux_agent(self.dir)
        with self.assertRaisesRegex(ConnectionError, '403'):
            g['relay_link'](self.dir / 'id_ed25519', connect=lambda addr, t: socket.create_connection(('127.0.0.1', hub), 5))

    def test_sshd_dropin_check(self):
        self.assertEqual(relay_hub.SSH_HOST, '127.0.0.2')
        d = pathlib.Path(tempfile.mkdtemp()) / 'relay.conf'
        self.assertFalse(relay_hub.sshd_fenced(d))
        d.write_text('Match LocalAddress 127.0.0.2\n    AllowUsers hxsentinel\n')
        self.assertFalse(relay_hub.sshd_fenced(d))          # key logins only, too
        import provision
        d.write_text(provision.RELAY_SSHD)
        self.assertTrue(relay_hub.sshd_fenced(d))
        self.assertNotIn('127.0.0.1', provision.RELAY_SSHD)


class RelaySshd(unittest.TestCase):
    """HX SECURITY REVIEW 1.4.0: the installer's sshd drop-in for relayed connections."""

    def setUp(self):
        import provision
        self.P = provision
        self.dir = pathlib.Path(tempfile.mkdtemp()); self.sshd = self.dir / 'sshd'; self.sshd.write_text('')
        self.path = self.dir / 'hyperx-rmm-relay.conf'
        self.calls = []

    def runner(self, ok):
        def run(args, **kw):
            self.calls.append(args)
            return mock.Mock(returncode=0 if ok or args[0] != str(self.sshd) else 1)
        return run

    def test_installed_and_sshd_reloaded(self):
        with mock.patch.object(self.P, 'write', lambda p, d, **kw: pathlib.Path(p).write_text(d)):
            self.assertTrue(self.P.ensure_relay_sshd(self.path, str(self.sshd), self.runner(True)))
            self.assertEqual(self.path.read_text(), self.P.RELAY_SSHD)
            self.assertIn(['systemctl', 'try-reload-or-restart', 'ssh.service'], self.calls)
            self.calls.clear()
            self.assertTrue(self.P.ensure_relay_sshd(self.path, str(self.sshd), self.runner(True)))
            self.assertNotIn(['systemctl', 'try-reload-or-restart', 'ssh.service'], self.calls)   # unchanged: no reload
        self.assertTrue(relay_hub.sshd_fenced(self.path))

    def test_refused_by_sshd_is_removed(self):
        with mock.patch.object(self.P, 'write', lambda p, d, **kw: pathlib.Path(p).write_text(d)):
            self.assertFalse(self.P.ensure_relay_sshd(self.path, str(self.sshd), self.runner(False)))
        self.assertFalse(self.path.exists())
        self.assertFalse(relay_hub.sshd_fenced(self.path))

    @unittest.skipUnless(os.path.exists('/usr/sbin/sshd') and os.geteuid() == 0, 'needs OpenSSH server')
    def test_real_sshd_limits_the_relay_address(self):
        d = pathlib.Path('/etc/ssh/sshd_config.d')
        if not d.is_dir():
            self.skipTest('no sshd_config.d')
        f = d / 'hyperx-rmm-relay-test.conf'; f.write_text(self.P.RELAY_SSHD); self.addCleanup(f.unlink)
        def conf(laddr):
            out = subprocess.run(['/usr/sbin/sshd', '-T', '-C', 'user=root,host=x,addr=192.0.2.5,laddr=%s,lport=22' % laddr],
                                 capture_output=True, text=True).stdout
            return dict(l.split(' ', 1) for l in out.splitlines() if ' ' in l)
        relay, other = conf('127.0.0.2'), conf('192.0.2.1')
        self.assertEqual(relay['allowusers'], 'hxsentinel'); self.assertEqual(relay['passwordauthentication'], 'no')
        self.assertEqual(relay['permitrootlogin'], 'no'); self.assertNotIn('allowusers', other)


class Standby(unittest.TestCase):
    def setUp(self):
        reset()
        (TMP / 'hxstandby/outbox').mkdir(parents=True)
        self.archives = pathlib.Path(tempfile.mkdtemp())
        self.key = os.urandom(32)
        src = pathlib.Path(tempfile.mkdtemp())
        p = src / 'etc/hyperx-rmm/rmm.json'; p.parent.mkdir(parents=True); p.write_text('{}')
        (src / 'opt/hyperx-rmm').mkdir(parents=True); (src / 'opt/hyperx-rmm/VERSION').write_text('1.3.0-Build004\n')
        self.info = B.create(self.key, self.archives, root=src)

    def test_publish_and_serve(self):
        self.assertIsNone(S.publish(self.info['path'], log=lambda m: None))   # nobody paired: nothing published
        S.write_auth([S.entry('SB01', 'ssh-ed25519 AAAA')])
        dest = S.publish(self.info['path'], log=lambda m: None)
        self.assertTrue(dest.exists())
        meta = json.loads(S.sidecar(dest).read_text())
        self.assertEqual(meta['size'], dest.stat().st_size)
        out = io.BytesIO()
        req = {'op': 'pull', 'have': '', 'report': {'restored_name': 'x;rm', 'restored_created': 5, 'ok': True, 'evil': 1}}
        S.serve('SB01', io.BytesIO(json.dumps(req).encode() + b'\n'), out, now=100)
        head, _, body = out.getvalue().partition(b'\n')
        self.assertTrue(json.loads(head)['send'])
        self.assertEqual(body, pathlib.Path(self.info['path']).read_bytes())
        rep = H.standby_report()
        self.assertEqual((rep['name'], rep['restored_name'], rep['restored_created'], rep['reported']), ('SB01', None, 5, 100))
        self.assertNotIn('evil', rep)
        out = io.BytesIO()
        S.serve('SB01', io.BytesIO(json.dumps({'op': 'pull', 'have': dest.name}).encode() + b'\n'), out)
        self.assertEqual(out.getvalue().count(b'\n'), 1)                     # already has it: only the header
        self.assertEqual(H.paired(), ['SB01'])

    def test_connect_code_and_sync(self):
        code = S.CODE + base64.urlsafe_b64encode(json.dumps({'primary': 'ops.example.com', 'port': 22, 'name': 'SB01',
                                                              'hostkey': 'ssh-ed25519 ' + base64.b64encode(b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00 ' + b'k' * 32).decode()}).encode()).decode()
        S.ETC.mkdir(parents=True, exist_ok=True); S.KEY.write_text('key')
        cfg = S.connect(code, self.key, 'standby.example.com')
        self.assertEqual((cfg['role'], cfg['name'], cfg['primary']), ('standby', 'SB01', 'ops.example.com'))
        self.assertTrue(S.KNOWN.read_text().startswith(S.ALIAS + ' ssh-ed25519 '))
        with self.assertRaises(S.Problem):
            S.decode('hxstandby1:@@@')
        incoming = pathlib.Path(tempfile.mkdtemp()) / 'a.hxbak'
        meta = {'name': self.info['name'], 'size': 1}
        restored = []

        def pull(cfg, have):
            if have == self.info['name']:
                return meta, None
            shutil.copy(self.info['path'], incoming); return meta, incoming

        def restore(path, key, log, standby):
            restored.append((path, standby)); return {'created': 123, 'version': '1.3.0-Build004'}
        with mock.patch.object(S, 'fence'), mock.patch.object(S.subprocess, 'run'):
            S.sync(log=lambda *a: None, restore=restore, pull_fn=pull)
            self.assertEqual(restored, [(incoming, True)])
            self.assertEqual(S.status()['restored_name'], self.info['name'])
            S.sync(log=lambda *a: None, restore=restore, pull_fn=pull)       # nothing new
            self.assertEqual(len(restored), 1)

    def test_promote_is_guarded(self):
        S.ETC.mkdir(parents=True, exist_ok=True)
        S.atomic(S.CONFIG, json.dumps({'role': 'standby', 'name': 'SB01', 'primary': 'ops.example.com', 'port': 22, 'address': 'standby.example.com'}))
        with self.assertRaisesRegex(S.Problem, 'not restored'):
            S.promote('SB01', ping_fn=lambda c: False, units=[])
        S.set_status(restored_name=self.info['name'], restored_created=time.time() - 3600)
        with self.assertRaisesRegex(S.Problem, 'Type'):
            S.promote('yes', ping_fn=lambda c: False, units=[])
        with self.assertRaisesRegex(S.Problem, 'still answers'):
            S.promote('SB01', ping_fn=lambda c: True, units=[])
        H.save({'fallback_servers': [{'address': 'standby.example.com', 'port': 22}]})
        calls = []
        with mock.patch.object(S, 'AGENT_KEYS', TMP / 'ak'), mock.patch.object(S, 'FENCED', TMP / 'ak.standby'):
            (TMP / 'ak.standby').write_text('agent keys')
            problems = S.promote('SB01', ping_fn=lambda c: False, units=['hxsentinel.timer'], run_cmd=lambda *a: calls.append(a))
            self.assertEqual((TMP / 'ak').read_text(), 'agent keys')
        self.assertEqual(problems, [])
        self.assertIn(('systemctl', 'enable', '--now', 'hxsentinel.timer'), calls)
        self.assertEqual(S.config()['role'], 'primary')
        self.assertEqual((H.load()['primary'], H.load()['fallback_servers']), ('standby.example.com', []))
        with self.assertRaises(S.Problem):
            S.sync()                                                       # a promoted server no longer syncs



def tearDownModule():
    reset()     # no paired standby or relay is left for the other test modules (Sentinel reads them)


if __name__ == '__main__':
    unittest.main()
