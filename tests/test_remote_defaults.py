"""Phase 2 part 2: remote tools work on a new installation and the overview is built from enrolled agents."""
import ast, json, os, pathlib, re, sys, tempfile, time, unittest
from helpers import ROOT

sys.path.insert(0, str(ROOT / 'src' / 'remote'))
import windows_shell, windows_desktop


class WindowsRemoteDefaults(unittest.TestCase):
    """The policies provision.py writes turn the agent shell and desktop on for every enrolled Windows agent."""

    def policies(self):
        text = (ROOT / 'installer' / 'provision.py').read_text()
        block = text[text.index("for name, policy in (('windows-shell.json'"):]
        block = block[:block.index('):\n') + 1]
        return dict(ast.literal_eval(block[block.index('(('):]))  # tuple of (file name, policy)

    def check(self, module, name):
        policy = self.policies()[name]
        if os.geteuid() != 0:
            self.skipTest('policy files must be owned by root')
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / name
            p.write_text(json.dumps(policy))
            os.chmod(p, 0o644)
            self.assertTrue(module.allowed('WS01', p, pathlib.Path(d) / 'off'))
            (pathlib.Path(d) / 'off').touch()
            self.assertFalse(module.allowed('WS01', p, pathlib.Path(d) / 'off'))

    def test_shell(self):
        self.check(windows_shell, 'windows-shell.json')

    def test_desktop(self):
        self.check(windows_desktop, 'windows-desktop.json')
        self.assertEqual(self.policies()['windows-desktop.json']['banner'], True)


class OverviewFleet(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, str(ROOT / 'src' / 'ops'))
        self.d = tempfile.TemporaryDirectory()
        os.environ['HX4_STATE'] = self.d.name
        sys.modules.pop('ops4', None)
        import ops4
        self.ops4 = ops4

    def tearDown(self):
        os.environ.pop('HX4_STATE', None)
        self.d.cleanup()

    def write(self, **kw):
        now = time.time()
        f = dict(collection_ok=True, sampled=now, release={'versions': {'linux': '1.9.0'}, 'deployment_enabled': True},
                 counts={'online': 1}, agents=[
                     dict(name='FS01', kind='linux', enrolled=True, online=True, status='current', reported_version='1.9.0',
                          last_seen=now, secret='not copied'),
                     dict(name='WS01', kind='windows', enrolled=False, online=False)])
        f.update(kw)
        (pathlib.Path(self.d.name) / 'agent-fleet.json').write_text(json.dumps(f))
        return now

    def test_enrolled_rows_only_with_known_keys(self):
        now = self.write()
        s = self.ops4.fleet_summary(now)
        self.assertEqual([a['name'] for a in s['agents']], ['FS01'])
        self.assertNotIn('secret', s['agents'][0])
        self.assertTrue(s['release']['deployment_enabled'])

    def test_stale_or_missing(self):
        now = self.write(sampled=time.time() - 3600)
        self.assertIsNone(self.ops4.fleet_summary(now))
        os.remove(pathlib.Path(self.d.name) / 'agent-fleet.json')
        self.assertIsNone(self.ops4.fleet_summary(now))


class WindowsEnrollCommand(unittest.TestCase):
    def test_pin_check_is_compiled(self):
        # Windows PowerShell 5.1 drops the TLS connection when the certificate callback is a script block.
        app = (ROOT / 'src/ops/web/app.js').read_text()
        cmd = app[app.index('const windowsCmd='):]
        cmd = cmd[:cmd.index('\n')]
        self.assertIn('[HxPin]::Cb', cmd)
        self.assertNotIn('{param($s,$c,$h,$e)', cmd)

    def test_trusted_certificate_gives_the_short_command(self):
        app = (ROOT / 'src/ops/web/app.js').read_text()
        cmd = app[app.index('const windowsCmd='):]
        cmd = cmd[:cmd.index('\n')]
        # The pin block is added only while CERT.pinned; otherwise only the short irm line remains.
        self.assertIn("(CERT?.pinned?", cmd)
        self.assertTrue(cmd.rstrip(';').endswith(":'')+\"irm '\"+location.origin+\"/deploy/windows' -MaximumRedirection 0 -ErrorAction Stop | iex\""))


class RemoteBranding(unittest.TestCase):
    def test_remote_pages_say_hyperx_rmm(self):
        for f in ('remote/terminal.html', 'remote/desktop.html', 'command/index.html', 'command/patches.html'):
            title = re.search(r'<title>([^<]*)</title>', (ROOT / 'src' / f).read_text()).group(1)
            self.assertTrue(title.startswith('HyperX RMM'), f)
            self.assertNotIn('HYPERX REMOTE', (ROOT / 'src' / f).read_text(), f)


if __name__ == '__main__':
    unittest.main()
