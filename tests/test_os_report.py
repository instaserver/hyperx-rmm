"""Operating System column in All Devices: agents report their OS, the server names it (port of HyperX Agent 1.8.2)."""
import importlib.util, pathlib, shutil, subprocess, tempfile, unittest
from helpers import ROOT


def load(rel, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m


LABELS = [  # (kind, os report, short name, full name)
    ('linux', {'id': 'debian', 'name': 'Debian GNU/Linux', 'version_id': '13', 'pretty': 'Debian GNU/Linux 13 (trixie)'}, 'Debian 13', 'Debian GNU/Linux 13 (trixie)'),
    ('linux', {'name': 'Ubuntu', 'version_id': '24.04', 'pretty': 'Ubuntu 24.04.1 LTS'}, 'Ubuntu 24.04', 'Ubuntu 24.04.1 LTS'),
    ('linux', {'name': 'Debian GNU/Linux', 'version_id': '13', 'pretty': 'Debian GNU/Linux 13 (trixie)', 'product': 'Proxmox VE', 'product_version': '9.1.2'},
     'Proxmox VE 9.1', 'Proxmox VE 9.1.2 on Debian GNU/Linux 13 (trixie)'),
    ('linux', {'name': 'Alpine Linux', 'version_id': '3.20.3'}, 'Alpine Linux 3.20', 'Alpine Linux 3.20.3'),
    ('linux', {'name': 'Debian GNU/Linux', 'pretty': 'Debian GNU/Linux forky/sid'}, 'Debian forky/sid', 'Debian GNU/Linux forky/sid'),
    ('windows', {'caption': 'Microsoft Windows Server 2022 Standard', 'build': '20348', 'display_version': '21H2'},
     'Windows Server 2022', 'Windows Server 2022 Standard 21H2 (build 20348)'),
    ('windows', {'caption': 'Microsoft Windows Server 2019 Datacenter', 'build': '17763'}, 'Windows Server 2019', 'Windows Server 2019 Datacenter (build 17763)'),
    ('windows', {'caption': 'Microsoft Windows Server 2012 R2 Standard', 'build': '9600'}, 'Windows Server 2012 R2', 'Windows Server 2012 R2 Standard (build 9600)'),
    ('windows', {'caption': 'Microsoft Windows 11 Pro', 'build': '26100'}, 'Windows 11', 'Windows 11 Pro (build 26100)'),
    ('windows', {'caption': 'Microsoft Windows 10 Pro', 'build': '19045'}, 'Windows 10', 'Windows 10 Pro (build 19045)'),
    ('windows', {'caption': 'Microsoft Windows 10 Pro', 'build': '22631'}, 'Windows 11', 'Windows 10 Pro (build 22631)'),
    ('windows', {}, None, None), ('linux', None, None, None),
]


class OsReport(unittest.TestCase):
    def test_names(self):
        f = load('src/ops/agent-fleet/fleet.py', 'rmm_fleet_os')
        for kind, o, short, detail in LABELS:
            self.assertEqual(f.os_label(kind, o), (short, detail), (kind, o))
        now = 1.8e9
        rep = {'FS01': dict(host='FS01', kind='windows', mode='heartbeat', sampled=now, received=now, version='1.9.0',
                            os={'caption': 'Microsoft Windows Server 2022 Standard'})}
        rows = {r['name']: r for r in f.build({'WEB01': 'linux'}, {'FS01': 'windows'}, rep, {}, None, False, now, 300)['agents']}
        self.assertEqual((rows['FS01']['os'], rows['WEB01']['os']), ('Windows Server 2022', None))

    def test_receiver(self):
        p = load('src/ops/sentinel/protocol.py', 'rmm_protocol_os')
        now = 1.8e9
        hb = dict(host='FS01', kind='linux', mode='heartbeat', sampled=now, version='1.9.0', cpu=1, memory=2, uptime=3,
                  os={'name': 'Debian GNU/Linux', 'version_id': '13', 'pretty': 'x\x07', 'build': 7, 'other': 'y'})
        self.assertEqual(p.validate(hb, 'FS01', 'linux', now)['os'], {'name': 'Debian GNU/Linux', 'version_id': '13'})
        del hb['os']
        self.assertEqual(p.validate(hb, 'FS01', 'linux', now)['os'], {})

    def test_linux_agent(self):
        t = pathlib.Path(tempfile.mkdtemp())
        (t / 'os-release').write_text('PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\nNAME="Debian GNU/Linux"\nVERSION_ID="13"\nID=debian\n')
        g = {'__name__': 'agent_test', '__file__': str(t / 'agent.py')}
        exec(compile((ROOT / 'src/agent-release/linux-agent.py').read_text(), 'linux-agent.py', 'exec'), g)
        o = g['os_info'](str(t / 'os-release'))
        self.assertEqual((o['name'], o['version_id'], o['pretty']), ('Debian GNU/Linux', '13', 'Debian GNU/Linux 13 (trixie)'))
        self.assertIn('os=safe(os_info,{})', (ROOT / 'src/agent-release/linux-agent.py').read_text())

    def test_web(self):
        self.assertIn('<th>Operating System</th>', (ROOT / 'src/ops/web/index.html').read_text())
        self.assertNotIn('<th>Platform</th>', (ROOT / 'src/ops/web/index.html').read_text())
        self.assertIn('osCell(r)', (ROOT / 'src/ops/web/fleet.js').read_text())
        self.assertIn('$r.os=@{caption=', (ROOT / 'src/agent-release/windows-agent.ps1').read_text())
        node = shutil.which('node')
        if node:
            for f in ('fleet.js', 'app.js'):
                subprocess.run([node, '--check', str(ROOT / 'src/ops/web' / f)], check=True, capture_output=True)


if __name__ == '__main__':
    unittest.main()
