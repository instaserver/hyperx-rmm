"""macOS agent (HX MACOS 1.0): parsers, receiver validation, posture, fleet labels and the signed installer."""
import base64, importlib.util, os, pathlib, re, shutil, subprocess, sys, tempfile, unittest
from helpers import ROOT, load_settings

sys.path.insert(0, str(ROOT / 'src/ops/sentinel'))
NOW = 1.8e9


def load(rel, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m


p = load('src/ops/sentinel/protocol.py', 'protocol')
sys.modules['protocol'] = p
P = load('src/ops/sentinel/posture.py', 'rmm_posture_macos')


def agent():
    g = {'__name__': 'agent_test'}
    exec(compile((ROOT / 'src/agent-release/macos-agent.py').read_text(), 'macos-agent.py', 'exec'), g)
    return g


VM_STAT = '''Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                               10000.
Pages active:                            200000.
Pages inactive:                           50000.
Pages speculative:                         5000.
Pages throttled:                              0.
Pages wired down:                         80000.
Pages purgeable:                           5000.
"Translation faults":                  123456789.
'''
MOUNT = '''/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)
devfs on /dev (devfs, local, nobrowse)
/dev/disk3s6 on /System/Volumes/VM (apfs, local, noexec, journaled, noatime, nobrowse)
/dev/disk3s5 on /System/Volumes/Data (apfs, local, journaled, nobrowse, protect)
map auto_home on /System/Volumes/Data/home (autofs, automounted, nobrowse)
/dev/disk5s1 on /Volumes/Backup (hfs, local, nodev, nosuid, journaled)
//alice@FS01._smb._tcp.local/share on /Volumes/share (smbfs, nodev, nosuid, mounted by alice)
/dev/disk7s1 on /Volumes/Installer (hfs, local, nodev, nosuid, read-only, noowners, quarantine, mounted by alice)
'''
NETSTAT = '''Name       Mtu   Network       Address            Ipkts Ierrs     Ibytes    Opkts Oerrs     Obytes  Coll
lo0        16384 <Link#1>                        100     0      5000      100     0      5000     0
lo0        16384 127           127.0.0.1           100     -      5000      100     -      5000     -
en0        1500  <Link#11>   a0:b1:c2:d3:e4:f5   1000     0    200000      900     0    100000     0
en0        1500  192.0.2     192.0.2.10           1000     -    200000      900     -    100000     -
en1        1500  <Link#12>                          10     0       300       20     0       400     0
utun0      1380  <Link#13>                          50     0      7000       50     0      7000     0
'''
IFCONFIG = '''lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tether a0:b1:c2:d3:e4:f5
\tinet6 fe80::1%en0 prefixlen 64 secured scopeid 0xb
\tinet 192.0.2.10 netmask 0xffffff00 broadcast 192.0.2.255
en5: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tether 00:00:00:00:00:00
bridge0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tether 36:00:00:00:00:01
'''
SOFTWAREUPDATE = '''Software Update Tool

Finding available software
Software Update found the following new or updated software:
* Label: macOS Sequoia 15.2-24C101
\tTitle: macOS Sequoia 15.2, Version: 15.2, Size: 2850123KiB, Recommended: YES, Action: restart,
* Label: Safari18.2VenturaAuto-18.2
\tTitle: Safari, Version: 18.2, Size: 190000KiB, Recommended: YES,
'''


class Agent(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.a = agent()

    def test_memory(self):
        # available = (free + inactive + purgeable + speculative) pages = 70000 * 16 KiB of 8 GiB
        used = self.a['parse_vm_stat'](VM_STAT, 8 * 1024 ** 3)
        self.assertAlmostEqual(used, 100 * (1 - 70000 * 16384 / (8 * 1024 ** 3)), places=6)

    def test_local_volumes_only(self):
        self.assertEqual(self.a['parse_mounts'](MOUNT), ['/System/Volumes/Data', '/Volumes/Backup', '/Volumes/Installer'])

    def test_network_counts_physical_interfaces(self):
        self.assertEqual(self.a['parse_netstat'](NETSTAT), dict(rx=200300, tx=100400))

    def test_nics(self):
        self.assertEqual(self.a['parse_ifconfig'](IFCONFIG), [dict(name='en0', mac='a0:b1:c2:d3:e4:f5', ipv4=['192.0.2.10/24'])])

    def test_softwareupdate(self):
        rows = self.a['parse_softwareupdate'](SOFTWAREUPDATE)
        self.assertEqual([(t, v, rs) for _, t, v, rs in rows], [('macOS Sequoia 15.2', '15.2', True), ('Safari', '18.2', False)])
        self.assertEqual(self.a['parse_softwareupdate']('Software Update Tool\n\nNo new software available.\n'), [])

    def test_no_shell_and_installs_only_by_label(self):
        # HX MACOS MANAGEMENT 1.0: softwareupdate installs only a label from the Mac's own scan (test_macos_management).
        src = (ROOT / 'src/agent-release/macos-agent.py').read_text()
        self.assertEqual(src.count("'--install'"), 1)
        self.assertIn("['/usr/sbin/softwareupdate','--install',x['label']]+", src)
        self.assertNotIn('shell=True', src)
        self.assertIn("kind='macos'", src)
        self.assertRegex(src, r"VERSION='\d+\.\d+\.\d+'")


class Receiver(unittest.TestCase):
    def test_identity(self):
        key = 'AAAAC3NzaC1lZDI1NTE5AAAAIA' + 'A' * 42
        line = f'restrict,command="/usr/bin/python3 {p.BIN} report MAC01 macos" ssh-ed25519 {key} sentinel-agent'
        self.assertEqual(p.ENTRY.fullmatch(line).group(2), 'macos')

    def test_heartbeat(self):
        hb = dict(host='MAC01', kind='macos', mode='heartbeat', sampled=NOW, version='1.3.0', cpu=5, memory=40, uptime=100,
                  disks={'/System/Volumes/Data': 50.0}, network=dict(rx=1, tx=2), services={}, checks={'Time synchronization': 'healthy'},
                  os=dict(id='macos', name='macOS', version_id='15.2', build='24C101', pretty='macOS Sequoia 15.2 (24C101)'))
        d = p.validate(hb, 'MAC01', 'macos', NOW)
        self.assertEqual(d['os']['version_id'], '15.2')

    def posture(self, **over):
        r = dict(host='MAC01', kind='macos', mode='posture', sampled=NOW, version='1.3.0',
                 firewall=dict(enabled=True, stealth=True, block_all=False), filevault='on', sip='on', gatekeeper='on',
                 admins=dict(groups={'admin': ['alice', 'root']}),
                 updates=dict(manager='softwareupdate', installed=True, enabled=True, detail='automatic check on'))
        r.update(over)
        return p.validate(r, 'MAC01', 'macos', NOW)

    def test_posture(self):
        d = self.posture()
        self.assertEqual((d['filevault'], d['sip'], d['gatekeeper']), ('on', 'on', 'on'))
        self.assertEqual(d['admins'], dict(groups={'admin': ['alice', 'root']}, uid0=[], sudoers=[]))
        self.assertIsNone(self.posture(filevault='maybe')['filevault'])  # a bad section is "No data", the rest stays

    def test_posture_evaluation(self):
        cfg = P.settings(pathlib.Path('/nonexistent'))
        good = P.evaluate(self.posture(), 'macos', cfg)
        self.assertEqual({k: v['level'] for k, v in good.items()}['encryption'], 'healthy')
        self.assertEqual(good['antivirus']['level'], 'healthy')
        bad = P.evaluate(self.posture(filevault='off', sip='off', gatekeeper='off', firewall=dict(enabled=False, stealth=False, block_all=False)), 'macos', cfg)
        for k in ('encryption', 'secure_boot', 'antivirus', 'firewall'):
            self.assertNotEqual(bad[k]['level'], 'healthy', k)
        self.assertIn('FileVault', bad['encryption']['text'])

    def test_inventory(self):
        r = dict(host='MAC01', kind='macos', mode='inventory', sampled=NOW, version='1.3.0', manager='macos', truncated=False,
                 packages=[['Safari', '18.2', 'apple']], kernel='24.2.0', os={'name': 'macOS', 'version_id': '15.2'},
                 hardware=dict(vendor='Apple', model='Mac15,3', cores=8, memory_mb=16384))
        d = p.validate(r, 'MAC01', 'macos', NOW)
        self.assertEqual(d['manager'], 'macos')
        self.assertEqual(len(d['packages']), 1)
        with self.assertRaises(ValueError):
            p.validate(dict(r, manager='dpkg'), 'MAC01', 'macos', NOW)

    def test_patch(self):
        r = dict(host='MAC01', kind='macos', mode='patch', sampled=NOW, version='1.3.0', ok=True, pending=1, items=['Safari 18.2'], reboot=False)
        self.assertEqual(p.validate(r, 'MAC01', 'macos', NOW)['pending'], 1)


class Server(unittest.TestCase):
    def test_os_label(self):
        f = load('src/ops/agent-fleet/fleet.py', 'rmm_fleet_macos')
        self.assertEqual(f.os_label('macos', dict(version_id='15.2', pretty='macOS Sequoia 15.2 (24C101)')), ('macOS 15.2', 'macOS Sequoia 15.2 (24C101)'))
        self.assertEqual(f.os_label('macos', {}), (None, None))
        m = dict(schema=1, published=NOW - 10, versions=dict(linux='1.3.0', windows='1.3.0'))
        self.assertEqual(f.release_info(m, True, NOW)['versions'], dict(linux='1.3.0', windows='1.3.0'))
        m['versions']['macos'] = '1.3.0'
        self.assertEqual(f.release_info(m, True, NOW)['versions']['macos'], '1.3.0')

    def test_release_hint_accepts_macos(self):
        src = (ROOT / 'src/command/command.py').read_text()
        self.assertIn("set(versions)-{'macos'}!={'linux','windows'}", src)


class Release(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        load_settings({'ops_url': 'https://ops.example.com', 'server_ip': '192.0.2.2'})
        sys.path.insert(0, str(ROOT / 'src/agent-release'))
        cls.R = load('src/agent-release/release.py', 'rmm_agent_release_macos')

    def test_payload_version(self):
        code = (ROOT / 'src/agent-release/macos-agent.py').read_bytes()
        self.assertEqual(self.R.payload_version('macos', code), re.search(rb"VERSION='([0-9.]+)'", code).group(1).decode())
        with self.assertRaises(SyntaxError):
            self.R.payload_version('macos', b"VERSION='1.0.0'\nthis is not python(")

    def test_installer(self):
        t = (ROOT / 'src/agent-release/macos-install.template').read_text()
        for m in ('KNOWN', 'BOOT', 'AGENT', 'RUNNER', 'UPDATER', 'SIGNING'):
            self.assertEqual(t.count('__' + m + '__'), 1, m)
        out = self.R.build_installer('macos', b'agent', b'pins', b'boot', b'pem', base=ROOT / 'src/agent-release').decode()
        self.assertNotRegex(out, r'__(KNOWN|BOOT|AGENT|RUNNER|UPDATER|SIGNING)__')
        self.assertIn(base64.b64encode(b'agent').decode(), out)
        self.assertNotIn('__HX_', out)
        for d in ('heartbeat', 'patch', 'update'):
            self.assertIn('com.hyperx.agent.' + d, out)
        if shutil.which('bash'):
            with tempfile.NamedTemporaryFile('w', suffix='.sh') as f:
                f.write(out); f.flush()
                self.assertEqual(subprocess.run(['bash', '-n', f.name]).returncode, 0)

    @unittest.skipUnless(shutil.which('bash'), 'bash not installed')
    def test_installer_only_trusts_a_root_owned_python(self):
        # HX SECURITY REVIEW 1.5.0: the agent runs as root, so a Python that a person's account can change (Homebrew)
        # would hand that account root.
        t = (ROOT / 'src/agent-release/macos-install.template').read_text()
        fn = t[t.index('hx_root_only() {'):t.index('PY=\'\'')]
        self.assertNotIn('homebrew', t[t.index('PY=\'\''):t.index('for cmd in')])
        self.assertEqual(t.count('"$PY" -E -s'), 4)
        d = pathlib.Path(tempfile.mkdtemp()); (d / 'python3').write_text(''); os.chmod(d, 0o755)
        if os.geteuid() == 0:
            os.chown(d, 65534, 65534)
        def check(path):
            r = subprocess.run(['bash', '-c', fn + '\nhx_root_only "$1"', 'x', path], capture_output=True, text=True)
            return r.returncode, r.stdout
        self.assertNotEqual(check(str(d / 'python3'))[0], 0)                  # owned by another account
        sh = os.path.realpath('/bin/sh')
        if os.stat(sh).st_uid == 0:
            rc, out = check('/bin/sh')                                     # root's, links resolved
            self.assertEqual((rc, os.path.realpath(out)), (0, sh))

    def test_routes(self):
        server = (ROOT / 'src/agent-release/server.py').read_text()
        self.assertIn('/deploy/macos', server)
        self.assertIn('/agents/stable/macos.json', server)
        self.assertIn("'macos-agent.py'", (ROOT / 'src/agent-release/prepare_payload.py').read_text())
        upd = (ROOT / 'src/agent-release/macos-update.py').read_text()
        self.assertIn('/agents/stable/macos.json', upd)


if __name__ == '__main__':
    unittest.main()
