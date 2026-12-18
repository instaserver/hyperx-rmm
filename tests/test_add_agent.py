import json, pathlib, re, subprocess, tempfile, unittest
from helpers import ROOT

WEB = ROOT / 'src/ops/web'
REL = ROOT / 'src/agent-release'


class AddAgentWizard(unittest.TestCase):
    """HX ADD AGENT 2.0: Windows, Linux (a distribution picker) and macOS, one installer for every distribution."""

    def test_three_platform_cards_and_a_distribution_picker(self):
        html = (WEB / 'index.html').read_text()
        enroll = re.search(r'<section id="enroll".*?</section>', html).group(0)
        self.assertEqual(re.findall(r'class="hx-os" data-os="([a-z]+)"', enroll), ['windows', 'linux', 'macos'])
        for want in ('id="hx-distro-button"', 'aria-haspopup="listbox"', 'role="combobox"', 'role="listbox"',
                     'id="hx-prereq-box"', 'id="hx-copy-prereq"'):
            self.assertIn(want, enroll)
        self.assertEqual(enroll.count('class="pagehead"'), 1)  # one header card per page
        self.assertLess(html.index('/hx-os.js'), html.index('/app.js'))
        ops = (ROOT / 'src/ops/ops4.py').read_text()
        self.assertIn("'hx-os.js'", ops); self.assertIn("'enroll.css'", ops)

    def test_distributions_have_logos_and_known_package_managers(self):
        app = (WEB / 'app.js').read_text()
        logos = set(json.loads(re.search(r'const O=(\{.*?\});\n', (WEB / 'hx-os.js').read_text()).group(1)))
        ids = re.findall(r"D\('([a-z]+)','[^']+','[^']+','([a-z]+)','([a-z]+)'", app)
        want = {'debian', 'ubuntu', 'linuxmint', 'popos', 'proxmox', 'rhel', 'centos', 'almalinux', 'rocky', 'fedora',
                'opensuse', 'archlinux', 'manjaro', 'gentoo', 'linux'}
        self.assertEqual({i for i, _, _ in ids}, want)
        for i, pkg, route in ids:
            self.assertIn(i, logos); self.assertIn(pkg, ('apt', 'dnf', 'zypper', 'pacman', 'portage', 'any'))
            self.assertIn(route, ('debian', 'ubuntu', 'linux'))
        self.assertTrue({'windows', 'macos'} <= logos)
        self.assertNotIn('innerHTML', (WEB / 'hx-os.js').read_text())

    def test_every_route_is_served_and_probed(self):
        server = (REL / 'server.py').read_text(); release = (REL / 'release.py').read_text()
        for route in ('linux', 'debian', 'ubuntu'):
            self.assertIn(f"'/deploy/{route}':('Install-HyperXAgent.sh',True)", server)
            self.assertIn(f"'/deploy/{route}'", release)


class LinuxInstaller(unittest.TestCase):
    """The installer stops with a clear message before it changes anything when a prerequisite is missing."""

    def run_installer(self, path_dirs):
        body = (REL / 'linux-install.template').read_text()
        body = body.replace('[[ $EUID == 0 ]] ||', 'true ||')  # not root in the test
        with tempfile.TemporaryDirectory() as d:
            stub = pathlib.Path(d)
            for tool, out in path_dirs.items():
                (stub / tool).write_text('#!/bin/sh\necho %s\n' % out); (stub / tool).chmod(0o755)
            body = body.replace('/run/systemd/system', d)  # a systemd host
            p = subprocess.run(['/bin/bash', '-c', body], capture_output=True, text=True, timeout=30,
                               env={'PATH': str(stub) + ':/usr/bin/false-only', 'HOME': d})
        return p.returncode, p.stdout

    def test_missing_tools_are_named_with_the_command_for_each_family(self):
        rc, out = self.run_installer({'hostname': 'web01', 'tr': 'WEB01'})
        self.assertNotEqual(rc, 0)
        self.assertIn('Missing: python3 ssh ssh-keygen systemctl base64 openssl', out)
        for want in ('apt-get install', 'dnf install', 'zypper', 'pacman -S', 'emerge'):
            self.assertIn(want, out)

    def test_checks_come_before_any_change(self):
        body = (REL / 'linux-install.template').read_text()
        first_change = body.index('install -d -m 0700')
        for check in ('/proc/sys/kernel/hostname', '/run/systemd/system', 'HX_MISSING', 'sys.version_info < (3, 8)'):
            self.assertLess(body.index(check), first_change, check)


class NonAptPatchScan(unittest.TestCase):
    def test_patch_scan_explains_a_device_without_apt(self):
        agent = (REL / 'linux-agent.py').read_text()
        scan = agent[agent.index('def patch():'):agent.index('# HX INVENTORY 1.0')]
        self.assertLess(scan.index("shutil.which('apt-get'"), scan.index("subprocess.run(['apt-get'"))
        self.assertIn('this device has no APT', scan)


if __name__ == '__main__':
    unittest.main()
