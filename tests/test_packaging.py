"""Static checks that the installer, units and program layout agree with each other."""
import re, unittest
import helpers
import provision

ROOT = helpers.ROOT
UNITS = ROOT / 'packaging' / 'systemd'


def installed_to_repo(path):
    """Map an installed /opt/hyperx-rmm path back to its file in this repository."""
    rel = path[len('/opt/hyperx-rmm/'):]
    top, _, rest = rel.partition('/')
    for src, name in provision.MODULES.items():
        if name == top:
            return ROOT / src / rest
    return None


class Layout(unittest.TestCase):
    def test_modules_exist(self):
        for src in provision.MODULES:
            self.assertTrue((ROOT / src).is_dir(), src)

    def test_services_have_units(self):
        for name in provision.SERVICES + ('hyperx-rmm-setup.service',):
            self.assertTrue((UNITS / name).is_file(), name)

    def test_setup_starts_the_same_services(self):
        import setup
        self.assertEqual(setup.SERVICES, provision.SERVICES)

    def test_unit_programs_exist(self):
        for unit in UNITS.iterdir():
            for path in re.findall(r'/opt/hyperx-rmm/[\w./-]+\.py', unit.read_text()):
                target = installed_to_repo(path)
                self.assertTrue(target and target.is_file(), f'{unit.name}: {path}')

    def test_commands_point_at_programs(self):
        for tool in (ROOT / 'packaging' / 'bin').iterdir():
            for path in re.findall(r'/opt/hyperx-rmm/[\w./-]+\.py', tool.read_text()):
                target = installed_to_repo(path)
                self.assertTrue(target and target.is_file(), f'{tool.name}: {path}')

    def test_no_old_paths(self):
        old = re.compile(r'/(opt|etc|var/lib)/hyperx-(ops4|identity|command|remote-native|update-center|agent-release|proxmox)\b')
        for p in list((ROOT / 'src').rglob('*')) + list((ROOT / 'packaging').rglob('*')):
            if p.is_file() and p.suffix not in ('.png', '.ico'):
                self.assertIsNone(old.search(p.read_text(errors='replace')), str(p))

    def test_timers_name_existing_services(self):
        for timer in UNITS.glob('*.timer'):
            m = re.search(r'^Unit=(\S+)', timer.read_text(), re.M)
            service = m.group(1) if m else timer.name[:-len('.timer')] + '.service'
            self.assertTrue((UNITS / service).is_file(), timer.name)

    def test_units_have_no_dropin_headers(self):
        for unit in UNITS.iterdir():
            self.assertNotIn('/etc/systemd/system/', unit.read_text(), unit.name)


class Compose(unittest.TestCase):
    def test_compose(self):
        y = provision.compose_yaml()
        self.assertIn('network_mode: host', y)
        self.assertIn("image: 'jc21/nginx-proxy-manager:", y)
        self.assertNotIn('INITIAL_ADMIN_PASSWORD', y)   # the password lives only in the root-only env file

    def test_env(self):
        self.assertEqual(provision.npm_env('a@example.com', 'pw'), 'INITIAL_ADMIN_EMAIL=a@example.com\nINITIAL_ADMIN_PASSWORD=pw\n')


if __name__ == '__main__':
    unittest.main()


class Installers(unittest.TestCase):
    """The agent installers must parse once their placeholders are filled."""

    def test_linux_installer_is_valid_bash(self):
        import re, subprocess
        t = (ROOT / 'src/agent-release/linux-install.template').read_text()
        r = subprocess.run(['bash', '-n'], input=re.sub(r'__[A-Z]+__', 'QUFB', t), text=True, capture_output=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_agent_versions_match_command_service(self):
        import re
        linux = re.findall(r"\bVERSION='([0-9.]+)'", (ROOT / 'src/agent-release/linux-agent.py').read_text())
        windows = re.findall(r"\bversion='([0-9.]+)'", (ROOT / 'src/agent-release/windows-agent.ps1').read_text())
        ready = re.findall(r'READY_VERSION="([0-9.]+)"', (ROOT / 'src/command/command.py').read_text())
        self.assertEqual(len(linux), 1)
        self.assertEqual(linux, windows)
        self.assertEqual(linux, ready)
