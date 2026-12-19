"""HX RMM 2.0 server layout: a HyperX RMM 1.x server moves to the hxrmm folders, units and commands, and back."""
import importlib.util, json, os, pathlib, sys, tempfile, unittest
from unittest import mock

import helpers  # noqa: F401  (paths and hxsettings)

ROOT = pathlib.Path(__file__).resolve().parent.parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


L = load('hx_layout_test', ROOT / 'installer' / 'layout.py')
OLD_BIN = '/opt/hyperx-rmm/ops/sentinel/receiver.py'
NEW_BIN = '/opt/hxrmm/ops/sentinel/receiver.py'


class Layout(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.r = pathlib.Path(self.tmp.name)
        r = self.r
        files = {'opt/hyperx-rmm/installer/provision.py': "SERVICES = ('hxaudit.service', 'hyperx-rmm-collect.timer')\n",
                 'opt/hyperx-rmm/VERSION': '1.12.0-Build015\n',
                 'etc/hyperx-rmm/rmm.json': '{"ops_url": "https://rmm.example.com"}',
                 'var/lib/hyperx-rmm/ops/inventory.db': 'db',
                 'usr/local/libexec/hyperx-rmm/pre-patch-snapshot': '#!/bin/sh\n',
                 'var/backups/hyperx-rmm/hyperx-rmm-20261201-020000.hxbak': 'x',
                 'etc/systemd/system/hyperx-rmm-collect.timer': '[Timer]\n',
                 'etc/systemd/system/hyperx-rmm-collect.service': '[Service]\n',
                 'etc/systemd/system/hxaudit.service': '[Service]\n',
                 'usr/local/sbin/hyperx-rmm-backup': '#!/bin/sh\n',
                 'var/lib/hxsentinel/.ssh/authorized_keys':
                     f'restrict,command="/usr/bin/python3 {OLD_BIN} report FS01 linux" ssh-ed25519 AAAA sentinel-agent\n'}
        for rel, text in files.items():
            (r / rel).parent.mkdir(parents=True, exist_ok=True)
            (r / rel).write_text(text)
        os.chmod(r / 'var/lib/hxsentinel/.ssh/authorized_keys', 0o600)
        self.calls = []
        self.site = r / 'site'
        self.site.mkdir()
        (self.site / L.OLD_PTH).write_text('/opt/hyperx-rmm/common\n')

        def run(*args, check=False):
            self.calls.append(args)
            out = 'active' if args[:2] == ('systemctl', 'is-active') and args[2] in ('hyperx-rmm-collect.timer', 'hxaudit.service') else ''
            return mock.Mock(returncode=0 if args[:2] != ('docker', 'inspect') else 1, stdout=out)
        self.patches = [mock.patch.object(L, '_run', run), mock.patch('site.getsitepackages', lambda: [str(self.site)])]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        self.tmp.cleanup()

    def migrate(self):
        return L.migrate(self.r, services=('hxaudit.service', 'hxrmm-collect.timer'), log=lambda m: None)

    def test_moves_folders_and_leaves_links(self):
        self.assertTrue(L.legacy(self.r))
        was = self.migrate()
        self.assertEqual(sorted(was), ['hxaudit.service', 'hxrmm-collect.timer'], 'active units, under their new names')
        for old, new in L.FOLDERS:
            p = self.r / old.lstrip('/')
            if (self.r / new.lstrip('/')).exists():
                self.assertTrue(p.is_symlink(), old)
                self.assertEqual(os.readlink(p), new)
        self.assertEqual((self.r / 'etc/hxrmm/rmm.json').read_text(), '{"ops_url": "https://rmm.example.com"}')
        self.assertTrue((self.r / 'var/lib/hxrmm/ops/inventory.db').is_file())
        self.assertFalse(L.legacy(self.r))
        self.assertIsNone(self.migrate(), 'a second run has nothing to do')

    def test_forced_commands_follow_the_program(self):
        self.migrate()
        auth = self.r / 'var/lib/hxsentinel/.ssh/authorized_keys'
        self.assertIn(NEW_BIN, auth.read_text())
        self.assertNotIn(OLD_BIN, auth.read_text())
        self.assertEqual(auth.stat().st_mode & 0o777, 0o600)

    def test_old_units_commands_and_path_file_go(self):
        self.migrate()
        self.assertFalse((self.r / 'etc/systemd/system/hyperx-rmm-collect.timer').exists())
        self.assertTrue((self.r / 'etc/systemd/system/hxaudit.service').exists(), 'units that keep their name stay')
        self.assertFalse((self.r / 'usr/local/sbin/hyperx-rmm-backup').exists())
        self.assertFalse((self.site / L.OLD_PTH).exists())
        self.assertIn(('systemctl', 'stop', 'hxaudit.service', 'hyperx-rmm-collect.timer', 'hyperx-rmm-collect.service'), self.calls)

    def test_old_command_names_link_to_the_new_ones(self):
        sbin = self.r / 'sbin'
        sbin.mkdir()
        (sbin / 'hxrmm-backup').write_text('#!/bin/sh\n')
        L.link_old_commands(sbin)
        self.assertEqual(os.readlink(sbin / 'hyperx-rmm-backup'), 'hxrmm-backup')
        L.link_old_commands(sbin)   # again: no error

    def test_both_folders_present_is_refused(self):
        (self.r / 'etc/hxrmm').mkdir(parents=True)
        (self.r / 'etc/hxrmm/other').write_text('x')
        with self.assertRaises(RuntimeError):
            self.migrate()

    def test_unmigrate_puts_the_1x_layout_back(self):
        self.migrate()
        (self.r / 'etc/systemd/system/hxrmm-collect.timer').write_text('[Timer]\n')
        self.assertTrue(L.unmigrate(self.r, services=('hxrmm-collect.timer',), log=lambda m: None))
        self.assertTrue((self.r / 'etc/hyperx-rmm').is_dir() and not (self.r / 'etc/hyperx-rmm').is_symlink())
        self.assertFalse((self.r / 'etc/hxrmm').exists())
        self.assertFalse((self.r / 'etc/systemd/system/hxrmm-collect.timer').exists())
        self.assertIn(OLD_BIN, (self.r / 'var/lib/hxsentinel/.ssh/authorized_keys').read_text())
        self.assertTrue(L.legacy(self.r))

    def test_rename_text_only_touches_whole_paths(self):
        self.assertEqual(L.rename_text('/etc/hyperx-rmm/x /etc/hyperx-rmm-standby/y "/var/lib/hyperx-rmm"'),
                         '/etc/hxrmm/x /etc/hxrmm-standby/y "/var/lib/hxrmm"')
        self.assertEqual(L.rename_text('/opt/hxrmm/x', forward=False), '/opt/hyperx-rmm/x')


class SelfBackupNames(unittest.TestCase):
    """Self-backups made by 1.x restore into the 2.0 folders."""

    def test_legacy_members_map_to_new_folders(self):
        sys.path.insert(0, str(ROOT / 'src' / 'common'))
        import hxbackup as B
        self.assertEqual(B.modern_name('etc/hyperx-rmm/rmm.json'), 'etc/hxrmm/rmm.json')
        self.assertEqual(B.modern_name('var/lib/hyperx-rmm'), 'var/lib/hxrmm')
        self.assertEqual(B.modern_name('var/lib/hxsentinel/x'), 'var/lib/hxsentinel/x')
        self.assertIn('hyperx-rmm-backup.json', B.MANIFESTS)


class Release(unittest.TestCase):
    def test_release_installs_itself_from_1x(self):
        rel = json.loads((ROOT / 'RELEASE.json').read_text())
        self.assertEqual(rel.get('upgrade'), {'handoff': 1}, '1.x upgrade tools must hand the install over (layout move)')


if __name__ == '__main__':
    unittest.main()
