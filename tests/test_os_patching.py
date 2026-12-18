"""HX OS PATCHING 2.0: operating system updates in Patch Center for DNF, Zypper and pacman, next to APT.

The scan only reads; installs name exact versions, are simulated first and refused when they would remove a package.
pacman's pending updates are one "system upgrade" row, because Arch does not support partial upgrades."""
import json, pathlib, subprocess, tempfile, unittest
from unittest import mock
from test_app_updates import linux_agent

DNF_REPOQUERY = ('openssl-libs\t1\t3.2.2\t3.el9_5\tx86_64\tbaseos\n'
                 'kernel-core\t0\t5.14.0\t503.15.1.el9_5\tx86_64\tbaseos\n'
                 'kernel-core\t0\t5.14.0\t503.15.1.el9_5\tx86_64\tbaseos\n'      # repeated: listed once
                 'not-installed\t0\t1.0\t1.el9\tx86_64\tappstream\n'            # no installed package: skipped
                 'bash; rm\t0\t1\t1\tx86_64\tbaseos\n'                          # invalid name: skipped
                 '\n')
RPM_QA = {'openssl-libs.x86_64': '1:3.2.2-1.el9', 'kernel-core.x86_64': '5.14.0-427.13.1.el9_4'}
DNF_UPDATEINFO = ('ALSA-2024:9999 Important/Sec.  openssl-libs-1:3.2.2-3.el9_5.x86_64\n'
                  'ALSA-2024:9998 Moderate/Sec.   kernel-tools-5.14.0-503.15.1.el9_5.x86_64\n')
ZYPPER_LU = '''<?xml version='1.0'?>
<stream><update-status version="0.6"><update-list>
<update kind="package" name="libopenssl3" edition="3.1.4-9.1" arch="x86_64" edition-old="3.1.4-8.1"><summary>TLS</summary><source url="https://download.example.com/update" alias="repo-update"/></update>
<update kind="package" name="vim" edition="9.1.0836-1.1" arch="x86_64"><source url="https://download.example.com/oss" alias="repo-oss"/></update>
<update kind="patch" name="openSUSE-2024-1" edition="1" arch="noarch"/>
</update-list></update-status></stream>'''
ZYPPER_PATCH_DRY = '''Loading repository data...
Reading installed packages...
Resolving package dependencies...

The following 2 packages are going to be upgraded:
  libopenssl3 openssl-3

2 packages to upgrade.
'''
PACMAN_QU = 'linux 6.12.1.arch1-1 -> 6.12.4.arch1-1\nglibc 2.40+r16-1 -> 2.40+r66-1\nvim 9.1.0866-1 -> 9.1.0907-1\nfirefox 133.0-1 -> 133.0.3-1 [ignored]\n'
DNF_SIM_REMOVE = '''Dependencies resolved.
================================================================================
 Package            Arch       Version              Repository           Size
================================================================================
Upgrading:
 openssl-libs       x86_64     1:3.2.2-3.el9_5      baseos              2.1 M
Removing:
 kernel-core        x86_64     5.14.0-362.8.1.el9_3 @baseos              63 M
Removing dependent packages:
 example-agent      x86_64     2.0-1                @example             1 M

Transaction Summary
================================================================================
Operation aborted.
'''


class Versions(unittest.TestCase):
    def setUp(self):
        self.g = linux_agent(pathlib.Path(tempfile.mkdtemp()))

    def test_rpmvercmp(self):
        c = self.g['rpm_vercmp']
        for a, b, want in (('1.0', '1.0', 0), ('1.0', '2.0', -1), ('2.0.1', '2.0', 1), ('1.0a', '1.0', 1), ('1.0', '1.0a', -1),
                           ('1.10', '1.9', 1), ('1.001', '1.1', 0), ('1.0~rc1', '1.0', -1), ('1.0~rc1', '1.0~rc2', -1),
                           ('1.0^git1', '1.0', 1), ('1.0^git1', '1.0.1', -1), ('5.14.0', '5.14.0', 0), ('a', '1', -1), ('1', 'a', 1),
                           ('6.12.4.arch1', '6.12.1.arch1', 1), ('2.40+r66', '2.40+r16', 1)):
            self.assertEqual(c(a, b), want, (a, b))

    def test_epoch_version_release(self):
        e = self.g['evr_cmp']
        self.assertEqual(e('1:3.2.2-1.el9', '3.9-1'), 1)          # epoch wins
        self.assertEqual(e('3.2.2-3.el9_5', '3.2.2-1.el9'), 1)
        self.assertEqual(e('0:1.0-1', '1.0-1'), 0)
        self.assertEqual(e('1.0', '1.0-5'), 0)                     # no release on one side: versions decide


class Scans(unittest.TestCase):
    def setUp(self):
        self.g = linux_agent(pathlib.Path(tempfile.mkdtemp()))

    def test_dnf_rows_exact_versions_and_security(self):
        g = self.g
        rows = g['dnf_upgrades'](DNF_REPOQUERY, RPM_QA, g['dnf_security'](DNF_UPDATEINFO))
        self.assertEqual([(r['name'], r['version'], r['current'], r['arch']) for r in rows],
                         [('openssl-libs', '1:3.2.2-3.el9_5', '1:3.2.2-1.el9', 'x86_64'), ('kernel-core', '5.14.0-503.15.1.el9_5', '5.14.0-427.13.1.el9_4', 'x86_64')])
        ssl, kernel = rows
        self.assertEqual((ssl['c'], ssl['s'], ssl['r']), ('Security Updates', 'Security', 1))
        self.assertEqual((kernel['c'], kernel['r'], kernel['pm']), ('Updates', 1, 'dnf'))
        self.assertEqual(ssl['i'], g['patch_id']('openssl-libs.x86_64', '1:3.2.2-3.el9_5'))
        self.assertEqual(g['patch_lines']([ssl]), ['openssl-libs/baseos 1:3.2.2-3.el9_5 x86_64 [upgradable from: 1:3.2.2-1.el9]'])

    def test_dnf_scan_falls_back_to_dnf5_repo_tag(self):
        g = self.g; calls = []
        def run(args, **kw):
            calls.append(args)
            if 'repoquery' in args:
                q = args[args.index('--qf') + 1]
                return subprocess.CompletedProcess(args, 0 if 'repo_id' in q else 1, DNF_REPOQUERY if 'repo_id' in q else '', 'Unknown tag')
            if 'updateinfo' in args: return subprocess.CompletedProcess(args, 2, '', 'Unknown command')
            if 'advisory' in args: return subprocess.CompletedProcess(args, 0, DNF_UPDATEINFO, '')
            return subprocess.CompletedProcess(args, 0, '', '')
        with mock.patch('subprocess.run', run), mock.patch.dict(g, ptool=lambda n: '/usr/bin/' + n, rpm_installed=lambda: RPM_QA):
            rows = g['patch_scan']('dnf', True)
        self.assertEqual(calls[0], ['/usr/bin/dnf', '-q', '-y', 'makecache'])
        self.assertEqual([r['name'] for r in rows], ['openssl-libs', 'kernel-core'])   # security first
        self.assertEqual(rows[0]['c'], 'Security Updates')

    def test_zypper_rows_and_security(self):
        g = self.g
        sec = set(g['zypper_block'](ZYPPER_PATCH_DRY, 'upgraded'))
        self.assertEqual(sec, {'libopenssl3', 'openssl-3'})
        rows = g['zypper_upgrades'](ZYPPER_LU, {'vim.x86_64': '9.1.0700-1.1'}, sec)
        self.assertEqual([(r['name'], r['version'], r['current'], r['c'], r['archive']) for r in rows],
                         [('libopenssl3', '3.1.4-9.1', '3.1.4-8.1', 'Security Updates', 'repo-update'), ('vim', '9.1.0836-1.1', '9.1.0700-1.1', 'Updates', 'repo-oss')])
        self.assertEqual(rows[0]['r'], 1)

    def test_pacman_is_one_system_upgrade(self):
        g = self.g
        rows = g['pacman_upgrades'](PACMAN_QU, {'glibc'})
        self.assertEqual(len(rows), 1); row = rows[0]
        self.assertEqual(row['pkgs'], [['glibc', '2.40+r16-1', '2.40+r66-1'], ['linux', '6.12.1.arch1-1', '6.12.4.arch1-1'], ['vim', '9.1.0866-1', '9.1.0907-1']])
        self.assertEqual((row['c'], row['r'], row['pm']), ('Security Updates', 1, 'pacman'))
        self.assertTrue(row['t'].startswith('System upgrade, 3 packages: glibc, linux, vim'))
        self.assertEqual(len(g['patch_lines'](rows)), 3)
        # Other versions are another approval.
        self.assertNotEqual(g['pacman_upgrades'](PACMAN_QU.replace('9.1.0907', '9.1.0910'), set())[0]['i'], row['i'])
        self.assertEqual(g['pacman_upgrades']('', set()), [])

    def test_scan_without_a_supported_manager_says_so(self):
        g = self.g
        with mock.patch.dict(g, ptool=lambda n: None):
            self.assertEqual(g['patch'](), dict(mode='patch', ok=False))
        inv = json.loads((g['BASE'] / 'patch-inventory.json').read_text())
        self.assertIn('APT, DNF, Zypper and pacman', inv['error'])

    def test_scan_reports_rows_and_compliance_lines(self):
        g = self.g; rows = g['dnf_upgrades'](DNF_REPOQUERY, RPM_QA, set())
        with mock.patch.dict(g, patch_manager=lambda: 'dnf', patch_scan=lambda pm, refresh: rows, patch_reboot_pending=lambda: False, apps_record=lambda: None):
            r = g['patch']()
        self.assertEqual((r['ok'], r['pending'], r['reboot']), (True, 2, False))
        self.assertTrue(all('[upgradable from: ' in x for x in r['items']))
        with mock.patch.dict(g, patch_reboot_pending=lambda: False, patch_boot_epoch=lambda: 1, patch_disabled=lambda: False, apps_rows=lambda: []):
            inv = g['patch_inventory']()
        self.assertEqual([u['i'] for u in inv['updates']], [x['i'] for x in rows])
        self.assertNotIn('pm', inv['updates'][0])   # the server gets the same fields as before

    def test_failed_scan_records_the_reason(self):
        g = self.g
        def boom(pm, refresh): raise RuntimeError('Cannot download repomd.xml')
        with mock.patch.dict(g, patch_manager=lambda: 'dnf', patch_scan=boom, apps_record=lambda: None):
            self.assertFalse(g['patch']()['ok'])
        self.assertIn('DNF scan unsuccessful: Cannot download repomd.xml', json.loads((g['BASE'] / 'patch-inventory.json').read_text())['error'])


class Installs(unittest.TestCase):
    def setUp(self):
        self.base = pathlib.Path(tempfile.mkdtemp()); self.g = linux_agent(self.base)

    def test_dnf_removals_ignore_retired_kernels(self):
        self.assertEqual(self.g['dnf_removals'](DNF_SIM_REMOVE), ['example-agent'])
        self.assertEqual(self.g['dnf_removals'](DNF_SIM_REMOVE.replace(' example-agent ', ' kernel-modules ')), [])

    def run_dnf(self, sim_out):
        g = self.g; calls = []
        def run(args, **kw):
            calls.append(args)
            if '--assumeno' in args: return subprocess.CompletedProcess(args, 1, sim_out, '')
            return subprocess.CompletedProcess(args, 0, '', '')
        st = {}; x = dict(id='1' * 32, name='openssl-libs', version='1:3.2.2-3.el9_5', arch='x86_64', pm='dnf')
        with mock.patch('subprocess.run', run), mock.patch.dict(g, ptool=lambda n: '/usr/bin/' + n):
            g['patch_os_install']('dnf', [x], st)
        return st, calls

    def test_dnf_install_exact_version_after_a_clean_simulation(self):
        st, calls = self.run_dnf(DNF_SIM_REMOVE.split('Removing:')[0] + '\nOperation aborted.\n')
        self.assertIsNone(st.get('error'))
        self.assertEqual(calls[1], ['/usr/bin/dnf', '-y', 'upgrade', '--setopt=install_weak_deps=False', '--setopt=clean_requirements_on_remove=False', 'openssl-libs-1:3.2.2-3.el9_5.x86_64'])

    def test_dnf_refuses_a_removal_and_a_missing_version(self):
        st, calls = self.run_dnf(DNF_SIM_REMOVE)
        self.assertEqual(st['error'], 'Refused: the upgrade would remove example-agent'); self.assertEqual(len(calls), 1)
        st, calls = self.run_dnf('No match for argument: openssl-libs-1:3.2.2-3.el9_5.x86_64\nError: No packages marked for upgrade.\n')
        self.assertIn('DNF could not plan the upgrade', st['error']); self.assertEqual(len(calls), 1)

    def test_zypper_refuses_a_removal(self):
        g = self.g; calls = []
        out = 'The following package is going to be REMOVED:\n  example-agent\n\nThe following package is going to be upgraded:\n  vim\n'
        def run(args, **kw):
            calls.append(args); return subprocess.CompletedProcess(args, 0, out, '')
        st = {}
        with mock.patch('subprocess.run', run), mock.patch.dict(g, ptool=lambda n: '/usr/bin/' + n):
            g['patch_os_install']('zypper', [dict(name='vim', version='9.1.0836-1.1', arch='x86_64', pm='zypper')], st)
        self.assertEqual(st['error'], 'Refused: the upgrade would remove example-agent')
        self.assertEqual(calls[0][-2:], ['--dry-run', 'vim=9.1.0836-1.1']); self.assertEqual(len(calls), 1)

    def test_invalid_rows_never_reach_the_package_manager(self):
        st = {}
        with mock.patch('subprocess.run') as run:
            self.g['patch_os_install']('dnf', [dict(name='openssl; reboot', version='1-1', pm='dnf')], st)
        run.assert_not_called(); self.assertEqual(st['error'], 'Refused: invalid inventory row')

    def test_pacman_refuses_when_the_pending_set_changed(self):
        g = self.g; row = g['pacman_upgrades'](PACMAN_QU, set())[0]
        st = {}
        with mock.patch.dict(g, ptool=lambda n: '/usr/bin/' + n, pacman_pending=lambda refresh: PACMAN_QU.replace('9.1.0907', '9.1.0910')), \
             mock.patch('subprocess.run') as run:
            g['patch_os_install']('pacman', [row], st)
        run.assert_not_called(); self.assertIn('scan again', st['error'])

    def test_install_run_with_dnf(self):
        g = self.g; dep = 'e' * 32
        rows = g['dnf_upgrades'](DNF_REPOQUERY, RPM_QA, set())
        g['atomic_json'](self.base / 'patch-inventory.json', dict(rows=rows))
        with mock.patch.dict(g, patch_status=lambda: {'running': False}, patch_disabled=lambda: False, apps_rows=lambda: []), mock.patch('subprocess.run'):
            g['patch_install'](f'patch_install:{dep}:r1:' + ','.join(r['i'] for r in rows))
        plan = json.loads((self.base / 'patch-plan.json').read_text())
        self.assertEqual([(x['pm'], x['arch']) for x in plan['items']], [('dnf', 'x86_64')] * 2)
        state = {'openssl-libs': False, 'kernel-core': False}; seen = []
        def install(pm, todo, st):
            seen.append(pm)
            state['kernel-core'] = True   # openssl-libs fails
        with mock.patch.dict(g, patch_have=lambda x: state[x['name']], patch_os_install=install, patch_manager=lambda: 'dnf', patch_refresh=lambda: None,
                             patch_reboot_pending=lambda: False), mock.patch('subprocess.run'):
            g['patch_install_run'](dep)
        st = json.loads((self.base / 'patch-install.json').read_text())
        self.assertEqual(seen, ['dnf']); self.assertEqual(st['state'], 'partial')
        self.assertEqual([r['result'] for r in st['results']], ['failed', 'succeeded'])
        self.assertTrue((self.base / 'patch-reboot.json').exists())   # a kernel went in: restart pending for this boot

    def test_reboot_mark_lasts_for_the_current_boot_only(self):
        g = self.g
        with mock.patch.dict(g, patch_boot_epoch=lambda: 100):
            g['patch_mark_reboot']()
        with mock.patch('pathlib.Path.exists', return_value=False), mock.patch('pathlib.Path.is_file', return_value=False):
            with mock.patch.dict(g, patch_boot_epoch=lambda: 100): self.assertTrue(g['patch_reboot_pending']())
            with mock.patch.dict(g, patch_boot_epoch=lambda: 200): self.assertFalse(g['patch_reboot_pending']())


if __name__ == '__main__':
    unittest.main()
