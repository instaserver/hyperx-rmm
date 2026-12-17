"""App catalog (Patch Center 1.7.0): one rule per third-party application.

manual: approve by hand (the default), auto: approve each new version once it has been out for the wait, hold: decline
new versions. Approvals the catalog makes are taken back when the rule changes; an administrator's are kept."""
import json, pathlib, tempfile, time, unittest
from unittest import mock
import helpers
from helpers import ROOT
from test_patching_actions import fake_command
import test_app_updates as TAU  # module import: its test classes are not collected twice

DAY = 86400


def row(i, app, version, src='winget', title=None):
    return dict(i=i * 32, k='', t=title or f'{app} 1.0 -> {version} ({src})', c='Applications', src=src, app=app, v=version)


class Catalog(unittest.TestCase):
    def setUp(self):
        import importlib, sys
        sys.modules.pop('patch_center', None); sys.modules.pop('app_catalog', None)
        self.pc = importlib.import_module('patch_center'); self.ac = self.pc.AC
        self.root = pathlib.Path(tempfile.mkdtemp())
        self.pc.C = fake_command(self.root); self.pc.setup(self.root / 'patches.sqlite3')
        self.push = mock.patch.object(self.pc, 'announce_new'); self.announced = self.push.start()
        self.now = 1_800_000_000.0

    def tearDown(self): self.push.stop()

    def store(self, rows, host='APP01', now=None):
        inv = self.pc.normalize_inventory(dict(available=True, ok=True, scanned=1, total=len(rows), updates=rows))
        with self.pc.db() as c: self.pc.store_inventory(c, host, inv, now or self.now)
        return inv

    def approvals(self):
        with self.pc.db() as c: return {r['id'][:1]: (r['state'], r['actor']) for r in c.execute('SELECT * FROM approvals')}

    def rule(self, key, mode, wait=0, now=None):
        return self.pc.api('app_rules', dict(rules=[dict(key=key, mode=mode, wait_days=wait)]), 'admin @ 192.0.2.10', now or self.now)

    def test_builtin_catalog_is_consistent(self):
        keys = [e['key'] for e in self.ac.BUILTIN]
        self.assertEqual(len(keys), len(set(keys))); self.assertGreaterEqual(len(keys), 40)
        seen = {}
        for e in self.ac.BUILTIN:
            self.assertRegex(e['key'], self.ac.KEY); self.assertTrue(any(e[s] for s in self.ac.SOURCES), e['key'])
            for s in self.ac.SOURCES:
                for i in e[s]:
                    self.assertRegex(i, self.ac.ID[s]); self.assertNotIn((s, i.lower()), seen, i); seen[(s, i.lower())] = e['key']
        # Components the agents never touch are not in the catalog.
        self.assertFalse([i for (s, i) in seen if i.startswith(('microsoft.windows', 'microsoft.dotnet', 'microsoft.powershell', 'microsoft.edge'))])
        for want in ('Google.Chrome', 'Zoom.Zoom', 'Adobe.Acrobat.Reader.64-bit', 'Mozilla.Firefox'): self.assertIn(('winget', want.lower()), seen)

    def test_normalize_keeps_the_package_and_drops_odd_values(self):
        inv = self.pc.normalize_inventory(dict(available=True, ok=True, updates=[row('1', 'Google.Chrome', '131.0.6778.86'),
              dict(row('2', 'bad id; rm -rf /', '1.0')), dict(row('3', 'org.example.Editor', '2.1 beta', src='flatpak')), dict(i='4' * 32, t='Old agent row (winget)', src='winget'),
              dict(i='5' * 32, t='nginx', c='Security Updates', app='nginx', v='1')]))
        got = [(u['app'], u['version']) for u in inv['updates']]
        self.assertEqual(got, [('Google.Chrome', '131.0.6778.86'), ('', ''), ('org.example.Editor', ''), ('', ''), ('', '')])

    def test_manual_by_default(self):
        self.store([row('1', 'Google.Chrome', '131.0')])
        self.assertEqual(self.approvals(), {}); self.announced.assert_called_once()
        with self.pc.db() as c: view = self.pc.state_view(c, self.now)
        chrome = next(a for a in view['app_catalog']['apps'] if a['key'] == 'google-chrome')
        self.assertEqual((chrome['mode'], chrome['updates'][0]['approval'], chrome['hosts']), ('manual', 'unreviewed', ['APP01']))
        self.assertEqual(view['updates'][0]['app_key'], 'google-chrome')

    def test_auto_waits_then_approves_and_installs(self):
        self.rule('google-chrome', 'auto', 2)
        self.store([row('1', 'Google.Chrome', '131.0'), row('2', 'Example.Other', '2.0')])
        self.assertEqual(self.approvals(), {}); self.assertEqual([u['id'][:1] for u in self.announced.call_args[0][1]], ['2'])  # nobody is asked about Chrome
        with self.pc.db() as c:
            self.pc.app_rules(c, self.now + DAY); self.assertEqual(self.approvals(), {})
            view = self.pc.state_view(c, self.now + DAY)
            u = next(a for a in view['app_catalog']['apps'] if a['key'] == 'google-chrome')['updates'][0]
            self.assertEqual(u['auto_at'], self.now + 2 * DAY)
            self.pc.app_rules(c, self.now + 2 * DAY + 1)
        self.assertEqual(self.approvals(), {'1': ('approved', 'App catalog · Google Chrome')})
        rid = self.pc.api('install', dict(hosts=['APP01'], confirm=True, reboot='never'), 'admin', self.now + 3 * DAY)['runs'][0]
        with self.pc.db() as c:
            self.assertEqual(json.loads(c.execute('SELECT updates FROM runs WHERE id=?', (rid,)).fetchone()[0]), ['1' * 32])
            self.assertIn('App catalog · Google Chrome', [r['actor'] for r in c.execute('SELECT actor FROM events')])

    def test_auto_without_wait_approves_on_the_scan_and_follows_ring_delay(self):
        self.rule('zoom', 'auto', 0)
        self.store([row('1', 'zoom.zoom', '6.3.0')])  # winget IDs match in any case
        self.assertEqual(self.approvals()['1'][0], 'approved')
        with self.pc.db() as c:
            ring = dict(next(r for r in self.pc.rings(c) if r['name'] == 'Broad'))
            self.assertEqual(self.pc.eligible(c, 'APP01', ring, self.now + DAY), [])  # the ring's delay still applies
            self.assertEqual(self.pc.eligible(c, 'APP01', ring, self.now + 3 * DAY + 1), ['1' * 32])

    def test_hold_declines_and_rule_changes_take_back_only_the_catalogs_approvals(self):
        self.rule('vlc', 'auto', 0)
        self.store([row('1', 'VideoLAN.VLC', '3.0.21'), row('2', 'VideoLAN.VLC', '3.0.22')])
        self.pc.api('approve', dict(ids=['2' * 32], state='approved'), 'admin @ 192.0.2.10', self.now)  # now the administrator's
        self.rule('vlc', 'hold')
        self.assertEqual(self.approvals(), {'1': ('declined', 'App catalog · VLC media player'), '2': ('approved', 'admin @ 192.0.2.10')})
        self.store([row('3', 'org.videolan.VLC', '3.0.23', src='flatpak')], host='APP02')
        self.assertEqual(self.approvals()['3'][0], 'declined')
        self.rule('vlc', 'manual')
        self.assertEqual(self.approvals(), {'2': ('approved', 'admin @ 192.0.2.10')})

    def test_other_applications_and_old_agents(self):
        self.rule('*', 'auto', 0)
        self.store([dict(i='1' * 32, t='Something 1 -> 2 (winget)', c='Applications', src='winget'), row('2', 'Example.Unknown', '2.0'),
                    row('3', 'Google.Chrome', '131.0'), dict(i='4' * 32, t='nginx', c='Updates')])
        a = self.approvals()
        self.assertEqual((a['1'][1], a['2'][1]), ('App catalog · Other applications', 'App catalog · Other applications'))
        self.assertNotIn('3', a)  # Chrome has its own rule: approve by hand
        self.assertNotIn('4', a)  # operating system updates never follow the catalog

    def test_custom_applications(self):
        r = self.pc.api('app_custom', dict(app=dict(name='Example CRM', winget='Example.CRM, Example.CRM.Beta', snap=['example-crm'])), 'admin', self.now)
        key = r['key']; self.assertRegex(key, self.ac.KEY)
        with self.assertRaises(self.pc.Error) as e: self.pc.api('app_custom', dict(app=dict(name='Chrome again', winget=['google.chrome'])), 'admin', self.now)
        self.assertIn('Google Chrome', str(e.exception))
        for bad in (dict(name='x'), dict(name='', winget=['A.B']), dict(name='y', snap=['Not_Valid']), dict(name='z', winget=['A.B;C'])):
            with self.assertRaises(self.pc.Error): self.pc.api('app_custom', dict(app=bad), 'admin', self.now)
        with self.assertRaises(self.pc.Error): self.pc.api('app_custom_delete', dict(key='google-chrome'), 'admin', self.now)
        self.rule(key, 'auto', 0)
        self.store([row('1', 'Example.CRM.Beta', '5.0')])
        self.assertEqual(self.approvals(), {'1': ('approved', 'App catalog · Example CRM')})
        self.pc.api('app_custom_delete', dict(key=key), 'admin', self.now)
        self.assertEqual(self.approvals(), {})
        with self.pc.db() as c: self.assertFalse(c.execute('SELECT * FROM app_rules').fetchall())

    def test_invalid_rules(self):
        for bad in (dict(key='nope', mode='auto'), dict(key='vlc', mode='always'), dict(key='vlc', mode='auto', wait_days=31), dict(key='vlc', mode='auto', wait_days='2')):
            with self.assertRaises(self.pc.Error): self.pc.api('app_rules', dict(rules=[bad]), 'admin', self.now)
        self.assertEqual(self.rule('vlc', 'manual', 2)['changed'], 0)  # unchanged: nothing logged

    def test_unscheduled_devices_are_shown(self):
        self.rule('google-chrome', 'auto', 0)
        self.store([row('1', 'Google.Chrome', '131.0')]); self.store([row('1', 'Google.Chrome', '131.0')], host='APP02')
        self.pc.api('assign', dict(hosts=['APP01'], ring='Pilot'), 'admin', self.now)
        with self.pc.db() as c:
            c.execute('UPDATE rings SET schedule=1 WHERE name=?', ('Pilot',))
            chrome = next(a for a in self.pc.state_view(c, self.now)['app_catalog']['apps'] if a['key'] == 'google-chrome')
        self.assertEqual((chrome['hosts'], chrome['unscheduled']), (['APP01', 'APP02'], ['APP02']))


class Permissions(unittest.TestCase):
    def test_automatic_rules_are_administrator_only(self):
        import hxrbac
        p = '/updates/command/patches/api/'
        self.assertEqual(hxrbac.classify('command', p + 'app_rules', dict(rules=[dict(key='vlc', mode='hold')])), ('patch.approve', []))
        self.assertEqual(hxrbac.classify('command', p + 'app_rules', dict(rules=[dict(key='vlc', mode='hold'), dict(key='zoom', mode='auto')])), ('admin', []))
        self.assertEqual(hxrbac.classify('command', p + 'app_rule', dict(key='vlc', rule=dict(mode='auto'))), ('admin', []))
        self.assertEqual(hxrbac.classify('command', p + 'app_custom', dict(app=dict(name='x'))), ('patch.approve', []))
        self.assertEqual(hxrbac.classify('command', p + 'app_custom_delete', dict(key='c-0123456789ab')), ('patch.approve', []))


class Agents(unittest.TestCase):
    setUp = TAU.LinuxAgent.setUp; scan = TAU.LinuxAgent.scan  # the same fake Flatpak and Snap as test_app_updates

    def test_linux_inventory_names_the_package(self):
        g = self.g
        g['atomic_json'](self.base / 'app-inventory.json', self.scan())
        with mock.patch.dict(g, apps_record=lambda: None): g['patch_record']([], True)
        with mock.patch.dict(g, patch_reboot_pending=lambda: False, patch_boot_epoch=lambda: 1, patch_disabled=lambda: False):
            inv = g['patch_inventory']()
        got = sorted((u['src'], u['app'], u['v']) for u in inv['updates'] if u.get('src'))
        self.assertEqual(got, [('flatpak', 'org.example.Editor', '2.1.0'), ('flatpak', 'org.example.Platform', 'bbbbbbbbbbbb'), ('snap', 'example-tool', '3.2')])

    def test_windows_inventory_names_the_package(self):
        src = (ROOT / 'src/agent-release/windows-agent.ps1').read_text()
        self.assertIn("src='winget';app=[string]$_.pkg;v=(ConvertTo-HxAscii ([string]$_.version) 60)", src)

if __name__ == '__main__':
    unittest.main()
