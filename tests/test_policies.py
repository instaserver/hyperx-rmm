"""HX POLICIES 1.0: policies with inheritance (all devices < client < site < group), maintenance windows, and how
Sentinel, notifications, Patch Center and automation use them."""
import contextlib, io, json, pathlib, sys, tempfile, time, unittest
from unittest import mock
import helpers
from helpers import ROOT

import hxautomation, hxclients, hxgroups, hxnotify, hxpolicies, hxrbac  # noqa: E402

FLEET = {'schema': 1, 'agents': [{'name': n, 'kind': k, 'os': ''} for n, k in
                                 (('FS01', 'windows'), ('FS02', 'windows'), ('DC01', 'windows'), ('WEB01', 'linux'))]}
NOW = 1_800_000_000


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        self.patches = [mock.patch.object(hxgroups, 'DB', self.dir / 'groups.sqlite3'),
                        mock.patch.object(hxgroups, 'FLEET', self.dir / 'fleet.json')]
        for p in self.patches:
            p.start()
        hxgroups.FLEET.write_text(json.dumps(FLEET))
        self.acme = hxclients.apply('client_save', {'name': 'Acme'}, 'ann')['id']
        self.hq = hxclients.apply('site_save', {'client': self.acme, 'name': 'Main office'}, 'ann')['id']
        hxclients.apply('assign', {'hosts': ['FS01', 'FS02'], 'client': self.acme, 'site': self.hq}, 'ann')
        hxclients.apply('assign', {'hosts': ['DC01'], 'client': self.acme}, 'ann')
        self.servers = hxgroups.apply('group_save', {'name': 'File servers', 'kind': 'dynamic',
                                                     'rules': {'match': 'all', 'conditions': [{'field': 'name', 'op': 'matches', 'value': 'FS*'}]}}, 'ann')['id']
        self.pinned = hxgroups.apply('group_save', {'name': 'Pinned', 'kind': 'static', 'members': ['FS02']}, 'ann')['id']

    def tearDown(self):
        for p in self.patches:
            p.stop()

    def policy(self, name, targets, settings, priority=50, enabled=True):
        t = {'all': False, 'clients': [], 'sites': [], 'groups': []}
        t.update(targets)
        return hxpolicies.apply('policy_save', {'name': name, 'targets': t, 'settings': settings, 'priority': priority, 'enabled': enabled}, 'ann @ 192.0.2.10')['id']


class Inheritance(Base):
    def setUp(self):
        super().setUp()
        self.base = self.policy('Baseline', {'all': True}, {
            'monitors': {'resource.cpu_warning': {'severity': 'warning', 'value': 70}, 'agent.offline': {'severity': 'critical', 'value': 10}},
            'patching': {'ring': 'Broad'}})
        self.client = self.policy('Acme', {'clients': [self.acme]}, {'routing': {'channels': ['teams'], 'min_severity': 'warning'}})
        self.site = self.policy('Main office', {'sites': [self.hq]}, {'monitors': {'resource.cpu_warning': {'severity': 'warning', 'value': 85}}})
        self.group = self.policy('File servers', {'groups': [self.servers]}, {'patching': {'ring': 'Critical servers'},
                                                                          'monitors': {'resource.disk_warning': {'severity': 'off', 'value': 80}}})

    def test_most_specific_level_wins_setting_by_setting(self):
        r = hxpolicies.Resolver()
        e = r.effective('FS01')
        self.assertEqual([p['name'] for p in e['policies']], ['Baseline', 'Acme', 'Main office', 'File servers'])
        self.assertEqual([p['level'] for p in e['policies']], ['all', 'client', 'site', 'group'])
        self.assertEqual(e['monitors']['resource.cpu_warning'], {'severity': 'warning', 'value': 85, 'policy': self.site})
        self.assertEqual(e['monitors']['agent.offline']['policy'], self.base)          # set only at the top: inherited
        self.assertEqual(e['monitors']['resource.disk_warning']['severity'], 'off')
        self.assertEqual(e['ring'], {'value': 'Critical servers', 'policy': self.group})
        self.assertEqual(e['routing'], {'channels': ['teams'], 'min_severity': 'warning', 'policy': self.client})
        # DC01: Acme without a site, not a file server. WEB01: the Default client, only the baseline.
        dc = r.effective('DC01')
        self.assertEqual(dc['monitors']['resource.cpu_warning']['value'], 70)
        self.assertEqual(dc['ring']['value'], 'Broad')
        web = r.effective('WEB01')
        self.assertEqual([p['name'] for p in web['policies']], ['Baseline'])
        self.assertIsNone(web['routing'])
        self.assertEqual(r.rings(), {'FS01': 'Critical servers', 'FS02': 'Critical servers', 'DC01': 'Broad', 'WEB01': 'Broad'})
        self.assertTrue(r.covers('FS02', self.client)); self.assertFalse(r.covers('WEB01', self.client))

    def test_priority_decides_between_two_groups(self):
        low = self.policy('Pinned ring', {'groups': [self.pinned]}, {'patching': {'ring': 'Pilot'}}, priority=90)
        self.assertEqual(hxpolicies.Resolver().effective('FS02')['ring'], {'value': 'Pilot', 'policy': low})
        hxpolicies.apply('policy_save', {'id': low, 'name': 'Pinned ring', 'targets': {'groups': [self.pinned]},
                                         'settings': {'patching': {'ring': 'Pilot'}}, 'priority': 10}, 'ann')
        self.assertEqual(hxpolicies.Resolver().effective('FS02')['ring']['value'], 'Critical servers')

    def test_a_policy_that_is_off_applies_nowhere(self):
        hxpolicies.apply('policy_save', {'id': self.group, 'name': 'File servers', 'enabled': False, 'targets': {'groups': [self.servers]},
                                         'settings': {'patching': {'ring': 'Critical servers'}}}, 'ann')
        self.assertEqual(hxpolicies.Resolver().effective('FS01')['ring']['value'], 'Broad')

    def test_alerts_overlay(self):
        import hxalerts
        r, base = hxpolicies.Resolver(), hxalerts.defaults()
        fs = r.alerts('FS01', base)
        self.assertEqual(fs['rules']['resource.cpu_warning'], {'severity': 'warning', 'value': 85})
        self.assertEqual(hxalerts.seconds('agent.offline', fs), 600)
        self.assertEqual(hxalerts.tiered(82, 'resource.disk_warning', 'resource.disk_critical', fs), 'healthy')   # off here
        self.assertEqual(hxalerts.tiered(82, 'resource.disk_warning', 'resource.disk_critical', base), 'warning')
        self.assertEqual(base['rules']['resource.cpu_warning']['value'], 75)                                     # unchanged
        hxpolicies.apply('policy_delete', {'id': self.base}, 'ann')
        hxpolicies.apply('policy_delete', {'id': self.site}, 'ann')
        hxpolicies.apply('policy_delete', {'id': self.group}, 'ann')
        self.assertIs(hxpolicies.Resolver().alerts('FS01', base), base)       # nothing to override: the same dict

    def test_snapshot_and_command_line(self):
        s = hxpolicies.snapshot()
        names = {p['name']: p for p in s['policies']}
        self.assertEqual(names['Baseline']['devices'], 4); self.assertEqual(names['File servers']['devices'], 2)
        self.assertEqual({m['key'] for m in s['monitors']}, set(hxpolicies.MONITORS))
        self.assertIn('teams', [c['key'] for c in s['channels']])
        self.assertEqual(s['sites'][0]['client'], self.acme)
        self.assertTrue(any(c['summary'].startswith('Policy File servers created') for c in s['changes']))
        self.assertEqual(s['devices']['FS01']['maintenance'], [])
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(hxpolicies.main(['device', 'fs01']), 0)
            self.assertEqual(hxpolicies.main(['list']), 0)
        self.assertIn('Patch ring:  Critical servers  from File servers', out.getvalue())


class Validation(Base):
    def test_bad_requests(self):
        bad = [({'name': '', 'targets': {}, 'settings': {}}, 'required'),
               ({'name': 'X', 'targets': {'clients': [99]}, 'settings': {}}, 'Unknown client'),
               ({'name': 'X', 'targets': {'groups': [99]}, 'settings': {}}, 'Unknown device group'),
               ({'name': 'X', 'targets': {}, 'settings': {'monitors': {'backup.failed': {'severity': 'off'}}}}, 'Unknown monitor'),
               ({'name': 'X', 'targets': {}, 'settings': {'monitors': {'resource.cpu_warning': {'severity': 'loud', 'value': 5}}}}, 'choose critical'),
               ({'name': 'X', 'targets': {}, 'settings': {'monitors': {'resource.cpu_warning': {'severity': 'warning', 'value': 500}}}}, 'from 1 to 100'),
               ({'name': 'X', 'targets': {}, 'settings': {'patching': {'ring': 'x' * 40}}}, 'Ring name'),
               ({'name': 'X', 'targets': {}, 'settings': {'routing': {'channels': ['pager'], 'min_severity': 'info'}}}, 'Unknown notification channel'),
               ({'name': 'X', 'targets': {}, 'settings': {'scripts': {}}}, 'Unknown policy section'),
               ({'name': 'X', 'targets': {}, 'settings': {}, 'priority': 0}, 'Priority')]
        for body, err in bad:
            with self.subTest(err=err), self.assertRaisesRegex(hxpolicies.Error, err):
                hxpolicies.apply('policy_save', body, 'ann')
        self.policy('Dup', {'all': True}, {})
        with self.assertRaisesRegex(hxpolicies.Error, 'exists'):
            self.policy('dup', {}, {})
        with self.assertRaisesRegex(hxpolicies.Error, 'Unknown action'):
            hxpolicies.apply('nope', {}, 'ann')

    def test_routing_with_no_channels_is_kept(self):
        pid = self.policy('Lab', {'all': True}, {'routing': {'channels': [], 'min_severity': 'critical'}})
        self.assertEqual(hxpolicies.Resolver().routing('FS01'), {'channels': [], 'min_severity': 'critical', 'policy': pid})

    def test_unreadable_store_means_nothing_configured(self):
        self.assertEqual(hxpolicies.read(), ([], []))                     # groups database without policy tables
        with mock.patch.object(hxgroups, 'DB', self.dir / 'missing' / 'groups.sqlite3'):
            r = hxpolicies.Resolver()
            self.assertEqual(r.effective('FS01')['policies'], []); self.assertEqual(r.maintenance(NOW), set())


class Windows(Base):
    def window(self, name, targets, schedule, enabled=True):
        t = {'all': False, 'clients': [], 'sites': [], 'groups': [], 'hosts': []}
        t.update(targets)
        return hxpolicies.apply('window_save', {'name': name, 'targets': t, 'schedule': schedule, 'enabled': enabled}, 'ann', now=NOW)['id']

    def test_one_off_window_mutes_its_devices_only_while_open(self):
        self.window('Rack move', {'sites': [self.hq], 'hosts': ['web01']}, {'kind': 'once', 'start': NOW + 3600, 'end': NOW + 7200})
        r = hxpolicies.Resolver()
        self.assertEqual(r.maintenance(NOW), set())
        self.assertEqual(r.maintenance(NOW + 3600), {'FS01', 'FS02', 'WEB01'})
        self.assertEqual(r.maintenance(NOW + 7200), set())
        s = hxpolicies.snapshot(now=NOW + 4000)
        w = s['windows'][0]
        self.assertTrue(w['open']); self.assertEqual(w['ends'], NOW + 7200); self.assertEqual(s['devices']['FS01']['maintenance'], [w['id']])
        self.assertEqual(hxpolicies.snapshot(now=NOW)['windows'][0]['next'], NOW + 3600)

    def test_weekly_window_in_server_time_past_midnight(self):
        lt = time.localtime(NOW)
        start = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 23, 0, 0, 0, 0, -1))
        self.window('Nightly', {'groups': [self.servers]}, {'kind': 'weekly', 'days': [lt.tm_wday], 'at': '23:00', 'minutes': 120})
        r = hxpolicies.Resolver()
        self.assertEqual(r.maintenance(start - 60), set())
        self.assertEqual(r.maintenance(start + 90 * 60), {'FS01', 'FS02'})          # 00:30 the next day
        self.assertEqual(r.maintenance(start + 121 * 60), set())
        self.assertEqual(hxpolicies.next_start(r.windows[0]['schedule'], start - 60), start)
        self.assertIn('for 2 h', hxpolicies.describe_schedule(r.windows[0]['schedule']))

    def test_mute_now_end_early_and_cleanup(self):
        wid = hxpolicies.apply('window_now', {'minutes': 60, 'targets': {'hosts': ['FS01']}}, 'ann @ 192.0.2.10', now=NOW)['id']
        self.assertEqual(hxpolicies.Resolver().maintenance(NOW + 10), {'FS01'})
        hxpolicies.apply('window_end', {'id': wid}, 'ann', now=NOW + 600)
        self.assertEqual(hxpolicies.Resolver().maintenance(NOW + 700), set())
        with self.assertRaisesRegex(hxpolicies.Error, 'Only an open one-off'):
            hxpolicies.apply('window_end', {'id': wid}, 'ann', now=NOW + 700)
        hxpolicies.apply('window_now', {'minutes': 15, 'targets': {'all': True}}, 'ann', now=NOW + 40 * 86400)   # the old one is removed
        self.assertEqual(len(hxpolicies.read()[1]), 1)

    def test_bad_windows(self):
        bad = [({'kind': 'once', 'start': NOW, 'end': NOW - 1}, {'all': True}, 'after the start'),
               ({'kind': 'once', 'start': NOW, 'end': NOW + 15 * 86400}, {'all': True}, '14 days'),
               ({'kind': 'weekly', 'days': [], 'at': '22:00', 'minutes': 60}, {'all': True}, 'weekday'),
               ({'kind': 'weekly', 'days': [1], 'at': '25:00', 'minutes': 60}, {'all': True}, 'HH:MM'),
               ({'kind': 'weekly', 'days': [1], 'at': '22:00', 'minutes': 5}, {'all': True}, 'length'),
               ({'kind': 'once', 'start': NOW, 'end': NOW + 60}, {}, 'Choose the devices'),
               ({'kind': 'once', 'start': NOW, 'end': NOW + 60}, {'hosts': ['bad name']}, 'Invalid device name')]
        for sched, targets, err in bad:
            with self.subTest(err=err), self.assertRaisesRegex(hxpolicies.Error, err):
                self.window('W', targets, sched)


class Sentinel(Base):
    def setUp(self):
        super().setUp()
        for d in ('src/ops/sentinel', 'src/ops'):
            if str(ROOT / d) not in sys.path:
                sys.path.insert(0, str(ROOT / d))
        import collector
        self.col = collector

    def run_twice(self, con, cfg, reports, start, pol=False):
        for i in range(2):
            out, changes = self.col.build(con, cfg, {h: 'windows' for h in reports}, reports, {}, {}, {}, [], start + i * 60, policies=pol)
        return out, changes

    def test_maintenance_window_mutes_every_incident_of_its_devices(self):
        con = self.col.open_db(':memory:'); cfg = dict(self.col.DEFAULT, expected={})
        hxpolicies.apply('window_now', {'minutes': 60, 'targets': {'hosts': ['FS01']}}, 'ann', now=NOW)
        reports = {h: {'received': NOW, 'sampled': NOW, 'cpu': 99, 'memory': 10, 'disks': {'C:': 95}} for h in ('FS01', 'FS02')}
        out, changes = self.run_twice(con, cfg, reports, NOW)
        keys = {x['key'] for x in out['incidents']}
        self.assertIn('FS02:cpu', keys); self.assertIn('FS02:disk:C:', keys)
        self.assertFalse(any(k.startswith('FS01') for k in keys))
        self.assertEqual(out['suppressed'], ['FS01'])
        self.assertTrue(next(h for h in out['hosts'] if h['name'] == 'FS01')['maintenance'])
        self.assertFalse(any(c[0].startswith('FS01') for c in changes))

    def test_policy_thresholds_per_device(self):
        con = self.col.open_db(':memory:'); cfg = dict(self.col.DEFAULT, expected={})
        self.policy('Busy servers', {'groups': [self.servers]}, {'monitors': {'resource.cpu_warning': {'severity': 'warning', 'value': 95},
                                                                           'resource.cpu_critical': {'severity': 'off', 'value': 99}}})
        reports = {h: {'received': NOW, 'sampled': NOW, 'cpu': 92, 'memory': 10, 'disks': {}} for h in ('FS01', 'DC01')}
        out, _ = self.run_twice(con, cfg, reports, NOW)
        levels = {x['key']: x['level'] for x in out['incidents']}
        self.assertEqual(levels.get('DC01:cpu'), 'critical')       # server-wide: critical at 90
        self.assertNotIn('FS01:cpu', levels)                        # its policy: warning only from 95, critical off

    def test_notification_routing(self):
        self.policy('Acme', {'clients': [self.acme]}, {'routing': {'channels': ['teams'], 'min_severity': 'critical'}})
        self.policy('Lab', {'groups': [self.pinned]}, {'routing': {'channels': [], 'min_severity': 'info'}}, priority=90)
        r = hxpolicies.Resolver()
        known = {'FS01': 'windows', 'FS02': 'windows', 'DC01': 'windows', 'WEB01': 'linux'}
        routing = self.col.policy_routing(r, known)
        changes = [('FS01:cpu', 'FS01 cpu', 'warning', 'Opened: 80% utilization'),         # below Acme's critical: dropped
                   ('agent:DC01', 'DC01', 'critical', 'Opened: offline / stale'),          # Acme: Teams only
                   ('FS01:disk:C:', 'FS01 C:', 'healthy', 'Resolved: 40% filesystem used'),  # a recovery follows its channels
                   ('FS02:cpu', 'FS02 cpu', 'critical', 'Opened: 99%'),                     # Lab group: nobody
                   ('WEB01:cpu', 'WEB01 cpu', 'warning', 'Opened: 80%'),                    # Default client: every channel
                   ('cluster:quorum', 'Cluster quorum', 'critical', 'Opened: lost')]
        routes = dict((None if k is None else tuple(k), [c[0] for c in v]) for k, v in self.col.route(changes, routing))
        self.assertEqual(routes, {('teams',): ['agent:DC01', 'FS01:disk:C:'], (): ['FS02:cpu'], None: ['WEB01:cpu', 'cluster:quorum']})
        sent = []
        with mock.patch.object(hxnotify, 'send', side_effect=lambda *a, **k: sent.append(k['only']) or 'ok'):
            out = self.col.notify(changes, routing)
        self.assertEqual(sorted(map(str, sent)), ['None', "['teams']"])
        self.assertIn('not notified (policy routing: no channels)', out)

    def test_send_only_some_channels(self):
        cfg = {'teams': {'enabled': True, 'url': 'https://example.com/hook'}, 'slack': {'enabled': True, 'url': 'https://example.com/slack'}}
        used = []
        with mock.patch.dict(hxnotify.SENDERS, teams=lambda c, m, o: used.append('teams'), slack=lambda c, m, o: used.append('slack')):
            hxnotify.send('s', 'b', cfg=cfg, only=['teams'])
            self.assertEqual(used, ['teams'])
            self.assertIn("None of the policy's channels", hxnotify.send('s', 'b', cfg=cfg, only=['smtp']))


class PatchCenter(Base):
    def test_manual_ring_wins_over_the_policy(self):
        sys.path.insert(0, str(ROOT / 'tests'))
        import importlib
        from test_patching_actions import fake_command
        sys.modules.pop('patch_center', None)
        pc = importlib.import_module('patch_center')
        root = pathlib.Path(tempfile.mkdtemp())
        pc.C = fake_command(root); pc.setup(root / 'patches.sqlite3')
        hxgroups.FLEET.write_text(json.dumps({'agents': [{'name': n, 'kind': 'linux'} for n in ('APP01', 'APP02')]}))
        self.policy('Pilot apps', {'all': True}, {'patching': {'ring': 'Pilot'}})
        pc.api('assign', dict(hosts=['APP02'], ring='Broad'), 'admin', NOW)
        pc.POLICY_RINGS['at'] = 0
        with pc.db() as c:
            self.assertEqual(pc.ring_members(c, NOW), {'APP01': ('Pilot', 'policy'), 'APP02': ('Broad', 'manual')})
            view = pc.state_view(c, NOW)
        rows = {h['name']: h for h in view['hosts']}
        self.assertEqual((rows['APP01']['ring'], rows['APP01']['ring_source']), ('Pilot', 'policy'))
        self.assertEqual((rows['APP02']['ring'], rows['APP02']['ring_source']), ('Broad', 'manual'))
        self.assertIn('APP01', next(r for r in view['rings'] if r['name'] == 'Pilot')['hosts'])
        # A ring Patch Center does not have is ignored.
        self.policy('Pilot apps 2', {'all': True}, {'patching': {'ring': 'Nonexistent'}}, priority=99)
        pc.POLICY_RINGS['at'] = 0
        with pc.db() as c:
            self.assertNotIn('APP01', pc.ring_members(c, NOW + 1))


class Automation(Base):
    def test_policy_condition(self):
        pid = self.policy('Acme', {'clients': [self.acme]}, {})
        cond = hxautomation.clean_condition({'field': 'policy', 'op': 'in', 'value': pid}, {})
        ctx = hxautomation.Context(NOW, sentinel={'hosts': []}, groups={'groups': [], 'devices': {}})
        self.assertTrue(hxautomation.condition(cond, {'device': 'FS01'}, ctx))
        self.assertFalse(hxautomation.condition(cond, {'device': 'WEB01'}, ctx))
        self.assertTrue(hxautomation.condition(dict(cond, op='not_in'), {'device': 'WEB01'}, ctx))
        with self.assertRaisesRegex(hxautomation.Error, 'Choose a policy'):
            hxautomation.clean_condition({'field': 'policy', 'op': 'in', 'value': 'x'}, {})


class Wiring(unittest.TestCase):
    def test_roles_routes_and_page(self):
        self.assertEqual(hxrbac.classify('ops', '/api/policies', {'action': 'policy_save'}), ('settings', []))
        ops = (ROOT / 'src/ops/ops4.py').read_text()
        self.assertIn("FILES['/policies.js']", ops); self.assertIn("u.path=='/api/policies'", ops)
        self.assertIn("self.path=='/api/policies'", ops); self.assertIn("X-HX-Policies", ops)
        self.assertNotIn("'/api/policies'", ops.split('CLIENT_ROUTES=')[1].split('\n')[0])   # client-limited roles: refused
        index = (ROOT / 'src/ops/web/index.html').read_text()
        self.assertIn('data-tab="policies"', index); self.assertIn('id="px-root"', index); self.assertIn('/policies.js?v=', index)
        js = (ROOT / 'src/ops/web/policies.js').read_text()
        self.assertIn("'data-hx-change'", js); self.assertIn("'X-HX-Policies': '1'", js)
        self.assertIn('a[data-tab=policies]', (ROOT / 'src/ops/web/policies.css').read_text())


if __name__ == '__main__':
    unittest.main()
