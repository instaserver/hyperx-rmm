"""Smart alerting (HX SMART ALERTING 1.0): learned baselines (hxbaselines), grouping, flapping, storms and
acknowledgements (hxcorrelate), and auto-fix playbooks (hxautomation)."""
import json, pathlib, sqlite3, sys, tempfile, unittest
from unittest import mock
from helpers import ROOT, load_settings

import hxalerts as AL
import hxbaselines as B
import hxcorrelate as X
import hxautomation as A
import hxgroups

HOUR, DAY = 3600, 86400
NOW = 1_800_000_000          # 2027-01-15 08:00 UTC
ME = 'admin @ 192.0.2.10'


def history():
    con = sqlite3.connect(':memory:')
    con.executescript('CREATE TABLE metrics(ts INTEGER, host TEXT, metric TEXT, value REAL, PRIMARY KEY(ts, host, metric));'
                      'CREATE TABLE events(id INTEGER PRIMARY KEY, ts REAL, key TEXT, subject TEXT, level TEXT, message TEXT);'
                      'CREATE TABLE incidents(key TEXT PRIMARY KEY, subject TEXT, level TEXT, message TEXT, state TEXT, first REAL, last REAL, bad INTEGER, good INTEGER);')
    B.ensure(con)
    return con


def hours(con, host, metric, days, value, now=NOW):
    """Hourly averages for `days` days before now; value(ts) gives the average."""
    start = (now // HOUR) * HOUR - days * DAY
    con.executemany('INSERT INTO metrics_hour VALUES(?,?,?,?,?,?,?)',
                    [(t, host, metric, value(t), value(t), value(t), 12) for t in range(start, (now // HOUR) * HOUR, HOUR)])


class Settings(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory(); self.path = pathlib.Path(self.dir.name) / 'alerts.json'

    def tearDown(self):
        self.dir.cleanup()

    def test_defaults_rules_and_smart_settings(self):
        d = AL.defaults()
        self.assertEqual(d['smart']['sensitivity'], 'normal')
        self.assertEqual((AL.value('baseline.cpu', d), AL.value('forecast.disk_full', d)), (25, 7))
        AL.apply({'smart': {'sensitivity': 'high', 'flap_count': 4}, 'rules': {'baseline.memory': {'severity': 'off'}}}, self.path)
        d = AL.load(self.path)
        self.assertEqual((AL.smart('sensitivity', d), AL.smart('flap_count', d), AL.smart('storm_devices', d)), ('high', 4, 5))
        self.assertFalse(AL.on('baseline.memory', d))
        for bad in ({'smart': {'sensitivity': 'extreme'}}, {'smart': {'flap_count': 1}}, {'smart': {'nope': 1}}, {'smart': {'learn_days': 2.5}}):
            with self.assertRaises(ValueError, msg=bad):
                AL.apply(bad, self.path)
        self.assertEqual(AL.apply({'reset': True}, self.path)['smart'], AL.defaults()['smart'])

    def test_unknown_smart_keys_from_another_release_are_ignored(self):
        self.path.write_text(json.dumps({'schema': 1, 'smart': {'future': 1, 'flap_count': 5}}))
        self.assertEqual(AL.smart('flap_count', AL.load(self.path)), 5)

    def test_catalog_lists_the_smart_settings(self):
        p = AL.public(AL.defaults())
        self.assertEqual([c['key'] for c in p['smart_catalog']], list(AL.SMART))
        self.assertIn('baseline.cpu', [c['key'] for c in p['catalog']])


class Baselines(unittest.TestCase):
    def setUp(self):
        self.cfg = AL.defaults()

    def test_unusual_cpu_against_the_hour_of_day(self):
        con = history(); self.addCleanup(con.close)
        # Busy every day at 08:00 UTC (60 %), quiet otherwise (10 %), with a little noise.
        hours(con, 'FS01', 'cpu', 14, lambda t: (60 if t // HOUR % 24 == 8 else 10) + (t // HOUR) % 3)
        self.assertTrue(B.learn(con, NOW))
        self.assertFalse(B.learn(con, NOW + 60))           # at most once an hour
        con.executemany('INSERT INTO metrics VALUES(?,?,?,?)', [(NOW - m * 60, 'FS01', 'cpu', 62) for m in range(10)])
        lev, msg, info = B.Baselines(con, NOW, self.cfg).usage('FS01', 'cpu')
        self.assertEqual(lev, 'healthy', msg)               # 62 % at 08:00 is this device's normal
        later = NOW + 4 * HOUR                              # 12:00: normally ~10 %
        con.executemany('INSERT INTO metrics VALUES(?,?,?,?)', [(later - m * 60, 'FS01', 'cpu', 62) for m in range(10)])
        lev, msg, info = B.Baselines(con, later, self.cfg).usage('FS01', 'cpu')
        self.assertEqual(lev, 'warning'); self.assertIn('normally', msg)
        self.assertFalse(info['learning']); self.assertLess(info['high'], 20)
        off = AL.normalize({'rules': {'baseline.cpu': {'severity': 'off'}}})
        self.assertEqual(B.Baselines(con, later, off).usage('FS01', 'cpu')[0], 'healthy')
        big = AL.normalize({'rules': {'baseline.cpu': {'value': 60}}})   # must be 60 points above normal
        self.assertEqual(B.Baselines(con, later, big).usage('FS01', 'cpu')[0], 'healthy')

    def test_learning_until_enough_history(self):
        con = history(); self.addCleanup(con.close)
        hours(con, 'WEB01', 'memory', 3, lambda t: 40)
        con.execute('INSERT INTO metrics VALUES(?,?,?,?)', (NOW - 60, 'WEB01', 'memory', 95))
        lev, msg, info = B.Baselines(con, NOW, self.cfg).usage('WEB01', 'memory')
        self.assertEqual((lev, info['learning']), ('unknown', True)); self.assertIn('3 of 7 days', msg)
        quick = AL.normalize({'smart': {'learn_days': 3}})
        self.assertEqual(B.Baselines(con, NOW, quick).usage('WEB01', 'memory')[0], 'warning')
        self.assertEqual(B.Baselines(con, NOW, self.cfg).usage('NOPE', 'cpu')[0], 'unknown')

    def test_disk_full_forecast(self):
        con = history(); self.addCleanup(con.close)
        hours(con, 'FS01', 'disk:D:', 8, lambda t: 80 + (t - (NOW - 8 * DAY)) / DAY * 1.5)   # +1.5 points a day
        hours(con, 'FS01', 'disk:C:', 8, lambda t: 50)
        b = B.Baselines(con, NOW, self.cfg)
        lev, msg, info = b.disk('FS01', 'D:', 92)
        self.assertEqual(lev, 'warning'); self.assertAlmostEqual(info['per_day'], 1.5, 1); self.assertIn('Full in about 5 days', msg)
        self.assertEqual(b.disk('FS01', 'D:', 85)[0], 'healthy')       # 10 days left, rule is 7
        self.assertEqual(b.disk('FS01', 'C:', 50)[:2], ('healthy', 'Not growing (+0.00 points a day over 7 days)'))
        self.assertEqual(b.disk('FS01', 'E:', 50)[0], 'unknown')


class Correlate(unittest.TestCase):
    def setUp(self):
        self.con = history(); self.cfg = AL.defaults(); self.addCleanup(self.con.close)
        p = mock.patch.object(X, 'acks', return_value={}); p.start(); self.addCleanup(p.stop)

    def opened(self, key, *times):
        self.con.executemany('INSERT INTO events(ts,key,subject,level,message) VALUES(?,?,?,?,?)', [(t, key, key, 'warning', 'Opened: x') for t in times])

    def test_groups_and_devices(self):
        self.assertEqual(X.device('agent:FS01'), 'FS01')
        self.assertEqual(X.device('FS01:disk:C:', {'FS01'}), 'FS01')
        self.assertIsNone(X.device('tls:example.com'))
        self.assertEqual(X.group('backup:101'), 'Backups')
        self.assertEqual(X.group('automation:fix:3:WEB01'), 'WEB01')
        self.assertEqual(X.cause('FS01:service:Spooler', {'agent:FS01'}, {'FS01'}), 'agent:FS01')
        self.assertEqual(X.cause('netdev:ab12cd34:port:Gi1/0/1', {'netdev:ab12cd34'}), 'netdev:ab12cd34')
        self.assertIsNone(X.cause('agent:FS01', {'agent:FS01'}))

    def test_notice_groups_by_device(self):
        changes = [('FS01:disk:D:', 'FS01 D:', 'critical', 'Opened: 95% filesystem used'), ('FS01:cpu', 'FS01 cpu', 'warning', 'Opened: 91% utilization'),
                   ('backup:101', 'DB01', 'warning', 'Opened: Newest backup 30 h old'), ('tls:intranet', 'intranet', 'healthy', 'Resolved: valid 80 days')]
        subject, body, severity = X.digest(self.con, changes, {'FS01'}, NOW, self.cfg)
        self.assertEqual((subject, severity), ('HyperX Sentinel: 3 opened, 1 resolved', 'critical'))
        self.assertEqual(body[0], 'FS01 (2)'); self.assertTrue(body[1].startswith('  CRITICAL | FS01 D:'))
        self.assertIn('Backups', body); self.assertIn('Certificates', body)

    def test_flapping_is_held_then_reported_stable(self):
        self.opened('FS01:cpu', NOW - 1500, NOW - 900, NOW)
        subject, body, severity = X.digest(self.con, [('FS01:cpu', 'FS01 cpu', 'warning', 'Opened: 91%')], {'FS01'}, NOW, self.cfg)
        self.assertTrue(any('Flapping: opened 3 times in 60 minutes' in l for l in body), body)
        self.assertIn('1 change of flapping or acknowledged incidents held', body)
        self.assertIsNone(X.digest(self.con, [('FS01:cpu', 'FS01 cpu', 'healthy', 'Resolved: 20%')], {'FS01'}, NOW + 60, self.cfg))
        inc = [{'key': 'FS01:cpu', 'first': NOW}]
        X.annotate(self.con, inc, {'FS01'}, NOW, self.cfg)
        self.assertTrue(inc[0]['flapping']); self.assertEqual(inc[0]['group'], 'FS01')
        self.con.execute("INSERT INTO incidents VALUES('FS01:cpu','FS01 cpu','healthy','20%','clear',?,?,0,2)", (NOW, NOW))
        later = NOW + 2 * HOUR                                 # the opens left the window, nothing changed for 10 minutes
        subject, body, _ = X.digest(self.con, [], {'FS01'}, later, self.cfg)
        self.assertTrue(any('Stable again, resolved' in l for l in body), body)
        self.assertEqual(self.con.execute('SELECT count(*) FROM flapping').fetchone()[0], 0)

    def test_storm_and_related_changes_become_one_line(self):
        changes = [('agent:PC%02d' % i, 'PC%02d' % i, 'critical', 'Opened: offline / stale') for i in range(6)]
        subject, body, _ = X.digest(self.con, changes, set(), NOW, self.cfg)
        self.assertEqual(len([l for l in body if l.startswith('  ')]), 1)
        self.assertIn('6 agents | went offline at once: PC00, PC01', body[1])
        changes = [('agent:FS01', 'FS01', 'critical', 'Opened: offline / stale'), ('FS01:service:Spooler', 'FS01 Spooler', 'critical', 'Opened: stopped')]
        subject, body, _ = X.digest(self.con, changes, {'FS01'}, NOW, self.cfg)
        self.assertEqual(body, ['FS01', '  CRITICAL | FS01 | Opened: offline / stale (+1 related)'])
        off = AL.normalize({'smart': {'group_related': 'off'}})
        self.assertEqual(len(X.digest(self.con, changes, {'FS01'}, NOW, off)[1]), 3)

    def test_acknowledged_incident_is_held_until_it_resolves(self):
        self.con.execute("INSERT INTO incidents VALUES('FS01:cpu','FS01 cpu','warning','91%','open',?,?,2,0)", (NOW - 600, NOW))
        with mock.patch.object(X, 'acks', return_value={'FS01:cpu': {'first': NOW - 600, 'by': ME, 'at': NOW, 'note': 'Backup job'}}):
            self.assertIsNone(X.digest(self.con, [('FS01:cpu', 'FS01 cpu', 'critical', 'Severity changed: 97%')], {'FS01'}, NOW, self.cfg))
            subject, body, severity = X.digest(self.con, [('FS01:cpu', 'FS01 cpu', 'healthy', 'Resolved: 20%')], {'FS01'}, NOW + 60, self.cfg)
            self.assertEqual((subject, severity), ('HyperX Sentinel: 1 resolved', 'info'))

    def test_view_and_acknowledge(self):
        d = tempfile.mkdtemp(); A.DB = pathlib.Path(d) / 'automation.sqlite3'
        sentinel = {'sampled': NOW, 'hosts': [{'name': 'FS01'}], 'incidents': [
            {'key': 'backup:101', 'subject': 'DB01', 'level': 'warning', 'message': 'old', 'first': NOW - 50, 'last': NOW, 'observation': 'current'},
            {'key': 'FS01:cpu', 'subject': 'FS01 cpu', 'level': 'critical', 'message': '97%', 'first': NOW - 100, 'last': NOW, 'observation': 'current', 'flapping': True},
            {'key': 'FS01:disk:C:', 'subject': 'FS01 C:', 'level': 'warning', 'message': '85%', 'first': NOW - 200, 'last': NOW, 'observation': 'current'}]}
        mock.patch.stopall()
        r = X.acknowledge('ack', 'FS01:cpu', sentinel['incidents'], ME, 'Looking at it', now=NOW)
        self.assertEqual(r['ack']['note'], 'Looking at it')
        with self.assertRaises(ValueError):
            X.acknowledge('ack', 'FS01:memory', sentinel['incidents'], ME)
        with self.assertRaises(ValueError):
            X.acknowledge('ack', 'FS01:cpu', sentinel['incidents'], ME, 'x' * 201)
        v = X.view(sentinel, now=NOW + 30)
        self.assertEqual([g['group'] for g in v['groups']], ['FS01', 'Backups'])
        fs = v['groups'][0]
        self.assertEqual((fs['device'], fs['worst'], fs['count']), ('FS01', 'critical', 2))
        self.assertEqual(fs['incidents'][0]['ack']['by'], ME); self.assertTrue(fs['incidents'][0]['flapping'])
        self.assertIsNone(fs['incidents'][1]['ack']); self.assertFalse(v['stale'])
        moved = [dict(sentinel['incidents'][1], first=NOW + 999)]   # it resolved and opened again: the ack is gone
        self.assertIsNone(X.view(dict(sentinel, incidents=moved), now=NOW)['groups'][0]['incidents'][0]['ack'])
        X.acknowledge('unack', 'FS01:cpu', sentinel['incidents'], ME)
        self.assertEqual(X.acks(), {})


    def test_snooze_ends_by_itself(self):
        d = tempfile.mkdtemp(); A.DB = pathlib.Path(d) / 'automation.sqlite3'
        inc = [{'key': 'FS01:cpu', 'subject': 'FS01 cpu', 'level': 'critical', 'message': '97%', 'first': NOW - 100, 'last': NOW, 'observation': 'current'}]
        mock.patch.stopall()
        with A.db(write=True) as c:   # an acknowledgement saved before snoozes existed (no until column)
            c.execute('CREATE TABLE acks(key TEXT PRIMARY KEY, first REAL NOT NULL, actor TEXT NOT NULL, at REAL NOT NULL, note TEXT NOT NULL)')
        r = X.acknowledge('ack', 'FS01:cpu', inc, ME, 'Patch window', now=NOW, hours=4)
        self.assertEqual(r['ack']['until'], NOW + 4 * 3600)
        self.assertEqual(X.acks(now=NOW + 3600)['FS01:cpu']['until'], NOW + 4 * 3600)
        self.assertEqual(X.view({'sampled': NOW, 'incidents': inc}, ack=X.acks(now=NOW + 3600), now=NOW)['groups'][0]['incidents'][0]['ack']['note'], 'Patch window')
        self.assertEqual(X.acks(now=NOW + 4 * 3600 + 1), {})          # over: it alerts again
        for bad in (2, 0, '4', 4.0, 1000):
            with self.assertRaises(ValueError):
                X.acknowledge('ack', 'FS01:cpu', inc, ME, now=NOW, hours=bad)
        X.acknowledge('ack', 'FS01:cpu', inc, ME, now=NOW)               # until it resolves
        self.assertIsNone(X.acks(now=NOW + 10 ** 6)['FS01:cpu']['until'])

    def test_snooze_wiring(self):
        self.assertIn("hours=data.get('hours')", (ROOT / 'src/ops/ops4.py').read_text())
        js = (ROOT / 'src/ops/web/alertcenter.js').read_text()
        self.assertIn('function ackForm', js)
        self.assertIn("'Snooze '", js)


FLEET = {'schema': 1, 'agents': [{'name': 'FS01', 'kind': 'windows', 'os': 'Windows Server 2022'},
                                 {'name': 'WEB01', 'kind': 'linux', 'os': 'Debian 13'}]}


def sentinel(incidents=(), now=NOW, cpu=10):
    return {'sampled': now, 'incidents': list(incidents), 'hosts': [
        {'name': 'FS01', 'kind': 'windows', 'status': 'online', 'cpu': cpu, 'memory': 30, 'disks': {'C:': 70}},
        {'name': 'WEB01', 'kind': 'linux', 'status': 'online', 'cpu': 5, 'memory': 20, 'disks': {'/': 30}}]}


SPOOLER = {'key': 'FS01:service:Spooler', 'subject': 'FS01 Spooler', 'level': 'critical', 'message': 'stopped', 'state': 'open', 'first': NOW - 60}


class Playbooks(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        A.DB = self.dir / 'automation.sqlite3'
        hxgroups.DB = self.dir / 'groups.sqlite3'
        hxgroups.FLEET = self.dir / 'agent-fleet.json'
        hxgroups.FLEET.write_text(json.dumps(FLEET))
        self.sent, self.audited, self.calls = [], [], []
        p1 = mock.patch('hxnotify.send', side_effect=lambda s, b, **kw: self.sent.append((s, b, kw.get('severity'))) or 'Slack accepted')
        p2 = mock.patch('hxaudit.record', side_effect=lambda *a, **kw: self.audited.append((a, kw)))
        p1.start(); p2.start(); self.addCleanup(p1.stop); self.addCleanup(p2.stop)

    def book(self, **kw):
        d = {'name': 'Restart spooler', 'steps': [{'type': 'service_restart', 'service': 'Spooler'}], 'verify_minutes': 5}
        d.update(kw)
        return A.apply('playbook_save', {'playbook': d}, ME, now=NOW)['id']

    def workflow(self, pid, **kw):
        d = {'name': 'Fix spooler', 'trigger': {'type': 'incident', 'min_level': 'warning', 'contains': 'Spooler'},
             'actions': [{'type': 'playbook', 'playbook': pid}, {'type': 'notify', 'severity': 'info'}], 'cooldown': 0}
        d.update(kw)
        return A.apply('workflow_save', {'workflow': d}, ME, now=NOW)['id']

    def tick(self, now, incidents=(), **kw):
        return A.run(now, A.Context(now, sentinel=sentinel(incidents, now, **kw), vulns={}))

    def broker(self, state='success'):
        def call(req, timeout):
            self.calls.append(req)
            return {'run': 'r1', 'state': state, 'code': 0 if state == 'success' else 1, 'message': '' if state == 'success' else 'exit 1',
                    'output': 'Spooler restarted and running\n'}
        return call

    def fixes(self):
        return A.snapshot(NOW)['fixes']

    def test_validation(self):
        for bad in ({'name': 'x', 'steps': []}, {'name': 'x', 'steps': [{'type': 'reboot'}]},
                    {'name': 'x', 'steps': [{'type': 'service_restart', 'service': 'sshd'}]},
                    {'name': 'x', 'steps': [{'type': 'service_restart', 'service': 'HyperXAgent'}]},
                    {'name': 'x', 'steps': [{'type': 'service_restart', 'service': 'a;rm -rf /'}]},
                    {'name': 'x', 'steps': [{'type': 'script', 'script': 'nope'}]}, {'name': 'x', 'mode': 'yolo', 'steps': [{'type': 'wait'}]},
                    {'name': 'x', 'steps': [{'type': 'wait', 'minutes': 60}]}, {'name': 'x', 'steps': [{'type': 'wait'}] * 6}):
            with self.assertRaises(A.Error, msg=bad):
                A.apply('playbook_save', {'playbook': bad}, ME, now=NOW)
        with self.assertRaises(A.Error):
            self.workflow(999)
        with self.assertRaises(A.Error):   # a schedule without devices has no device to fix
            self.workflow(self.book(), trigger={'type': 'schedule', 'every': 'daily', 'time': '08:00'})

    def test_approval_then_fixed(self):
        wid = self.workflow(self.book())
        self.tick(NOW)                                         # first run: baseline
        self.tick(NOW + 60, [SPOOLER])
        snap = A.snapshot(NOW + 60)
        self.assertEqual([a['kind'] for a in snap['approvals']], ['playbook'])
        self.assertEqual(snap['fixes'][0]['state'], 'approval')
        self.assertIn('Approval requested: auto-fix Restart spooler on FS01', self.sent[0][1])
        self.assertEqual(A.run_fixes(NOW + 70, call=self.broker()), 0)   # nothing runs before the approval
        A.apply('approval_approve', {'id': snap['approvals'][0]['id']}, ME, now=NOW + 80)
        self.assertEqual(A.run_fixes(NOW + 90, call=self.broker(), kinds={'FS01': 'windows'}), 1)
        self.assertEqual(self.calls[0]['shell'], 'powershell'); self.assertIn("$n='Spooler'", self.calls[0]['body'])
        self.assertEqual(self.calls[0]['actor'], 'Auto-fix: Restart spooler')
        self.assertEqual(self.fixes()[0]['state'], 'verifying')
        self.tick(NOW + 120, [SPOOLER])                        # still in the verify window
        self.assertEqual(self.fixes()[0]['state'], 'verifying')
        self.tick(NOW + 90 + 301, [])                          # the incident resolved
        f = self.fixes()[0]
        self.assertEqual((f['state'], f['steps'][0]['message']), ('fixed', 'Spooler restarted and running'))
        self.assertEqual(A.snapshot(NOW)['decided'][0]['state'], 'done')
        self.assertFalse([s for s in self.sent if 'did not fix' in s[0]])
        self.assertIn('automation.fix_result', [a[0][1] for a in self.audited])

    def test_not_fixed_escalates(self):
        pid = self.book(mode='automatic', escalate='warning')
        self.workflow(pid)
        A.apply('autofix_switch', {'enabled': True}, ME, now=NOW)
        self.tick(NOW); self.tick(NOW + 60, [SPOOLER])
        self.assertEqual(self.fixes()[0]['state'], 'queued')    # automatic: no approval
        A.run_fixes(NOW + 70, call=self.broker(), kinds={'FS01': 'windows'})
        self.tick(NOW + 70 + 301, [SPOOLER])
        f = self.fixes()[0]
        self.assertEqual(f['state'], 'not_fixed')
        esc = [s for s in self.sent if s[0] == 'HyperX Auto-fix: Restart spooler did not fix FS01']
        self.assertEqual(esc[0][2], 'warning')
        inc = A.snapshot(NOW)['incidents']
        self.assertEqual((inc[0]['level'], inc[0]['subject']), ('warning', 'FS01'))
        self.assertIn(('automation:fix:%d:FS01' % pid, 'FS01', 'warning', inc[0]['message']), A.sentinel_observations(NOW + 400))

    def test_failed_step_stops_and_escalates(self):
        self.workflow(self.book(mode='automatic', steps=[{'type': 'disk_cleanup', 'days': 3}, {'type': 'wait', 'minutes': 1}]))
        A.apply('autofix_switch', {'enabled': True}, ME, now=NOW)
        self.tick(NOW); self.tick(NOW + 60, [SPOOLER])
        A.run_fixes(NOW + 70, call=self.broker('failed'), sleep=lambda s: self.fail('a later step ran'), kinds={'FS01': 'windows'})
        self.assertEqual(len(self.calls), 1); self.assertIn('AddDays(-3)', self.calls[0]['body'])
        self.tick(NOW + 80, [SPOOLER])
        f = self.fixes()[0]
        self.assertEqual(f['state'], 'failed'); self.assertIn('Clean up temporary files failed: exit 1', f['result'])
        self.assertEqual([s[2] for s in self.sent if 'did not fix' in s[0]], ['critical'])

    def test_automatic_needs_the_server_switch_and_respects_limits(self):
        pid = self.book(mode='automatic', max_runs=1)
        self.workflow(pid)
        self.tick(NOW); self.tick(NOW + 60, [SPOOLER])
        self.assertEqual(self.fixes()[0]['state'], 'approval')   # auto-fix is off for the server: it asks
        self.assertIn('auto-fix is turned off for the server', A.snapshot(NOW)['runs'][0]['detail']['actions'][0]['message'])
        A.apply('fix_cancel', {'id': self.fixes()[0]['id']}, ME, now=NOW + 61)
        self.assertEqual(A.snapshot(NOW + 61)['approvals'], [])
        A.apply('autofix_switch', {'enabled': True}, ME, now=NOW)
        reopen = dict(SPOOLER, first=NOW + 100)
        self.tick(NOW + 120, [reopen])
        self.assertEqual(self.fixes()[0]['state'], 'queued')
        A.apply('autofix_switch', {'enabled': False}, ME, now=NOW)  # turned off before the runner picked it up
        self.assertEqual(A.run_fixes(NOW + 130, call=self.broker()), 0)
        self.assertEqual(self.fixes()[0]['state'], 'cancelled')
        A.apply('autofix_switch', {'enabled': True}, ME, now=NOW)
        self.tick(NOW + 200, [dict(SPOOLER, first=NOW + 180)])
        self.tick(NOW + 300, [dict(SPOOLER, first=NOW + 280)])
        msgs = [a['message'] for r in A.snapshot(NOW + 300)['runs'] for a in r['detail'].get('actions', []) if a['type'] == 'playbook']
        self.assertTrue(any('is already running' in m for m in msgs), msgs)
        A.run_fixes(NOW + 310, call=self.broker(), kinds={'FS01': 'windows'})
        self.tick(NOW + 700, [dict(SPOOLER, first=NOW + 280)])
        self.assertEqual(self.fixes()[0]['state'], 'not_fixed')
        self.tick(NOW + 800, [dict(SPOOLER, first=NOW + 780)])
        msgs = [a['message'] for r in A.snapshot(NOW + 800)['runs'] for a in r['detail'].get('actions', []) if a['type'] == 'playbook']
        self.assertIn('already ran 1 time on FS01 in 24 hours (limit 1)', msgs[0])

    def test_platform_and_metric_check(self):
        pid = self.book(platform='linux', steps=[{'type': 'disk_cleanup'}], mode='automatic')
        self.workflow(pid, trigger={'type': 'metric', 'metric': 'cpu', 'op': 'above', 'value': 80, 'minutes': 0})
        A.apply('autofix_switch', {'enabled': True}, ME, now=NOW)
        self.tick(NOW, cpu=95)
        self.assertEqual(self.fixes(), [])                     # FS01 is Windows, the playbook is for Linux
        self.assertIn('is a Windows device', A.snapshot(NOW)['runs'][0]['detail']['actions'][0]['message'])
        lin = self.book(name='Linux cleanup', steps=[{'type': 'disk_cleanup'}], mode='automatic')
        self.workflow(lin, name='CPU', trigger={'type': 'metric', 'metric': 'cpu', 'op': 'above', 'value': 80, 'minutes': 0})
        ctx = A.Context(NOW + 60, sentinel={'sampled': NOW + 60, 'incidents': [], 'hosts': [{'name': 'WEB01', 'kind': 'linux', 'cpu': 95, 'memory': 1, 'disks': {}}]}, vulns={})
        A.run(NOW + 60, ctx)
        f = self.fixes()[0]
        self.assertEqual((f['device'], json.loads(f['verify'])), ('WEB01', {'metric': 'cpu', 'op': 'above', 'value': 80}))
        A.run_fixes(NOW + 70, call=self.broker(), kinds={'WEB01': 'linux'})
        self.assertEqual(self.calls[0]['shell'], 'bash'); self.assertIn('journalctl --vacuum-time=7d', self.calls[0]['body'])
        ctx = A.Context(NOW + 400, sentinel={'sampled': NOW + 400, 'incidents': [], 'hosts': [{'name': 'WEB01', 'kind': 'linux', 'cpu': 15}]}, vulns={})
        A.run(NOW + 400, ctx)
        self.assertEqual(self.fixes()[0]['state'], 'fixed')

    def test_delete_rules(self):
        pid = self.book()
        wid = self.workflow(pid)
        with self.assertRaises(A.Error):
            A.apply('playbook_delete', {'id': pid}, ME, now=NOW)
        A.apply('workflow_delete', {'id': wid}, ME, now=NOW)
        A.apply('playbook_delete', {'id': pid}, ME, now=NOW)
        self.assertEqual(A.snapshot(NOW)['playbooks'], [])

    def test_step_scripts_quote_service_names(self):
        shell, body = A.step_script({'type': 'service_restart', 'service': "My'Svc"}, 'linux')
        self.assertEqual(shell, 'bash'); self.assertIn("u='My'\\''Svc'", body)
        shell, body = A.step_script({'type': 'service_restart', 'service': "My'Svc"}, 'windows')
        self.assertIn("$n='My''Svc'", body)


class Wiring(unittest.TestCase):
    def test_server_pieces(self):
        import provision, hxrbac
        self.assertIn('hyperx-rmm-autofix.timer', provision.SERVICES)
        unit = (ROOT / 'packaging/systemd/hyperx-rmm-autofix.service').read_text()
        self.assertIn('hxautomation.py fixes', unit); self.assertIn('ReadWritePaths=/var/lib/hyperx-rmm/automation', unit)
        self.assertTrue((ROOT / 'packaging/systemd/hyperx-rmm-autofix.timer').exists())
        collector = (ROOT / 'src/ops/sentinel/collector.py').read_text()
        for s in ('hxbaselines.Baselines', 'hxcorrelate.triage', 'hxcorrelate.compose', 'hxcorrelate.annotate'):
            self.assertIn(s, collector)
        ops = (ROOT / 'src/ops/ops4.py').read_text()
        self.assertIn("u.path=='/api/incidents'", ops); self.assertIn("X-HX-Incidents", ops)
        self.assertEqual(hxrbac.classify('ops', '/api/incidents', {'action': 'ack', 'key': 'FS01:cpu'}), ('commands', ['FS01']))
        self.assertEqual(hxrbac.classify('ops', '/api/incidents', {'action': 'ack', 'key': 'backup:101'}), ('settings', []))

    def test_dashboard(self):
        js = (ROOT / 'src/ops/web/automation.js').read_text()
        for s in ("'playbook_save'", "'autofix_switch'", "'fix_cancel'", 'au-book-editor'):
            self.assertIn(s, js)
        self.assertIn('smart_catalog', (ROOT / 'src/ops/web/alerts.js').read_text())
        self.assertIn('incidentRows', (ROOT / 'src/ops/web/sentinel.js').read_text())


if __name__ == '__main__':
    unittest.main()


class CollectorNotice(unittest.TestCase):
    """Sentinel's notice: grouped by hxcorrelate, split by the policies' alert routing."""

    @classmethod
    def setUpClass(cls):
        load_settings({'ops_url': 'https://ops.example.com'})
        for p in ('src/ops', 'src/ops/sentinel'):
            sys.path.insert(0, str(ROOT / p))
        sys.modules.pop('collector', None)
        import collector
        cls.C = collector

    def test_grouped_notice_per_routing_batch(self):
        sent = []
        left = [('agent:FS01', 'FS01', 'critical', 'Opened: offline / stale'), ('FS01:service:Spooler', 'FS01 Spooler', 'critical', 'Opened: stopped'),
                ('backup:101', 'DB01', 'warning', 'Opened: old')]
        notes = [('WEB01:cpu', 'WEB01 cpu', 'warning', 'WARNING | WEB01 cpu | Flapping: opened 3 times in 60 minutes.')]
        routing = lambda key: {'channels': ['teams'], 'min_severity': 'info'} if key.startswith(('agent:FS01', 'FS01:')) else None
        with mock.patch('hxcorrelate.acks', return_value={}), \
             mock.patch('hxnotify.send', side_effect=lambda s, b, **kw: sent.append((s, b, kw)) or 'Teams accepted'):
            out = self.C.notify(left, routing, (left, notes, [], {'FS01', 'WEB01'}, AL.defaults()))
        self.assertEqual(out, 'Teams accepted; Teams accepted')
        teams = next(x for x in sent if x[2]['only'] == ['teams'])
        self.assertIn('(+1 related)', teams[1]); self.assertNotIn('DB01', teams[1])
        rest = next(x for x in sent if x[2]['only'] is None)
        self.assertIn('Backups', rest[1]); self.assertIn('Flapping', rest[1])
