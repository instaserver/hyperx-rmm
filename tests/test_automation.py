"""Automation workflows (src/common/hxautomation.py): triggers, conditions, actions, approvals and dashboard wiring."""
import contextlib, io, json, pathlib, re, tempfile, time, unittest
from unittest import mock
from helpers import ROOT
import hxautomation as A
import hxgroups

FLEET = {'schema': 1, 'agents': [
    {'name': 'DC01', 'kind': 'windows', 'os': 'Windows Server 2022'},
    {'name': 'FS01', 'kind': 'windows', 'os': 'Windows Server 2022'},
    {'name': 'WEB01', 'kind': 'linux', 'os': 'Debian 13'},
]}
ME = 'admin @ 192.0.2.10'
NOW = 1_800_000_000.0   # a Friday, 2027-01-15 08:00 UTC


def sentinel(incidents=(), hosts=None, now=NOW):
    return {'sampled': now, 'incidents': list(incidents), 'hosts': hosts if hosts is not None else [
        {'name': 'DC01', 'kind': 'windows', 'status': 'online', 'cpu': 20, 'memory': 40, 'disks': {'C:': 50}},
        {'name': 'FS01', 'kind': 'windows', 'status': 'online', 'cpu': 10, 'memory': 30, 'disks': {'C:': 70, 'D:': 95}},
        {'name': 'WEB01', 'kind': 'linux', 'status': 'online', 'cpu': 5, 'memory': 20, 'disks': {'/': 30}}]}


def incident(key, subject, level='critical', first=NOW - 60, message='Agent offline'):
    return {'key': key, 'subject': subject, 'level': level, 'message': message, 'state': 'open', 'first': first}


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        A.DB = self.dir / 'automation.sqlite3'
        hxgroups.DB = self.dir / 'groups.sqlite3'
        hxgroups.FLEET = self.dir / 'agent-fleet.json'
        hxgroups.FLEET.write_text(json.dumps(FLEET))
        self.sent = []
        self.audited = []
        p1 = mock.patch('hxnotify.send', side_effect=lambda s, b, **kw: self.sent.append((s, b, kw.get('severity'))) or 'Slack accepted')
        p2 = mock.patch('hxaudit.record', side_effect=lambda *a, **kw: self.audited.append((a, kw)))
        p1.start(); p2.start()
        self.addCleanup(p1.stop); self.addCleanup(p2.stop)
        self.servers = hxgroups.apply('group_save', {'name': 'Servers', 'kind': 'static', 'members': ['DC01', 'FS01']}, ME)['id']
        self.linux = hxgroups.apply('group_save', {'name': 'Linux', 'kind': 'dynamic',
                                                   'rules': {'match': 'all', 'conditions': [{'field': 'platform', 'op': 'is', 'value': 'linux'}]}}, ME)['id']

    def save(self, **wf):
        d = {'name': 'Test', 'trigger': {'type': 'incident', 'min_level': 'warning'}, 'actions': [{'type': 'notify', 'severity': 'warning'}], 'cooldown': 0}
        d.update(wf)
        return A.apply('workflow_save', {'workflow': d}, ME, now=NOW)['id']

    def ctx(self, now=NOW, **kw):
        kw.setdefault('sentinel', sentinel(now=now))
        kw.setdefault('vulns', {})
        return A.Context(now, **kw)

    def tick(self, now=NOW, **kw):
        return A.run(now, self.ctx(now, **kw))


class Validation(Base):
    def test_rejects_bad_workflows(self):
        bad = [
            {'name': '', 'trigger': {'type': 'incident'}, 'actions': [{'type': 'notify'}]},
            {'name': 'x', 'trigger': {'type': 'reboot'}, 'actions': [{'type': 'notify'}]},
            {'name': 'x', 'trigger': {'type': 'incident'}, 'actions': []},
            {'name': 'x', 'trigger': {'type': 'incident'}, 'actions': [{'type': 'run_script'}]},          # no direct changes
            {'name': 'x', 'trigger': {'type': 'incident'}, 'actions': [{'type': 'notify'}] * 6},
            {'name': 'x', 'trigger': {'type': 'metric', 'metric': 'cpu', 'value': 101}, 'actions': [{'type': 'notify'}]},
            {'name': 'x', 'trigger': {'type': 'device_joined', 'group': 999}, 'actions': [{'type': 'notify'}]},
            {'name': 'x', 'trigger': {'type': 'incident'}, 'actions': [{'type': 'group', 'group': self.linux}]},  # dynamic group
            {'name': 'x', 'trigger': {'type': 'incident'}, 'actions': [{'type': 'approval', 'kind': 'script', 'script': 'nope'}]},
            {'name': 'x', 'trigger': {'type': 'schedule', 'every': 'daily', 'time': '25:00'}, 'actions': [{'type': 'notify'}]},
            {'name': 'x', 'trigger': {'type': 'schedule', 'every': 'daily', 'time': '08:00'}, 'actions': [{'type': 'tag', 'tag': 'x'}]},  # no device
            {'name': 'x', 'tz': 'Mars/Olympus', 'trigger': {'type': 'incident'}, 'actions': [{'type': 'notify'}]},
            {'name': 'x', 'trigger': {'type': 'incident'}, 'conditions': [{'field': 'time', 'op': 'between', 'value': '8-18'}], 'actions': [{'type': 'notify'}]},
        ]
        for d in bad:
            with self.assertRaises(A.Error, msg=d):
                A.apply('workflow_save', {'workflow': d}, ME, now=NOW)

    def test_save_edit_enable_delete(self):
        wid = self.save(name='Disk full')
        with self.assertRaises(A.Error):
            self.save(name='disk  FULL')                       # names are unique, case and spaces ignored
        A.apply('workflow_save', {'id': wid, 'workflow': {'name': 'Disk full', 'description': 'x', 'trigger': {'type': 'vulnerability'},
                                                          'actions': [{'type': 'incident', 'level': 'critical'}]}}, ME, now=NOW)
        A.apply('workflow_enable', {'id': wid, 'enabled': False}, ME, now=NOW)
        w = A.snapshot(NOW)['workflows'][0]
        self.assertFalse(w['enabled'])
        self.assertEqual(w['definition']['trigger'], {'type': 'vulnerability', 'min_level': 'high', 'kev_only': False})
        A.apply('workflow_delete', {'id': wid}, ME, now=NOW)
        self.assertEqual(A.snapshot(NOW)['workflows'], [])

    def test_read_without_a_store(self):
        self.assertFalse(A.DB.exists())
        self.assertEqual(A.snapshot(NOW)['workflows'], [])
        self.assertEqual(A.sentinel_observations(NOW), [])
        self.assertFalse(A.DB.exists())


class Triggers(Base):
    def test_incident_baseline_then_new_ones(self):
        self.save(actions=[{'type': 'check', 'check': 'device_health'}, {'type': 'notify', 'severity': 'critical', 'message': 'Call the on-call'}])
        old = incident('agent:DC01', 'DC01')
        self.assertEqual(self.tick(sentinel=sentinel([old])), 0)           # first run: existing incidents are the baseline
        new = incident('agent:FS01', 'FS01', first=NOW)
        own = incident('automation:1:FS01', 'FS01', first=NOW)            # our own incidents never trigger workflows
        self.assertEqual(self.tick(NOW + 60, sentinel=sentinel([old, new, own], now=NOW + 60)), 1)
        self.assertEqual(len(self.sent), 1)
        subject, body, sev = self.sent[0]
        self.assertEqual(sev, 'critical')
        self.assertIn('Call the on-call', body)
        self.assertIn('FS01: online, CPU 10%, memory 30%, fullest disk 95%, 1 open incident', body)
        self.assertEqual(self.tick(NOW + 120, sentinel=sentinel([old, new], now=NOW + 120)), 0)   # once per incident
        run = A.snapshot(NOW + 120)['runs'][0]
        self.assertEqual((run['device'], run['outcome']), ('FS01', 'ok'))
        self.assertEqual(self.audited[-1][0][:2], ('automation', 'automation.run'))

    def test_stale_sentinel_keeps_the_baseline(self):
        self.save()
        old = incident('agent:DC01', 'DC01')
        self.tick(sentinel=sentinel([old]))
        self.tick(NOW + 60, sentinel={'stale': True, 'hosts': [], 'incidents': []})
        self.assertEqual(self.tick(NOW + 120, sentinel=sentinel([old], now=NOW + 120)), 0)

    def test_conditions_and_quiet_period(self):
        self.save(conditions=[{'field': 'group', 'op': 'in', 'value': self.servers}, {'field': 'severity', 'op': 'at_least', 'value': 'critical'}], cooldown=60)
        self.tick(sentinel=sentinel([]))
        incs = [incident('agent:WEB01', 'WEB01', first=NOW), incident('agent:DC01', 'DC01', 'warning', first=NOW),
                incident('agent:FS01', 'FS01', first=NOW)]
        self.assertEqual(self.tick(NOW + 60, sentinel=sentinel(incs, now=NOW + 60)), 1)     # only FS01: server and critical
        again = incs + [incident('FS01:cpu', 'FS01 cpu', first=NOW + 100)]
        self.assertEqual(self.tick(NOW + 120, sentinel=sentinel(again, now=NOW + 120)), 0)  # FS01 is in its quiet period

    def test_metric_must_last(self):
        self.save(trigger={'type': 'metric', 'metric': 'disk', 'op': 'above', 'value': 90, 'minutes': 10})
        self.assertEqual(self.tick(), 0)
        self.assertEqual(self.tick(NOW + 300), 0)
        self.assertEqual(self.tick(NOW + 600), 1)                           # FS01 D: has been at 95% for 10 minutes
        self.assertIn('Fullest disk above 90% on FS01', self.sent[0][1])
        self.assertEqual(self.tick(NOW + 900), 0)                           # once per streak
        calm = sentinel(hosts=[{'name': 'FS01', 'disks': {'D:': 50}}], now=NOW + 960)
        self.tick(NOW + 960, sentinel=calm)
        self.tick(NOW + 1000)
        self.assertEqual(self.tick(NOW + 1600), 1)                          # a new streak fires again

    def test_device_joined(self):
        self.save(trigger={'type': 'device_joined', 'group': self.servers}, actions=[{'type': 'tag', 'tag': 'Managed'}])
        self.assertEqual(self.tick(), 0)
        hxgroups.apply('group_add', {'id': self.servers, 'hosts': ['WEB01']}, ME)
        self.assertEqual(self.tick(NOW + 60), 1)
        self.assertEqual(hxgroups.snapshot()['devices']['WEB01']['tags'], ['Managed'])
        self.assertEqual(self.tick(NOW + 120), 0)

    def test_schedule(self):
        t = {'type': 'schedule', 'every': 'daily', 'time': '08:00', 'days': [4]}          # Fridays
        self.assertEqual(A.schedule_slot(t, NOW, 'UTC'), '2027-01-15T08:00')
        self.assertEqual(A.schedule_slot(t, NOW + 29 * 60, 'UTC'), '2027-01-15T08:00')
        self.assertIsNone(A.schedule_slot(t, NOW + 31 * 60, 'UTC'))                       # never long after its time
        self.assertIsNone(A.schedule_slot(dict(t, days=[0]), NOW, 'UTC'))
        self.assertIsNone(A.schedule_slot(t, NOW, 'America/New_York'))                    # 03:00 there
        self.assertEqual(A.schedule_slot(dict(t, every='hourly', time='00:30'), NOW + 45 * 60, 'UTC'), '2027-01-15T08:30')
        self.save(trigger=dict(t, group=self.servers), actions=[{'type': 'check', 'check': 'device_health'}, {'type': 'notify', 'severity': 'info'}])
        self.assertEqual(self.tick(NOW + 60), 2)                            # once per device of the group
        self.assertEqual(self.tick(NOW + 120), 0)                           # once per slot

    def test_vulnerability(self):
        def vulns(*rows):
            return {'enabled': True, 'cves': [{'cve': c, 'level': lvl, 'kev': kev, 'hosts': [{'host': h, 'package': 'openssl', 'installed': '3.0.1', 'fixed': '3.0.2'}]}
                                              for c, lvl, kev, h in rows]}
        self.save(trigger={'type': 'vulnerability', 'min_level': 'high', 'kev_only': True})
        self.assertEqual(self.tick(vulns=vulns(('CVE-2026-0001', 'critical', {'due': 'x'}, 'WEB01'))), 0)
        v = vulns(('CVE-2026-0001', 'critical', {'due': 'x'}, 'WEB01'), ('CVE-2026-0002', 'critical', None, 'WEB01'),
                  ('CVE-2026-0003', 'medium', {'due': 'x'}, 'WEB01'), ('CVE-2026-0004', 'high', {'due': 'x'}, 'DC01'))
        self.assertEqual(self.tick(NOW + 60, vulns=v), 1)
        self.assertIn('CVE-2026-0004 on DC01', self.sent[0][1])
        self.assertIn('Fixed in 3.0.2', self.sent[0][1])

    def test_flood_is_limited(self):
        self.save()
        self.tick(sentinel=sentinel([]))
        many = [incident('svc:%d' % i, 'Endpoint %d' % i, first=NOW) for i in range(30)]
        self.assertEqual(self.tick(NOW + 60, sentinel=sentinel(many, now=NOW + 60)), A.MAX_EVENTS_PER_RUN)
        self.assertEqual(A.snapshot(NOW + 60)['runs'][-1]['outcome'], 'limited')


class Approvals(Base):
    def workflow(self, **a):
        act = {'type': 'approval', 'kind': 'script', 'script': '0123456789abcdef', 'script_name': 'Clear temp', 'timeout': 300}
        act.update(a)
        return self.save(actions=[act])

    def request(self):
        self.tick(sentinel=sentinel([]))
        self.tick(NOW + 60, sentinel=sentinel([incident('agent:FS01', 'FS01', first=NOW)], now=NOW + 60))
        return A.snapshot(NOW + 60)['approvals']

    def test_requests_wait_for_a_person(self):
        self.workflow()
        pending = self.request()
        self.assertEqual(len(pending), 1)
        a = pending[0]
        self.assertEqual((a['kind'], a['device'], a['state']), ('script', 'FS01', 'pending'))
        self.assertEqual(a['params'], {'script': '0123456789abcdef', 'script_name': 'Clear temp', 'timeout': 300})
        r = A.apply('approval_approve', {'id': a['id']}, ME, now=NOW + 120)['approval']
        self.assertEqual((r['state'], r['actor']), ('approved', ME))
        with self.assertRaises(A.Error):
            A.apply('approval_approve', {'id': a['id']}, ME, now=NOW + 130)          # only once
        A.apply('approval_result', {'id': a['id'], 'ok': True, 'message': 'Script run started'}, ME, now=NOW + 140)
        d = A.snapshot(NOW + 140)['decided'][0]
        self.assertEqual((d['state'], d['result']), ('done', 'Script run started'))

    def test_same_request_is_not_repeated(self):
        self.workflow()
        self.request()
        self.tick(NOW + 120, sentinel=sentinel([incident('agent:FS01', 'FS01', first=NOW + 100)], now=NOW + 120))
        self.assertEqual(len(A.snapshot(NOW + 120)['approvals']), 1)

    def test_reject_and_expire(self):
        self.workflow(kind='snapshot', expires_hours=1)
        a = self.request()[0]
        A.apply('approval_reject', {'id': a['id'], 'reason': 'Not now'}, ME, now=NOW + 70)
        with self.assertRaises(A.Error):
            A.apply('approval_approve', {'id': a['id']}, ME, now=NOW + 80)
        A.apply('workflow_save', {'id': 1, 'workflow': {'name': 'Test', 'trigger': {'type': 'incident'}, 'cooldown': 0,
                                                       'actions': [{'type': 'approval', 'kind': 'patch', 'expires_hours': 1}]}}, ME, now=NOW + 80)
        self.tick(NOW + 90, sentinel=sentinel([incident('agent:DC01', 'DC01', first=NOW + 85)], now=NOW + 90))
        b = A.snapshot(NOW + 90)['approvals'][0]
        self.assertEqual(b['params'], {'reboot': 'never'})
        self.tick(NOW + 90 + 3700, sentinel=sentinel([], now=NOW + 3790))
        with self.assertRaises(A.Error):
            A.apply('approval_approve', {'id': b['id']}, ME, now=NOW + 3800)
        states = {x['id']: x['state'] for x in A.snapshot(NOW + 3800)['decided']}
        self.assertEqual(states, {a['id']: 'rejected', b['id']: 'expired'})

    def test_no_action_reaches_a_device(self):
        # The engine has no code path that runs a script, installs updates or takes a snapshot. The only path to a
        # device is an auto-fix playbook, run by the separate runner (hxautomation fixes) through the Script Library
        # socket: tests/test_smart_alerting.py covers when it may run.
        src = (ROOT / 'src/common/hxautomation.py').read_text()
        for word in ('scripts/api/start', 'patches/api/install', 'proxmox_request', 'subprocess', 'urllib.request'):
            self.assertNotIn(word, src)
        # A ticket (HX AUTOMATION 1.1) is HyperX RMM data, like a tag or an incident: it never reaches the device.
        self.assertEqual(A.ACTIONS, ('notify', 'incident', 'tag', 'group', 'check', 'approval', 'playbook', 'ticket'))
        run = src[src.index('def run(now=None'):src.index('def log_run(')]
        self.assertNotIn('run_fixes', run); self.assertNotIn('broker', run)


class Incidents(Base):
    def test_open_close_and_sentinel(self):
        self.save(actions=[{'type': 'incident', 'level': 'critical'}, {'type': 'notify', 'severity': 'warning'}])
        self.tick(sentinel=sentinel([]))
        self.tick(NOW + 60, sentinel=sentinel([incident('agent:FS01', 'FS01', first=NOW)], now=NOW + 60))
        obs = A.sentinel_observations(NOW + 60)
        self.assertEqual(obs, [('automation:1:FS01', 'FS01', 'critical', 'Test: Incident opened: FS01')])
        self.assertIn('Opened a critical incident', self.sent[0][1])
        iid = A.snapshot(NOW + 60)['incidents'][0]['id']
        A.apply('incident_close', {'id': iid}, ME, now=NOW + 120)
        self.assertEqual(A.sentinel_observations(NOW + 130)[0][2], 'healthy')     # Sentinel resolves its copy
        self.assertEqual(A.sentinel_observations(NOW + 90000), [])


def jrow(seq, event, data, hosts=()):
    return {'seq': seq, 'event': event, 'created': NOW, 'hosts': list(hosts), 'data': data}


class ServerEvents(Base):
    """HX AUTOMATION 1.1: the 'event' trigger (webhook journal) and the 'ticket' action."""

    def test_validation(self):
        self.assertEqual(A.clean_trigger({'type': 'event', 'event': 'device.offline'}, {}), {'type': 'event', 'event': 'device.offline'})
        self.assertEqual(A.clean_trigger({'type': 'event', 'event': 'patch_run.finished'}, {}),
                         {'type': 'event', 'event': 'patch_run.finished', 'failed_only': True})
        for bad in ({'type': 'event'}, {'type': 'event', 'event': 'incident.opened'}, {'type': 'event', 'event': 'patch_run.finished', 'failed_only': 'yes'}):
            with self.assertRaises(A.Error):
                A.clean_trigger(bad, {})
        self.assertEqual(A.clean_action({'type': 'ticket'}, {}), {'type': 'ticket', 'priority': 'normal', 'subject': ''})
        with self.assertRaises(A.Error):
            A.clean_action({'type': 'ticket', 'priority': 'asap'}, {})

    def test_baseline_then_new_events_only(self):
        self.save(trigger={'type': 'event', 'event': 'device.offline'})
        old = [jrow(1, 'device.offline', {'device': 'DC01', 'status': 'Agent offline'}, ['DC01'])]
        self.assertEqual(self.tick(events=old), 0)            # what is already in the journal is the baseline
        new = old + [jrow(2, 'device.online', {'device': 'DC01'}, ['DC01']),
                     jrow(3, 'device.offline', {'device': 'FS01', 'status': 'Agent offline'}, ['FS01'])]
        self.assertEqual(self.tick(NOW + 60, events=new), 1)
        self.assertIn('FS01 went offline', self.sent[0][1])
        self.assertEqual(self.tick(NOW + 120, events=new), 0)  # once per event

    def test_patch_runs_failed_only_and_severities(self):
        self.save(trigger={'type': 'event', 'event': 'patch_run.finished'})
        self.tick(events=[])
        rows = [jrow(1, 'patch_run.finished', {'host': 'WEB01', 'state': 'done'}, ['WEB01']),
                jrow(2, 'patch_run.finished', {'host': 'FS01', 'state': 'failed', 'message': 'dpkg lock'}, ['FS01'])]
        self.assertEqual(self.tick(NOW + 60, events=rows), 1)
        self.assertIn('Patch run on FS01 failed (failed)', self.sent[0][1])
        self.assertEqual(A.event_item('certificate.expiring', {'name': 'www', 'days': 3, 'level': 'cert.expiring'}, [])[0], 'critical')
        self.assertEqual(A.event_item('certificate.expiring', {'name': 'www', 'days': 20, 'level': 'cert.expiring'}, [])[0], 'warning')
        self.assertEqual(A.event_item('av.detection', {'host': 'FS01', 'severity': 'critical', 'name': 'EICAR'}, ['FS01'])[:2],
                         ('critical', 'Threat on FS01: EICAR'))
        self.assertIsNone(A.event_item('device.offline', {}, []))

    def test_reads_the_webhook_journal(self):
        import hxwebhooks
        with mock.patch.object(hxwebhooks, 'DB', self.dir / 'webhooks' / 'webhooks.sqlite3'):
            self.assertEqual(hxwebhooks.emit('device.enrolled', {'device': 'WEB02'}, ['WEB02']), 0)   # no store yet: nothing kept
            self.save(trigger={'type': 'event', 'event': 'device.enrolled'})
            self.tick()                                                                             # makes the store
            hxwebhooks.emit('device.enrolled', {'device': 'WEB01', 'platform': 'linux'}, ['WEB01'])
            self.assertEqual(self.tick(NOW + 60), 1)
            self.assertIn('WEB01 enrolled', self.sent[0][1])
            self.assertEqual(self.tick(NOW + 120), 0)

    def test_ticket_action(self):
        import hxpsa
        with mock.patch.object(hxpsa, 'DB', self.dir / 'psa' / 'psa.sqlite3'), mock.patch.object(hxpsa, '_client_of_device', lambda h: 1), \
                mock.patch.object(hxpsa, '_clients', lambda: ({1: {'id': 1, 'name': 'Default', 'sites': []}}, {})):
            self.save(trigger={'type': 'event', 'event': 'help.requested'}, actions=[{'type': 'ticket', 'priority': 'high'}])
            self.tick(events=[])
            rows = [jrow(1, 'help.requested', {'host': 'FS01', 'user': 'ann', 'subject': 'Printer jammed', 'urgency': 'normal'}, ['FS01']),
                    jrow(2, 'help.requested', {'user': 'bob', 'subject': 'No device'}, [])]
            self.tick(NOW + 60, events=rows)
            runs = {r['device']: r for r in A.snapshot(NOW + 60)['runs']}
            self.assertIn('Opened ticket 1 for FS01', json.dumps(runs['FS01']))
            self.assertIn('No device for a ticket', json.dumps(runs[None]))
            again = rows + [jrow(3, 'help.requested', {'host': 'FS01', 'user': 'ann', 'subject': 'Printer jammed', 'urgency': 'normal'}, ['FS01'])]
            self.tick(NOW + 120, events=again)
            self.assertIn('is still open', json.dumps(A.snapshot(NOW + 120)['runs'][0]))
            with hxpsa.db() as c:
                t = c.execute('SELECT * FROM tickets').fetchall()
            self.assertEqual(len(t), 1)
            self.assertEqual((t[0]['device'], t[0]['priority'], t[0]['created_by']), ('FS01', 'high', 'Automation: Test'))

    def test_templates_are_valid_workflows(self):
        import shutil, subprocess
        if not shutil.which('node'):
            self.skipTest('node not installed')
        js = (ROOT / 'src/ops/web/automation.js').read_text()
        block = js[js.index('const TEMPLATES = ['):js.index('];', js.index('const TEMPLATES = [')) + 2]
        out = subprocess.run(['node', '-e', block + 'console.log(JSON.stringify(TEMPLATES))'], capture_output=True, text=True, timeout=30)
        templates = json.loads(out.stdout)
        self.assertGreaterEqual(len(templates), 6)
        for t in templates:
            wf = A.clean(dict(t, enabled=True, tz='UTC', conditions=[], match='all'), {}, {})
            self.assertEqual(wf['name'], t['name'])
        self.assertEqual({t['trigger'].get('event') for t in templates if t['trigger']['type'] == 'event'} - set(A.EVENT_TRIGGERS), set())

    def test_simulate_explains(self):
        r = A.apply('simulate', {'workflow': {'name': 'X', 'trigger': {'type': 'event', 'event': 'av.detection'}, 'actions': [{'type': 'notify'}]}}, ME, now=NOW)
        self.assertEqual(r['matches'], 0)
        self.assertIn('as they happen', r['note'])


class Simulate(Base):
    def test_changes_nothing(self):
        wf = {'name': 'Hot', 'trigger': {'type': 'metric', 'metric': 'disk', 'value': 90, 'minutes': 30}, 'actions': [{'type': 'notify'}]}
        with mock.patch.object(A, 'read_json', lambda name: sentinel() if name == 'sentinel.json' else {}):
            r = A.apply('simulate', {'workflow': wf}, ME, now=NOW)
        self.assertEqual(r['matches'], 1)
        self.assertEqual(r['events'][0]['device'], 'FS01')
        self.assertEqual(self.sent, [])
        self.assertFalse(A.DB.exists())

    def test_cli(self):
        self.save(name='Listed')
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(A.main(['list']), 0)
            self.assertEqual(A.main(['approvals']), 0)
        self.assertIn('Listed', out.getvalue())


class Wiring(unittest.TestCase):
    def test_dashboard_serves_and_loads_the_files(self):
        ops = (ROOT / 'src/ops/ops4.py').read_text()
        index = (ROOT / 'src/ops/web/index.html').read_text()
        for f in ('automation.js', 'automation.css'):
            self.assertIn("FILES['/%s']" % f, ops)
            self.assertTrue((ROOT / 'src/ops/web' / f).is_file())
            self.assertRegex(index, r'/%s\?v=' % re.escape(f))
        self.assertIn('data-tab="automation"', index)
        self.assertIn('<section id="automation"', index)

    def test_changes_only_by_administrators(self):
        ops = (ROOT / 'src/ops/ops4.py').read_text()
        post = ops[ops.index('    def do_POST(self):'):ops.index('    def do_GET(self):')]
        self.assertLess(post.index('hxrbac.gate(actor'), post.index("'/api/automation'"))
        self.assertIn('X-HX-Automation', ops)
        js = (ROOT / 'src/ops/web/automation.js').read_text()
        self.assertIn('data-hx-change', js)

    def test_engine_and_store(self):
        import provision
        self.assertIn('hyperx-rmm-automation.timer', provision.SERVICES)
        self.assertIn('hxops-automation', provision.GROUPS)
        self.assertEqual(provision.DIRS[provision.VAR / 'automation'], ('root', 'hxops-automation', 0o2770))
        ops = (ROOT / 'packaging/systemd/hyperx-rmm-ops.service').read_text()
        self.assertIn('hxops-automation', ops)
        self.assertIn('/var/lib/hyperx-rmm/automation', ops)
        sentinel = (ROOT / 'src/ops/sentinel/collector.py').read_text()
        self.assertIn('hxautomation.sentinel_observations', sentinel)


if __name__ == '__main__':
    unittest.main()
