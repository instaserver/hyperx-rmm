"""Outbound webhooks (src/common/hxwebhooks.py) and the events the collectors send."""
import ipaddress, json, pathlib, sys, tempfile, time, unittest
import helpers
from helpers import ROOT
import hxapi, hxgroups, hxnotify, hxwebhooks

FLEET = {'agents': [{'name': 'FS01', 'kind': 'windows'}, {'name': 'DC01', 'kind': 'windows'}]}


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        hxwebhooks.DB = self.dir / 'hooks' / 'webhooks.sqlite3'
        hxgroups.DB = self.dir / 'groups.sqlite3'
        hxgroups.FLEET = self.dir / 'agent-fleet.json'
        hxgroups.FLEET.write_text(json.dumps(FLEET))
        self.gid = hxgroups.apply('group_save', {'name': 'File servers', 'kind': 'static', 'members': ['FS01']}, 'admin')['id']

    def hook(self, name='SIEM', events=None, scope=None, url='https://hooks.example.com/hx'):
        return hxwebhooks.save_hook({'name': name, 'url': url, 'events': events or ['incident.opened', 'patch_run.finished'],
                                     'scope': scope or {'all': True}}, 'admin')


class Addresses(unittest.TestCase):
    def test_clean_url(self):
        self.assertEqual(hxwebhooks.clean_url(' https://hooks.example.com/a?b=1 '), 'https://hooks.example.com/a?b=1')
        for bad in ('http://hooks.example.com', 'https://user:pw@hooks.example.com', 'https://127.0.0.1/x', 'https://[::1]/x',
                    'https://169.254.169.254/latest', 'ftp://x', '', 'https://hooks.example.com/a#frag'):
            with self.assertRaises(hxwebhooks.Error, msg=bad):
                hxwebhooks.clean_url(bad)

    def test_blocked(self):
        for a in ('127.0.0.1', '::1', '169.254.169.254', 'fe80::1', '0.0.0.0', '224.0.0.1', '::ffff:127.0.0.1', 'fd00:ec2::254'):
            self.assertTrue(hxwebhooks.blocked(ipaddress.ip_address(a)), a)
        for a in ('192.0.2.10', '198.51.100.7', '2001:db8::1'):
            self.assertFalse(hxwebhooks.blocked(ipaddress.ip_address(a)), a)

    def test_resolve_refuses_loopback(self):
        with self.assertRaises(OSError):
            hxwebhooks.resolve_safe('localhost', 443)

    def test_signature_matches_the_notification_webhook(self):
        body = b'{"a":1}'
        self.assertEqual(hxwebhooks.sign('s3cret', 1700000000, body), hxnotify.sign('s3cret', 1700000000, body))

    def test_incident_host(self):
        self.assertEqual(hxwebhooks.incident_host('agent:FS01'), 'FS01')
        self.assertEqual(hxwebhooks.incident_host('FS01:disk:/var'), 'FS01')
        self.assertEqual(hxwebhooks.incident_host('patch:DC01'), 'DC01')
        self.assertIsNone(hxwebhooks.incident_host('cluster:quorum'))
        self.assertIsNone(hxwebhooks.incident_host('probe:abc'))
        self.assertEqual(hxwebhooks.incident_event('Opened: x'), 'incident.opened')
        self.assertEqual(hxwebhooks.incident_event('Resolved: x'), 'incident.resolved')


class Receivers(Base):
    def test_secret_shown_once_and_address_kept(self):
        h, secret = self.hook()
        self.assertTrue(secret.startswith('whsec_'))
        self.assertNotIn('url', h); self.assertNotIn('secret', h)
        self.assertEqual(h['host'], 'hooks.example.com')
        h2, again = hxwebhooks.save_hook({'id': h['id'], 'name': 'SIEM', 'url': '', 'events': ['incident.opened'], 'scope': {'all': True}}, 'admin')
        self.assertIsNone(again)
        self.assertEqual(h2['host'], 'hooks.example.com')
        _, rotated = hxwebhooks.save_hook({'id': h['id'], 'name': 'SIEM', 'events': ['incident.opened'], 'scope': {'all': True}, 'rotate': True}, 'admin')
        self.assertNotEqual(rotated, secret)

    def test_emit_respects_events_and_scope(self):
        a, _ = self.hook('All')
        b, _ = self.hook('Files', scope={'groups': [self.gid]})
        c, _ = self.hook('Findings', events=['finding.opened'])
        self.assertEqual(hxwebhooks.emit('incident.opened', {'k': 1}, ['DC01']), 1)       # only "All"
        self.assertEqual(hxwebhooks.emit('incident.opened', {'k': 2}, ['FS01']), 2)       # "All" and "Files"
        self.assertEqual(hxwebhooks.emit('incident.opened', {'k': 3}, []), 1)             # no device: every-device receivers only
        self.assertEqual(hxwebhooks.emit('nonsense', {}, []), 0)
        with hxwebhooks.db() as con:
            rows = con.execute('SELECT hook, body FROM outbox').fetchall()
        self.assertEqual(sorted(r['hook'] for r in rows), sorted([a['id'], a['id'], b['id'], a['id']]))
        body = json.loads(rows[0]['body'])
        self.assertEqual(set(body), {'id', 'event', 'created', 'server', 'data'})

    def test_emit_without_receivers_never_fails(self):
        self.assertEqual(hxwebhooks.emit('incident.opened', {}, ['FS01']), 0)
        self.assertFalse(hxwebhooks.DB.exists())

    def test_deliver_and_retry(self):
        h, secret = self.hook()
        hxwebhooks.emit('incident.opened', {'k': 1}, ['FS01'])
        seen = []

        def down(url, sec, event, did, body):
            seen.append((url, sec, event, did)); return False, 'HTTP 502'
        self.assertEqual(hxwebhooks.deliver(post_fn=down), (0, 1))
        self.assertEqual(seen[0][:3], ('https://hooks.example.com/hx', secret, 'incident.opened'))
        self.assertEqual(hxwebhooks.deliver(post_fn=down), (0, 0))            # waits for the back-off
        self.assertEqual(hxwebhooks.deliver(now=time.time() + 60, post_fn=lambda *a: (True, 'HTTP 204')), (1, 0))
        self.assertEqual(hxwebhooks.hooks()[0]['last_status'], 'HTTP 204')
        self.assertEqual(hxwebhooks.hooks()[0]['waiting'], 0)

    def test_gives_up(self):
        self.hook()
        hxwebhooks.emit('incident.opened', {}, [], now=time.time() - 2 * 86400)
        hxwebhooks.deliver(post_fn=lambda *a: (False, 'timed out'))
        self.assertEqual(hxwebhooks.recent()[0]['state'], 'failed')

    def test_post_signs_and_does_not_follow_redirects(self):
        sent = {}

        class Conn:
            def request(self, method, path, body, headers): sent.update(method=method, path=path, body=body, headers=headers)
            def getresponse(self):
                class R:
                    status = 302
                    def read(self, n): return b'secret body'
                return R()
            def close(self): pass
        ok, status = hxwebhooks.post('https://hooks.example.com/a?x=1', 'k', 'ping', 'd1', b'{}', now=100, connect=lambda h, p: Conn())
        self.assertFalse(ok)
        self.assertIn('redirects are not followed', status)
        self.assertNotIn('secret body', status)
        self.assertEqual(sent['path'], '/a?x=1')
        self.assertEqual(sent['headers']['X-HyperX-Signature'], hxwebhooks.sign('k', 100, b'{}'))
        self.assertEqual(sent['headers']['X-HyperX-Timestamp'], '100')
        for name in ('Event', 'Delivery', 'Timestamp', 'Signature'):   # HX RMM 2.0 names, and the 1.x ones for older receivers
            self.assertEqual(sent['headers']['X-HX-' + name], sent['headers']['X-HyperX-' + name])


class Events(Base):
    def test_vulnerability_findings(self):
        sys.path.insert(0, str(ROOT / 'src' / 'ops' / 'vuln'))
        import hxvuln, sqlite3
        con = sqlite3.connect(':memory:')
        con.execute('CREATE TABLE findings(host,cve,package,resolved_at)')
        now = 1000.0
        con.execute('INSERT INTO findings VALUES(?,?,?,?)', ('DC01', 'CVE-2026-0009', 'openssl', now))
        rows = [{'cve': 'CVE-2026-0001', 'level': 'high', 'hosts': [{'host': 'FS01', 'package': 'curl', 'first_seen': now, 'fix': {'text': 'Update curl'}},
                                                                     {'host': 'DC01', 'package': 'curl', 'first_seen': now - 10}]}]
        got = []
        hxvuln.webhooks(con, rows, now, emit=lambda e, d, h, n: got.append((e, d.get('cve'), h)))
        self.assertEqual(got, [('finding.opened', 'CVE-2026-0001', ['FS01']), ('finding.resolved', 'CVE-2026-0009', ['DC01'])])

    def test_wiring(self):
        self.assertIn("webhooks(changes,now,registered,result.get('incidents'))", (ROOT / 'src/ops/sentinel/collector.py').read_text())
        self.assertIn('announce()', (ROOT / 'src/command/api_access.py').read_text())
        pc = (ROOT / 'src/command/patch_center.py').read_text()
        self.assertIn("webhook('patch_run.queued'", pc)
        self.assertIn("webhook('patch_run.finished'", pc)


class Retry(Base):
    def test_failed_delivery_can_be_sent_again(self):
        hook, _ = self.hook()
        hxwebhooks.emit('incident.opened', {'key': 'probe:FS01'}, ['FS01'], now=1000.0)
        with hxwebhooks.db(True) as c:
            c.execute("UPDATE outbox SET state='failed', attempts=14, last_status='HTTP 500'")
        self.assertEqual(hxwebhooks.hooks()[0]['failed'], 1)
        did = hxwebhooks.recent()[0]['id']
        self.assertEqual(hxwebhooks.retry(did, now=5000.0), 1)
        r = hxwebhooks.recent()[0]
        self.assertEqual((r['state'], r['attempts'], r['next_at']), ('pending', 0, 5000.0))
        with self.assertRaises(hxwebhooks.Error):     # not failed any more
            hxwebhooks.retry(did)
        sent = []
        self.assertEqual(hxwebhooks.deliver(now=5000.0, post_fn=lambda *a: sent.append(a) or (True, 'HTTP 200')), (1, 0))
        self.assertEqual(len(sent), 1)

    def test_retry_every_failed_one_of_a_receiver(self):
        hook, _ = self.hook()
        for i in range(3):
            hxwebhooks.emit('incident.opened', {'key': 'probe:FS0%d' % i}, ['FS01'], now=1000.0 + i)
        with hxwebhooks.db(True) as c:
            c.execute("UPDATE outbox SET state='failed'")
        self.assertEqual(hxwebhooks.retry(hook=hook['id'], now=5000.0), 3)
        self.assertEqual(hxwebhooks.retry(hook=hook['id'], now=5000.0), 0)
        for bad in ({}, {'did': 'x' * 32}, {'hook': '../etc'}):
            with self.assertRaises(hxwebhooks.Error):
                hxwebhooks.retry(bad.get('did'), bad.get('hook'))

    def test_wired_to_the_page(self):
        self.assertIn("'api/webhook_retry'", (ROOT / 'src/command/api_access.py').read_text())
        self.assertIn("act('webhook_retry'", (ROOT / 'src/ops/web/api.js').read_text())


class DeviceAndAlertEvents(Base):
    """HX API ACCESS 1.1.0: device.*, alert.acknowledged and emit_once."""
    def outbox(self):
        with hxwebhooks.db() as c:
            return [(r['event'], json.loads(r['body'])['data']) for r in c.execute('SELECT event, body FROM outbox ORDER BY rowid')]

    def test_device_event(self):
        self.assertEqual(hxwebhooks.device_event('agent:FS01', 'Opened: offline / stale'), 'device.offline')
        self.assertEqual(hxwebhooks.device_event('agent:FS01', 'Resolved: online'), 'device.online')
        self.assertIsNone(hxwebhooks.device_event('agent:FS01', 'Severity changed: offline / stale'))
        self.assertIsNone(hxwebhooks.device_event('FS01:cpu', 'Opened: 95%'))
        self.assertIsNone(hxwebhooks.device_event('agent:fs 01', 'Opened: x'))

    def test_emit_once(self):
        self.hook(events=['approval.requested'])
        self.assertEqual(hxwebhooks.emit_once('approval:1', 'approval.requested', {'id': 1}), 1)
        self.assertEqual(hxwebhooks.emit_once('approval:1', 'approval.requested', {'id': 1}), 0)
        self.assertEqual(hxwebhooks.emit_once('approval:2', 'approval.requested', {'id': 2}), 1)
        later = time.time() + (hxwebhooks.SEEN_DAYS + 1) * 86400
        self.assertEqual(hxwebhooks.emit_once('approval:1', 'approval.requested', {'id': 1}, now=later), 1)   # forgotten after SEEN_DAYS

    def test_emit_once_without_receivers(self):
        self.assertEqual(hxwebhooks.emit_once('x', 'approval.requested', {}), 0)
        self.assertFalse(hxwebhooks.DB.exists())

    def test_device_changes(self):
        self.hook(events=['device.enrolled'])
        self.assertEqual(hxwebhooks.device_changes(['FS01', 'DC01']), ([], []))           # first look: remembered only
        self.assertEqual(hxwebhooks.device_changes([]), ([], []))                         # unreadable: nothing removed
        self.assertEqual(hxwebhooks.device_changes(['FS01', 'DC01', 'WEB01']), (['WEB01'], []))
        self.assertEqual(hxwebhooks.device_changes(['FS01', 'WEB01', 'bad name']), ([], ['DC01']))
        self.assertEqual(hxwebhooks.device_changes(['FS01', 'WEB01']), ([], []))

    def collector(self):
        for d in ('src/ops', 'src/ops/sentinel'):
            sys.path.insert(0, str(ROOT / d))
        sys.modules.pop('collector', None)
        import collector
        return collector

    def test_collector_events(self):
        self.hook(events=['device.offline', 'device.online', 'device.enrolled', 'device.removed', 'alert.acknowledged'])
        C = self.collector()
        C.webhooks([], 1000.0, {'FS01': 'windows'}, [])                                    # remembers FS01
        ack = {'by': 'admin @ 192.0.2.10', 'at': 1005.0, 'note': 'Looking'}
        inc = [{'key': 'FS01:cpu', 'subject': 'FS01 cpu', 'level': 'warning', 'message': '95%', 'first': 900.0, 'ack': ack},
               {'key': 'DC01:cpu', 'subject': 'DC01 cpu', 'level': 'warning', 'message': '91%', 'first': 900.0, 'ack': None}]
        C.webhooks([('agent:FS01', 'FS01', 'critical', 'Opened: offline / stale'), ('agent:OLD01', 'OLD01', 'critical', 'Opened: x')],
                   1010.0, {'FS01': 'windows', 'DC01': 'linux'}, inc)
        C.webhooks([('agent:FS01', 'FS01', 'healthy', 'Resolved: online')], 1070.0, {'FS01': 'windows', 'DC01': 'linux'}, inc)
        got = [(e, d.get('device')) for e, d in self.outbox()]
        self.assertEqual(got, [('device.offline', 'FS01'), ('device.enrolled', 'DC01'), ('alert.acknowledged', 'FS01'), ('device.online', 'FS01')])
        data = dict(self.outbox())
        self.assertEqual(data['device.enrolled']['platform'], 'linux')
        self.assertEqual((data['alert.acknowledged']['by'], data['alert.acknowledged']['note']), ('admin @ 192.0.2.10', 'Looking'))
        self.assertEqual(data['device.offline']['status'], 'offline / stale')

    def test_approval_requests_are_announced_by_command(self):
        sys.path.insert(0, str(ROOT / 'src' / 'command'))
        import api_access
        hxapi.DB = self.dir / 'api.sqlite3'
        self.hook(events=['approval.requested'])
        t, _ = hxapi.create_token({'name': 'Automation', 'role': 'request', 'days': 30, 'scope': {'all': True}}, 'admin', ['192.0.2.0/24'])
        view = {'hosts': [{'name': 'FS01', 'pending': []}], 'updates': [], 'runs': []}
        hxapi.create_request(t, {'kind': 'patch.reboot', 'params': {'host': 'FS01'}}, '192.0.2.10', None, view)
        self.assertEqual(api_access.announce(), 1)
        self.assertEqual(api_access.announce(), 0)
        self.assertEqual(self.outbox()[0][0], 'approval.requested')


if __name__ == '__main__':
    unittest.main()
