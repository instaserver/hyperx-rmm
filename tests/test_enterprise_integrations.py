"""Enterprise integrations: SIEM export (syslog CEF/JSON), ticketing (Jira, ServiceNow, Zendesk, webhook) and the
read-only Intune and Entra ID device sync. No SIEM, ticketing system or Microsoft tenant needed: a local TCP server
stands in for the SIEM and fake HTTP openers for the APIs."""
import base64, hashlib, hmac, io, json, os, pathlib, socket, socketserver, tempfile, threading, time, unittest, urllib.error
from unittest import mock
import helpers

helpers.load_settings({'ops_url': 'https://ops.example.com', 'server_name': 'RMM01'})
import hxaudit  # noqa: E402
import siem_export as SX  # noqa: E402
import ticketing as TK  # noqa: E402
import intune_sync as IN  # noqa: E402

SENTINEL = {'incidents': [{'key': 'agent:WS01:offline', 'subject': 'WS01', 'level': 'critical', 'message': 'Agent has not reported for 9 minutes', 'first': 1765900000.0, 'observation': 'current'},
                          {'key': 'backup:105', 'subject': 'VM 105', 'level': 'warning', 'message': 'Newest backup is 30 hours old', 'first': 1765800000.0, 'observation': 'maintenance'}],
            'events': [{'id': 7, 'ts': 1765900000.0, 'key': 'agent:WS01:offline', 'subject': 'WS01', 'level': 'critical', 'message': 'Agent offline'},
                       {'id': 8, 'ts': 1765900100.0, 'key': 'agent:WS01:offline', 'subject': 'WS01', 'level': 'healthy', 'message': 'Agent back'}]}
VULNS = {'enabled': True, 'cves': [
    {'cve': 'CVE-2026-0001', 'level': 'critical', 'cvss': 9.8, 'kev': {'added': '2026-11-01'}, 'summary': 'Remote code execution in examplelib', 'package': 'examplelib',
     'fix': 'apt-get install --only-upgrade examplelib', 'refs': ['https://example.com/advisory'], 'accepted': False,
     'hosts': [{'host': 'APP01', 'package': 'examplelib', 'installed': '1.0', 'fixed': '1.1', 'accepted': None, 'due': 1766000000},
               {'host': 'WS01', 'package': 'examplelib', 'installed': '1.0', 'fixed': '1.1', 'accepted': None}]},
    {'cve': 'CVE-2026-0002', 'level': 'medium', 'cvss': 5.0, 'kev': None, 'summary': 'Info leak', 'accepted': False,
     'hosts': [{'host': 'APP01', 'package': 'other', 'installed': '2', 'fixed': None, 'accepted': None}]},
    {'cve': 'CVE-2026-0003', 'level': 'high', 'kev': None, 'accepted': True, 'hosts': [{'host': 'APP01', 'accepted': {'until': 1}}]}]}


class Temp(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        (self.dir / 'sentinel.json').write_text(json.dumps(SENTINEL))
        (self.dir / 'vulns.json').write_text(json.dumps(VULNS))
        self.patch(SX, DIR=self.dir, FILE=self.dir / 'siem.json', STATE=self.dir / 'siem-state.json', SENTINEL=self.dir / 'sentinel.json', VULN=self.dir / 'vulns.json')
        self.patch(TK, DIR=self.dir, FILE=self.dir / 'ticketing.json', TICKETS=self.dir / 'tickets.json', SENTINEL=self.dir / 'sentinel.json', VULN=self.dir / 'vulns.json')
        self.patch(IN, DIR=self.dir, FILE=self.dir / 'intune.json', RESULT=self.dir / 'intune-result.json')
        self.log = []

    def patch(self, mod, **kw):
        for k, v in kw.items():
            p = mock.patch.object(mod, k, v); p.start(); self.addCleanup(p.stop)

    def logger(self, who, text): self.log.append((who, text))


# ====================================================================================================== SIEM export
class SiemFormat(Temp):
    CFG = dict(host='siem.example.com', port=6514, transport='tls', format='cef', facility=16, sources=dict(audit=True, incidents=True, vulnerabilities=True), min_severity=0)

    def test_clean(self):
        c = SX.clean(dict(host='SIEM.Example.com', transport='tcp', port=514, format='json', sources=dict(audit=True)))
        self.assertEqual((c['host'], c['port'], c['transport'], c['format']), ('siem.example.com', 514, 'tcp', 'json'))
        self.assertEqual(c['sources'], dict(audit=True, incidents=False, vulnerabilities=False))
        self.assertIsNone(SX.clean(dict(host='h.example.com', transport='tcp', format='cef', sources=dict(audit=True), pin='a' * 64))['pin'])  # pin is TLS only
        for bad in (dict(host='a b', transport='tcp', format='cef', sources=dict(audit=True)), dict(host='h', transport='ftp', format='cef', sources=dict(audit=True)),
                    dict(host='h', transport='tcp', format='leef', sources=dict(audit=True)), dict(host='h', transport='tcp', format='cef', sources=dict(audit=False)),
                    dict(host='h', transport='tcp', port=70000, format='cef', sources=dict(audit=True)), dict(host='h;rm', transport='udp', format='cef', sources=dict(audit=True))):
            with self.assertRaises(SX.Problem): SX.clean(bad)

    def test_cef_escaping_and_syslog_header(self):
        ev = SX.audit_event(dict(seq=5, ts=1765900000123, service='identity', action='signin', actor='bad|user=x', client='192.0.2.10', target='admin',
                                 result='refused', detail='{"line":"a\\nb"}', origin='hxops-identity', hash='ab' * 32))
        self.assertEqual(ev['severity'], 8)  # a refused sign-in is a security event
        raw = SX.line(ev, self.CFG, 'rmm.example.com').decode()
        self.assertTrue(raw.endswith('\n')); self.assertEqual(raw.count('\n'), 1)
        self.assertTrue(raw.startswith('<%d>1 2025-12-16T' % (16 * 8 + 3)))
        self.assertIn(' rmm.example.com hyperx-rmm - audit - CEF:0|HyperX|HyperX RMM|', raw)
        self.assertIn('|identity.signin|', raw)
        self.assertIn('suser=bad|user\\=x', raw)  # = escaped in an extension value, | allowed there
        self.assertIn('src=192.0.2.10', raw); self.assertIn('cn1=5', raw); self.assertIn('cs4=' + 'ab' * 32, raw); self.assertIn('rt=1765900000123', raw)
        j = SX.line(ev, dict(self.CFG, format='json'), 'rmm').decode()
        body = json.loads(j.split(' - audit - ', 1)[1])
        self.assertEqual((body['event'], body['actor'], body['seq'], body['result']), ('identity.signin', 'bad|user=x', 5, 'refused'))
        self.assertEqual(SX._cef_head('a|b\\c'), 'a\\|b\\\\c')

    def test_severity_mapping(self):
        self.assertEqual([SX.syslog_severity(s) for s in (10, 9, 7, 5, 3, 0)], [2, 2, 3, 4, 5, 6])
        self.assertEqual(SX.audit_event(dict(seq=1, ts=1, service='command', action='x', result='ok'))['severity'], 3)
        self.assertEqual(SX.incident_event(SENTINEL['events'][0])['severity'], 9)
        self.assertEqual(SX.incident_event(SENTINEL['events'][0])['ext']['dhost'], 'WS01')
        c, h = VULNS['cves'][0], VULNS['cves'][0]['hosts'][0]
        self.assertEqual(SX.vuln_event(c, h)['severity'], 9)
        self.assertEqual(SX.vuln_event(dict(VULNS['cves'][1], kev={'x': 1}), h)['severity'], 8)  # known exploited raises it
        self.assertEqual(SX.vuln_event(c, h, resolved=True)['signature'], 'vulnerability.resolved')

    def test_udp_is_cut(self):
        ev = SX.test_event(); ev['ext']['msg'] = 'x' * 20000
        self.assertLessEqual(len(SX.line(ev, dict(self.CFG, transport='udp'), 'h')), SX.UDP_MAX + 1)


class SiemDelivery(Temp):
    def setUp(self):
        super().setUp()
        self.db = self.dir / 'audit.db'
        c = hxaudit.connect(self.db, write=True)
        for i in range(3): hxaudit.append(c, dict(service='command', action='bulk.run', actor='admin', client='192.0.2.10', target='APP0%d' % i), 'root')
        c.close()
        self.cfg = dict(SX.clean(dict(host='siem.example.com', transport='tcp', port=514, format='cef', sources=dict(audit=True, incidents=True, vulnerabilities=True))))
        SX._write(SX.FILE, self.cfg)
        self.sent = []

    def add(self, n=1):
        c = hxaudit.connect(self.db, write=True)
        for i in range(n): hxaudit.append(c, dict(service='identity', action='signin', actor='admin', result='failed'), 'hxops-identity')
        c.close()

    def connect(self, cfg, lines): self.sent += lines; return len(lines)

    def test_starts_with_new_events_and_never_skips(self):
        self.assertEqual(SX.run_once(connect=self.connect, audit_db=self.db), 0)  # first round: cursors at "now", nothing old is sent
        st = SX.state(); self.assertEqual(st['audit_seq'], 3); self.assertEqual(st['incident_id'], 8); self.assertEqual(len(st['vulns']), 3)
        self.add(2)
        ev = dict(SENTINEL['events'][1], id=9, level='critical', message='Disk full'); s = json.loads(json.dumps(SENTINEL)); s['events'].append(ev)
        (self.dir / 'sentinel.json').write_text(json.dumps(s))
        v = json.loads(json.dumps(VULNS)); v['cves'][1]['hosts'] = []; v['cves'][0]['hosts'].append(dict(host='DB01', package='examplelib', installed='1.0', accepted=None))
        (self.dir / 'vulns.json').write_text(json.dumps(v))
        # The SIEM is down: nothing is marked sent.
        def down(cfg, lines): raise SX.Problem('Cannot reach siem.example.com:514/tcp (connection refused)')
        self.assertEqual(SX.run_once(connect=down, audit_db=self.db), 0)
        st = SX.state(); self.assertEqual(st['audit_seq'], 3); self.assertIn('connection refused', st['last_error'])
        # Back: the backlog goes out, in order.
        self.assertEqual(SX.run_once(connect=self.connect, audit_db=self.db), 5)
        text = b''.join(self.sent).decode()
        self.assertEqual(text.count('|identity.signin|'), 2); self.assertIn('Disk full', text)
        self.assertIn('vulnerability.found', text); self.assertIn('DB01', text)
        self.assertIn('vulnerability.resolved', text); self.assertIn('CVE-2026-0002', text)
        st = SX.state(); self.assertEqual((st['audit_seq'], st['incident_id'], st['sent'], st['last_error']), (5, 9, 5, None))
        self.assertEqual(SX.run_once(connect=self.connect, audit_db=self.db), 0)  # nothing twice

    def test_backfill_and_minimum_severity(self):
        st = SX.start_cursors(self.cfg, SX.state(), backfill_days=7, audit_db=self.db)
        self.assertEqual(st['audit_seq'], 0); self.assertEqual(st['incident_id'], 6); self.assertEqual(st['vulns'], {})
        evs, new = SX.pending(dict(self.cfg, min_severity=5), st, audit_db=self.db)
        self.assertTrue(all(e['severity'] >= 5 for e in evs)); self.assertFalse(any(e['kind'] == 'audit' for e in evs))
        self.assertEqual(new['audit_seq'], 3)

    def test_source_off_resets_cursor(self):
        st = SX.start_cursors(dict(self.cfg, sources=dict(audit=False, incidents=True, vulnerabilities=False)), dict(SX.state(), audit_seq=2, vulns={}))
        self.assertIsNone(st['audit_seq']); self.assertIsNone(st['vulns'])

    def test_real_tcp(self):
        got = []

        class H(socketserver.StreamRequestHandler):
            def handle(self): got.append(self.rfile.read())
        srv = socketserver.TCPServer(('127.0.0.1', 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            cfg = dict(self.cfg, host='127.0.0.1', port=srv.server_address[1])
            self.assertEqual(SX.send(cfg, [SX.line(SX.test_event(), cfg, 'h')]), 1)
            for _ in range(100):
                if got: break
                time.sleep(0.02)
            self.assertIn(b'HyperX RMM test event', got[0])
        finally: srv.shutdown(); srv.server_close()
        with socket.socket() as s:
            s.bind(('127.0.0.1', 0)); port = s.getsockname()[1]
        with self.assertRaises(SX.Problem) as e: SX.send(dict(self.cfg, host='127.0.0.1', port=port), [b'x\n'])
        self.assertIn('connection refused', str(e.exception))

    def test_routes(self):
        with mock.patch.object(SX, 'audit_head', return_value=3), mock.patch.object(SX, 'audit_rows', return_value=[]):
            out = SX.handle('test', dict(host='siem.example.com', transport='udp', format='cef', sources=dict(audit=True)), 'admin', self.logger, self.connect)
            self.assertIn('UDP cannot confirm', out['note']); self.assertIn('CEF:0|HyperX', out['sample'])
            pub = SX.handle('save', dict(host='siem.example.com', transport='tcp', port=514, format='json', sources=dict(audit=True)), 'admin @ 192.0.2.10', self.logger)
        self.assertTrue(pub['enabled']); self.assertEqual(pub['format'], 'json'); self.assertEqual(SX.state()['audit_seq'], 3)
        self.assertEqual(oct(SX.FILE.stat().st_mode & 0o777), '0o600')
        self.sent.clear(); SX.handle('off', {}, 'admin', self.logger); self.assertFalse(SX.settings()['enabled']); self.assertIsNone(SX.state()['audit_seq'])
        self.assertEqual(SX.run_once(connect=self.connect, audit_db=self.db), 0); self.assertEqual(self.sent, [])
        self.assertTrue(any('SIEM export turned on' in t for _, t in self.log))


# ====================================================================================================== Ticketing
class Response:
    def __init__(self, body, status=200): self.status = status; self.body = json.dumps(body).encode() if not isinstance(body, bytes) else body
    def read(self, n=None): return self.body
    def __enter__(self): return self
    def __exit__(self, *a): return False


class FakeHTTP:
    """Answers by (method, path prefix); records every request."""
    def __init__(self, routes): self.routes = routes; self.requests = []

    def open(self, req, timeout=None):
        url = req.full_url; self.requests.append(req)
        for (method, part), ans in self.routes.items():
            if req.get_method() == method and part in url:
                if isinstance(ans, int): raise urllib.error.HTTPError(url, ans, 'error', {}, io.BytesIO(b'{"errorMessages":["nope"]}'))
                if callable(ans): ans = ans(req)
                return Response(ans)
        raise urllib.error.HTTPError(url, 404, 'not found', {}, io.BytesIO(b'{}'))


JIRA = dict(provider='jira', url='https://example.atlassian.net/', user='rmm@example.com', secret='token-0123456789', project='ops', issue_type='Task')


class TicketSettings(Temp):
    def test_clean(self):
        c = TK.clean(JIRA)
        self.assertEqual((c['url'], c['project'], c['auto']), ('https://example.atlassian.net', 'OPS', dict(incidents='off', vulnerabilities='off')))
        kept = TK.clean(dict(JIRA, secret=''), c); self.assertEqual(kept['secret'], 'token-0123456789')  # empty keeps the stored one
        with self.assertRaises(TK.Problem): TK.clean(dict(JIRA, secret='', url='https://other.example.com'), c)  # but not for another site
        for bad in (dict(JIRA, url='http://example.atlassian.net'), dict(JIRA, url='https://u:p@jira.example.com'), dict(JIRA, project='o p'),
                    dict(JIRA, provider='trello'), dict(JIRA, provider='servicenow', user=''), dict(JIRA, provider='zendesk', user='agent'),
                    dict(JIRA, auto=dict(incidents='all')), dict(JIRA, secret='short')):
            with self.assertRaises(TK.Problem): TK.clean(bad)
        self.assertEqual(TK.clean(dict(provider='webhook', url='https://hooks.example.com/t?key=1', secret='s' * 16))['url'], 'https://hooks.example.com/t?key=1')

    def test_auth_headers(self):
        self.assertEqual(TK._auth(TK.clean(JIRA))['Authorization'], 'Basic ' + base64.b64encode(b'rmm@example.com:token-0123456789').decode())
        self.assertEqual(TK._auth(TK.clean(dict(JIRA, user='')))['Authorization'], 'Bearer token-0123456789')  # Data Center PAT
        z = TK.clean(dict(provider='zendesk', url='https://example.zendesk.com', user='agent@example.com', secret='zdtoken-123'))
        self.assertEqual(base64.b64decode(TK._auth(z)['Authorization'][6:]), b'agent@example.com/token:zdtoken-123')


class TicketCreate(Temp):
    def test_jira(self):
        cfg = TK.clean(JIRA)
        http = FakeHTTP({('GET', '/rest/api/2/myself'): dict(displayName='RMM bot'), ('GET', '/rest/api/2/project/OPS'): dict(name='Operations', issueTypes=[dict(name='Task'), dict(name='Bug')]),
                         ('POST', '/rest/api/2/issue'): dict(key='OPS-12')})
        self.assertEqual(TK.check(cfg, http)['project'], 'Operations')
        with self.assertRaises(TK.Problem): TK.check(dict(cfg, issue_type='Story'), http)
        cand = TK.incidents()[0]
        r = TK.create(cfg, cand, http)
        self.assertEqual(r, dict(id='OPS-12', url='https://example.atlassian.net/browse/OPS-12'))
        body = json.loads(http.requests[-1].data)['fields']
        self.assertEqual((body['project'], body['priority'], body['issuetype']), (dict(key='OPS'), dict(name='Highest'), dict(name='Task')))
        self.assertIn('WS01', body['summary']); self.assertIn('Nothing was changed', body['description'])

    def test_servicenow_zendesk_webhook(self):
        sn = TK.clean(dict(provider='servicenow', url='https://example.service-now.com', user='hx-rmm', secret='password-1', assignment_group='Service Desk'))
        http = FakeHTTP({('POST', '/api/now/table/incident'): dict(result=dict(number='INC0010001', sys_id='abc123'))})
        r = TK.create(sn, TK.vulnerabilities()[0], http)
        self.assertEqual(r['id'], 'INC0010001'); self.assertIn('incident.do%3Fsys_id%3Dabc123', r['url'])
        rec = json.loads(http.requests[-1].data)
        self.assertEqual((rec['urgency'], rec['assignment_group'], rec['correlation_id']), ('1', 'Service Desk', 'hyperx-rmm:vuln:CVE-2026-0001'))
        zd = TK.clean(dict(provider='zendesk', url='https://example.zendesk.com', user='agent@example.com', secret='zdtoken-123'))
        http = FakeHTTP({('POST', '/api/v2/tickets.json'): dict(ticket=dict(id=42)), ('GET', '/users/me.json'): dict(user=dict(id=1, role='anonymous'))})
        self.assertEqual(TK.create(zd, TK.incidents()[0], http), dict(id='42', url='https://example.zendesk.com/agent/tickets/42'))
        self.assertEqual(json.loads(http.requests[-1].data)['ticket']['priority'], 'urgent')
        with self.assertRaises(TK.Problem): TK.check(zd, http)  # an anonymous answer means the token was not accepted
        wh = TK.clean(dict(provider='webhook', url='https://hooks.example.com/t', secret='shared-secret'))
        http = FakeHTTP({('POST', 'hooks.example.com'): dict(id='T-1', url='https://tickets.example.com/T-1')})
        self.assertEqual(TK.create(wh, TK.incidents()[0], http), dict(id='T-1', url='https://tickets.example.com/T-1'))
        req = http.requests[-1]; ts = req.get_header('X-hyperx-timestamp')
        self.assertEqual(req.get_header('X-hyperx-signature'), 'sha256=' + hmac.new(b'shared-secret', ts.encode() + b'.' + req.data, hashlib.sha256).hexdigest())
        self.assertNotIn('Authorization', req.headers)

    def test_errors_are_readable(self):
        http = FakeHTTP({('GET', '/rest/api/2/myself'): 401})
        with self.assertRaises(TK.Problem) as e: TK.check(TK.clean(JIRA), http)
        self.assertIn('HTTP 401', str(e.exception)); self.assertIn('refused', str(e.exception)); self.assertNotIn('token-0123456789', str(e.exception))


class TicketRules(Temp):
    def test_candidates(self):
        inc = TK.incidents(); self.assertEqual([c['severity'] for c in inc], ['critical', 'warning']); self.assertEqual(inc[0]['device'], 'WS01')
        self.assertTrue(inc[1]['maintenance'])
        v = TK.vulnerabilities(); self.assertEqual([c['cve'] for c in v], ['CVE-2026-0001', 'CVE-2026-0002'])  # accepted risks are left out
        self.assertEqual(v[0]['count'], 2); self.assertIn('Proposed fix: apt-get', v[0]['body']); self.assertIn('APP01: examplelib 1.0 (fixed in 1.1)', v[0]['body'])

    def test_wanted(self):
        inc, v = TK.incidents(), TK.vulnerabilities()
        self.assertTrue(TK.wanted(inc[0], dict(incidents='critical'))); self.assertFalse(TK.wanted(inc[1], dict(incidents='warning')))  # maintenance
        self.assertFalse(TK.wanted(inc[0], dict(incidents='off')))
        self.assertTrue(TK.wanted(v[0], dict(vulnerabilities='kev'))); self.assertFalse(TK.wanted(v[1], dict(vulnerabilities='high')))
        self.assertFalse(TK.wanted(v[0], dict(vulnerabilities='off')))

    def test_dedupe_auto_and_public(self):
        http = FakeHTTP({('GET', '/rest/api/2/myself'): dict(displayName='RMM bot'), ('GET', '/rest/api/2/project/OPS'): dict(name='Ops', issueTypes=[dict(name='Task')]),
                         ('POST', '/rest/api/2/issue'): lambda req: dict(key='OPS-%d' % len(http.requests))})
        with mock.patch.object(TK, 'OPENER', http):
            TK.handle('save', dict(JIRA, auto=dict(incidents='critical', vulnerabilities='kev')), 'admin', self.logger)
            cfg = TK.settings(); self.assertEqual(cfg['auto_skip'], ['vuln:CVE-2026-0001', 'vuln:CVE-2026-0002'])  # open now: left to the administrator
            self.assertEqual(TK.auto_round(), 0)  # the critical incident was open before the rule was turned on
            s = json.loads(json.dumps(SENTINEL)); s['incidents'].append(dict(key='disk:APP01:/', subject='APP01', level='critical', message='Disk full', first=time.time() + 5))
            (self.dir / 'sentinel.json').write_text(json.dumps(s))
            self.assertEqual(TK.auto_round(), 1); self.assertEqual(TK.auto_round(), 0)  # once only
            out = TK.handle('create', dict(ref='vuln:CVE-2026-0001'), 'admin', self.logger)
            self.assertTrue(out['ticket']['id'].startswith('OPS-'))
            with self.assertRaises(TK.Problem): TK.handle('create', dict(ref='vuln:CVE-2026-0001'), 'admin', self.logger)
            with self.assertRaises(TK.Problem): TK.handle('create', dict(ref='vuln:CVE-2099-0001'), 'admin', self.logger)
            pub = TK.public()
        self.assertNotIn('secret', pub); self.assertTrue(pub['secret_set']); self.assertEqual(pub['opened'], 2)
        self.assertEqual(next(c for c in pub['vulnerabilities'] if c['cve'] == 'CVE-2026-0001')['ticket']['by'], 'admin')
        self.assertNotIn('body', pub['incidents'][0])
        self.assertNotIn('token-0123456789', json.dumps(pub)); self.assertEqual(oct(TK.FILE.stat().st_mode & 0o777), '0o600')
        TK.handle('forget', dict(ref='vuln:CVE-2026-0001'), 'admin', self.logger); self.assertEqual(TK.public()['opened'], 1)

    def test_auto_limit_and_retry(self):
        TK._write(TK.FILE, dict(TK.clean(dict(JIRA, auto=dict(incidents='warning'))), auto_since=0, auto_skip=[]))
        s = json.loads(json.dumps(SENTINEL)); s['incidents'] = [dict(key='k%d' % i, subject='S%d' % i, level='critical', message='m', first=10) for i in range(15)]
        (self.dir / 'sentinel.json').write_text(json.dumps(s))
        with mock.patch.object(TK, 'OPENER', FakeHTTP({('POST', '/rest/api/2/issue'): 503})):
            self.assertEqual(TK.auto_round(now=1000), 0); self.assertEqual(len(TK.tickets()['failures']), 15)
        ok = FakeHTTP({('POST', '/rest/api/2/issue'): dict(key='OPS-1')})
        with mock.patch.object(TK, 'OPENER', ok):
            self.assertEqual(TK.auto_round(now=1001), 0)  # waits before trying again
            with mock.patch.object(TK.time, 'time', return_value=1000 + TK.RETRY + 1): self.assertEqual(TK.auto_round(now=1000 + TK.RETRY + 1), TK.AUTO_PER_ROUND)


# ====================================================================================================== Intune
TENANT = dict(tenant_id='00000000-0000-0000-0000-000000000001', client_id='00000000-0000-0000-0000-000000000002', client_secret='secret~value~0123')
NOW = 1765900000.0
MANAGED = [dict(id='m1', deviceName='WS01', operatingSystem='Windows', complianceState='compliant', lastSyncDateTime='2025-12-16T10:00:00Z', userPrincipalName='a@example.com'),
           dict(id='m2', deviceName='ws02', operatingSystem='Windows', complianceState='noncompliant', lastSyncDateTime='2025-12-16T10:00:00Z'),
           dict(id='m3', deviceName='WS03', operatingSystem='Windows', complianceState='compliant', lastSyncDateTime='2025-09-01T10:00:00Z'),
           dict(id='m4', deviceName='LAPTOP07', operatingSystem='Windows', complianceState='compliant', lastSyncDateTime='2025-12-15T10:00:00Z')]
ENTRA = [dict(id='e1', displayName='WS01', trustType='AzureAd', isManaged=True), dict(id='e4', displayName='WS04', trustType='ServerAd', isManaged=False),
         dict(id='e5', displayName='WS05', trustType='Workplace', isManaged=True), dict(id='e6', displayName='WS06', accountEnabled=False)]
KINDS = {'WS01': 'windows', 'WS02': 'windows', 'WS03': 'windows', 'WS04': 'windows', 'WS05': 'windows', 'WS06': 'windows', 'APP01': 'linux'}


def graph(managed=MANAGED, entra=ENTRA, managed_status=None, token_status=None):
    def page(rows, req):
        # Two pages each, to follow @odata.nextLink.
        if 'skiptoken' in req.full_url: return dict(value=rows[2:])
        return {'value': rows[:2], '@odata.nextLink': req.full_url.split('?')[0] + '?$skiptoken=x'}
    return FakeHTTP({('POST', '/oauth2/v2.0/token'): token_status or dict(access_token='eyJ.test'),
                     ('GET', '/deviceManagement/managedDevices'): managed_status or (lambda req: page(managed, req)),
                     ('GET', '/v1.0/devices'): lambda req: page(entra, req)})


class Intune(Temp):
    def test_clean(self):
        c = IN.clean(dict(TENANT, tenant_id='Example.onmicrosoft.com'))
        self.assertEqual((c['tenant_id'], c['interval_hours'], c['notify']), ('example.onmicrosoft.com', 6, False))
        self.assertEqual(IN.clean(dict(TENANT, tenant_id='example.onmicrosoft.com', client_secret=''), c)['client_secret'], 'secret~value~0123')
        for bad in (dict(TENANT, client_id='nope'), dict(TENANT, tenant_id='x'), dict(TENANT, client_secret='a b c d e f g h'), dict(TENANT, interval_hours=0)):
            with self.assertRaises(IN.Problem): IN.clean(bad)

    def test_compare(self):
        r = IN.compare(KINDS, MANAGED, ENTRA, 30, NOW)
        st = {d['name']: d['status'] for d in r['devices']}
        self.assertEqual(st, dict(APP01='unmanaged', WS01='managed', WS02='noncompliant', WS03='stale', WS04='entra_only', WS05='managed_other', WS06='unmanaged'))
        self.assertEqual([x['name'] for x in r['not_in_rmm']], ['LAPTOP07'])
        self.assertEqual(r['counts']['unmanaged'], 2); self.assertEqual(r['counts']['intune'], 4)
        self.assertEqual(IN.epoch('0001-01-01T00:00:00Z'), None); self.assertEqual(IN.epoch('2025-12-16T10:00:00.1234567Z'), 1765879200.0)

    def test_graph_paging_and_read_only(self):
        http = graph()
        managed, entra, why = IN.fetch(IN.clean(TENANT), http)
        self.assertEqual((len(managed), len(entra), why), (4, 4, None))
        self.assertTrue(all(r.get_method() == 'GET' for r in http.requests[1:]))  # only reads after the sign-in
        self.assertIn('scope=https%3A%2F%2Fgraph.microsoft.com%2F.default', http.requests[0].data.decode())
        managed, entra, why = IN.fetch(IN.clean(TENANT), graph(managed_status=403))
        self.assertIsNone(managed); self.assertIn('Entra ID only', why)
        with self.assertRaises(IN.Problem) as e: IN.fetch(IN.clean(TENANT), graph(token_status=401))
        self.assertIn('401', str(e.exception)); self.assertNotIn('secret~value', str(e.exception))

    def test_sync_routes_and_notification(self):
        notes = []
        with mock.patch.object(IN, 'OPENER', graph()), mock.patch.object(IN, '_notify', notes.append):
            pub = IN.handle('save', dict(TENANT, notify=True), 'admin', self.logger, {'WS01': 'windows'})
            self.assertNotIn('client_secret', pub); self.assertTrue(pub['secret_set']); self.assertEqual(pub['report']['counts']['rmm'], 1)
            self.assertEqual(oct(IN.FILE.stat().st_mode & 0o777), '0o600')
            IN.sync(KINDS)
        self.assertEqual(notes, [['WS04', 'WS06']])  # newly without Intune (Windows only); WS01 was managed before
        with mock.patch.object(IN, 'OPENER', graph(token_status=500)):
            with self.assertRaises(IN.Problem): IN.handle('sync', {}, 'admin', self.logger, KINDS)
        rep = IN.result(); self.assertTrue(rep['error']); self.assertEqual(len(rep['devices']), 7)  # the last good report stays
        IN.handle('remove', {}, 'admin', self.logger, {}); self.assertFalse(IN.public()['configured'])


class Wiring(unittest.TestCase):
    def test_routes_and_page(self):
        root = pathlib.Path(__file__).resolve().parent.parent / 'src' / 'command'
        src = (root / 'integrations.py').read_text()
        for x in ("r.startswith('siem/')", "r.startswith('tickets/')", "r.startswith('intune/')", "'integrations-enterprise.js'", 'siem=siem_export.public()'):
            self.assertIn(x, src)
        html = (root / 'integrations.html').read_text(); js = (root / 'integrations-enterprise.js').read_text()
        import re
        for i in set(re.findall(r"\$\('([a-z0-9-]+)'\)", js)): self.assertIn(f'id="{i}"', html, i)
        self.assertIn('integrations.start_enterprise(', (root / 'command.py').read_text())


if __name__ == '__main__':
    unittest.main()
