"""Microsoft 365 tenant health: the parser, the read-only Graph reads against a fake Microsoft Graph, the stored-secret
rule, alerts on change and the page. No tenant needed."""
import io, json, pathlib, stat, tempfile, types, unittest, urllib.error, urllib.parse
from unittest import mock
import helpers
from helpers import ROOT

helpers.load_settings({'ops_url': 'https://ops.example.com', 'server_name': 'RMM01'})
import m365_health as M  # noqa: E402
import hxrbac  # noqa: E402

NOW = 1_800_000_000
TENANT, APP = '11111111-2222-3333-4444-555555555555', '66666666-7777-8888-9999-000000000000'
CFG = {'name': 'contoso', 'tenant_id': TENANT, 'client_id': APP, 'client_secret': 'abc~secretvalue123'}
ORG = [{'displayName': 'Contoso', 'verifiedDomains': [{'name': 'contoso.example.com', 'isDefault': True}, {'name': 'contoso.onmicrosoft.com', 'isDefault': False}]}]
SKUS = [{'skuPartNumber': 'SPB', 'appliesTo': 'User', 'capabilityStatus': 'Enabled', 'consumedUnits': 18, 'prepaidUnits': {'enabled': 20, 'warning': 0, 'suspended': 0}},
        {'skuPartNumber': 'EXCHANGESTANDARD', 'appliesTo': 'User', 'capabilityStatus': 'Warning', 'consumedUnits': 6, 'prepaidUnits': {'enabled': 5, 'warning': 5, 'suspended': 0}},
        {'skuPartNumber': 'FLOW_FREE', 'appliesTo': 'User', 'capabilityStatus': 'Enabled', 'consumedUnits': 3, 'prepaidUnits': {'enabled': 10000, 'warning': 0, 'suspended': 0}}]
REG = [{'userPrincipalName': 'admin@example.com', 'isAdmin': True, 'isMfaRegistered': False, 'userType': 'member'},
       {'userPrincipalName': 'anna@example.com', 'isAdmin': False, 'isMfaRegistered': True, 'userType': 'member'},
       {'userPrincipalName': 'ben@example.com', 'isAdmin': False, 'isMfaRegistered': False, 'userType': 'member'},
       {'userPrincipalName': 'guest@example.org', 'isAdmin': False, 'isMfaRegistered': False, 'userType': 'guest'}]
RISKY = [{'userPrincipalName': 'ben@example.com', 'riskState': 'atRisk', 'riskLevel': 'high', 'riskDetail': 'none', 'riskLastUpdatedDateTime': '2027-01-14T08:00:00Z'}]
DETECT = [{'riskEventType': 'unfamiliarFeatures', 'userPrincipalName': 'ben@example.com', 'riskLevel': 'high', 'riskState': 'atRisk', 'ipAddress': '203.0.113.7',
           'location': {'city': 'Example City', 'countryOrRegion': 'NL'}, 'detectedDateTime': '2027-01-14T08:00:00Z'},
          {'riskEventType': 'anonymizedIPAddress', 'userPrincipalName': 'anna@example.com', 'riskLevel': 'low', 'riskState': 'dismissed', 'detectedDateTime': '2027-01-13T08:00:00Z'}]


class Response:
    def __init__(self, body, status=200): self.status = status; self.body = json.dumps(body).encode()
    def read(self, n=None): return self.body
    def __enter__(self): return self
    def __exit__(self, *a): return False


class FakeGraph:
    def __init__(self, deny=(), secret='abc~secretvalue123'):
        self.deny = set(deny); self.secret = secret; self.requests = []

    def open(self, req, timeout=None):
        url = req.full_url; self.requests.append((req.get_method(), url))
        if 'login.microsoftonline.com' in url:
            body = urllib.parse.parse_qs(req.data.decode())
            if body['client_secret'][0] != self.secret:
                raise urllib.error.HTTPError(url, 401, 'x', {}, io.BytesIO(b'{"error":"invalid_client","error_description":"AADSTS7000215: Invalid client secret provided."}'))
            return Response({'access_token': 'eyJ.fake.token'})
        path = urllib.parse.urlsplit(url).path
        for part, code in (('userRegistrationDetails', 403), ('riskyUsers', 403), ('riskDetections', 403)):
            if part in path and part in self.deny:
                raise urllib.error.HTTPError(url, code, 'x', {}, io.BytesIO(b'{"error":{"code":"Authorization_RequestDenied","message":"Insufficient privileges"}}'))
        routes = {'/v1.0/organization': ORG, '/v1.0/subscribedSkus': SKUS, '/v1.0/reports/authenticationMethods/userRegistrationDetails': REG,
                  '/v1.0/identityProtection/riskyUsers': RISKY, '/v1.0/identityProtection/riskDetections': DETECT}
        if path in routes: return Response({'value': routes[path]})
        raise urllib.error.HTTPError(url, 404, 'x', {}, io.BytesIO(b'{}'))


class Parse(unittest.TestCase):
    def test_everything(self):
        i = M.parse(ORG, SKUS, REG, RISKY, DETECT, {}, NOW)
        self.assertEqual((i['tenant'], i['domain'], i['level']), ('Contoso', 'contoso.example.com', 'critical'))
        lv = {p['text']: p['level'] for p in i['problems']}
        self.assertEqual(lv['1 administrator without MFA: admin@example.com'], 'critical')
        self.assertEqual(lv['1 user without MFA (33 % of users registered)'], 'warning')   # guests do not count
        self.assertEqual(lv['Exchange Online (Plan 1): 5 licences expired, in the grace period'], 'warning')
        self.assertEqual(lv['Exchange Online (Plan 1): 6 assigned but only 5 bought'], 'warning')
        self.assertEqual(lv['Microsoft 365 Business Premium: 2 licences not assigned'], 'info')
        self.assertEqual(lv['1 user at high risk: ben@example.com'], 'critical')
        self.assertEqual(lv['1 high-risk sign-in or detection in the last 7 days: ben@example.com'], 'warning')
        self.assertEqual([r[0] for r in i['licences']['rows']], ['Microsoft 365 Business Premium', 'Exchange Online (Plan 1)', 'Power Automate Free'])
        facts = dict(i['facts']); self.assertEqual((facts['Paid licences'], facts['MFA registered']), ('25', '1 of 3 users'))
        self.assertEqual(len(i['risks']['rows']), 3)

    def test_parts_that_cannot_be_read(self):
        i = M.parse(ORG, [], None, None, None, {'mfa': 'mfa needs AuditLog.Read.All with admin consent'}, NOW)
        self.assertEqual(i['level'], 'healthy'); self.assertIn('Not shown: mfa needs AuditLog.Read.All with admin consent', [p['text'] for p in i['problems']])


class Read(unittest.TestCase):
    def test_reads_only_with_gets(self):
        g = FakeGraph()
        i = M.fetch(M.config(CFG), g, NOW)
        self.assertEqual(i['level'], 'critical')
        self.assertTrue(all(m == 'GET' for m, u in g.requests if 'graph.microsoft.com' in u))
        det = next(u for m, u in g.requests if 'riskDetections' in u)
        self.assertIn('detectedDateTime%20ge%202027-01-08T', det)

    def test_missing_consent_or_licence_hides_a_part(self):
        i = M.fetch(M.config(CFG), FakeGraph(deny={'userRegistrationDetails', 'riskyUsers', 'riskDetections'}), NOW)
        notes = [p['text'] for p in i['problems'] if p['level'] == 'info' and p['text'].startswith('Not shown')]
        self.assertEqual(len(notes), 3); self.assertIn('Entra ID P2', ' '.join(notes))

    def test_wrong_secret(self):
        with self.assertRaisesRegex(M.Problem, 'client secret is wrong'): M.fetch(M.config(CFG), FakeGraph(secret='other'), NOW)


class Saved(unittest.TestCase):
    def setUp(self):
        d = pathlib.Path(tempfile.mkdtemp())
        for k, v in dict(FILE=d / 'm365.json', RESULT=d / 'state' / 'm365.json').items():
            p = mock.patch.object(M, k, v); p.start(); self.addCleanup(p.stop)
        M.MEM.clear(); M.EVENT_LOG.clear(); M.CTX['log'] = lambda *a: None
        self.info = M.parse(ORG, SKUS, REG, RISKY, DETECT, {}, NOW)

    def test_secret_kept_only_for_the_same_tenant_and_app(self):
        old = M.config(CFG)
        self.assertEqual(M.config(dict(CFG, client_secret=''), old)['client_secret'], 'abc~secretvalue123')
        with self.assertRaises(M.Problem): M.config(dict(CFG, client_secret='', tenant_id='contoso.onmicrosoft.com'), old)
        with self.assertRaises(M.Problem): M.config(dict(CFG, client='../x'))

    def test_save_public_remove(self):
        out = M.save(dict(CFG, client='acme'), 'admin @ 192.0.2.10', lambda c: self.info)
        self.assertEqual((out['name'], out['level'], out['client']), ('CONTOSO', 'critical', 'acme'))
        self.assertEqual(stat.S_IMODE(M.FILE.stat().st_mode), 0o600)
        pub = json.dumps(M.public()); self.assertNotIn('abc~secretvalue123', pub); self.assertNotIn('abc~secretvalue123', M.RESULT.read_text())
        with self.assertRaisesRegex(M.Problem, 'already added'): M.save(dict(CFG, name='other'), 'admin', lambda c: self.info)
        M.handle('client', {'name': 'CONTOSO', 'client': None}, 'admin', lambda *a: None)
        self.assertIsNone(M.settings()['tenants']['CONTOSO']['client'])
        M.remove('CONTOSO'); self.assertEqual(M.public()['tenants'], [])

    def test_alerts_on_change(self):
        sent = []
        quiet = M.parse(ORG, [], [], [], [], {}, NOW)
        with mock.patch.object(M, '_event', lambda t, n, a=True: sent.append((t, n and a))):
            v = dict(M.config(CFG), alerts=True)
            M.check_one('CONTOSO', v, lambda c: quiet); self.assertEqual(sent, [])
            M.check_one('CONTOSO', v, lambda c: self.info)
            self.assertIn(('CONTOSO (Microsoft 365): 1 administrator without MFA: admin@example.com', True), sent)
            n = len(sent); boom = mock.Mock(side_effect=M.Problem('Timed out reaching Microsoft'))
            M.check_one('CONTOSO', v, boom); self.assertEqual(len(sent), n)
            M.check_one('CONTOSO', v, boom); self.assertIn('cannot be read', sent[-1][0])
            M.check_one('CONTOSO', v, lambda c: quiet)
            self.assertEqual([t for t, _ in sent[-2:]], ['CONTOSO (Microsoft 365) can be read again', 'CONTOSO (Microsoft 365) is healthy again'])


class Page(unittest.TestCase):
    def test_wired(self):
        src = (ROOT / 'src/command/integrations.py').read_text()
        for x in ("r.startswith('m365/')", "'integrations-m365.js'", 'm365=m365_health.public()', 'm365_health.start(log)'): self.assertIn(x, src)
        html = (ROOT / 'src/command/integrations.html').read_text()
        for x in ('id="card-m365"', 'id="m365-summary"', 'id="m365w"', 'integrations-m365.js?v=', 'IdentityRiskEvent.Read.All'): self.assertIn(x, html)
        self.assertIn('window.hxM365Render?.()', (ROOT / 'src/command/integrations.js').read_text())
        self.assertIn('src="/updates/command/integrations/?only=m365"', (ROOT / 'src/ops/web/index.html').read_text())
        self.assertEqual(hxrbac.classify('command', '/updates/command/integrations/api/m365/save', {}), ('settings', []))

    def test_web_route_errors(self):
        h = types.SimpleNamespace(out=None); h.reply = lambda code, body, *a: setattr(h, 'out', (code, body))
        M.web(h, 'test', dict(CFG, client_id='not-a-guid'), 'admin', lambda *a: None)
        self.assertEqual(h.out[0], 400)


if __name__ == '__main__':
    unittest.main()
