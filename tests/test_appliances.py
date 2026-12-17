"""Appliance integrations (Home Assistant, OPNsense, pfSense, UniFi Network, TrueNAS): parsers, the read-only clients
against fake servers (HTTP answers and a WebSocket JSON-RPC peer), the stored-secret rule, alerts and the page.
No appliance needed."""
import base64, hashlib, json, pathlib, socket, stat, struct, sys, tempfile, threading, types, unittest
from unittest import mock
import helpers
from helpers import ROOT

helpers.load_settings({'ops_url': 'https://ops.example.com', 'server_name': 'RMM01'})
import appliance_integrations as A  # noqa: E402
import hxrbac  # noqa: E402


class FakeHttp:
    """Stands in for hxhttp.Client: answers by path; records every request (all must be GET)."""
    def __init__(self, routes, timeout=15):
        self.routes = routes; self.seen = []; self.timeout = timeout

    def request(self, path, method='GET', form=None, headers=None, timeout=None):
        self.seen.append((method, path, dict(headers or {})))
        r = self.routes.get(path.split('?')[0] if path.split('?')[0] in self.routes else path, (404, b'{}'))
        if callable(r): r = r(path)
        status, body = r
        return status, body if isinstance(body, bytes) else json.dumps(body).encode()


def ok(x): return (200, x)


HA_CONF = {'version': '2026.12.1', 'location_name': 'Home', 'state': 'RUNNING', 'safe_mode': False}
HA_STATES = [
    {'entity_id': 'update.home_assistant_core_update', 'state': 'on', 'attributes': {'title': 'Home Assistant Core', 'installed_version': '2026.12.1', 'latest_version': '2026.12.2'}},
    {'entity_id': 'update.esphome', 'state': 'off', 'attributes': {}},
    {'entity_id': 'sensor.door_battery', 'state': '12', 'attributes': {'device_class': 'battery', 'unit_of_measurement': '%', 'friendly_name': 'Front door'}},
    {'entity_id': 'sensor.window_battery', 'state': '87', 'attributes': {'device_class': 'battery', 'unit_of_measurement': '%'}},
    {'entity_id': 'light.porch', 'state': 'unavailable', 'attributes': {'friendly_name': 'Porch'}},
]


class Parsers(unittest.TestCase):
    def test_home_assistant(self):
        i = A.parse_homeassistant(HA_CONF, HA_STATES)
        self.assertEqual((i['product'], i['version'], i['level']), ('Home Assistant', '2026.12.1', 'warning'))
        texts = [p['text'] for p in i['problems']]
        self.assertIn('1 low battery: Front door 12 %', texts); self.assertIn('1 update available', texts); self.assertIn('1 entity unavailable', texts)
        self.assertIn(['Update', 'Home Assistant Core', '2026.12.1 → 2026.12.2'], i['table']['rows'])
        self.assertEqual(A.parse_homeassistant(dict(HA_CONF, recovery_mode=True), [])['level'], 'critical')
        with self.assertRaises(A.Problem): A.parse_homeassistant({'message': 'API running.'}, [])

    def test_opnsense(self):
        parts = {'info': {'name': 'fw01.example.com', 'versions': ['OPNsense 26.1.2-amd64', 'FreeBSD 14.3']},
                 'firmware': {'product': {'product_version': '26.1.2'}, 'status': 'update', 'status_msg': 'There are 3 updates available.'},
                 'gateways': {'items': [{'name': 'WAN_DHCP', 'status': 'none', 'status_translated': 'Online', 'delay': '4.1 ms', 'loss': '0.0 %', 'address': '192.0.2.1'},
                                        {'name': 'WAN2', 'status': 'down', 'status_translated': 'Offline', 'address': '198.51.100.1'},
                                        {'name': 'VPN', 'status': 'loss', 'status_translated': 'Packetloss'}]}}
        i = A.parse_opnsense(parts, ['System: Status'])
        self.assertEqual((i['version'], i['host'], i['level']), ('26.1.2', 'fw01.example.com', 'critical'))
        levels = {p['text']: p['level'] for p in i['problems']}
        self.assertEqual(levels['Gateway WAN2: Offline'], 'critical'); self.assertEqual(levels['Gateway VPN: Packetloss'], 'warning')
        self.assertIn('Updates available: There are 3 updates available.', levels)
        self.assertIn('Not shown: the API user lacks the "System: Status" privilege', levels)
        self.assertIn(['Gateways', '1 of 3 online'], i['facts'])
        # Version from system information when firmware may not be read.
        self.assertEqual(A.parse_opnsense({'info': parts['info']}, ['System: Firmware'])['version'], '26.1.2')

    def test_pfsense(self):
        parts = {'version': {'code': 200, 'data': {'version': '2.8.1-RELEASE', 'patch': '0'}},
                 'system': {'data': {'platform': 'pfSense', 'disk_usage': 91.2, 'mem_usage': 40, 'cpu_usage': 3, 'uptime': 90061}},
                 'gateways': {'data': [{'name': 'WAN_DHCP', 'status': 'online', 'delay': '3.2ms', 'loss': '0.0%', 'monitorip': '192.0.2.1'}]}}
        i = A.parse_pfsense(parts, [])
        self.assertEqual((i['version'], i['level']), ('2.8.1-RELEASE', 'critical'))
        self.assertEqual(i['problems'][0]['text'], 'Disk 91 % used'); self.assertIn(['Uptime', '1 d 1 h'], i['facts'])

    def test_unifi(self):
        sites = [{'name': 'Default', 'clients': 41, 'devices': [
            {'name': 'Gateway', 'model': 'UCG Ultra', 'state': 'ONLINE', 'firmwareVersion': '4.1.13', 'firmwareUpdatable': False, 'ipAddress': '192.0.2.1'},
            {'name': 'AP Lobby', 'model': 'U7 Pro', 'state': 'OFFLINE', 'firmwareVersion': '8.0.1', 'firmwareUpdatable': True},
            {'name': 'Switch', 'model': 'USW Lite 8', 'state': 'PENDING_ADOPTION'}]}]
        i = A.parse_unifi({'applicationVersion': '10.0.162'}, sites)
        self.assertEqual((i['version'], i['level']), ('10.0.162', 'warning'))
        texts = [p['text'] for p in i['problems']]
        self.assertIn('1 device not online: AP Lobby (offline)', texts); self.assertIn('1 device firmware update available', texts)
        self.assertIn('1 device waiting for adoption', texts)
        self.assertIn(['Devices', '1 of 3 online'], i['facts']); self.assertIn(['Clients', '41'], i['facts'])

    def test_truenas(self):
        pools = [{'name': 'tank', 'status': 'ONLINE', 'healthy': True, 'size': 10e12, 'allocated': 8.5e12, 'free': 1.5e12},
                 {'name': 'fast', 'status': 'DEGRADED', 'healthy': False, 'size': 1e12, 'allocated': 1e11, 'free': 9e11}]
        alerts = [{'level': 'WARNING', 'formatted': 'Pool <b>tank</b> scrub is overdue.', 'dismissed': False},
                  {'level': 'CRITICAL', 'formatted': 'old', 'dismissed': True}]
        i = A.parse_truenas({'version': '25.10.1', 'hostname': 'nas02', 'uptime_seconds': 7200}, pools, alerts)
        levels = {p['text']: p['level'] for p in i['problems']}
        self.assertEqual(levels['Pool tank is 85 % full'], 'warning'); self.assertEqual(levels['Pool fast is degraded'], 'critical')
        self.assertEqual(levels['Alert: Pool tank scrub is overdue.'], 'warning'); self.assertNotIn('Alert: old', levels)
        self.assertEqual(i['level'], 'critical'); self.assertIn(['Active alerts', '1'], i['facts'])


class Clients(unittest.TestCase):
    def test_home_assistant_reads_with_bearer_token(self):
        c = FakeHttp({'/api/config': ok(HA_CONF), '/api/states': ok(HA_STATES)})
        A.read_homeassistant(c, {'token': 'eyJ.token.value'})
        self.assertEqual({m for m, _, _ in c.seen}, {'GET'})
        self.assertEqual(c.seen[0][2]['Authorization'], 'Bearer eyJ.token.value')
        with self.assertRaisesRegex(A.Problem, 'HTTP 401'): A.read_homeassistant(FakeHttp({'/api/config': (401, b'')}), {'token': 'x' * 10})

    def test_opnsense_privileges_and_old_paths(self):
        c = FakeHttp({'/api/diagnostics/system/systemInformation': ok({'name': 'fw01', 'versions': ['OPNsense 24.7.5']}),
                      '/api/core/firmware/status': (403, b'{}'), '/api/routes/gateway/status': ok({'items': []})})
        i = A.read_opnsense(c, {'key': 'k' * 20, 'secret': 's' * 20})
        self.assertEqual(i['version'], '24.7.5')
        self.assertIn('Not shown: the API user lacks the "System: Firmware" privilege', [p['text'] for p in i['problems']])
        self.assertEqual(c.seen[0][2]['Authorization'], 'Basic ' + base64.b64encode(b'k' * 20 + b':' + b's' * 20).decode())
        self.assertEqual({m for m, _, _ in c.seen}, {'GET'})
        with self.assertRaisesRegex(A.Problem, 'privileges'):
            A.read_opnsense(FakeHttp({p: (403, b'{}') for p in ('/api/diagnostics/system/system_information', '/api/core/firmware/status', '/api/routes/gateway/status')}), {'key': 'k' * 20, 'secret': 's' * 20})
        with self.assertRaisesRegex(A.Problem, 'refused the credentials'):
            A.read_opnsense(FakeHttp({'/api/diagnostics/system/system_information': (401, b'')}), {'key': 'k' * 20, 'secret': 's' * 20})
        with self.assertRaisesRegex(A.Problem, 'does not answer like OPNsense'): A.read_opnsense(FakeHttp({}), {'key': 'k' * 20, 'secret': 's' * 20})

    def test_pfsense_needs_the_package(self):
        with self.assertRaisesRegex(A.Problem, 'REST API package'): A.read_pfsense(FakeHttp({}), {'token': 't' * 20})
        c = FakeHttp({'/api/v2/system/version': ok({'data': {'version': '2.8.1-RELEASE'}})})
        self.assertEqual(A.read_pfsense(c, {'token': 't' * 20})['version'], '2.8.1-RELEASE'); self.assertEqual(c.seen[0][2]['X-API-Key'], 't' * 20)

    def test_unifi_console_fallback_and_paging(self):
        site = '88f7af54-98f8-306a-a1c7-c9349722b1f6'
        devs = [{'name': f'AP{n}', 'state': 'ONLINE'} for n in range(250)]
        def devices(path):
            off = int(path.split('offset=')[1].split('&')[0]); return ok({'offset': off, 'limit': 200, 'totalCount': 250, 'data': devs[off:off + 200]})
        c = FakeHttp({'/integration/v1/info': ok({'applicationVersion': '9.5.21'}),
                      '/integration/v1/sites': ok({'totalCount': 2, 'data': [{'id': site, 'name': 'Default'}, {'id': '../x', 'name': 'bad'}]}),
                      f'/integration/v1/sites/{site}/devices': devices, f'/integration/v1/sites/{site}/clients': ok({'totalCount': 17, 'data': []})})
        i = A.read_unifi(c, {'token': 'u' * 20})
        self.assertIn(['Devices', '250 of 250 online'], i['facts']); self.assertIn(['Clients', '17'], i['facts']); self.assertIn(['Sites', '1'], i['facts'])
        self.assertEqual(c.seen[0][1], '/proxy/network/integration/v1/info')   # the console path is tried first
        self.assertFalse(any('../x' in p for _, p, _ in c.seen))


class FakeTrueNAS(threading.Thread):
    """A WebSocket JSON-RPC peer on one end of a socket pair (no TLS needed: the client works on any socket)."""
    def __init__(self, sock, login='SUCCESS', deny=None):
        super().__init__(daemon=True); self.sock = sock; self.login = login; self.deny = deny; self.calls = []

    def recv_frame(self):
        b1, b2 = self.sock.recv(1)[0], self.sock.recv(1)[0]; n = b2 & 0x7f
        if n == 126: n = struct.unpack('>H', self.sock.recv(2))[0]
        elif n == 127: n = struct.unpack('>Q', self.sock.recv(8))[0]
        assert b2 & 0x80, 'client frames must be masked'
        mask = self.sock.recv(4); data = b''
        while len(data) < n: data += self.sock.recv(n - len(data))
        return b1 & 0x0f, bytes(b ^ mask[i % 4] for i, b in enumerate(data))

    def send(self, obj, op=0x1):
        data = json.dumps(obj).encode() if op == 0x1 else obj; n = len(data)
        head = bytes([0x80 | op]) + (bytes([n]) if n < 126 else bytes([126]) + struct.pack('>H', n))
        self.sock.sendall(head + data)

    def run(self):
        req = b''
        while b'\r\n\r\n' not in req: req += self.sock.recv(1024)
        key = [ln.split(':', 1)[1].strip() for ln in req.decode().split('\r\n') if ln.lower().startswith('sec-websocket-key')][0]
        self.path = req.decode().split(' ')[1]
        acc = base64.b64encode(hashlib.sha1((key + A.WS_GUID).encode()).digest()).decode()
        self.sock.sendall(f'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\n\r\n'.encode())
        self.send(b'ping', op=0x9)
        try:
            while True:
                op, data = self.recv_frame()
                if op == 0x8: return
                if op != 0x1: continue
                m = json.loads(data); self.calls.append(m)
                self.send({'jsonrpc': '2.0', 'method': 'collection_update', 'params': {}})   # a notification first: skipped
                if m['method'] == self.deny: self.send({'jsonrpc': '2.0', 'id': m['id'], 'error': {'code': 13, 'message': 'Not authorized', 'data': {'reason': '[EACCES] Not authorized'}}}); continue
                res = {'auth.login_ex': {'response_type': self.login}, 'system.info': {'version': '25.10.1', 'hostname': 'nas02', 'uptime_seconds': 60},
                       'pool.query': [{'name': 'tank', 'status': 'ONLINE', 'healthy': True, 'size': 100, 'allocated': 10, 'free': 90}], 'alert.list': []}[m['method']]
                self.send({'jsonrpc': '2.0', 'id': m['id'], 'result': res})
        except (OSError, IndexError): return
        finally: self.sock.close()


class TrueNASClient(unittest.TestCase):
    def run_fake(self, **kw):
        a, b = socket.socketpair(); srv = FakeTrueNAS(b, **kw); srv.start()
        client = types.SimpleNamespace(host='nas02.example.com', port=443, timeout=5, socket=lambda t=None: a)
        return client, srv

    def test_reads_over_websocket_with_api_key(self):
        c, srv = self.run_fake()
        i = A.read_truenas(c, {'username': 'hx-rmm', 'token': '1-abcdefghijkl'})
        self.assertEqual((i['version'], i['host'], i['level']), ('25.10.1', 'nas02', 'healthy'))
        srv.join(2)
        self.assertEqual(srv.path, '/api/current')
        self.assertEqual([m['method'] for m in srv.calls], ['auth.login_ex', 'system.info', 'pool.query', 'alert.list'])
        self.assertEqual(srv.calls[0]['params'], [{'mechanism': 'API_KEY_PLAIN', 'username': 'hx-rmm', 'api_key': '1-abcdefghijkl'}])

    def test_refused_key_and_missing_role(self):
        c, _ = self.run_fake(login='EXPIRED')
        with self.assertRaisesRegex(A.Problem, 'expired or was revoked'): A.read_truenas(c, {'username': 'hx-rmm', 'token': '1-abcdefghijkl'})
        c, _ = self.run_fake(deny='pool.query')
        with self.assertRaisesRegex(A.Problem, 'Read-only Administrator'): A.read_truenas(c, {'username': 'hx-rmm', 'token': '1-abcdefghijkl'})


class StoredSecrets(unittest.TestCase):
    """HX SECURITY REVIEW rule: a saved secret only goes to the address and account it was saved for."""
    OLD = {'kind': 'truenas', 'url': 'https://nas02.example.com', 'username': 'hx-rmm', 'token': '1-savedsecretkey', 'pin': 'ab' * 32}

    def test_kept_only_for_the_same_server_and_account(self):
        same = A.config({'kind': 'truenas', 'url': 'https://nas02.example.com', 'username': 'hx-rmm', 'token': ''}, self.OLD)
        self.assertEqual((same['token'], same['pin']), ('1-savedsecretkey', 'ab' * 32))
        for change in ({'url': 'https://nas.attacker.example.net'}, {'username': 'other'}):
            with self.subTest(change=change), self.assertRaisesRegex(A.Problem, 'again'):
                A.config(dict({'kind': 'truenas', 'url': 'https://nas02.example.com', 'username': 'hx-rmm', 'token': ''}, **change), self.OLD)
        moved = A.config({'kind': 'truenas', 'url': 'https://nas03.example.com', 'username': 'hx-rmm', 'token': '1-newsecretkey'}, self.OLD)
        self.assertIsNone(moved['pin'])   # a new server never inherits the old certificate pin
        with self.assertRaisesRegex(A.Problem, 'again'):   # nor does another kind of system at the same address
            A.config({'kind': 'homeassistant', 'url': 'https://nas02.example.com', 'token': ''}, self.OLD)
        op = {'kind': 'opnsense', 'url': 'https://fw01.example.com', 'key': 'k' * 20, 'secret': 's' * 20}
        self.assertEqual(A.config({'kind': 'opnsense', 'url': 'https://fw01.example.com'}, op)['secret'], 's' * 20)
        with self.assertRaises(A.Problem): A.config({'kind': 'opnsense', 'url': 'https://fw02.example.com'}, op)

    def test_https_only(self):
        with self.assertRaises(A.Problem): A.config({'kind': 'homeassistant', 'url': 'http://ha.example.com:8123', 'token': 'x' * 20})


class Saved(unittest.TestCase):
    def setUp(self):
        d = pathlib.Path(tempfile.mkdtemp())
        for k, v in dict(FILE=d / 'appliances.json', RESULT=d / 'state' / 'appliances.json').items():
            p = mock.patch.object(A, k, v); p.start(); self.addCleanup(p.stop)
        A.MEM.clear(); A.EVENT_LOG.clear(); A.CTX['log'] = lambda *a: None
        self.info = A.parse_homeassistant(HA_CONF, HA_STATES)

    def test_save_public_and_remove(self):
        with mock.patch.object(A, 'read', return_value=self.info):
            out = A.save({'kind': 'homeassistant', 'name': 'ha01', 'url': 'https://ha.example.com:8123', 'token': 'eyJ.secret.token'}, 'admin @ 192.0.2.10')
        self.assertEqual((out['name'], out['level']), ('HA01', 'warning'))
        self.assertEqual(stat.S_IMODE(A.FILE.stat().st_mode), 0o600); self.assertEqual(stat.S_IMODE(A.RESULT.stat().st_mode), 0o600)
        pub = json.dumps(A.public()); self.assertNotIn('eyJ.secret.token', pub); self.assertNotIn('eyJ.secret.token', A.RESULT.read_text())
        with mock.patch.object(A, 'read', return_value=self.info), self.assertRaisesRegex(A.Problem, 'already a Home Assistant'):
            A.save({'kind': 'unifi', 'name': 'HA01', 'url': 'https://unifi.example.com', 'token': 'u' * 20}, 'admin')
        A.remove('HA01'); self.assertEqual(A.public()['systems'], [])

    def test_alerts_on_change(self):
        sent = []
        with mock.patch.object(A, '_event', lambda text, notify, alerts=True: sent.append((text, notify and alerts))):
            v = {'kind': 'homeassistant', 'url': 'https://ha.example.com:8123', 'alerts': True}
            A.check_one('HA01', v, lambda c: A.parse_homeassistant(HA_CONF, []))      # first reading: quiet
            A.check_one('HA01', v, lambda c: self.info)                                # low battery appears
            self.assertEqual(sent, [('HA01 (Home Assistant): 1 low battery: Front door 12 %', True)])
            boom = mock.Mock(side_effect=A.Problem('Cannot reach ha.example.com:8123 (timed out)'))
            A.check_one('HA01', v, boom); self.assertEqual(len(sent), 1)               # one failure: wait
            A.check_one('HA01', v, boom); self.assertIn('cannot be read', sent[-1][0])
            A.check_one('HA01', v, lambda c: A.parse_homeassistant(HA_CONF, []))
            self.assertEqual([t for t, _ in sent[-2:]], ['HA01 (Home Assistant) can be read again', 'HA01 (Home Assistant) is healthy again'])
            A.check_one('HA02', dict(v, alerts=False), lambda c: A.parse_homeassistant(HA_CONF, []))
            A.check_one('HA02', dict(v, alerts=False), lambda c: self.info)
            self.assertIs(sent[-1][1], False)   # alerts off: logged, no notification

    def test_web_route(self):
        h = types.SimpleNamespace(out=None); h.reply = lambda code, body, *a: setattr(h, 'out', (code, body))
        A.web(h, 'test', {'kind': 'unifi', 'url': 'http://unifi.example.com', 'token': 'u' * 20}, 'admin', lambda *a: None)
        self.assertEqual(h.out[0], 400); self.assertIn('https://', h.out[1]['error'])


class Page(unittest.TestCase):
    def test_wired_into_integrations(self):
        src = (ROOT / 'src/command/integrations.py').read_text()
        for x in ("r.startswith('appliances/')", "'integrations-appliances.js'", 'appliances=appliance_integrations.public()', 'appliance_integrations.start(log, C.registered)'):
            self.assertIn(x, src)
        html = (ROOT / 'src/command/integrations.html').read_text()
        for k in ('homeassistant', 'opnsense', 'unifi', 'truenas'):
            self.assertIn(f'id="card-{k}"', html); self.assertIn(f'id="{k}-summary"', html)
        for k in ('homeassistant', 'opnsense', 'pfsense', 'unifi', 'truenas'): self.assertIn(f'data-appliance-open="{k}"', html)
        self.assertIn('integrations-appliances.js?v=', html)
        dash = (ROOT / 'src/ops/web/index.html').read_text()
        for k in ('homeassistant', 'opnsense', 'unifi', 'truenas'): self.assertIn(f'src="/updates/command/integrations/?only={k}"', dash)
        brand = (ROOT / 'src/ops/web/hx-brand.js').read_text()
        for k in ('homeassistant', 'opnsense', 'pfsense', 'ubiquiti', 'truenas'): self.assertIn(f'"{k}":', brand)

    def test_settings_permission_and_read_only(self):
        self.assertEqual(hxrbac.classify('command', '/updates/command/integrations/api/appliances/save', {}), ('settings', []))
        css = (ROOT / 'src/identity/readonly.css').read_text()
        self.assertIn('html.hx-readonly[data-hx-app="integrations"] :is(.card button, .wizard)', css)


if __name__ == '__main__':
    unittest.main()
