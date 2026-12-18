"""Network devices: the SNMP client (hxsnmp) against a fake agent, device settings and alerts (hxnetdev), network scans
on the Linux agent, the hxcommand hooks and the Sentinel incidents."""
import hmac, json, os, pathlib, socket, struct, sys, tempfile, threading, unittest
from helpers import ROOT, load_settings

for p in ('src/common', 'src/command'):
    sys.path.insert(0, str(ROOT / p))
import hxsnmp as S
import hxnetdev as N

SYSNAME = '1.3.6.1.2.1.1.5.0'


class FakeAgent:
    """A small SNMP agent on 127.0.0.1: v2c with one community, v3 with one user (SHA-256 + AES)."""
    ENGINE = bytes.fromhex('80001f8880aabbccddeeff00112233')

    def __init__(self, mib, community='hxtest', user='hxmonitor', auth='sha256', akey='authpass123', priv='aes', pkey='privpass123'):
        self.mib = dict(sorted(mib.items(), key=lambda kv: S.oid_key(kv[0])))
        self.community, self.user, self.auth, self.akey, self.priv, self.pkey = community, user, auth, akey, priv, pkey
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); self.sock.bind(('127.0.0.1', 0))
        self.port = self.sock.getsockname()[1]; self.requests = 0
        threading.Thread(target=self.serve, daemon=True).start()

    def answer(self, tag, vbs, a, b):
        keys = list(self.mib)
        if tag == S.GET:
            return [(o, self.mib.get(o, (S.NO_SUCH_OBJECT, None))) for o, _ in vbs]
        out = []
        for o, _ in vbs:
            cur = o
            for _ in range(b if tag == S.GETBULK else 1):
                nxt = next((k for k in keys if S.oid_key(k) > S.oid_key(cur)), None)
                if nxt is None:
                    out.append((cur, (S.END_OF_MIB, None))); break
                out.append((nxt, self.mib[nxt])); cur = nxt
        return out

    def serve(self):
        while True:
            data, peer = self.sock.recvfrom(65535); self.requests += 1
            try:
                reply = self.handle(data)
            except Exception:
                reply = None
            if reply:
                self.sock.sendto(reply, peer)

    def handle(self, data):
        _, s, e = next(S.items(data)); f = S.parts(data, s, e)
        version = S.value(S.INTEGER, data[f[0][1]:f[0][2]])
        if version == 1:
            if data[f[1][1]:f[1][2]].decode() != self.community:
                return None
            t, ps, pe = f[2]; rid, a, b, vbs = S.parse_pdu(data, ps, pe)
            return S.seq(S.enc_int(1), S.tlv(S.OCTETS, self.community.encode()), S.pdu(S.RESPONSE, rid, self.answer(t, vbs, a, b)))
        g = S.parts(data, f[1][1], f[1][2], 4); mid = S.value(S.INTEGER, data[g[0][1]:g[0][2]]); flags = data[g[2][1]]
        us = S.parts(data, *S.parts(data, f[2][1], f[2][2], 1)[0][1:], want=6)
        user = data[us[3][1]:us[3][2]].decode(); auth_s, auth_e = us[4][1], us[4][2]; salt = data[us[5][1]:us[5][2]]
        boots, etime = 3, 1000
        h, n = S.AUTH[self.auth]

        def reply(tag, rid, vbs, level):
            scoped = S.seq(S.tlv(S.OCTETS, self.ENGINE), S.tlv(S.OCTETS, b''), S.pdu(tag, rid, vbs))
            mysalt = b''
            if level & 2:
                mysalt = os.urandom(8)
                scoped = S.tlv(S.OCTETS, S.aes_cfb(S.localize(self.auth, self.pkey, self.ENGINE)[:16], struct.pack('>II', boots, etime) + mysalt, scoped, False))
            n2 = n if level & 1 else 0
            usm = S.seq(S.tlv(S.OCTETS, self.ENGINE), S.enc_int(boots), S.enc_int(etime), S.tlv(S.OCTETS, self.user.encode() if level else b''),
                        S.tlv(S.OCTETS, b'\0' * n2), S.tlv(S.OCTETS, mysalt))
            msg = S.seq(S.enc_int(3), S.seq(S.enc_int(mid), S.enc_int(65507), S.tlv(S.OCTETS, bytes([level])), S.enc_int(3)), S.tlv(S.OCTETS, usm), scoped)
            if n2:
                mac = hmac.new(S.localize(self.auth, self.akey, self.ENGINE), msg, h).digest()[:n]
                i = msg.index(b'\0' * n, len(msg) - len(scoped) - n - 20)
                msg = msg[:i] + mac + msg[i + n:]
            return msg
        if not data[us[0][1]:us[0][2]]:   # discovery
            return reply(S.REPORT, 0, [('1.3.6.1.6.3.15.1.1.4.0', (S.COUNTER32, 1))], 0)
        if user != self.user:
            return reply(S.REPORT, 0, [('1.3.6.1.6.3.15.1.1.3.0', (S.COUNTER32, 1))], 0)
        zeroed = data[:auth_s] + b'\0' * n + data[auth_e:]
        if not flags & 1 or not hmac.compare_digest(hmac.new(S.localize(self.auth, self.akey, self.ENGINE), zeroed, h).digest()[:n], data[auth_s:auth_e]):
            return reply(S.REPORT, 0, [('1.3.6.1.6.3.15.1.1.5.0', (S.COUNTER32, 1))], 0)
        t, ss, se = f[3]
        body = data
        if t == S.OCTETS:
            body = S.aes_cfb(S.localize(self.auth, self.pkey, self.ENGINE)[:16], struct.pack('>II', boots, etime) + salt, data[ss:se], True)
            _, ss, se = next(S.items(body))
        sp = S.parts(body, ss, se, 3); t, ps, pe = sp[2]; rid, a, b, vbs = S.parse_pdu(body, ps, pe)
        return reply(S.RESPONSE, rid, self.answer(t, vbs, a, b), flags & 3)


SWITCH_MIB = {SYSNAME: b'SW01', '1.3.6.1.2.1.1.1.0': b'Example switch', '1.3.6.1.2.1.1.3.0': (S.TIMETICKS, 123456),
              '1.3.6.1.2.1.1.2.0': (S.OID, '1.3.6.1.4.1.99999.1')}
for i in range(1, 61):
    SWITCH_MIB['1.3.6.1.2.1.2.2.1.2.%d' % i] = b'GigabitEthernet1/0/%d' % i
    SWITCH_MIB['1.3.6.1.2.1.31.1.1.1.1.%d' % i] = b'Gi1/0/%d' % i
    SWITCH_MIB['1.3.6.1.2.1.2.2.1.7.%d' % i] = 2 if i == 3 else 1
    SWITCH_MIB['1.3.6.1.2.1.2.2.1.8.%d' % i] = 2 if i in (2, 3) else 1

PRINTER_MIB = {SYSNAME: b'PRN01', '1.3.6.1.2.1.25.3.5.1.1.1': 3, '1.3.6.1.2.1.25.3.5.1.2.1': b'\x24\x00', '1.3.6.1.2.1.25.3.2.1.5.1': 3,
               '1.3.6.1.2.1.43.11.1.1.6.1.1': b'Black Toner', '1.3.6.1.2.1.43.11.1.1.8.1.1': 2000, '1.3.6.1.2.1.43.11.1.1.9.1.1': 100,
               '1.3.6.1.2.1.43.11.1.1.6.1.2': b'Drum', '1.3.6.1.2.1.43.11.1.1.8.1.2': -2, '1.3.6.1.2.1.43.11.1.1.9.1.2': -3,
               '1.3.6.1.2.1.43.10.2.1.4.1.1': (S.COUNTER32, 48211)}

UPS_MIB = {SYSNAME: b'UPS01', '1.3.6.1.2.1.33.1.1.1.0': b'Example', '1.3.6.1.2.1.33.1.1.2.0': b'Smart 1500', '1.3.6.1.2.1.33.1.2.1.0': 2,
           '1.3.6.1.2.1.33.1.2.2.0': 95, '1.3.6.1.2.1.33.1.2.3.0': 22, '1.3.6.1.2.1.33.1.2.4.0': 81, '1.3.6.1.2.1.33.1.4.1.0': 5,
           '1.3.6.1.2.1.33.1.4.4.1.5.1': 43}


class Snmp(unittest.TestCase):
    def test_vectors(self):
        rk = S.aes_expand(bytes(range(16)))   # FIPS-197 appendix C.1
        self.assertEqual(S.aes_block(rk, bytes.fromhex('00112233445566778899aabbccddeeff')).hex(), '69c4e0d86a7b0430d8cdb78070b4c55a')
        engine = bytes.fromhex('000000000000000000000002')   # RFC 3414 A.3
        self.assertEqual(S.localize('md5', 'maplesyrup', engine).hex(), '526f5eed9fcce26f8964c2930787d82b')
        self.assertEqual(S.localize('sha', 'maplesyrup', engine).hex(), '6695febc9288e36282235fc7151f128497b38f3f')
        data = os.urandom(45); iv = os.urandom(16); key = os.urandom(16)
        self.assertEqual(S.aes_cfb(key, iv, S.aes_cfb(key, iv, data, False), True), data)

    def test_ber(self):
        for v in (0, 1, 127, 128, 255, 256, -1, -128, -129, 2 ** 31 - 1, -2 ** 31):
            b = S.enc_int(v); self.assertEqual(S.value(S.INTEGER, b[2:]), v)
        b = S.enc_int(2 ** 32 - 1, S.COUNTER32); self.assertEqual(S.value(S.COUNTER32, b[2:]), 2 ** 32 - 1)
        for o in ('1.3.6.1.2.1.1.5.0', '1.3.6.1.4.1.311.21.300', '2.999.3'):
            self.assertEqual(S.dec_oid(S.enc_oid(o)[2:]), o)
        long = S.tlv(S.OCTETS, b'x' * 300); self.assertEqual(list(S.items(long)), [(S.OCTETS, 4, 304)])
        with self.assertRaises(S.Error):
            list(S.items(b'\x04\x05ab'))

    def test_v2c_get_and_walk(self):
        a = FakeAgent(SWITCH_MIB)
        s = S.Session('127.0.0.1', a.port, '2c', 'hxtest', timeout=1)
        self.assertEqual(s.get([SYSNAME, '1.3.6.1.2.1.1.99.0']), {SYSNAME: b'SW01', '1.3.6.1.2.1.1.99.0': None})
        rows = s.walk('1.3.6.1.2.1.2.2.1.2')
        self.assertEqual(len(rows), 60); self.assertEqual(rows[-1][1], b'GigabitEthernet1/0/60')
        self.assertEqual(len(s.walk('1.3.6.1.2.1.2.2.1.2', limit=7)), 7)
        with self.assertRaises(S.Error):
            S.Session('127.0.0.1', a.port, '2c', 'wrong', timeout=0.3, retries=0).get([SYSNAME])

    def test_v3_auth_priv(self):
        a = FakeAgent(SWITCH_MIB)
        s = S.Session('127.0.0.1', a.port, '3', user='hxmonitor', auth='sha256', auth_key='authpass123', priv='aes', priv_key='privpass123', timeout=1)
        self.assertEqual(s.get([SYSNAME])[SYSNAME], b'SW01')
        self.assertEqual(len(s.walk('1.3.6.1.2.1.31.1.1.1.1')), 60)
        with self.assertRaisesRegex(S.Error, 'Wrong authentication'):
            S.Session('127.0.0.1', a.port, '3', user='hxmonitor', auth='sha256', auth_key='wrongpass1', timeout=1).get([SYSNAME])
        with self.assertRaisesRegex(S.Error, 'Unknown SNMP v3 user'):
            S.Session('127.0.0.1', a.port, '3', user='nobody', auth='sha256', auth_key='authpass123', timeout=1).get([SYSNAME])
        with self.assertRaises(S.Error):
            S.Session('127.0.0.1', a.port, '3', user='x', auth='none', priv='aes')


def dev(**kw):
    return N.normalize_device(dict(dict(name='Core switch', address='127.0.0.1', kind='switch', snmp={'version': '2c', 'community': 'hxtest'}), **kw))


class Settings(unittest.TestCase):
    def test_validation(self):
        d = dev(watch_ports='Gi1/0/1, Gi1/0/2')
        self.assertEqual((d['interval'], d['enabled'], d['watch_ports'], d['snmp']['port']), (5, True, ['Gi1/0/1', 'Gi1/0/2'], 161))
        v3 = dev(snmp={'version': '3', 'user': 'hxmonitor', 'auth_key': 'authpass123', 'priv_key': 'privpass123'})
        self.assertEqual((v3['snmp']['auth'], v3['snmp']['priv']), ('sha256', 'aes'))
        for bad in (dict(kind='firewall'), dict(interval=2), dict(address='bad host'), dict(snmp={'version': '1'}),
                    dict(snmp={'version': '2c'}), dict(snmp={'version': '3', 'user': 'x', 'auth_key': 'short'}),
                    dict(snmp={'version': '3', 'user': 'x', 'auth': 'none', 'priv': 'aes'}), dict(kind='printer', watch_ports=['Gi1'])):
            with self.assertRaises(N.Invalid, msg=bad):
                dev(**bad)
        self.assertEqual(N.ports('22, 80 443,80'), [22, 80, 443])
        with self.assertRaises(N.Invalid):
            N.ports('0')

    def test_secrets_stay_on_the_server(self):
        with tempfile.TemporaryDirectory() as t:
            path = pathlib.Path(t) / 'network-devices.json'
            cfg = N.apply({'action': 'save', 'device': {'name': 'Printer', 'address': '192.0.2.20', 'kind': 'printer',
                                                       'snmp': {'version': '2c', 'community': 's3cret-community'}}}, path)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            did = cfg['devices'][0]['id']
            pub = json.dumps(N.public(N.load(path)))
            self.assertNotIn('s3cret', pub); self.assertIn('community_set', pub)
            # An edit without the community keeps the stored one.
            N.apply({'action': 'save', 'device': {'id': did, 'name': 'Printer 2', 'address': '192.0.2.20', 'kind': 'printer', 'snmp': {'version': '2c'}}}, path)
            self.assertEqual(N.load(path)['devices'][0]['snmp']['community'], 's3cret-community')
            with self.assertRaises(N.Invalid):
                N.apply({'action': 'save', 'device': {'name': 'Dup', 'address': '192.0.2.20', 'snmp': {'version': 'none'}}}, path)
            N.apply({'action': 'delete', 'id': did}, path)
            self.assertEqual(N.load(path)['devices'], [])
        import network_discovery as D
        self.assertEqual(D.redact({'device': {'snmp': {'community': 'x', 'auth_key': '', 'user': 'u'}}}),
                         {'device': {'snmp': {'community': '(set)', 'auth_key': '', 'user': 'u'}}})


class Polling(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        os.environ['HXRMM_ALERTS'] = str(pathlib.Path(cls.tmp.name) / 'alerts.json')
        sys.modules.pop('hxalerts', None)
        import hxalerts
        cls.A = hxalerts

    def tearDown(self):
        pathlib.Path(self.tmp.name, 'alerts.json').unlink(missing_ok=True)

    def test_switch_watched_ports(self):
        a = FakeAgent(SWITCH_MIB)
        d = dev(snmp={'version': '2c', 'community': 'hxtest', 'port': a.port}, watch_ports=['Gi1/0/1', 'Gi1/0/2', 'Gi1/0/3', 'Gi9/9'])
        r = N.poll(d)
        self.assertTrue(r['up']); self.assertEqual(len(r['interfaces']), 60)
        c = {x['key'].split(':', 2)[-1]: x['level'] for x in N.evaluate(d, r)}
        self.assertEqual(c, {d['id']: 'healthy', 'port:Gi1/0/1': 'healthy', 'port:Gi1/0/2': 'warning', 'port:Gi1/0/3': 'healthy', 'port:Gi9/9': 'unknown'})
        row = N.summary(d, r, N.evaluate(d, r))
        self.assertEqual((row['level'], row['interfaces']['down'], row['interfaces']['off']), ('warning', 1, 1))
        self.A.save({'rules': {'netdev.port_down': {'severity': 'critical'}}})
        self.assertEqual([x['level'] for x in N.evaluate(d, r) if x['key'].endswith('Gi1/0/2')], ['critical'])

    def test_printer(self):
        a = FakeAgent(PRINTER_MIB)
        d = dev(name='Printer', kind='printer', snmp={'version': '2c', 'community': 'hxtest', 'port': a.port})
        r = N.poll(d); p = r['printer']
        self.assertEqual(p['errors'], ['Low toner', 'Paper jam'])   # 0x24: bits 2 and 5
        self.assertEqual([(s['name'], s['percent'], s['state']) for s in p['supplies']], [('Black Toner', 5, None), ('Drum', None, 'some left')])
        self.assertEqual(p['pages'], 48211)
        lv = {x['key'].split(':', 2)[-1]: (x['level'], x['message']) for x in N.evaluate(d, r)}
        self.assertEqual(lv['printer'], ('warning', 'Paper jam')); self.assertEqual(lv['supply:1.1'], ('warning', '5% left'))
        self.A.save({'rules': {'netdev.printer_supply': {'value': 4}, 'netdev.printer_error': {'severity': 'off'}}})
        lv = {x['key'].split(':', 2)[-1]: x['level'] for x in N.evaluate(d, r)}
        self.assertEqual((lv['printer'], lv['supply:1.1']), ('healthy', 'healthy'))

    def test_ups(self):
        a = FakeAgent(UPS_MIB)
        d = dev(name='UPS', kind='ups', snmp={'version': '3', 'user': 'hxmonitor', 'auth_key': 'authpass123', 'priv_key': 'privpass123', 'port': a.port})
        r = N.poll(d); u = r['ups']
        self.assertEqual((u['source'], u['battery'], u['charge'], u['minutes'], u['load']), ('Battery', 'Normal', 81, 22, 43))
        lv = {x['key'].split(':', 2)[-1]: x['level'] for x in N.evaluate(d, r)}
        self.assertEqual((lv['power'], lv['battery'], lv['load']), ('warning', 'healthy', 'healthy'))
        self.A.save({'rules': {'netdev.ups_battery_low': {'value': 90}}})
        self.assertEqual([x['level'] for x in N.evaluate(d, r) if x['key'].endswith(':battery')], ['critical'])

    def test_unreachable(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.1', 0)); port = s.getsockname()[1]
        d = dev(snmp={'version': '2c', 'community': 'hxtest', 'port': port})
        N.TIMEOUT, N.RETRIES = 0.3, 0
        try:
            r = N.poll(dict(d))
        finally:
            N.TIMEOUT, N.RETRIES = 2.0, 1
        s.close()
        self.assertFalse(r['up']); self.assertIn('No answer', r['error'])
        (c,) = N.evaluate(d, r); self.assertEqual(c['level'], 'critical')
        self.assertTrue(N.due(d, r, r['checked'] + 1)); self.assertFalse(N.due(d, dict(r, up=True), r['checked'] + 60))


class Scan(unittest.TestCase):
    def agent(self):
        g = {'__name__': 'agent_test', '__file__': '/tmp/agent.py'}
        exec(compile((ROOT / 'src/agent-release/linux-agent.py').read_text(), 'linux-agent.py', 'exec'), g)
        return g

    def test_wire_rules_match_on_both_sides(self):
        g = self.agent()
        w = N.wire('172.16.10.7/24', [22, 80, 443])
        self.assertRegex(w, r'^net_scan:[0-9a-f]{32}:172\.16\.10\.0/24:22,80,443$')
        self.assertTrue(N.wire_ok(w)); self.assertTrue(g['valid_action'](w))
        self.assertTrue(N.wire_ok(N.wire('172.16.10.0/30', [])))
        for bad in ('net_scan:%s:8.8.8.0/24:22', 'net_scan:%s:172.16.10.1/24:22', 'net_scan:%s:172.16.10.0/23:22',
                    'net_scan:%s:172.16.10.0/24:22,22', 'net_scan:%s:172.16.10.0/24:70000', 'net_scan:%s:172.16.10.0/24:22;id'):
            a = bad % ('a' * 32)
            self.assertFalse(N.wire_ok(a), a); self.assertFalse(g['valid_action'](a), a)
        for bad in ('8.8.8.0/24', '172.16.0.0/16', 'nonsense'):
            with self.assertRaises(N.Invalid):
                N.scan_network(bad)
        import network_discovery as D
        self.assertTrue(D.allowed('WEB01', 'linux', w)); self.assertFalse(D.allowed('WIN01', 'windows', w))

    def test_agent_parts(self):
        g = self.agent()
        with tempfile.NamedTemporaryFile('w', delete=False) as f:
            f.write('IP address       HW type     Flags       HW address            Mask     Device\n'
                    '172.16.10.1      0x1         0x2         52:54:00:aa:bb:01     *        eth0\n'
                    '172.16.10.9      0x1         0x0         00:00:00:00:00:00     *        eth0\n'
                    '172.16.20.1      0x1         0x2         52:54:00:aa:bb:02     *        eth1\n')
        import ipaddress
        self.assertEqual(g['net_scan_arp'](ipaddress.IPv4Network('172.16.10.0/24'), f.name), {'172.16.10.1': '52:54:00:aa:bb:01'})
        os.unlink(f.name)
        srv = socket.socket(); srv.bind(('127.0.0.1', 0)); srv.listen(); port = srv.getsockname()[1]
        self.assertEqual(g['net_scan_ports'](['127.0.0.1'], [port]), {'127.0.0.1': [port]})
        srv.close()
        rows = [['172.16.10.%d' % i, '52:54:00:aa:bb:%02x' % i, 'x' * 120, 1.5, list(range(1, 17))] for i in range(1, 255)]
        out = g['net_scan_pack'](rows, {'network': '172.16.10.0/24'})
        self.assertTrue(out['truncated']); self.assertLessEqual(len(json.dumps(out, sort_keys=True)), 30000)
        self.assertEqual(len(g['net_scan_targets'](ipaddress.IPv4Network('172.16.10.0/24'))), 254)

    def test_record_scan(self):
        with tempfile.TemporaryDirectory() as t:
            path = pathlib.Path(t) / 'd.json'
            job = dict(id='a' * 32, host='WEB01', action=N.wire('172.16.10.0/24', [22]), created=100, actor='Network discovery · admin')
            N.note_scan(job, path)
            data = {'hosts': [['172.16.10.1', '52:54:00:AA:BB:01', 'gw.example.com', 0.4, [22]], ['172.16.99.1', '', '', None, []],
                              ['172.16.10.5', 'junk', '', 'x', [22, 'x', 99999]]], 'scanned': 254, 'seconds': 12.5, 'own': ['172.16.10.5']}
            N.record_scan(job, 'completed', data, 200, path)
            d = N.load_discovery(path)
            self.assertEqual(sorted(d['hosts']), ['172.16.10.1', '172.16.10.5'])
            self.assertEqual(d['hosts']['172.16.10.1']['mac'], '52:54:00:aa:bb:01')
            self.assertEqual((d['hosts']['172.16.10.5']['mac'], d['hosts']['172.16.10.5']['ms'], d['hosts']['172.16.10.5']['ports'], d['hosts']['172.16.10.5']['own']), ('', None, [22], True))
            self.assertEqual((d['scans'][0]['state'], d['scans'][0]['found'], len(d['scans'])), ('completed', 2, 1))
            job2 = dict(job, id='b' * 32)
            N.record_scan(job2, 'completed', {'hosts': [['172.16.10.1', '', '', 1.0, []]]}, 300, path)
            d = N.load_discovery(path)
            self.assertTrue(d['hosts']['172.16.10.5']['missing']); self.assertNotIn('missing', d['hosts']['172.16.10.1'])
            N.record_scan(dict(job, id='c' * 32), 'failed', {'error': 'ValueError'}, 400, path)
            self.assertIn('next HyperX RMM release', N.load_discovery(path)['scans'][0]['error'])


class SentinelIncidents(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        load_settings({'ops_url': 'https://ops.example.com'})
        for p in ('src/ops', 'src/ops/sentinel'):
            sys.path.insert(0, str(ROOT / p))
        sys.modules.pop('collector', None)
        import collector
        cls.C = collector

    def test_device_incident_opens_and_closes(self):
        with tempfile.TemporaryDirectory() as t:
            t = pathlib.Path(t)
            C = self.C; C.NETDEV_STATE = t / 'state.json'; C.ROOT = t
            N.FILE = t / 'settings.json'
            a = FakeAgent(UPS_MIB)
            cfg = N.apply({'action': 'save', 'device': {'name': 'Rack UPS', 'address': '127.0.0.1', 'kind': 'ups', 'interval': 1,
                                                       'snmp': {'version': '2c', 'community': 'hxtest', 'port': a.port}}})
            did = cfg['devices'][0]['id']
            con = C.open_db(t / 'h.sqlite3'); scfg = dict(C.DEFAULT, expected={}, endpoints={})
            for i in range(2):
                nd = C.run_netdev(con, 1000 + i * 70)
                out, changes = C.build(con, scfg, {}, {}, {}, {}, {}, [], 1000 + i * 70, netdev=nd)
            keys = {x['key'] for x in out['incidents'] if x['key'].startswith('netdev:')}
            self.assertEqual(keys, {'netdev:%s:power' % did})
            page = json.loads((t / 'network-devices.json').read_text())
            self.assertEqual(page['devices'][0]['level'], 'warning'); self.assertNotIn('hxtest', json.dumps(page))
            # Unreachable: the device's own incident opens, the battery one stays open (unknown).
            N.apply({'action': 'save', 'device': dict(cfg['devices'][0], snmp={'version': '2c', 'community': 'wrong', 'port': a.port})})
            N.TIMEOUT, N.RETRIES = 0.3, 0
            try:
                for i in range(2):
                    nd = C.run_netdev(con, 2000 + i * 70)
                    out, _ = C.build(con, scfg, {}, {}, {}, {}, {}, [], 2000 + i * 70, netdev=nd)
            finally:
                N.TIMEOUT, N.RETRIES = 2.0, 1
            self.assertEqual({x['key'] for x in out['incidents'] if x['key'].startswith('netdev:')}, {'netdev:' + did, 'netdev:%s:power' % did})
            N.apply({'action': 'delete', 'id': did})
            nd = C.run_netdev(con, 3000)
            out, changes = C.build(con, scfg, {}, {}, {}, {}, {}, [], 3000, netdev=nd)
            self.assertEqual([x for x in out['incidents'] if x['key'].startswith('netdev:')], [])


if __name__ == '__main__':
    unittest.main()
