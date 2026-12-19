"""HX SNMP TRAPS 1.0: the trap receiver (src/common/hxsnmptrap.py) and its settings (hxnetdev "traps").

The messages are built here the way net-snmp's snmptrap and snmpinform send them; the receiver was also checked by
hand against those tools (v1 and v2c traps, a v2c inform that was acknowledged, a wrong community)."""
import json, pathlib, tempfile, unittest
import helpers  # noqa: F401
import hxnetdev, hxsnmp as S, hxsnmptrap as T


def v2(community, trap, binds=(), tag=T.TRAP_V2, rid=7, version=1):
    vb = [(T.UPTIME, (S.TIMETICKS, 4200)), (T.TRAP_OID, (S.OID, trap))] + list(binds)
    return S.seq(S.enc_int(version), S.tlv(S.OCTETS, community), S.pdu(tag, rid, vb))


def v1(community, enterprise, generic, specific, binds=()):
    body = (S.enc_oid(enterprise) + S.tlv(S.IPADDR, bytes([192, 0, 2, 2])) + S.enc_int(generic) + S.enc_int(specific)
            + S.enc_int(99, S.TIMETICKS) + S.seq(*[S.seq(S.enc_oid(o), S.enc_value(v)) for o, v in binds]))
    return S.seq(S.enc_int(0), S.tlv(S.OCTETS, community), S.tlv(T.TRAP_V1, body))


CFG = {'devices': [{'id': 'aaaa0001', 'name': 'Core switch', 'address': '192.0.2.2'},
                   {'id': 'aaaa0002', 'name': 'UPS', 'address': 'ups01.example.com'}],
       'traps': {'enabled': True, 'bind': '0.0.0.0', 'port': 162, 'communities': ['trapsecret'], 'notify': 'warning', 'any_source': False}}


class Parse(unittest.TestCase):
    def test_v2c_trap_and_inform(self):
        t = T.parse(v2(b'trapsecret', '1.3.6.1.6.3.1.1.5.3', [('1.3.6.1.2.1.2.2.1.1.7', 7), ('1.3.6.1.2.1.31.1.1.1.1.7', b'Gi1/0/7')]))
        self.assertEqual((t['version'], t['kind'], t['trap'], t['uptime']), ('2c', 'trap', '1.3.6.1.6.3.1.1.5.3', 4200))
        self.assertEqual(T.describe(t)[:2], ('Link down on Gi1/0/7', 'warning'))
        raw = v2(b'trapsecret', '1.3.6.1.2.1.33.2.1', tag=T.INFORM, rid=4242)
        t = T.parse(raw)
        self.assertEqual(t['kind'], 'inform')
        ans = T.inform_response(raw, t)
        _, s, e = S.read_pdu(ans)
        f = S.parts(ans, s, e, 3)
        self.assertEqual(f[2][0], S.RESPONSE)
        rid, es, ei, vbs = S.parse_pdu(ans, f[2][1], f[2][2])
        self.assertEqual((rid, es, ei, vbs[1]), (4242, 0, 0, (T.TRAP_OID, '1.3.6.1.2.1.33.2.1')))

    def test_v1_traps_become_v2_form(self):
        t = T.parse(v1(b'trapsecret', '1.3.6.1.4.1.8072.2.3', 0, 0))
        self.assertEqual((t['version'], t['trap'], t['agent']), ('1', '1.3.6.1.6.3.1.1.5.1', '192.0.2.2'))
        t = T.parse(v1(b'trapsecret', '1.3.6.1.4.1.8072.2.3', 6, 17, [('1.3.6.1.4.1.8072.2.3.2.1', b'custom')]))
        self.assertEqual(t['trap'], '1.3.6.1.4.1.8072.2.3.0.17')
        self.assertEqual(T.describe(t)[:2], ('Trap 1.3.6.1.4.1.8072.2.3.0.17', 'info'))

    def test_refusals(self):
        for raw in (b'', b'\x30\x03\x02\x01\x01', v2(b'c', '1.3.6.1.6.3.1.1.5.1', version=3),
                    S.seq(S.enc_int(1), S.tlv(S.OCTETS, b'c'), S.pdu(S.GET, 1, [('1.3.6.1.2.1.1.5.0', None)])),
                    S.seq(S.enc_int(1), S.tlv(S.OCTETS, b'c'), S.pdu(T.TRAP_V2, 1, [('1.3.6.1.2.1.1.5.0', None)]))):
            with self.assertRaises((S.Error, IndexError, StopIteration)):
                T.parse(raw)


class Receive(unittest.TestCase):
    def setUp(self):
        self.sent = []
        self.state = pathlib.Path(tempfile.mkdtemp()) / 'traps.json'
        resolve = lambda a: ['192.0.2.3'] if a == 'ups01.example.com' else [a]
        self.r = T.Receiver(cfg=json.loads(json.dumps(CFG)), send=lambda *a: self.sent.append(a), resolve=resolve, state=self.state)

    def test_sources_communities_and_limits(self):
        down = v2(b'trapsecret', '1.3.6.1.6.3.1.1.5.3', [('1.3.6.1.2.1.2.2.1.2.7', b'GigabitEthernet1/0/7')])
        self.assertIsNone(self.r.handle(down, ('192.0.2.2', 50000), now=1000))
        self.assertEqual(self.sent[0][0], 'SNMP trap from Core switch: Link down on GigabitEthernet1/0/7')
        self.assertEqual(self.sent[0][2], 'warning')
        self.r.handle(down, ('192.0.2.2', 50000), now=1100)                 # the same within 10 minutes: listed, not notified again
        self.r.handle(down, ('192.0.2.2', 50000), now=1700)
        self.assertEqual(len(self.sent), 2)
        self.r.handle(v2(b'trapsecret', '1.3.6.1.6.3.1.1.5.4'), ('192.0.2.2', 50000), now=1800)   # link up is info: listed only
        self.assertEqual(len(self.sent), 2)
        self.r.handle(down, ('192.0.2.99', 50000), now=1900)                # not a monitored device
        self.r.handle(v2(b'guess', '1.3.6.1.6.3.1.1.5.3'), ('192.0.2.2', 50000), now=1900)
        ans = self.r.handle(v2(b'trapsecret', '1.3.6.1.2.1.33.2.1', tag=T.INFORM), ('::ffff:192.0.2.3', 50000), now=2000)
        self.assertTrue(ans)                                                # the UPS (by name) gets its inform answered
        self.assertEqual(self.sent[-1][0], 'SNMP trap from UPS: UPS on battery')
        d = json.loads(self.state.read_text())
        self.assertEqual(d['counts'], {'received': 5, 'unknown source': 1, 'wrong community': 1, 'notification held back': 1})
        self.assertEqual([t['title'] for t in d['traps']][-1], 'UPS on battery')
        self.assertNotIn('trapsecret', self.state.read_text())
        # the recent list survives a restart
        again = T.Receiver(cfg=CFG, send=lambda *a: None, resolve=lambda a: [a], state=self.state)
        self.assertEqual(len(again.recent), 5)

    def test_any_source_and_hourly_cap(self):
        self.r.traps['any_source'] = True
        for i in range(40):
            self.r.handle(v2(b'trapsecret', '1.3.6.1.6.3.1.1.5.5'), ('192.0.2.%d' % (100 + i), 1), now=5000 + i)
        self.assertEqual(len(self.sent), T.HOURLY)
        self.assertIn('192.0.2.100', self.sent[0][0])


class Settings(unittest.TestCase):
    def test_traps_settings(self):
        path = pathlib.Path(tempfile.mkdtemp()) / 'network-devices.json'
        self.assertFalse(hxnetdev.load(path)['traps']['enabled'])
        with self.assertRaisesRegex(hxnetdev.Invalid, 'community'):
            hxnetdev.apply({'action': 'traps', 'traps': {'enabled': True}}, path)
        hxnetdev.apply({'action': 'traps', 'traps': {'enabled': True, 'communities': 'trapsecret', 'port': 1162, 'notify': 'info'}}, path)
        hxnetdev.apply({'action': 'traps', 'traps': {'enabled': True, 'communities': [], 'bind': '192.0.2.10'}}, path)   # keeps the community
        cfg = hxnetdev.load(path)
        self.assertEqual((cfg['traps']['communities'], cfg['traps']['bind'], cfg['traps']['port']), (['trapsecret'], '192.0.2.10', 162))
        pub = hxnetdev.public(cfg)['traps']
        self.assertEqual(pub['communities_set'], 1); self.assertNotIn('communities', pub)
        hxnetdev.apply({'action': 'save', 'device': {'name': 'Core switch', 'address': '192.0.2.2', 'kind': 'switch', 'snmp': {'version': 'none'}}}, path)
        self.assertTrue(hxnetdev.load(path)['traps']['enabled'])            # saving a device keeps the trap settings
        for bad in ({'bind': 'eth0'}, {'port': 70000}, {'notify': 'loud'}):
            with self.assertRaises(hxnetdev.Invalid):
                hxnetdev.apply({'action': 'traps', 'traps': dict({'communities': 'x'}, **bad)}, path)

    def test_service_is_installed(self):
        from helpers import ROOT
        unit = (ROOT / 'packaging/systemd/hyperx-rmm-snmptrap.service').read_text()
        self.assertIn('hxsnmptrap.py serve', unit)
        for f in ('installer/provision.py', 'src/setup/setup.py'):
            self.assertIn("'hyperx-rmm-snmptrap.service'", (ROOT / f).read_text())


if __name__ == '__main__':
    unittest.main()
