"""Proxmox networks, VLANs and guest NICs (src/proxmox/hxpvenet.py), the UniFi facts that feed the cross-check
(src/command/appliance_integrations.py) and the wiring of the Networks & VLANs page. No network, no Proxmox."""
import importlib.util, json, pathlib, sys, tempfile, time, types, unittest

REPO = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('hxpvenet', REPO / 'src' / 'proxmox' / 'hxpvenet.py')
N = importlib.util.module_from_spec(spec)
spec.loader.exec_module(N)
NOW = 1797508800.0
M1, M2, M3, M4 = 'bc:24:11:00:00:01', 'bc:24:11:00:00:02', 'bc:24:11:00:00:03', 'bc:24:11:00:00:04'


def node_net(vids='2-4094', extra=()):
    return [{'iface': 'vmbr0', 'type': 'bridge', 'bridge_vlan_aware': 1, 'bridge_vids': vids, 'bridge_ports': 'bond0', 'cidr': '192.0.2.11/24', 'active': 1},
            {'iface': 'vmbr0.30', 'type': 'vlan', 'vlan-id': 30, 'vlan-raw-device': 'vmbr0', 'cidr': '198.51.100.11/24'}] + list(extra)


def raw():
    return {'errors': {},
            'status': [{'type': 'node', 'name': 'pve1', 'online': 1}, {'type': 'node', 'name': 'pve2', 'online': 1}],
            'nodes': {'pve1': {'online': True, 'network': node_net()}, 'pve2': {'online': True, 'network': node_net()}},
            'guests': [{'vmid': 100, 'type': 'qemu', 'node': 'pve1', 'name': 'fs01', 'status': 'running'},
                       {'vmid': 101, 'type': 'lxc', 'node': 'pve2', 'name': 'dns01', 'status': 'running'},
                       {'vmid': 102, 'type': 'qemu', 'node': 'pve2', 'name': 'app01', 'status': 'stopped'}],
            'vnets': [{'vnet': 'dmz', 'zone': 'vz', 'tag': 40, 'alias': 'DMZ'}], 'zones': [{'zone': 'vz', 'type': 'vlan', 'bridge': 'vmbr0'}],
            'configs': {100: {'name': 'fs01', 'agent': '1', 'net0': 'virtio=BC:24:11:00:00:01,bridge=vmbr0,tag=20,firewall=1'},
                        101: {'hostname': 'dns01', 'net0': 'name=eth0,bridge=vmbr0,hwaddr=BC:24:11:00:00:02,ip=192.0.2.53/24,tag=20,type=veth'},
                        102: {'name': 'app01', 'net0': 'e1000=BC:24:11:00:00:03,bridge=dmz', 'net1': 'virtio=BC:24:11:00:00:04,bridge=vmbr0'}},
            'addresses': {100: {M1: ['192.0.2.20']}}}


UNIFI = {'GW01': {'at': NOW - 60, 'sites': [{'site': 'Default', 'networks': [{'name': 'Servers', 'vlan': 20, 'enabled': True}, {'name': 'Default', 'vlan': 1, 'enabled': True}],
                                            'clients': [{'mac': M1, 'ip': '192.0.2.20', 'name': 'fs01', 'uplink': 'USW-Agg'},
                                                        {'mac': M2, 'ip': '192.0.2.99', 'name': 'dns01', 'uplink': 'USW-Agg'},
                                                        {'mac': 'bc:24:11:ff:ff:ff', 'ip': '192.0.2.77', 'name': 'ghost'}]}]}}


def findings(r, sev=None):
    return [(f['severity'], f['subject'], f['title']) for f in r['findings'] if sev is None or f['severity'] == sev]


class Parse(unittest.TestCase):
    def test_nic_lines(self):
        n = N.parse_nic('net0', 'virtio=BC:24:11:AA:BB:CC,bridge=vmbr1,tag=20,firewall=1,link_down=1,trunks=10;30-32', 'qemu')
        self.assertEqual((n['mac'], n['model'], n['bridge'], n['vlan'], n['firewall'], n['link_down'], n['trunks']),
                         ('bc:24:11:aa:bb:cc', 'virtio', 'vmbr1', 20, True, True, [10, 30, 31, 32]))
        c = N.parse_nic('net1', 'name=eth1,bridge=vmbr0,hwaddr=BC:24:11:00:00:09,ip=dhcp,ip6=2001:db8::5/64', 'lxc')
        self.assertEqual((c['mac'], c['name'], c['vlan'], c['ip']), ('bc:24:11:00:00:09', 'eth1', None, ['2001:db8::5/64']))
        self.assertEqual(N.vid_set('2-4 10'), {2, 3, 4, 10})
        self.assertEqual(N.vid_set('', {1}), {1})

    def test_agent_and_container_addresses(self):
        a = N.agent_addresses([{'name': 'lo', 'hardware-address': '00:00:00:00:00:00', 'ip-addresses': [{'ip-address': '127.0.0.1'}]},
                               {'name': 'eth0', 'hardware-address': 'BC:24:11:00:00:01', 'ip-addresses': [{'ip-address': '192.0.2.20'}, {'ip-address': 'fe80::1'}]}])
        self.assertEqual(a, {M1: ['192.0.2.20']})
        self.assertEqual(N.lxc_addresses([{'hwaddr': 'bc:24:11:00:00:02', 'inet': '192.0.2.53/24', 'inet6': 'fe80::2/64'}]), {M2: ['192.0.2.53']})


class Analyze(unittest.TestCase):
    def test_guest_identification_and_vlans(self):
        r = N.analyze(raw(), {'20': 'Servers'}, UNIFI, NOW)
        g = {x['vmid']: x for x in r['guests']}
        fs = g[100]['nics'][0]
        self.assertEqual((fs['vlan'], fs['vlan_label'], fs['ips'], fs['unifi']['uplink']), (20, 'Servers', ['192.0.2.20'], 'USW-Agg'))
        self.assertEqual(g[101]['nics'][0]['ips'], ['192.0.2.53'])          # static address from the container config
        self.assertEqual((g[102]['nics'][0]['vlan'], g[102]['nics'][0]['vnet']), (40, 'dmz'))   # SDN VNet tag
        vl = {v['vlan']: v for v in r['vlans']}
        self.assertEqual(vl[20]['name'], 'Servers'); self.assertEqual(vl[20]['guests'], 2); self.assertEqual(vl[20]['unifi'], ['Servers'])
        self.assertEqual(vl[30]['interfaces'], ['pve1 vmbr0.30', 'pve2 vmbr0.30'])
        self.assertEqual(vl[40]['name'], 'DMZ')
        self.assertEqual(r['untagged_guests'], 1)
        self.assertEqual(r['counts']['identified'], 2)
        self.assertTrue(r['unifi']['connected'] and not r['unifi']['stale'])
        f = findings(r)
        self.assertIn(('warning', 'VLAN 40', 'VLAN 40 is used by 1 guest but UniFi has no network for it'), f)
        self.assertTrue(any(s == 'info' and '192.0.2.99' in t for s, _, t in f))           # UniFi sees another address
        self.assertTrue(any(s == 'info' and 'belong to no guest' in t for s, _, t in f))  # the "ghost" Proxmox MAC
        self.assertFalse([x for x in f if x[0] == 'critical'], f)

    def test_problems(self):
        d = raw()
        d['nodes']['pve2']['network'] = node_net('2-10')        # VLAN 20 not allowed on pve2, and the bridges differ
        d['nodes']['pve2']['network'] = [i for i in d['nodes']['pve2']['network']] + [{'iface': 'vmbr9', 'type': 'bridge', 'active': 1}]
        d['configs'][102]['net1'] = 'virtio=BC:24:11:00:00:01,bridge=vmbr7'   # duplicate MAC, missing bridge (stopped guest)
        d['addresses'][101] = {M2: ['192.0.2.20']}                           # address conflict
        r = N.analyze(d, {}, {}, NOW)
        f = findings(r)
        self.assertIn(('warning', 'vmbr9', 'Bridge vmbr9 is missing on pve1'), f)
        self.assertTrue(any(t.startswith('Bridge vmbr0 is set up differently') for _, _, t in f))
        self.assertTrue(any(s == 'warning' and 'outside the VLANs of vmbr0 on pve2' in t for s, _, t in f))
        self.assertTrue(any(s == 'warning' and 'vmbr7' in t for s, _, t in f))
        self.assertTrue(any(s == 'critical' and sub == M1 for s, sub, _ in f))
        self.assertTrue(any(s == 'critical' and sub == '192.0.2.20' for s, sub, _ in f))
        self.assertFalse(r['unifi']['connected'])
        self.assertFalse(any('UniFi has no network' in t for _, _, t in f))   # no UniFi: no cross-check findings

    def test_stale_unifi(self):
        u = json.loads(json.dumps(UNIFI)); u['GW01']['at'] = NOW - 7200
        self.assertTrue(N.analyze(raw(), {}, u, NOW)['unifi']['stale'])

    def test_collect(self):
        d = raw()
        api = {'/cluster/status': d['status'], '/cluster/resources?type=vm': d['guests'], '/cluster/sdn/vnets': d['vnets'],
               '/nodes/pve1/network': node_net(), '/nodes/pve2/network': node_net(),
               '/nodes/pve1/qemu/100/config': d['configs'][100], '/nodes/pve2/lxc/101/config': d['configs'][101], '/nodes/pve2/qemu/102/config': d['configs'][102],
               '/nodes/pve1/qemu/100/agent/network-get-interfaces': {'result': [{'hardware-address': M1, 'ip-addresses': [{'ip-address': '192.0.2.20'}]}]},
               '/nodes/pve2/lxc/101/interfaces': [{'hwaddr': M2, 'inet': '192.0.2.53/24'}]}
        seen = []

        def get(p):
            seen.append(p)
            if p not in api:
                raise RuntimeError('403')
            return api[p]
        out = N.collect(get)
        self.assertEqual(sorted(out['configs']), [100, 101, 102])
        self.assertEqual(out['addresses'], {100: {M1: ['192.0.2.20']}, 101: {M2: ['192.0.2.53']}})
        self.assertIn('/cluster/sdn/zones', out['errors'])
        self.assertNotIn('/nodes/pve2/qemu/102/agent/network-get-interfaces', seen)   # stopped guests are not asked


class Actions(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        state = {'c': {'token_id': 'x', 'secret': 'y', 'endpoints': ['pve1.example.com:8006']}}

        class Err(Exception):
            pass

        def need(ok, msg):
            if not ok:
                raise Err(msg)
        px = types.SimpleNamespace(STATE=self.tmp, Error=Err, need=need, load=lambda: dict(state['c']), save=lambda c: state.update(c=c),
                                   configured=lambda c: True, log=lambda m: None, clean=lambda v, n=200: str(v)[:n])
        N.init(px)
        self.state, self.Err = state, Err

    def test_unifi_facts_root_only_and_cleaned(self):
        with self.assertRaises(self.Err):
            N.unifi_save({'system': 'GW01', 'sites': []}, 1000)
        r = N.unifi_save({'system': 'GW01', 'sites': [{'site': 'Default', 'networks': [{'name': 'Servers', 'vlan': 20}, {'name': 'bad', 'vlan': 9999}],
                                                       'clients': [{'mac': M1, 'ip': '192.0.2.20', 'token': 'secret'}, {'mac': 'nope'}]}]}, 0)
        self.assertEqual(r, {'ok': True, 'sites': 1})
        d = N.unifi_load()['GW01']['sites'][0]
        self.assertEqual(d['networks'][1]['vlan'], None)
        self.assertEqual(len(d['clients']), 1)
        self.assertNotIn('token', d['clients'][0])
        self.assertEqual((self.tmp / 'unifi.json').stat().st_mode & 0o777, 0o600)

    def test_labels(self):
        N.set_label({'vlan': 20, 'label': ' Servers '}, 'chris')
        self.assertEqual(self.state['c']['vlan_labels'], {'20': 'Servers'})
        N.set_label({'vlan': 20, 'label': ''}, 'chris')
        self.assertEqual(self.state['c']['vlan_labels'], {})
        for bad in ({'vlan': 0, 'label': 'x'}, {'vlan': 5000, 'label': 'x'}, {'vlan': '20', 'label': 'x'}, {'vlan': 20, 'label': 'x' * 41}, {'vlan': 20, 'label': 'a\nb'}):
            with self.assertRaises(self.Err):
                N.set_label(bad, 'chris')


class UniFiFacts(unittest.TestCase):
    def test_facts_from_the_unifi_api(self):
        sys.path.insert(0, str(REPO / 'src' / 'common'))
        spec = importlib.util.spec_from_file_location('appliance_integrations', REPO / 'src' / 'command' / 'appliance_integrations.py')
        A = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(A)
        f = A.unifi_network_facts('Default', [{'name': 'Default', 'default': True}, {'name': 'Servers', 'vlanId': 20}, {'name': 'Bad', 'vlanId': 'x'}],
                                  [{'macAddress': 'BC:24:11:00:00:01', 'ipAddress': '192.0.2.20', 'name': 'fs01', 'type': 'WIRED', 'uplinkDeviceId': 'd1'},
                                   {'macAddress': 'not-a-mac'}], {'d1': 'USW-Agg'})
        self.assertEqual([(n['name'], n['vlan']) for n in f['networks']], [('Default', 1), ('Servers', 20), ('Bad', None)])
        self.assertEqual(f['clients'], [{'mac': M1, 'ip': '192.0.2.20', 'name': 'fs01', 'type': 'WIRED', 'uplink': 'USW-Agg'}])
        self.assertFalse(A.share_network_facts('GW01', [f]) if not pathlib.Path(A.PROXMOX_SOCK).exists() else False)


class Wiring(unittest.TestCase):
    def test_relay_and_page(self):
        px = (REPO / 'src/proxmox/hxproxmox.py').read_text()
        for x in ("NET = _load_guest('hxpvenet')", "if a == 'networks':", "return NET.unifi_save(d, peer_uid)", "return NET.set_label(d, actor)", "('SDN.Audit', '/sdn')"):
            self.assertIn(x, px)
        ops = (REPO / 'src/ops/ops4.py').read_text()
        self.assertIn("elif name=='networks':", ops)
        post = ops.split('PROXMOX_POST=', 1)[1].split('\n', 1)[0]
        self.assertIn("'net_label'", post)
        self.assertNotIn('unifi_facts', post)   # only Command (root) hands over UniFi facts
        html = (REPO / 'src/ops/web/index.html').read_text()
        for x in ('data-tab="pve-networks"', '<section id="pve-networks"', '/pxnet.js?v='):
            self.assertIn(x, html)
        js = (REPO / 'src/ops/web/pxnet.js').read_text()
        self.assertNotIn('innerHTML', js)
        self.assertIn("'X-HX-Proxmox':'1'", js)
        self.assertIn('data-hx-change', js)


if __name__ == '__main__':
    unittest.main()
