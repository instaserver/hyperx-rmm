"""Network discovery and the network map (HX NETWORK MAP 1.0): discovery sites and their runs, unmanaged devices,
switch topology over SNMP (LLDP, MAC and ARP tables), the agent's gateways and the map itself."""
import ipaddress, json, os, pathlib, sys, tempfile, time, unittest
from helpers import ROOT

for p in ('src/common', 'src/command'):
    sys.path.insert(0, str(ROOT / p))
import hxsnmp as S
import hxnetdev as N
import hxnetmap as M
from test_netdev import FakeAgent, SWITCH_MIB

GW_MAC, AGENT_MAC, PRN_MAC, SW02_MAC, SW01_MAC = '52:54:00:00:00:01', '52:54:00:00:00:05', '52:54:00:00:00:50', '52:54:00:00:02:00', '52:54:00:00:01:00'


def mb(mac):
    return bytes(int(x, 16) for x in mac.split(':'))


def oidmac(mac):
    return '.'.join(str(int(x, 16)) for x in mac.split(':'))


TOPO_MIB = dict(SWITCH_MIB)
TOPO_MIB.update({
    '1.0.8802.1.1.2.1.3.7.1.3.1': b'Gi1/0/1',
    '1.0.8802.1.1.2.1.4.1.1.4.0.1.1': 4, '1.0.8802.1.1.2.1.4.1.1.5.0.1.1': mb(SW02_MAC),
    '1.0.8802.1.1.2.1.4.1.1.6.0.1.1': 5, '1.0.8802.1.1.2.1.4.1.1.7.0.1.1': b'Gi0/48', '1.0.8802.1.1.2.1.4.1.1.9.0.1.1': b'SW02.example.com',
    '1.3.6.1.2.1.17.1.4.1.2.1': 1, '1.3.6.1.2.1.17.1.4.1.2.5': 5,
    '1.3.6.1.2.1.17.7.1.2.2.1.2.1.' + oidmac(PRN_MAC): 5,
    '1.3.6.1.2.1.17.7.1.2.2.1.2.1.' + oidmac(GW_MAC): 1,
    '1.3.6.1.2.1.17.7.1.2.2.1.2.1.' + oidmac(AGENT_MAC): 1,
    '1.3.6.1.2.1.4.22.1.2.1.172.16.10.50': mb(PRN_MAC),
})


def switch(**kw):
    return N.normalize_device(dict(dict(name='SW01', address='127.0.0.1', kind='switch', snmp={'version': '2c', 'community': 'hxtest'}), **kw))


class Topology(unittest.TestCase):
    def test_poll_topology(self):
        a = FakeAgent(TOPO_MIB)
        d = switch(snmp={'version': '2c', 'community': 'hxtest', 'port': a.port})
        t = N.poll_topology(d)
        self.assertIsNone(t['error'])
        self.assertEqual(t['lldp'], [dict(port='Gi1/0/1', name='SW02.example.com', mac=SW02_MAC, remote_port='Gi0/48')])
        self.assertEqual(t['fdb'], {PRN_MAC: 'Gi1/0/5', GW_MAC: 'Gi1/0/1', AGENT_MAC: 'Gi1/0/1'})
        self.assertEqual(t['arp'], {'172.16.10.50': PRN_MAC})
        # A device without those tables: empty, not an error. Printers and ping-only devices are not read.
        b = FakeAgent(SWITCH_MIB)
        t = N.poll_topology(switch(snmp={'version': '2c', 'community': 'hxtest', 'port': b.port}))
        self.assertEqual((t['error'], t['lldp'], t['fdb'], t['arp']), (None, [], {}, {}))
        self.assertEqual(N.poll_topology(switch(kind='printer'))['lldp'], [])
        self.assertFalse(N.topology_due(switch(snmp={'version': 'none'}), None, 0))
        self.assertTrue(N.topology_due(d, None, 0)); self.assertFalse(N.topology_due(d, {'checked': 100}, 200))
        self.assertTrue(N.topology_due(d, {'checked': 100}, 100 + 15 * 60))
        self.assertEqual((N.mac_text(b'\0' * 6), N.mac_text(b'\xff' * 6), N.mac_text('52-54-00-AA-BB-CC')), ('', '', '52:54:00:aa:bb:cc'))

    def test_router_kind(self):
        self.assertEqual(switch(kind='router')['kind'], 'router')
        with self.assertRaises(N.Invalid):
            switch(kind='router', watch_ports=['Gi1/0/1'])

    def test_agent_gateways_and_record(self):
        g = {'__name__': 'agent_test', '__file__': '/tmp/agent.py'}
        exec(compile((ROOT / 'src/agent-release/linux-agent.py').read_text(), 'linux-agent.py', 'exec'), g)
        with tempfile.NamedTemporaryFile('w', delete=False) as f:
            f.write('Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n'
                    'eth0\t00000000\t011E10AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n'     # 172.16.30.1
                    'eth0\t001E10AC\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n'
                    'eth1\t00000000\t01FF10AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n')    # 172.16.255.1
        self.assertEqual(g['net_scan_gateways'](ipaddress.IPv4Network('172.16.30.0/24'), f.name), ['172.16.30.1'])
        os.unlink(f.name)
        with tempfile.TemporaryDirectory() as t:
            path = pathlib.Path(t) / 'd.json'
            job = dict(id='a' * 32, host='WEB01', action=N.wire('172.16.10.0/24', [22]), created=100, actor='x')
            N.record_scan(job, 'completed', {'hosts': [['172.16.10.1', GW_MAC, '', 0.4, []]], 'gateways': ['172.16.10.1', '8.8.8.8', 5]}, 200, path)
            self.assertEqual(N.load_discovery(path)['scans'][0]['gateways'], ['172.16.10.1'])


class Sites(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.t = pathlib.Path(self.tmp.name)
        self.path = self.t / 'sites.json'; self.disc = self.t / 'disc.json'

    def tearDown(self):
        self.tmp.cleanup()

    def site(self, **kw):
        return M.apply({'action': 'site_save', 'site': dict(dict(name='Head office', agent='FS01', networks='172.16.10.0/23', schedule='daily', hour=2), **kw)},
                       self.path)['sites'][-1]

    def test_validation_and_blocks(self):
        s = self.site()
        self.assertEqual((s['networks'], M.blocks(s['networks'])), (['172.16.10.0/23'], ['172.16.10.0/24', '172.16.11.0/24']))
        self.assertEqual(M.blocks(['172.16.10.0/24', '172.16.10.128/25', '172.16.12.0/22']), ['172.16.10.0/24', '172.16.12.0/24', '172.16.13.0/24',
                                                                                              '172.16.14.0/24', '172.16.15.0/24'])
        for bad in (dict(networks='8.8.8.0/24'), dict(networks='172.16.0.0/21'), dict(agent='bad agent'), dict(name=''), dict(schedule='hourly'),
                    dict(hour=24), dict(networks=' '.join('172.%d.0.0/22' % (20 + i) for i in range(5))), dict(name='Branch', networks='172.16.11.0/24'),
                    dict(name='Head office', networks='172.16.40.0/24'), dict(ports='0')):
            with self.assertRaises(N.Invalid, msg=bad):
                self.site(**bad)
        edited = M.apply({'action': 'site_save', 'site': dict(s, networks=['172.16.40.0/24'], ports='22, 443')}, self.path)['sites']
        self.assertEqual((len(edited), edited[0]['networks'], edited[0]['ports'], edited[0]['created']), (1, ['172.16.40.0/24'], [22, 443], s['created']))
        self.assertEqual(M.load(self.path)['sites'], edited)
        self.assertEqual(oct(self.path.stat().st_mode & 0o777), '0o600')
        M.apply({'action': 'site_delete', 'id': s['id']}, self.path)
        self.assertEqual(M.load(self.path)['sites'], [])
        self.path.write_text('{oops'); self.assertIn('error', M.load(self.path))

    def test_schedule(self):
        day = time.mktime((2026, 3, 2, 0, 30, 0, 0, 0, -1))   # a Monday, 00:30 local time
        s = dict(schedule='daily', hour=2, weekday=0, created=day)
        self.assertEqual(M.next_due(s, None), day + 90 * 60)
        self.assertEqual(M.next_due(s, day + 90 * 60), time.mktime((2026, 3, 3, 2, 0, 0, 0, 0, -1)))
        w = dict(s, schedule='weekly', weekday=3)
        self.assertEqual(time.localtime(M.next_due(w, None)).tm_wday, 3)
        self.assertIsNone(M.next_due(dict(s, schedule='off'), None))

    def test_run_scans_each_block_in_turn(self):
        s = self.site(schedule='off')
        jobs, started = {}, []

        def start(agent, net, ports, actor):
            if jobs and any(v in ('queued', 'running') for v in jobs.values()):
                raise N.Invalid('FS01 is busy')
            j = '%032x' % (len(started) + 1); jobs[j] = 'queued'; started.append((agent, net, actor))
            N.note_scan(dict(id=j, host=agent, action=N.wire(net, [22]), created=time.time(), actor=actor), self.disc)
            return j
        state = lambda ids: {i: jobs[i] for i in ids if i in jobs}
        M.begin(s, 'admin', path=self.disc)
        with self.assertRaises(N.Invalid):
            M.begin(s, 'admin', path=self.disc)
        M.step([s], state, start, path=self.disc)
        self.assertEqual(started, [('FS01', '172.16.10.0/24', 'Head office · admin')])
        M.step([s], state, start, path=self.disc); self.assertEqual(len(started), 1)   # still running
        job = dict(id=list(jobs)[0], host='FS01', action=N.wire('172.16.10.0/24', [22]), created=1)
        N.record_scan(job, 'completed', {'hosts': [['172.16.10.%d' % i, '', '', 1.0, []] for i in (1, 2, 3)]}, path=self.disc); jobs[job['id']] = 'completed'
        M.step([s], state, start, path=self.disc)
        self.assertEqual([x[1] for x in started], ['172.16.10.0/24', '172.16.11.0/24'])
        jobs[list(jobs)[1]] = 'expired'
        M.step([s], state, start, path=self.disc)
        r = M.runs(N.load_discovery(self.disc))[s['id']]
        self.assertEqual((r['state'], r['found'], r['done'], r['failed']), ('completed', 3, ['172.16.10.0/24', '172.16.11.0/24'], ['172.16.11.0/24']))
        # A run that cannot start waits for its agent, then gives up.
        M.begin(s, 'admin', now=1000, path=self.disc)
        boom = lambda *a: (_ for _ in ()).throw(N.Invalid('FS01 is not ready'))
        M.step([s], state, boom, now=1001, path=self.disc)
        self.assertEqual(M.runs(N.load_discovery(self.disc))[s['id']]['state'], 'running')
        M.step([s], state, boom, now=1002 + M.WAIT_LIMIT, path=self.disc)
        self.assertEqual(M.runs(N.load_discovery(self.disc))[s['id']]['state'], 'failed')
        # Cancel.
        M.begin(s, 'admin', path=self.disc); M.cancel(s['id'], self.disc)
        self.assertEqual(M.runs(N.load_discovery(self.disc))[s['id']]['state'], 'canceled')

    def test_schedule_starts_a_run(self):
        s = self.site(hour=2)
        s['created'] = time.mktime((2026, 3, 2, 0, 30, 0, 0, 0, -1))
        got = []
        M.step([s], lambda ids: {}, lambda *a: got.append(a) or 'f' * 32, now=s['created'] + 3600, path=self.disc)
        self.assertEqual(got, [])
        log = M.step([s], lambda ids: {}, lambda *a: got.append(a) or 'f' * 32, now=s['created'] + 2 * 3600, path=self.disc)
        self.assertIn('scheduled scan of Head office started', log); self.assertEqual(got[0][1], '172.16.10.0/24')


AGENTS = [dict(name='FS01', kind='linux', online=True, nics=[dict(mac=AGENT_MAC, ipv4=['172.16.10.5/24'])]),
          dict(name='WS07', kind='windows', online=False, nics=[dict(mac='52:54:00:00:00:07', ipv4=['172.16.10.7/24'])])]


class Map(unittest.TestCase):
    def fixture(self, known=False):
        sites = [M.normalize_site(dict(name='Head office', agent='FS01', networks=['172.16.10.0/24']))]
        hosts = [dict(address='172.16.10.1', mac=GW_MAC, name='gw.example.com', ports=[443], network='172.16.10.0/24'),
                 dict(address='172.16.10.2', mac=SW01_MAC, name='', ports=[22], network='172.16.10.0/24'),
                 dict(address='172.16.10.5', mac=AGENT_MAC, name='', ports=[22], network='172.16.10.0/24', own=True),
                 dict(address='172.16.10.50', mac='', name='prn01.example.com', ports=[9100], network='172.16.10.0/24'),
                 dict(address='172.16.10.60', mac='52:54:00:00:00:60', name='', ports=[], network='172.16.10.0/24', known=known),
                 dict(address='172.16.99.9', mac='', name='', ports=[], network='172.16.99.0/24')]
        devices = [dict(id='aaaaaaaa', name='SW01', address='172.16.10.2', kind='switch', enabled=True, result=dict(level='healthy', system=dict(name='SW01')))]
        topo = {'aaaaaaaa': dict(lldp=[dict(port='Gi1/0/1', name='SW02.example.com', mac=SW02_MAC, remote_port='Gi0/48')],
                                 fdb={PRN_MAC: 'Gi1/0/5', GW_MAC: 'Gi1/0/1', AGENT_MAC: 'Gi1/0/1'}, arp={'172.16.10.50': PRN_MAC})}
        disc = {'scans': [dict(network='172.16.10.0/24', gateways=['172.16.10.1']), dict(network='172.16.99.0/24')], 'hosts': {}}
        M.classify(hosts, AGENTS, devices)
        return sites, disc, hosts, devices, topo

    def test_classify(self):
        _, _, hosts, _, _ = self.fixture()
        st = {h['address']: h['status'] for h in hosts}
        self.assertEqual(st, {'172.16.10.1': 'unmanaged', '172.16.10.2': 'monitored', '172.16.10.5': 'agent', '172.16.10.50': 'unmanaged',
                              '172.16.10.60': 'unmanaged', '172.16.99.9': 'unmanaged'})
        self.assertEqual(self.fixture(known=True)[2][4]['status'], 'known')
        self.assertEqual(hosts[2]['agent_name'], 'FS01')
        h = [dict(address='172.16.50.9', mac='', name='ws07.example.com')]
        self.assertEqual(M.classify(h, AGENTS, [])[0]['agent_name'], 'WS07')   # by name
        with tempfile.TemporaryDirectory() as t:
            path = pathlib.Path(t) / 'd.json'
            N.save_discovery({'schema': 1, 'scans': [], 'hosts': {'172.16.10.60': {'address': '172.16.10.60'}}}, path)
            M.mark_known(['172.16.10.60', '172.16.10.61'], True, path)
            self.assertTrue(N.load_discovery(path)['hosts']['172.16.10.60']['known'])
            M.mark_known(['172.16.10.60'], False, path)
            self.assertNotIn('known', N.load_discovery(path)['hosts']['172.16.10.60'])

    def test_map(self):
        sites, disc, hosts, devices, topo = self.fixture()
        m = M.build(sites, disc, hosts, devices, topo, AGENTS)
        n = {x['id']: x for x in m['nodes']}
        gw, net, sw = n['ip:172.16.10.1'], n['net:172.16.10.0/24'], n['ip:172.16.10.2']
        self.assertEqual((gw['type'], gw['parent'], gw['gateway_for']), ('router', None, ['172.16.10.0/24']))
        self.assertEqual((net['parent'], net['site'], net['sub']), (gw['id'], sites[0]['id'], 'Head office'))
        self.assertEqual((sw['type'], sw['label'], sw['status'], sw['parent'], sw['level']), ('switch', 'SW01', 'monitored', net['id'], 'healthy'))
        prn = n['ip:172.16.10.50']   # learned on Gi1/0/5 through the switch's ARP table
        self.assertEqual((prn['parent'], prn['port'], prn['status']), (sw['id'], 'Gi1/0/5', 'unmanaged'))
        agent = n['ip:172.16.10.5']   # its MAC is only on the uplink port: it hangs from the network
        self.assertEqual((agent['parent'], agent['agent'], agent['status']), (net['id'], 'FS01', 'agent'))
        nb = n['lldp:' + SW02_MAC]
        self.assertEqual((nb['type'], nb['parent'], nb['port'], nb['uplink'], nb['label']), ('neighbor', sw['id'], 'Gi1/0/1', 'Gi0/48', 'SW02.example.com'))
        ws = n['ip:172.16.10.7']   # an agent the scan did not see
        self.assertEqual((ws['agent'], ws['unseen'], ws['parent']), ('WS07', True, net['id']))
        other = n['net:172.16.99.0/24']
        self.assertEqual((other['site'], other['parent'], n['ip:172.16.99.9']['parent']), ('', None, other['id']))
        self.assertEqual({(l['a'], l['b']) for l in m['links']}, {(x['parent'], x['id']) for x in m['nodes'] if x['parent']})
        for x in m['nodes']:
            self.assertNotIn('macs', x)
        # One site: its network and everything above it; nothing from elsewhere.
        mine = {x['id'] for x in M.build(sites, disc, hosts, devices, topo, AGENTS, scope=sites[0]['id'])['nodes']}
        self.assertIn(gw['id'], mine); self.assertIn(nb['id'], mine); self.assertNotIn(other['id'], mine)
        rest = {x['id'] for x in M.build(sites, disc, hosts, devices, topo, AGENTS, scope='')['nodes']}
        self.assertEqual(rest, {other['id'], 'ip:172.16.99.9'})

    def test_map_without_topology_or_gateway(self):
        sites, disc, hosts, devices, _ = self.fixture()
        disc['scans'][0].pop('gateways')
        m = M.build(sites, disc, hosts, devices, {}, AGENTS)
        n = {x['id']: x for x in m['nodes']}
        self.assertIsNone(n['net:172.16.10.0/24']['parent'])
        self.assertTrue(all(x['parent'] == 'net:172.16.10.0/24' for x in m['nodes'] if x.get('address', '').startswith('172.16.10.') and x['type'] != 'network'))
        self.assertEqual(M.build([], {'scans': [], 'hosts': {}}, [], [], {}, []), {'nodes': [], 'links': [], 'truncated': False})


class Page(unittest.TestCase):
    """The page's state answer with a stand-in hxcommand."""
    def test_view(self):
        import network_discovery as D

        class FakeC:
            available = staticmethod(lambda: True)
            ops_read_only = staticmethod(lambda a: False)
            fleet = staticmethod(lambda: [dict(name='FS01', kind='linux', ready=True, online=True)])
        with tempfile.TemporaryDirectory() as t:
            t = pathlib.Path(t)
            old = (N.FILE, N.DISCOVERY, N.TOPOLOGY, M.FILE, D.STATE)
            N.FILE, N.DISCOVERY, N.TOPOLOGY, M.FILE, D.STATE = t / 'nd.json', t / 'disc.json', t / 'topo.json', t / 'sites.json', t / 'state.json'
            try:
                D.C = FakeC(); D._nics['at'] = 0
                s = M.apply({'action': 'site_save', 'site': dict(name='Head office', agent='FS01', networks='172.16.10.0/24')})['sites'][0]
                job = dict(id='a' * 32, host='FS01', action=N.wire('172.16.10.0/24', [22]), created=1)
                N.record_scan(job, 'completed', {'hosts': [['172.16.10.%d' % i, '', '', 1.0, []] for i in (1, 9)], 'gateways': ['172.16.10.1']})
                v = D.view({'user': 'admin'})
                self.assertEqual([(x['name'], x['hosts'], x['unmanaged'], x['blocks']) for x in v['sites']], [('Head office', 2, 2, 1)])
                self.assertEqual({h['status'] for h in v['hosts']}, {'unmanaged'})
                self.assertEqual({x['id'] for x in v['map']['nodes']}, {'net:172.16.10.0/24', 'ip:172.16.10.1', 'ip:172.16.10.9'})
                D.request({'action': 'known', 'addresses': ['172.16.10.9'], 'known': True}, {}, 'admin')
                self.assertEqual({h['address']: h['status'] for h in D.view({'user': 'admin'}, s['id'])['hosts']}['172.16.10.9'], 'known')
                with self.assertRaises(N.Invalid):
                    D.request({'action': 'site_save', 'site': {'name': 'x'}}, {}, 'admin')
                json.dumps(v)
            finally:
                N.FILE, N.DISCOVERY, N.TOPOLOGY, M.FILE, D.STATE = old


if __name__ == '__main__':
    unittest.main()
