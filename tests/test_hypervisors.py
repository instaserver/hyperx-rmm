"""Hypervisor integrations: the shared VM model and agent matching (hxhypervisors), and VMware vCenter read through
its REST API against a fake vCenter. No hypervisor needed."""
import json, unittest
from unittest import mock
import helpers
from helpers import ROOT

helpers.load_settings({'ops_url': 'https://ops.example.com', 'server_name': 'RMM01'})
import hxhypervisors as H  # noqa: E402
import appliance_integrations as A  # noqa: E402
import hxrbac  # noqa: E402


def vm(vid, name, state='running', guest='', **kw): return H.vm('vmware', vid, name, state, 'esx01.example.com', guest_host=guest, **kw)


class Model(unittest.TestCase):
    def test_vm_is_normalised(self):
        v = H.vm('hyperv', 'abc', 'FS01\x07', 'Running', cpus=True, memory_mb=4096, ips=['192.0.2.10', None, ''])
        self.assertEqual((v['name'], v['state'], v['cpus'], v['ips']), ('FS01', 'running', None, ['192.0.2.10']))
        self.assertEqual(H.vm('nope', 1, 'x', 'exploded')['platform'], 'unknown')
        self.assertEqual(H.vm('nope', 1, 'x', 'exploded')['state'], 'unknown')

    def test_norm(self):
        self.assertEqual(H.norm('fs01.example.com'), 'FS01'); self.assertEqual(H.norm('bad name'), ''); self.assertEqual(H.norm(None), '')

    def test_guest_name_beats_vm_name_and_ties_are_not_guessed(self):
        vms = [vm('vm-1', 'old-fileserver', guest='fs01.example.com'), vm('vm-2', 'FS01'), vm('vm-3', 'WEB01'), vm('vm-4', 'web01'),
               vm('vm-5', 'DC01', 'stopped')]
        m = H.match(vms, ['FS01', 'WEB01', 'DC01', 'LAPTOP7'])
        self.assertEqual((m['FS01'][0]['id'], m['FS01'][1]), ('vm-1', 'guest'))
        self.assertEqual(m['WEB01'], (None, 'ambiguous'))
        self.assertEqual(m['LAPTOP7'], (None, 'none'))
        m = H.match(vms, ['WEB01', 'FS01'], {'WEB01': 'vm-4', 'FS01': 0, 'DC01': 'vm-99'})
        self.assertEqual((m['WEB01'][0]['id'], m['WEB01'][1]), ('vm-4', 'manual'))
        self.assertEqual((m['FS01'], m['DC01']), ((None, 'not_a_vm'), (None, 'missing')))
        self.assertEqual(H.agent_of(vms, ['FS01', 'DC01']), {'vm-1': 'FS01', 'vm-5': 'DC01'})

    def test_problems_and_summary(self):
        vms = [vm('vm-1', 'FS01'), vm('vm-5', 'DC01', 'stopped'), vm('vm-6', 'TEST', 'stopped'), vm('vm-7', 'NEW01', tools='not_running'),
               H.vm('hyperv', 'g1', 'SQL01', 'running', heartbeat='lost', oldest_checkpoint=1000, replication='critical')]
        p = H.problems(vms, ['FS01', 'DC01'], now=1000 + 30 * 86400)
        levels = [lv for lv, _ in p]
        self.assertIn(('warning', '1 VM with a HyperX agent not running: DC01 (DC01)'), p)
        self.assertIn('critical', levels)
        self.assertTrue(any('checkpoint older than 7 days: SQL01' in t for _, t in p))
        self.assertTrue(any('without guest tools: NEW01' in t for _, t in p))
        self.assertEqual(H.summary(vms, ['FS01', 'DC01']), dict(total=5, running=3, with_agent=2, without_agent=['NEW01', 'SQL01']))
        self.assertEqual(H.rows(vms[:1], ['FS01'])[0][-1], 'FS01')


class FakeVCenter:
    """Answers like vCenter 8: a session, two hosts, VMs per host, datastores and guest identity."""
    SID = 'b00a7d5e1d4a5c9ef3d0c1a2b3c4d5e6'

    def __init__(self, version=True):
        self.seen = []; self.version = version; self.timeout = 15

    def request(self, path, method='GET', form=None, headers=None, timeout=None):
        self.seen.append((method, path, dict(headers or {})))
        h = headers or {}
        if path == '/api/session' and method == 'POST':
            ok = h.get('Authorization') == 'Basic ' + __import__('base64').b64encode(b'hx-rmm@vsphere.local:correct-horse').decode()
            return (201, json.dumps(self.SID).encode()) if ok else (401, b'{"error_type":"UNAUTHENTICATED"}')
        if path == '/api/session' and method == 'DELETE': return 204, b''
        if h.get('vmware-api-session-id') != self.SID: return 401, b'{}'
        routes = {
            '/api/vcenter/host': [{'host': 'host-10', 'name': 'esx01.example.com', 'connection_state': 'CONNECTED', 'power_state': 'POWERED_ON'},
                                  {'host': 'host-11', 'name': 'esx02.example.com', 'connection_state': 'NOT_RESPONDING'}],
            '/api/vcenter/vm?hosts=host-10': [{'vm': 'vm-101', 'name': 'fileserver', 'power_state': 'POWERED_ON', 'cpu_count': 4, 'memory_size_MiB': 8192},
                                              {'vm': 'vm-102', 'name': 'DC01', 'power_state': 'POWERED_OFF', 'cpu_count': 2, 'memory_size_MiB': 4096},
                                              {'vm': 'vm-103', 'name': 'appliance', 'power_state': 'POWERED_ON', 'cpu_count': 2, 'memory_size_MiB': 2048},
                                              {'vm': '../../etc', 'name': 'evil', 'power_state': 'POWERED_ON'}],
            '/api/vcenter/vm?hosts=host-11': [],
            '/api/vcenter/datastore': [{'datastore': 'datastore-1', 'name': 'ssd01', 'capacity': 1000, 'free_space': 150}],
            '/api/vcenter/vm/vm-101/guest/identity': {'host_name': 'fs01.example.com', 'ip_address': '192.0.2.21', 'full_name': {'default_message': 'Microsoft Windows Server 2025 (64-bit)'}},
        }
        if path == '/api/appliance/system/version': return (200, json.dumps({'version': '8.0.3', 'build': '24322831'}).encode()) if self.version else (403, b'{}')
        if path == '/api/vcenter/vm/vm-103/guest/identity': return 503, b'{"error_type":"SERVICE_UNAVAILABLE"}'
        if path in routes: return 200, json.dumps(routes[path]).encode()
        return 404, b'{}'


class VMware(unittest.TestCase):
    CFG = {'kind': 'vmware', 'url': 'https://vcenter.example.com', 'username': 'hx-rmm@vsphere.local', 'password': 'correct-horse'}

    def test_reads_hosts_vms_and_agents(self):
        c = FakeVCenter()
        with mock.patch.object(A, 'agents', return_value=['FS01', 'DC01']):
            i = A.read_vmware(c, self.CFG)
        self.assertEqual(i['product'], 'VMware vCenter'); self.assertEqual(i['version'], '8.0.3 (build 24322831)')
        self.assertEqual(i['level'], 'critical')
        texts = [p['text'] for p in i['problems']]
        self.assertIn('ESXi host esx02.example.com is not responding', texts)
        self.assertIn('Datastore ssd01 is 85 % full', texts)
        self.assertIn('1 VM with a HyperX agent not running: DC01 (DC01)', texts)
        self.assertTrue(any('without guest tools: appliance' in t for t in texts))
        rows = {r[0]: r for r in i['table']['rows']}
        self.assertEqual(rows['fileserver'][-1], 'FS01'); self.assertEqual(rows['fileserver'][5], 'fs01.example.com')
        self.assertNotIn('evil', rows)
        self.assertEqual(i['hypervisor'], dict(total=3, running=2, with_agent=2, without_agent=['appliance']))
        # Virtualization › Hosts: one row per ESXi host, with its VM counts.
        self.assertEqual(i['hosts'], [dict(name='esx01.example.com', state='connected', power='powered_on', vms=3, running=2),
                                      dict(name='esx02.example.com', state='not_responding', power='', vms=0, running=0)])
        methods = {(m, p) for m, p, _ in c.seen}
        self.assertIn(('DELETE', '/api/session'), methods)                       # the session is always closed
        self.assertTrue(all(m == 'GET' for m, p, _ in c.seen if p != '/api/session'))   # nothing but reads
        self.assertFalse(any('etc' in p for _, p, _ in c.seen))

    def test_wrong_password_and_no_rest_api(self):
        with self.assertRaisesRegex(A.Problem, 'refused the user name or password'):
            A.read_vmware(FakeVCenter(), dict(self.CFG, password='wrong-password'))
        esxi = mock.Mock(); esxi.request.return_value = (404, b'')
        with self.assertRaisesRegex(A.Problem, 'standalone ESXi'): A.read_vmware(esxi, self.CFG)

    def test_version_is_optional(self):
        with mock.patch.object(A, 'agents', return_value=[]):
            i = A.read_vmware(FakeVCenter(version=False), self.CFG)
        self.assertEqual(i['version'], '')

    def test_config_needs_the_domain_and_keeps_the_password_for_the_same_server_only(self):
        old = dict(self.CFG, pin='ab' * 32)
        same = A.config({'kind': 'vmware', 'url': 'https://vcenter.example.com', 'username': 'hx-rmm@vsphere.local'}, old)
        self.assertEqual((same['password'], same['pin']), ('correct-horse', 'ab' * 32))
        for change in ({'url': 'https://vcenter.attacker.example.net'}, {'username': 'other@vsphere.local'}):
            with self.subTest(change=change), self.assertRaisesRegex(A.Problem, 'again'):
                A.config(dict({'kind': 'vmware', 'url': 'https://vcenter.example.com', 'username': 'hx-rmm@vsphere.local'}, **change), old)
        with self.assertRaisesRegex(A.Problem, 'vsphere.local'): A.config(dict(self.CFG, username='hx rmm'))
        with self.assertRaises(A.Problem): A.config(dict(self.CFG, url='http://vcenter.example.com'))


class Page(unittest.TestCase):
    def test_card_wizard_and_dashboard_page(self):
        html = (ROOT / 'src/command/integrations.html').read_text()
        for x in ('id="card-vmware"', 'id="vmware-summary"', 'data-appliance-open="vmware"', '<div data-kind="vmware">', 'id="aw-user-label"', 'govc permissions.set -principal hx-rmm@vsphere.local -role ReadOnly'):
            self.assertIn(x, html)
        js = (ROOT / 'src/command/integrations-appliances.js').read_text()
        self.assertIn("vmware:{label:'VMware vCenter'", js); self.assertIn("'truenas','vmware']", js)
        dash = (ROOT / 'src/ops/web/index.html').read_text()
        self.assertIn('src="/updates/command/integrations/?only=vmware"', dash); self.assertIn('href="#int-vmware"', dash)
        self.assertIn('"vmware":', (ROOT / 'src/ops/web/hx-brand.js').read_text())
        self.assertIn('appliance_integrations.start(log, C.registered)', (ROOT / 'src/command/integrations.py').read_text())

    def test_settings_permission(self):
        self.assertEqual(hxrbac.classify('command', '/updates/command/integrations/api/appliances/save', {}), ('settings', []))


if __name__ == '__main__':
    unittest.main()
