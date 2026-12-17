"""Proxmox health checks, ZFS monitoring and cluster analysis (src/proxmox/hxpvehealth.py), against recorded-style
Proxmox VE answers. No network: DNS answers come from a dict, the API from a dict of paths."""
import copy, importlib.util, pathlib, socket, time, unittest

REPO = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('hxpvehealth', REPO / 'src' / 'proxmox' / 'hxpvehealth.py')
H = importlib.util.module_from_spec(spec)
spec.loader.exec_module(H)
NOW = time.mktime((2026, 12, 17, 12, 0, 0, 0, 0, -1))
G = 1024 ** 3


class FakeDNS:
    def __init__(self, fwd, rev):
        self.fwd, self.rev = fwd, rev

    def forward(self, name):
        if name not in self.fwd:
            raise socket.gaierror('not found')
        return self.fwd[name]

    def reverse(self, ip):
        if ip not in self.rev:
            raise socket.herror('not found')
        return self.rev[ip]


def node_raw(name, ip, **over):
    n = {
        'time': {'time': NOW, 'timezone': 'Europe/Berlin'}, 'time_sampled': NOW,
        'status': {'pveversion': 'pve-manager/9.1.2/abc', 'current-kernel': {'release': '6.17.2-1-pve'},
                   'memory': {'total': 64 * G, 'used': 20 * G}, 'swap': {'total': 8 * G, 'used': 0}, 'rootfs': {'total': 100, 'used': 30}},
        'network': [{'iface': 'vmbr0', 'type': 'bridge', 'method': 'static', 'cidr': ip + '/24', 'gateway': '192.0.2.1', 'active': 1},
                    {'iface': 'eno2', 'type': 'eth', 'method': 'static', 'cidr': '198.51.100.%s/24' % ip.rsplit('.', 1)[1], 'active': 1}],
        'dns': {'search': 'example.com', 'dns1': '192.0.2.53', 'dns2': '192.0.2.54'},
        'hosts': {'data': '127.0.0.1 localhost\n%s %s.example.com %s\n' % (ip, name.lower(), name.lower())},
        'certificates': [{'filename': 'pve-ssl.pem', 'notafter': NOW + 400 * 86400}],
        'zfs': [{'name': 'rpool', 'size': 1000, 'alloc': 300, 'free': 700, 'frag': 5, 'dedup': 1.0, 'health': 'ONLINE'}],
        'zfs_detail': {'rpool': {'name': 'rpool', 'state': 'ONLINE', 'errors': 'No known data errors',
                                 'scan': 'scrub repaired 0B in 00:01:02 with 0 errors on Sun Dec 13 00:24:01 2026',
                                 'children': [{'name': 'rpool', 'state': 'ONLINE', 'read': 0, 'write': 0, 'cksum': 0, 'children': [
                                     {'name': 'mirror-0', 'state': 'ONLINE', 'read': 0, 'write': 0, 'cksum': 0, 'children': [
                                         {'name': 'nvme-A-part3', 'leaf': 1, 'state': 'ONLINE', 'read': 0, 'write': 0, 'cksum': 0},
                                         {'name': 'nvme-B-part3', 'leaf': 1, 'state': 'ONLINE', 'read': 0, 'write': 0, 'cksum': 0}]}]}]}},
        'disks': [{'devpath': '/dev/nvme0n1', 'health': 'PASSED', 'wearout': 97, 'type': 'nvme'}],
        'apt': [],
        'repositories': {'standard-repos': [{'handle': 'enterprise', 'status': 0}, {'handle': 'no-subscription', 'status': 1}], 'infos': []},
        'subscription': {'status': 'notfound'},
        'replication': [], 'storage': [{'storage': 'local', 'enabled': 1, 'active': 1}],
    }
    n.update(over)
    return n


def healthy():
    nodes = [('PVE1', '192.0.2.11'), ('PVE2', '192.0.2.12'), ('PVE3', '192.0.2.13')]
    raw = {'errors': {}, 'version': {'version': '9.1.2'},
           'status': [{'type': 'cluster', 'name': 'lab', 'quorate': 1, 'nodes': 3}] +
                     [{'type': 'node', 'name': n, 'ip': ip, 'online': 1} for n, ip in nodes],
           'corosync_nodes': [{'name': n, 'quorum_votes': '1', 'ring0_addr': ip, 'ring1_addr': ip.replace('192.0.2', '198.51.100')} for n, ip in nodes],
           'resources': [{'type': 'node', 'node': n, 'maxmem': 64 * G, 'mem': 20 * G, 'maxcpu': 32} for n, _ in nodes] +
                        [{'type': 'qemu', 'vmid': 100, 'node': 'PVE1', 'status': 'running', 'maxmem': 8 * G, 'maxcpu': 4, 'name': 'fs01'}],
           'storage': [{'storage': 'local', 'type': 'dir'}, {'storage': 'ceph', 'type': 'rbd', 'shared': 1}],
           'ha_status': [{'type': 'master', 'status': 'PVE1 (active, Thu Dec 17 12:00:00 2026)'}],
           'ha_resources': [{'sid': 'vm:100'}], 'ha_configs': {'vm:100': {'scsi0': 'ceph:vm-100-disk-0,size=32G', 'ide2': 'none,media=cdrom'}},
           'replication': [], 'backup_jobs': [{'id': 'daily', 'enabled': 1}], 'not_backed_up': [],
           'nodes': {n: node_raw(n, ip) for n, ip in nodes}}
    dns = FakeDNS({'%s.example.com' % n: [ip] for n, ip in nodes}, {ip: '%s.example.com' % n.lower() for n, ip in nodes})
    return raw, dns


def problems(rows, severity=('critical', 'warning')):
    return {(r['check'], r['subject']) for r in rows if r['severity'] in severity}


class HealthChecks(unittest.TestCase):
    def test_healthy_cluster_has_no_problems(self):
        raw, dns = healthy()
        rows = H.analyze(raw, ['pve1.example.com:8006', '192.0.2.12:8006', 'pve3:8006'], NOW, dns, pbs=True)
        self.assertEqual(problems(rows), set(), [r for r in rows if r['severity'] in ('critical', 'warning')])
        checks = {r['check'] for r in rows if r['severity'] == 'ok'}
        for c in ('cluster.quorum', 'cluster.links', 'network.cluster_ip', 'network.static', 'dns.forward', 'dns.reverse', 'dns.etc_hosts',
                  'time.drift', 'zfs.health', 'zfs.redundancy', 'zfs.scrub', 'capacity.failover', 'updates.versions', 'ha.manager'):
            self.assertIn(c, checks)
        rep = H.build(raw, (), NOW, dns, True)
        self.assertEqual(rep['summary']['counts']['critical'], 0)
        self.assertEqual(rep['cluster'], {'name': 'lab', 'quorate': True})
        self.assertEqual([p['name'] for p in rep['pools']], ['rpool'] * 3)
        self.assertEqual([t['name'] for t in rep['pools'][0]['tree']], ['rpool', 'mirror-0', 'nvme-A-part3', 'nvme-B-part3'])

    def test_ip_and_dns_problems(self):
        raw, dns = healthy()
        raw['status'][1]['ip'] = '127.0.1.1'
        raw['nodes']['PVE1']['hosts'] = {'data': '127.0.1.1 pve1.example.com pve1\n'}
        raw['nodes']['PVE2']['network'][0]['method'] = 'dhcp'
        raw['nodes']['PVE2']['dns'] = {'search': 'example.com', 'dns1': '192.0.2.53'}
        dns.fwd['PVE3.example.com'] = ['192.0.2.99']
        dns.rev['192.0.2.12'] = 'other.example.com'
        rows = H.analyze(raw, (), NOW, dns)
        p = problems(rows)
        self.assertIn(('network.cluster_ip', 'PVE1'), p)
        self.assertIn(('dns.etc_hosts', 'PVE1'), p)
        self.assertIn(('network.static', 'PVE2'), p)
        self.assertIn(('dns.forward', 'PVE3'), p)
        self.assertIn(('dns.reverse', 'PVE2'), p)
        crit = {(r['check'], r['subject']) for r in rows if r['severity'] == 'critical'}
        self.assertIn(('dns.etc_hosts', 'PVE1'), crit)
        self.assertIn(('dns.servers', 'PVE2'), problems(rows, ('info',)))
        self.assertIn(('dns.consistent', 'Cluster'), problems(rows, ('info',)))
        fix = next(r for r in rows if r['check'] == 'dns.forward' and r['subject'] == 'PVE3')
        self.assertIn('192.0.2.13', fix['fix'])

    def test_missing_dns_records(self):
        raw, _ = healthy()
        rows = H.analyze(raw, (), NOW, FakeDNS({}, {}))
        p = problems(rows)
        for n in ('PVE1', 'PVE2', 'PVE3'):
            self.assertIn(('dns.forward', n), p)
            self.assertIn(('dns.reverse', n), p)

    def test_cluster_quorum_links_and_two_nodes(self):
        raw, dns = healthy()
        raw['status'][0]['quorate'] = 0
        raw['status'][3]['online'] = 0
        for c in raw['corosync_nodes']:
            c.pop('ring1_addr')
        rows = H.analyze(raw, (), NOW, dns)
        crit = {(r['check'], r['subject']) for r in rows if r['severity'] == 'critical'}
        self.assertIn(('cluster.quorum', 'lab'), crit)
        self.assertIn(('cluster.node_offline', 'PVE3'), crit)
        self.assertIn(('cluster.links', 'lab'), problems(rows))
        two, dns = healthy()
        two['status'] = two['status'][:3]
        rows = H.analyze(two, (), NOW, dns)
        self.assertIn(('cluster.two_node', 'lab'), problems(rows))
        two['qdevice'] = {'State': 'Connected'}
        self.assertNotIn(('cluster.two_node', 'lab'), problems(H.analyze(two, (), NOW, dns)))

    def test_zfs_problems(self):
        raw, dns = healthy()
        n = raw['nodes']['PVE2']
        n['zfs'] = [{'name': 'tank', 'size': 1000, 'alloc': 920, 'free': 80, 'frag': 72, 'dedup': 1.0, 'health': 'DEGRADED'}]
        n['zfs_detail'] = {'tank': {'name': 'tank', 'state': 'DEGRADED', 'status': 'One or more devices could not be used.',
                                    'action': 'Replace the device.', 'errors': '2 data errors, use -v for a list',
                                    'scan': 'none requested', 'children': [{'name': 'tank', 'children': [
                                        {'name': 'sda', 'leaf': 1, 'read': 0, 'write': 0, 'cksum': 14}, {'name': 'sdb', 'leaf': 1, 'read': 0, 'write': 0, 'cksum': 0}]}]}}
        rows = [r for r in H.analyze(raw, (), NOW, dns) if r['subject'] == 'PVE2 / tank']
        got = {r['check']: r['severity'] for r in rows}
        self.assertEqual(got['zfs.health'], 'warning')
        self.assertEqual(got['zfs.capacity'], 'critical')
        self.assertEqual(got['zfs.fragmentation'], 'warning')
        self.assertEqual(got['zfs.errors'], 'critical')
        self.assertEqual(got['zfs.device_errors'], 'warning')
        self.assertEqual(got['zfs.redundancy'], 'warning')
        self.assertEqual(got['zfs.scrub'], 'warning')
        self.assertEqual(H.scrub_info('scrub repaired 4K in 00:01:02 with 0 errors on Sun Oct  4 00:24:01 2026', NOW)[1:], (74, '4K'))
        self.assertEqual(H.scrub_info('scrub in progress since Thu Dec 17 2026', NOW)[0], 'running')

    def test_capacity_ha_backup_updates_certificates(self):
        raw, dns = healthy()
        raw['resources'] += [{'type': 'qemu', 'vmid': 200 + i, 'node': 'PVE1', 'status': 'running', 'maxmem': 30 * G, 'maxcpu': 2} for i in range(3)]
        raw['resources'][:3] = [{'type': 'node', 'node': n, 'maxmem': 64 * G, 'mem': 50 * G, 'maxcpu': 32} for n in ('PVE1', 'PVE2', 'PVE3')]
        raw['ha_configs'] = {'vm:100': {'scsi0': 'local:100/vm-100-disk-0.qcow2'}}
        raw['ha_status'].append({'type': 'service', 'sid': 'vm:100', 'state': 'error'})
        raw['not_backed_up'] = [{'vmid': 200, 'name': 'app01'}]
        raw['nodes']['PVE3']['status']['pveversion'] = 'pve-manager/9.0.5/abc'
        raw['nodes']['PVE3']['repositories']['standard-repos'] = [{'handle': 'enterprise', 'status': 1}]
        raw['nodes']['PVE3']['certificates'] = [{'filename': 'pveproxy-ssl.pem', 'notafter': NOW + 5 * 86400}]
        raw['nodes']['PVE3']['time'] = {'time': NOW + 90}
        raw['nodes']['PVE1']['disks'] = [{'devpath': '/dev/sda', 'health': 'FAILED', 'type': 'hdd'}, {'devpath': '/dev/sdb', 'health': 'PASSED', 'wearout': 8, 'type': 'ssd'}]
        rows = H.analyze(raw, (), NOW, dns)
        crit = {(r['check'], r['subject']) for r in rows if r['severity'] == 'critical'}
        p = problems(rows)
        self.assertIn(('capacity.failover', 'PVE1'), p)
        self.assertIn(('ha.storage', 'vm:100'), p)
        self.assertIn(('ha.resource', 'vm:100'), crit)
        self.assertIn(('backup.coverage', 'Cluster'), p)
        self.assertIn(('updates.versions', 'Cluster'), p)
        self.assertIn(('updates.repository', 'PVE3'), p)
        self.assertIn(('certificates.expiry', 'PVE3'), crit)
        self.assertIn(('time.drift', 'PVE3'), crit)
        self.assertIn(('disks.smart', 'PVE1'), crit)
        self.assertIn(('disks.wearout', 'PVE1'), crit)

    def test_end_of_life_and_single_node(self):
        raw, dns = healthy()
        raw['version'] = {'version': '8.4.1'}
        rows = H.analyze(raw, (), NOW, dns)
        self.assertIn(('updates.eol', 'Cluster'), {(r['check'], r['subject']) for r in rows if r['severity'] == 'critical'})
        single = {'errors': {}, 'status': [{'type': 'node', 'name': 'PVE1', 'ip': '192.0.2.11', 'online': 1}], 'nodes': {'PVE1': node_raw('PVE1', '192.0.2.11')}}
        rows = H.analyze(single, (), NOW, dns)
        self.assertIn(('cluster.single', 'PVE1'), problems(rows, ('info',)))
        self.assertEqual(problems(rows), set())

    def test_unreadable_status_and_missing_rights(self):
        rows = H.analyze({'errors': {'/cluster/status': '403'}}, (), NOW, FakeDNS({}, {}))
        self.assertEqual(rows[0]['severity'], 'critical')
        raw, dns = healthy()
        for n in raw['nodes'].values():
            for k in ('network', 'hosts', 'dns', 'zfs_detail'):
                n.pop(k)
        rows = H.analyze(raw, (), NOW, dns)  # nothing crashes when rights or newer endpoints are missing
        self.assertTrue(any(r['check'] == 'zfs.health' for r in rows))

    def test_collect_reads_every_node_and_records_errors(self):
        raw, _ = healthy()
        api = {'/version': raw['version'], '/cluster/status': raw['status'], '/cluster/resources': raw['resources'], '/storage': raw['storage'],
               '/cluster/ha/resources': [{'sid': 'vm:100'}], '/cluster/config/nodes': raw['corosync_nodes']}
        for name, n in raw['nodes'].items():
            b = '/nodes/' + name
            for k, path in (('status', '/status'), ('network', '/network'), ('dns', '/dns'), ('hosts', '/hosts'), ('zfs', '/disks/zfs'), ('time', '/time')):
                api[b + path] = n[k]
            api[b + '/disks/zfs/rpool'] = n['zfs_detail']['rpool']
        api['/nodes/PVE1/qemu/100/config'] = {'scsi0': 'ceph:vm-100-disk-0'}
        seen = []

        def get(path):
            seen.append(path)
            if path not in api:
                raise RuntimeError('403 Forbidden')
            return copy.deepcopy(api[path])
        out = H.collect(get)
        self.assertEqual(sorted(out['nodes']), ['PVE1', 'PVE2', 'PVE3'])
        self.assertEqual(out['nodes']['PVE2']['zfs_detail']['rpool']['state'], 'ONLINE')
        self.assertIn('/cluster/backup-info/not-backed-up', out['errors'])
        self.assertEqual(out['ha_configs'], {'vm:100': {'scsi0': 'ceph:vm-100-disk-0'}})
        self.assertTrue(all(p.startswith('/') and '?' not in p or p == '/cluster/resources' for p in seen))
        self.assertFalse(any(m for m in seen if 'POST' in m))


class Wiring(unittest.TestCase):
    def test_connector_relay_and_pages(self):
        px = (REPO / 'src/proxmox/hxproxmox.py').read_text()
        self.assertIn("HEALTH = _load_guest('hxpvehealth')", px)
        self.assertIn("if a == 'health':", px)
        ops = (REPO / 'src/ops/ops4.py').read_text()
        self.assertIn("elif name=='health': d={'action':'health'", ops)
        self.assertIn("FILES['/pxhealth.js']", ops)
        self.assertNotIn("'health'", ops.split('PROXMOX_POST=', 1)[1].split('\n', 1)[0])  # read-only: never a POST action
        html = (REPO / 'src/ops/web/index.html').read_text()
        for x in ('data-tab="pve-health"', 'data-tab="zfs"', '<section id="pve-health"', '<section id="zfs"', '/pxhealth.js?v='):
            self.assertIn(x, html)
        js = (REPO / 'src/ops/web/pxhealth.js').read_text()
        self.assertNotIn('innerHTML', js)
        self.assertNotIn("method:'POST'", js)


if __name__ == '__main__':
    unittest.main()
