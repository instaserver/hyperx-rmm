"""Proxmox management (src/proxmox/hxpvemanage.py): the management token, ZFS pool create/destroy, VLAN networks as
SDN VNets, the cluster wizards, and the 'Proxmox changes' permission with four-eyes approval. The connector is loaded
for real with a fake Proxmox VE API; nothing leaves the process."""
import importlib.util, json, os, pathlib, sys, tempfile, time, unittest

REPO = pathlib.Path(__file__).resolve().parent.parent
TMP = pathlib.Path(tempfile.mkdtemp(prefix='hxpm-test-'))
os.environ.update(HXPX_STATE=str(TMP / 'state'), HXPX_SOCK=str(TMP / 'px.sock'), HXPX_FLEET=str(TMP / 'fleet.json'))
spec = importlib.util.spec_from_file_location('hxproxmox_manage_test', REPO / 'src' / 'proxmox' / 'hxproxmox.py')
px = importlib.util.module_from_spec(spec)
spec.loader.exec_module(px)
M = px.MANAGE
EVERYDAY = 'hyperx-rmm@pve!rmm'
MGMT = 'hyperx-rmm-manage@pve!manage'
S1, S2 = '4f2c8a1e-9b7d-4c3e-a5f6-0123456789ab', '5f2c8a1e-9b7d-4c3e-a5f6-0123456789ab'
MANAGE_PERMS = {'/': {p: 1 for p in M.PRIVS}}


class FakeAPI:
    calls = []
    perms = {EVERYDAY: {'/': {'Sys.Audit': 1, 'VM.Audit': 1}}, MGMT: MANAGE_PERMS}
    data = {}

    def __init__(self, c, timeout=8):
        self.token = c['token_id']

    def call(self, method, path, form=None):
        FakeAPI.calls.append((self.token, method, path, form))
        if path == '/access/permissions':
            return FakeAPI.perms.get(self.token, {})
        if method != 'GET':
            if self.token != MGMT:
                raise px.Error('Proxmox: permission check failed')
            return 'UPID:pve1:0001:task:' if 'disks/zfs' in path else None
        key = path.split('?')[0]
        if key not in FakeAPI.data:
            raise px.Error('Proxmox: no such path ' + key)
        return json.loads(json.dumps(FakeAPI.data[key]))

    def wait(self, node, upid, done=None, timeout=600, every=1.5, progress=None):
        FakeAPI.calls.append((self.token, 'WAIT', upid, None))
        return True


def reset():
    FakeAPI.calls = []
    FakeAPI.data = {
        '/cluster/status': [{'type': 'cluster', 'name': 'lab', 'quorate': 1}, {'type': 'node', 'name': 'pve1', 'ip': '192.0.2.11', 'online': 1},
                            {'type': 'node', 'name': 'pve2', 'ip': '192.0.2.12', 'online': 1}],
        '/nodes/pve1/disks/list': [{'devpath': '/dev/sda', 'used': 'ZFS', 'size': 10}, {'devpath': '/dev/sdb', 'size': 4 * 10 ** 12, 'model': 'DISK-B', 'health': 'PASSED'},
                                   {'devpath': '/dev/sdc', 'size': 4 * 10 ** 12}, {'devpath': '/dev/sdd', 'used': 'mounted', 'size': 1}],
        '/nodes/pve2/disks/list': [], '/nodes/pve1/disks/zfs': [{'name': 'rpool'}, {'name': 'tank'}], '/nodes/pve2/disks/zfs': [{'name': 'rpool'}],
        '/storage': [{'storage': 'tank', 'type': 'zfspool', 'pool': 'tank'}, {'storage': 'local-zfs', 'type': 'zfspool', 'pool': 'rpool/data'}],
        '/nodes/pve1/storage/tank/content': [],
        '/cluster/sdn/zones': [{'zone': 'vlans', 'type': 'vlan', 'bridge': 'vmbr0'}, {'zone': 'evpn1', 'type': 'evpn'}],
        '/cluster/sdn/vnets': [{'vnet': 'vlan20', 'zone': 'vlans', 'tag': 20}],
        '/nodes/pve1/network': [{'iface': 'vmbr0', 'type': 'bridge'}], '/nodes/pve2/network': [{'iface': 'vmbr0', 'type': 'bridge'}],
        '/cluster/resources': [{'type': 'qemu', 'vmid': 100, 'node': 'pve1', 'status': 'running', 'name': 'fs01'}],
        '/nodes/pve1/qemu/100/config': {'net0': 'virtio=BC:24:11:00:00:01,bridge=vmbr0,tag=20'},
    }
    FakeAPI.data['/cluster/resources?type=vm'] = FakeAPI.data['/cluster/resources']
    c = {'token_id': EVERYDAY, 'secret': S1, 'endpoints': ['pve1.example.com:8006'], 'pve_version': '9.1.2'}
    px.save(c)
    with px.LOCK:
        px.JOBS.clear()


def wait_job(j):
    for _ in range(200):
        with px.LOCK:
            cur = dict(px.JOBS[j['id']])
        if cur['state'] != 'running':
            return cur
        time.sleep(0.02)
    raise AssertionError('job still running')


def writes():
    return [(t, m, p, f) for t, m, p, f in FakeAPI.calls if m not in ('GET',)]


px.PVE = FakeAPI


class Token(unittest.TestCase):
    def setUp(self):
        reset()

    def test_changes_need_the_management_token(self):
        with self.assertRaisesRegex(px.Error, 'management token'):
            M.zfs_create({'node': 'pve1', 'name': 'data', 'raidlevel': 'mirror', 'devices': ['/dev/sdb', '/dev/sdc'], 'confirm': 'data'}, 'chris')
        self.assertEqual(writes(), [])
        st = M.status()
        self.assertFalse(st['configured'])
        self.assertIn('pveum role add HyperXRMM-Manage -privs "Sys.Audit,Sys.Modify,SDN.Audit,SDN.Allocate,Datastore.Allocate,Datastore.Audit"', st['commands']['create'])

    def test_setup_rules(self):
        for bad, msg in ((dict(token_id=EVERYDAY, secret=S2), 'second token'), (dict(token_id='root@pam!hx', secret=S2), 'not root'), (dict(token_id=MGMT, secret='x'), 'Secret')):
            with self.assertRaisesRegex(px.Error, msg):
                M.setup(bad, 'chris')
        FakeAPI.perms[MGMT] = {'/': {'Sys.Modify': 1, 'Permissions.Modify': 1}}
        with self.assertRaisesRegex(px.Error, 'far more'):
            M.setup(dict(token_id=MGMT, secret=S2), 'chris')
        FakeAPI.perms[MGMT] = MANAGE_PERMS
        r = M.setup(dict(token_id=MGMT, secret=S2), 'chris')
        self.assertEqual(r['missing'], {'zfs': [], 'vlan': []})
        st = M.status()
        self.assertTrue(st['configured'])
        self.assertNotIn(S2, json.dumps(st))
        self.assertEqual(json.loads((TMP / 'state' / 'config.json').read_text())['manage']['secret'], S2)
        M.forget('chris')
        self.assertFalse(M.status()['configured'])


class Changes(unittest.TestCase):
    def setUp(self):
        reset()
        FakeAPI.perms[MGMT] = MANAGE_PERMS
        M.setup(dict(token_id=MGMT, secret=S2), 'chris')
        FakeAPI.calls = []

    def test_candidates_are_unused_disks_only(self):
        c = M.candidates()
        self.assertEqual([d['devpath'] for d in c['nodes']['pve1']['disks']], ['/dev/sdb', '/dev/sdc'])
        self.assertEqual(c['nodes']['pve1']['pools'], ['rpool', 'tank'])

    def test_zfs_create(self):
        base = {'node': 'pve1', 'name': 'data', 'raidlevel': 'mirror', 'devices': ['/dev/sdb', '/dev/sdc'], 'confirm': 'data'}
        for change, msg in (({'confirm': 'dat'}, 'Type the pool name'), ({'name': 'rpool', 'confirm': 'rpool'}, 'not rpool'), ({'devices': ['/dev/sdb']}, 'at least 2'),
                            ({'raidlevel': 'raidz'}, 'at least 3'), ({'devices': ['/dev/sda', '/dev/sdb']}, 'Not unused'), ({'name': 'tank', 'confirm': 'tank'}, 'already exists'),
                            ({'devices': ['/dev/sdb;rm', '/dev/sdc']}, 'Choose the disks'), ({'ashift': 20}, 'ashift'), ({'compression': 'gzip'}, 'Compression')):
            with self.assertRaisesRegex(px.Error, msg):
                M.zfs_create(dict(base, **change), 'chris')
        self.assertEqual(writes(), [])
        j = wait_job(M.zfs_create(dict(base, compression='lz4'), 'chris'))
        self.assertEqual(j['state'], 'done', j)
        w = writes()
        self.assertEqual(w[0][:3], (MGMT, 'POST', '/nodes/pve1/disks/zfs'))
        self.assertEqual(w[0][3], {'name': 'data', 'raidlevel': 'mirror', 'devices': '/dev/sdb,/dev/sdc', 'ashift': 12, 'compression': 'lz4', 'add_storage': 1})
        self.assertEqual(w[1][1], 'WAIT')

    def test_zfs_destroy(self):
        with self.assertRaisesRegex(px.Error, 'never destroyed'):
            M.zfs_destroy({'node': 'pve1', 'name': 'rpool', 'confirm': 'pve1/rpool'}, 'chris')
        with self.assertRaisesRegex(px.Error, 'Type pve1/tank'):
            M.zfs_destroy({'node': 'pve1', 'name': 'tank', 'confirm': 'tank'}, 'chris')
        FakeAPI.data['/nodes/pve1/storage/tank/content'] = [{'volid': 'tank:vm-100-disk-0', 'content': 'images'}]
        with self.assertRaisesRegex(px.Error, 'holds guest disks'):
            M.zfs_destroy({'node': 'pve1', 'name': 'tank', 'confirm': 'pve1/tank'}, 'chris')
        FakeAPI.data['/nodes/pve1/storage/tank/content'] = [{'volid': 'tank:iso', 'content': 'iso'}]
        self.assertEqual(writes(), [])
        j = wait_job(M.zfs_destroy({'node': 'pve1', 'name': 'tank', 'confirm': 'pve1/tank'}, 'chris'))
        self.assertEqual(j['state'], 'done', j)
        self.assertEqual(writes()[0][:3], (MGMT, 'DELETE', '/nodes/pve1/disks/zfs/tank?cleanup-config=1&cleanup-disks=1'))

    def test_vlan_create_and_delete(self):
        base = {'vlan': 30, 'vnet': 'vlan30', 'zone': 'vlans', 'alias': 'Servers', 'confirm': 'vlan30'}
        for change, msg in (({'vnet': 'vlan20', 'confirm': 'vlan20'}, 'already exists'), ({'vlan': 20, 'vnet': 'x20', 'confirm': 'x20'}, 'already has a VNet'),
                            ({'zone': 'evpn1'}, 'choose a VLAN zone'), ({'vlan': 5000}, '1-4094'), ({'vnet': 'Bad-Name', 'confirm': 'Bad-Name'}, 'VNet name'),
                            ({'zone': 'newz'}, 'Name the bridge'), ({'zone': 'newz', 'bridge': 'vmbr9'}, 'missing on pve1, pve2')):
            with self.assertRaisesRegex(px.Error, msg):
                M.vlan_create(dict(base, **change), 'chris')
        self.assertEqual(writes(), [])
        j = wait_job(M.vlan_create(dict(base, zone='newz', bridge='vmbr0'), 'chris'))
        self.assertEqual(j['state'], 'done', j)
        self.assertEqual([x[1:] for x in writes()], [('POST', '/cluster/sdn/zones', {'zone': 'newz', 'type': 'vlan', 'bridge': 'vmbr0'}),
                                                     ('POST', '/cluster/sdn/vnets', {'vnet': 'vlan30', 'zone': 'newz', 'tag': 30, 'alias': 'Servers'}),
                                                     ('PUT', '/cluster/sdn', {})])
        self.assertEqual(px.load()['vlan_labels'], {'30': 'Servers'})
        FakeAPI.calls = []
        FakeAPI.data['/nodes/pve1/qemu/100/config'] = {'net0': 'virtio=BC:24:11:00:00:01,bridge=vlan20'}
        with self.assertRaisesRegex(px.Error, 'used by 100 net0'):
            M.vlan_delete({'vnet': 'vlan20', 'confirm': 'vlan20'}, 'chris')
        FakeAPI.data['/nodes/pve1/qemu/100/config'] = {'net0': 'virtio=BC:24:11:00:00:01,bridge=vmbr0'}
        j = wait_job(M.vlan_delete({'vnet': 'vlan20', 'confirm': 'vlan20'}, 'chris'))
        self.assertEqual(j['state'], 'done', j)
        self.assertEqual([x[1:3] for x in writes()], [('DELETE', '/cluster/sdn/vnets/vlan20'), ('PUT', '/cluster/sdn')])

    def test_everyday_token_never_writes(self):
        wait_job(M.zfs_create({'node': 'pve1', 'name': 'data', 'raidlevel': 'mirror', 'devices': ['/dev/sdb', '/dev/sdc'], 'confirm': 'data'}, 'chris'))
        self.assertTrue(writes())
        self.assertTrue(all(t == MGMT for t, m, p, f in writes() if m != 'WAIT'))


class Wizards(unittest.TestCase):
    def setUp(self):
        reset()

    def plan(self, rep, d, fwd=None, rev=None):
        class R:
            def forward(self, name):
                if name not in (fwd or {}):
                    raise OSError('no')
                return fwd[name]

            def reverse(self, ip):
                if ip not in (rev or {}):
                    raise OSError('no')
                return rev[ip]
        old_r, old_rep = px.HEALTH.Resolver, px.HEALTH.report
        px.HEALTH.Resolver, px.HEALTH.report = R, lambda force=False: rep
        try:
            return M.plan(d)
        finally:
            px.HEALTH.Resolver, px.HEALTH.report = old_r, old_rep

    def test_join(self):
        rep = dict(cluster={'name': 'lab', 'quorate': True}, findings=[{'check': 'updates.versions', 'severity': 'ok', 'title': 'Every node runs Proxmox VE 9.1.2', 'area': 'updates', 'subject': 'Cluster'}],
                   nodes=[{'name': 'pve1', 'ip': '192.0.2.11', 'online': True}, {'name': 'pve2', 'ip': '192.0.2.12', 'online': True}])
        with self.assertRaisesRegex(px.Error, 'already in the cluster'):
            self.plan(rep, {'kind': 'join', 'node': 'PVE2', 'address': '192.0.2.13'})
        p = self.plan(rep, {'kind': 'join', 'node': 'pve3', 'address': '192.0.2.13', 'domain': 'example.com', 'link1': '198.51.100.13'},
                      {'pve3.example.com': ['192.0.2.13']}, {'192.0.2.13': 'pve3.example.com'})
        self.assertTrue(p['ready'], p['checks'])
        self.assertEqual(p['commands'][-1]['text'].splitlines()[0], 'pvecm add 192.0.2.11 --link1 198.51.100.13')
        self.assertIn('(9.1.2)', p['commands'][0]['text'])
        p = self.plan(rep, {'kind': 'join', 'node': 'pve3', 'address': '192.0.2.12'})
        self.assertFalse(p['ready'])
        self.assertTrue(any(not c['ok'] and 'PTR' in c['text'] for c in p['checks']))

    def test_create_and_qdevice(self):
        single = dict(cluster=None, findings=[], nodes=[{'name': 'pve1', 'ip': '192.0.2.11', 'online': True}])
        p = self.plan(single, {'kind': 'create', 'name': 'lab'})
        self.assertEqual(p['commands'][0]['text'].splitlines()[0], 'pvecm create lab --link0 192.0.2.11')
        with self.assertRaisesRegex(px.Error, 'Cluster name'):
            self.plan(single, {'kind': 'create', 'name': 'a name; rm'})
        two = dict(cluster={'name': 'lab', 'quorate': True}, findings=[], nodes=single['nodes'] + [{'name': 'pve2', 'ip': '192.0.2.12', 'online': True}])
        p = self.plan(two, {'kind': 'qdevice', 'address': '192.0.2.50'})
        self.assertTrue(p['ready'])
        self.assertEqual(p['commands'][-1]['text'].splitlines()[0], 'pvecm qdevice setup 192.0.2.50')
        with self.assertRaisesRegex(px.Error, 'QDevice host'):
            self.plan(two, {'kind': 'qdevice', 'address': '$(reboot)'})


class Permission(unittest.TestCase):
    def test_classify_and_approval(self):
        sys.path.insert(0, str(REPO / 'src' / 'common'))
        import hxrbac
        self.assertIn('proxmox.manage', hxrbac.APPROVABLE)
        self.assertEqual(hxrbac.PERMISSIONS['proxmox.manage'][1], 'server')
        for a in ('zfs_create', 'zfs_destroy', 'vlan_create', 'vlan_delete', 'manage_setup', 'manage_forget'):
            self.assertEqual(hxrbac.classify('ops', '/api/proxmox', {'action': a}), ('proxmox.manage', []))
        for a in ('snapshot', 'net_label', 'link'):
            self.assertEqual(hxrbac.classify('ops', '/api/proxmox', {'action': a}), ('proxmox', []))
        self.assertEqual(set(hxrbac.PROXMOX_MANAGE), set(M.ACTIONS))

    def test_relay_and_page(self):
        ops = (REPO / 'src/ops/ops4.py').read_text()
        post = ops.split('PROXMOX_POST=', 1)[1].split('\n', 1)[0]
        for a in M.ACTIONS:
            self.assertIn("'%s'" % a, post)
        for x in ("name=='manage'", "name=='zfs-candidates'", "name=='cluster-plan'", "FILES['/pxmanage.js']"):
            self.assertIn(x, ops)
        html = (REPO / 'src/ops/web/index.html').read_text()
        for x in ('data-tab="pve-manage"', '<section id="pve-manage"', '/pxmanage.js?v='):
            self.assertIn(x, html)
        js = (REPO / 'src/ops/web/pxmanage.js').read_text()
        self.assertNotIn('innerHTML', js)
        self.assertGreaterEqual(js.count('ch(n('), 5)   # every change button is hidden from Read-only users


if __name__ == '__main__':
    unittest.main()
