#!/usr/bin/env python3
"""Focused checks for the HyperX RMM Proxmox connector (port of the HyperX Ops Proxmox 1.0.0-1.4.0 checks), run by
tests/test_proxmox.py. Starts a mock Proxmox VE and Proxmox Backup Server API (HTTPS, self-signed certificate) and the
connector on loopback / temporary sockets, then drives it directly, through the pre- and post-patch hooks and through
the Ops web server code in src/ops. Never touches live state or a real Proxmox.
"""
import hashlib, html.parser, http.client, http.server, importlib.util, json, os, pathlib, re, secrets, shutil, socket, ssl, subprocess, sys, tempfile, threading, time, urllib.parse
REPO = pathlib.Path(__file__).resolve().parent.parent
HERE = REPO / 'src' / 'proxmox'
HOOKS = REPO / 'packaging' / 'bin'
WEB = REPO / 'src' / 'ops' / 'web'
sys.path.insert(0, str(REPO / 'tests'))
import helpers
helpers.load_settings({'ops_url': 'https://ops.example.com'})


def ops_file(rel):
    return REPO / 'src' / 'ops' / rel

TMP = pathlib.Path(tempfile.mkdtemp(prefix='hxpx-test-'))
PASSED = []
os.environ['HXPX_STATE'] = str(TMP / 'state'); os.environ['HXPX_SOCK'] = str(TMP / 'px.sock'); os.environ['HXPX_GROUP'] = 'nonexistent-group-hxpx'; os.environ['HXPX_FLEET'] = str(TMP / 'fleet.json')
(TMP / 'fleet.json').write_text(json.dumps({'agents': [{'name': n} for n in ('DASH01', 'DC01', 'POM01', 'WEB01', 'NOTVM01')]}))


def check(name, ok, detail=''):
    if not ok:
        raise SystemExit('FAIL: ' + name + (' — ' + str(detail) if detail else ''))
    PASSED.append(name)


def load(name, path, extra=()):
    for p in extra:
        sys.path.insert(0, str(p))
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


# ------------------------------------------------------------------------------------------- mock Proxmox
TOKEN = 'hyperx-rmm@pve!rmm'; SECRET = '4f2c8a1e-9b7d-4c3e-a5f6-0123456789ab'
PVE = {'perms': {'/vms': {'VM.Audit': 1, 'VM.Snapshot': 1}}, 'task_forbidden': False, 'fail_next': False, 'requests': [],
       'storages': [{'storage': 'local', 'type': 'dir', 'active': 1}, {'storage': 'PBS1', 'type': 'pbs', 'active': 1}]}
BACKUPS_M = {}
VMS = [dict(vmid=104, type='qemu', node='pve1', name='dash01', status='running', uptime=86400 * 3, cpu=0.12, maxcpu=4, mem=3 << 30, maxmem=8 << 30, template=0),
       dict(vmid=110, type='qemu', node='pve2', name='DC01.example.com', status='running', uptime=3600, cpu=0.02, maxcpu=2, mem=1 << 30, maxmem=4 << 30, template=0),
       dict(vmid=120, type='lxc', node='pve1', name='pom01', status='stopped', template=0),
       dict(vmid=130, type='qemu', node='pve1', name='web01', status='running', template=0),
       dict(vmid=131, type='qemu', node='pve2', name='web01', status='stopped', template=0),
       dict(vmid=900, type='qemu', node='pve1', name='tmpl01', status='stopped', template=1),
       dict(vmid=200, type='qemu', node='pve2', name='legacy-box', status='running', template=0)]
SNAPS = {v['vmid']: [] for v in VMS}
LOCKS = {}
TASKS = {}


class PVEHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.0'

    def log_message(self, *a):
        pass

    def out(self, code, data=None):
        raw = json.dumps({'data': data} if code < 400 else {'message': data, 'data': None}).encode()
        self.send_response(code); self.send_header('Content-Type', 'application/json'); self.send_header('Content-Length', str(len(raw))); self.end_headers(); self.wfile.write(raw)

    def route(self, method):
        PVE['requests'].append((method, self.path))
        if self.headers.get('Authorization') != 'PVEAPIToken=%s=%s' % (TOKEN, SECRET):
            return self.out(401, 'authentication failure')
        u = urllib.parse.urlsplit(self.path); p = u.path
        assert p.startswith('/api2/json/'); p = p[len('/api2/json'):]
        form = {}
        if method == 'POST':
            form = dict(urllib.parse.parse_qsl(self.rfile.read(int(self.headers.get('Content-Length', '0'))).decode()))
        if p == '/version':
            return self.out(200, {'version': '9.1.2', 'release': '9.1'})
        if p == '/access/permissions':
            return self.out(200, PVE['perms'])
        if p == '/cluster/status':
            return self.out(200, [{'type': 'cluster', 'name': 'lab', 'quorate': 1, 'nodes': 2}, {'type': 'node', 'name': 'pve1', 'ip': '192.0.2.11', 'online': 1}, {'type': 'node', 'name': 'pve2', 'ip': '192.0.2.12', 'online': 1}])
        if p == '/storage':
            return self.out(200, [{'storage': 'local', 'type': 'dir'}, {'storage': 'PBS1', 'type': 'pbs', 'server': '127.0.0.1', 'datastore': 'store1'}, {'storage': 'offsite', 'type': 'pbs', 'server': '192.0.2.99', 'datastore': 'remote'}])
        if p == '/cluster/resources':
            return self.out(200, [dict(v, lock=LOCKS[v['vmid']]) if v['vmid'] in LOCKS else v for v in VMS] + [dict(type='node', node='pve1')])
        def allowed(path, priv):
            parts = path.strip('/').split('/')
            return any((PVE['perms'].get('/' + '/'.join(parts[:i])) or {}).get(priv) for i in range(len(parts), -1, -1))
        m = re.fullmatch(r'/nodes/([^/]+)/storage', p)
        if m and method == 'GET':
            return self.out(200, [x for x in PVE['storages'] if allowed('/storage/' + x['storage'], 'Datastore.AllocateSpace') or allowed('/storage/' + x['storage'], 'Datastore.Audit')])
        m = re.fullmatch(r'/nodes/([^/]+)/storage/([^/]+)/content', p)
        if m:
            vmid = int(urllib.parse.parse_qs(u.query).get('vmid', ['0'])[0])
            return self.out(200, [b for b in BACKUPS_M.get(vmid, []) if b['storage'] == m[2]])
        m = re.fullmatch(r'/nodes/([^/]+)/tasks', p)
        if m:
            qs = urllib.parse.parse_qs(u.query)
            check('Task archive query is vzdump only', qs.get('typefilter') == ['vzdump'] and qs.get('source') == ['archive'], qs)
            return self.out(200, [{'node': m[1], 'id': '110', 'type': 'vzdump', 'status': 'job errors', 'endtime': int(time.time()) - 3600}] if m[1] == 'pve2' else [])
        m = re.fullmatch(r'/nodes/([^/]+)/tasks/([^/]+)/log', p)
        if m:
            t = TASKS[urllib.parse.unquote(m[2])]
            done = min(1.0, max(0.0, 1 - (t['end'] - time.time()) / max(0.1, t.get('len', 1))))
            return self.out(200, [{'n': 1, 't': 'INFO: starting new backup job'}, {'n': 2, 't': 'INFO:  %d%% (%d MiB of 4.0 GiB) in 2s, read: 1 GiB/s' % (int(done * 100), int(done * 4096))}])
        m = re.fullmatch(r'/nodes/([^/]+)/(qemu|lxc)/([0-9]+)/migrate', p)
        if m and method == 'POST':
            if not allowed('/vms/' + m[3], 'VM.Migrate'):
                return self.out(403, 'Permission check failed (/vms/%s, VM.Migrate)' % m[3])
            PVE.setdefault('migrations', []).append((m[1], m[2], int(m[3]), dict(form)))
            return self.out(200, 'UPID:%s:0000AAAA:qmigrate:%s:%s:' % (m[1], m[3], TOKEN))
        m = re.fullmatch(r'/nodes/([^/]+)/vzdump', p)
        if m and method == 'POST':
            vmid = int(form['vmid']); vm = next(v for v in VMS if v['vmid'] == vmid)
            if not allowed('/vms/%d' % vmid, 'VM.Backup') or not allowed('/storage/' + form['storage'], 'Datastore.AllocateSpace'):
                return self.out(403, 'Permission check failed')
            check('vzdump runs on the VM node in snapshot mode with notes', m[1] == vm['node'] and form['mode'] == 'snapshot' and 'HyperX RMM backup now by' in form['notes-template'], form)
            fail = PVE['fail_next']; PVE['fail_next'] = False; hold = PVE.get('bhold', 2.0)
            LOCKS[vmid] = 'backup'
            upid = 'UPID:%s:%08X:vzdump:%d:%s:' % (m[1], secrets.randbits(32), vmid, TOKEN)
            TASKS[upid] = {'end': time.time() + hold, 'len': hold, 'exit': 'job errors' if fail else 'OK'}

            def finish():
                time.sleep(hold)
                if not fail:
                    BACKUPS_M.setdefault(vmid, []).append({'storage': form['storage'], 'ctime': int(time.time()), 'volid': '%s:backup/vm/%d/x' % (form['storage'], vmid), 'vmid': vmid, 'size': 3 << 30, 'notes': form['notes-template']})
                LOCKS.pop(vmid, None)
            threading.Thread(target=finish, daemon=True).start()
            return self.out(200, upid)
        m = re.fullmatch(r'/nodes/([^/]+)/tasks/([^/]+)/status', p)
        if m:
            if PVE['task_forbidden']:
                return self.out(403, 'Permission check failed (/nodes/pve1, Sys.Audit)')
            t = TASKS[urllib.parse.unquote(m[2])]
            return self.out(200, {'status': 'running'} if time.time() < t['end'] else {'status': 'stopped', 'exitstatus': t['exit']})
        m = re.fullmatch(r'/nodes/([^/]+)/(qemu|lxc)/([0-9]+)/(snapshot|config)(?:/([^/]+))?', p)
        if not m:
            return self.out(404, 'no such path')
        vmid = int(m[3]); vm = next((v for v in VMS if v['vmid'] == vmid), None)
        if not vm or vm['node'] != m[1] or vm['type'] != m[2]:
            return self.out(500, 'Configuration file does not exist')
        if not allowed('/vms/%d' % vmid, 'VM.Audit') or (method != 'GET' and not allowed('/vms/%d' % vmid, 'VM.Snapshot')):
            return self.out(403, 'Permission check failed')
        if m[4] == 'config':
            return self.out(200, {'name': vm['name'], **({'lock': LOCKS[vmid]} if vmid in LOCKS else {})})
        if method == 'GET':
            return self.out(200, [dict(s) for s in SNAPS[vmid]] + [{'name': 'current', 'running': 1, 'description': 'You are here!'}])
        upid = 'UPID:%s:%08X:qmsnapshot:%d:%s:' % (vm['node'], secrets.randbits(32), vmid, TOKEN)
        fail = PVE['fail_next']; PVE['fail_next'] = False
        if method == 'POST':
            check('Snapshot request carries no RAM state for VMs', vm['type'] == 'lxc' or form.get('vmstate') == '0', form)
            check('Snapshot name is valid for Proxmox', re.fullmatch(r'[A-Za-z][A-Za-z0-9_-]{1,39}', form.get('snapname', '')), form)
            LOCKS[vmid] = 'snapshot'

            def finish():
                time.sleep(PVE.get('hold', 0.6))
                if not fail:
                    SNAPS[vmid].append({'name': form['snapname'], 'snaptime': int(time.time()) + len(SNAPS[vmid]), 'description': form.get('description', ''), 'vmstate': 0})
                LOCKS.pop(vmid, None)
            threading.Thread(target=finish, daemon=True).start()
        elif method == 'DELETE':
            name = urllib.parse.unquote(m[5] or '')
            LOCKS[vmid] = 'snapshot-delete'

            def finish():
                time.sleep(0.4)
                SNAPS[vmid][:] = [s for s in SNAPS[vmid] if s['name'] != name]
                LOCKS.pop(vmid, None)
            threading.Thread(target=finish, daemon=True).start()
        TASKS[upid] = {'end': time.time() + PVE.get('hold', 0.6) + 0.1, 'exit': 'snapshot failed: storage error' if fail else 'OK'}
        return self.out(200, upid)

    def do_GET(self):
        self.route('GET')

    def do_POST(self):
        self.route('POST')

    def do_DELETE(self):
        self.route('DELETE')


subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=pve-mock', '-keyout', str(TMP / 'k.pem'), '-out', str(TMP / 'c.pem')], check=True, capture_output=True)
pve_srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), PVEHandler)
pve_srv.handle_error = lambda *a: None
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(TMP / 'c.pem', TMP / 'k.pem')
pve_srv.socket = ctx.wrap_socket(pve_srv.socket, server_side=True)
threading.Thread(target=pve_srv.serve_forever, daemon=True).start()
EP = '127.0.0.1:%d' % pve_srv.server_address[1]
dead = socket.socket(); dead.bind(('127.0.0.1', 0)); DEAD = '127.0.0.1:%d' % dead.getsockname()[1]; dead.close()
der = ssl.PEM_cert_to_DER_cert((TMP / 'c.pem').read_text()); FP = ':'.join('%02X' % b for b in hashlib.sha256(der).digest())

# ------------------------------------------------------------------------------------------- connector
px = load('hxproxmox_under_test', HERE / 'hxproxmox.py')
px.TASK_TIMEOUT = 20
check('Connector paths come from the test environment', str(px.SOCK).startswith(str(TMP)) and str(px.STATE).startswith(str(TMP)))
threading.Thread(target=px.serve, daemon=True).start()
for _ in range(50):
    # The socket file appears at bind(), before listen(): wait until it accepts a connection.
    if os.path.exists(px.SOCK):
        try:
            with socket.socket(socket.AF_UNIX) as probe:
                probe.connect(str(px.SOCK))
            break
        except OSError:
            pass
    time.sleep(0.1)
check('Socket is group-only (0660)', oct(os.stat(px.SOCK).st_mode & 0o777) == '0o660', oct(os.stat(px.SOCK).st_mode))


def call(d):
    return px.request(d, 60)


st = call({'action': 'status'})
check('Not configured at first', st['configured'] is False and st['version'] == '2.0.0' and st['keep'] == 1 and st['cleanup'] == 60)
check('Not configured: vm card says so', call({'action': 'vm', 'host': 'DASH01'}) == {'configured': False})
check('Not configured: pre-patch proceeds', call({'action': 'prepatch', 'host': 'DASH01'})['code'] == 0)
check('Bad token ID refused', 'error' in call({'action': 'setup', 'token_id': 'root', 'secret': SECRET, 'endpoints': EP}))
check('Bad secret refused', 'error' in call({'action': 'setup', 'token_id': TOKEN, 'secret': 'hunter2', 'endpoints': EP}))
check('Bad endpoint refused', 'error' in call({'action': 'setup', 'token_id': TOKEN, 'secret': SECRET, 'endpoints': 'https://x/ y;rm'}))
r = call({'action': 'setup', 'token_id': TOKEN, 'secret': SECRET, 'endpoints': EP})
check('Self-signed node needs fingerprint confirmation', r.get('ok') is False and r['confirm'] == [{'endpoint': EP, 'fingerprint': FP}], r)
check('Nothing saved before confirmation', call({'action': 'status'})['configured'] is False)
r = call({'action': 'setup', 'token_id': TOKEN, 'secret': SECRET, 'endpoints': EP, 'trust': {EP: 'AA:' * 31 + 'AA'}})
check('Wrong fingerprint is not trusted', r.get('confirm'), r)
r = call({'action': 'setup', 'token_id': TOKEN, 'secret': '00000000-0000-0000-0000-000000000000', 'endpoints': EP, 'trust': {EP: FP}})
check('Wrong secret reported as 401', '401' in r.get('error', ''), r)
PVE['perms'] = {'/vms': {'VM.Audit': 1}}
r = call({'action': 'setup', 'token_id': TOKEN, 'secret': SECRET, 'endpoints': EP, 'trust': {EP: FP}})
check('Missing Sys.Audit (needed by everything) refused', 'Sys.Audit' in r.get('error', ''), r)
FULL = {'Sys.Audit': 1, 'VM.Audit': 1, 'VM.Snapshot': 1, 'VM.Backup': 1, 'Datastore.Audit': 1, 'Datastore.AllocateSpace': 1, 'VM.GuestAgent.Audit': 1, 'VM.GuestAgent.Unrestricted': 1, 'VM.Migrate': 1, 'SDN.Audit': 1}
PVE['perms'] = {'/': {'Sys.Audit': 1, 'VM.Audit': 1, 'VM.Snapshot': 1, 'VM.PowerMgmt': 1, 'Sys.Modify': 1}}
r = call({'action': 'setup', 'token_id': TOKEN, 'secret': SECRET, 'endpoints': EP, 'trust': {EP: FP}, 'save': False})
check('Test only: reports, saves nothing', r.get('tested') is True and call({'action': 'status'})['configured'] is False, r)
check('Test only: cluster nodes recorded', [n['name'] for n in r['nodes']] == ['pve1', 'pve2'] and r['cluster'] == 'lab', r)
fr = {f['key']: f for f in r['features']}
check('Feature report: snapshots ready, backup/install/migrate missing', fr['inventory']['ok'] and fr['snapshots']['ok'] and not fr['backup']['ok'] and 'VM.GuestAgent.Unrestricted' in fr['install']['missing'] and fr['migrate']['missing'] == ['VM.Migrate'], r['features'])
check('One command updates the role', r['commands']['update'].startswith('pveum role modify HyperXRMM -privs "Sys.Audit,VM.Audit,VM.Snapshot,VM.Backup,Datastore.Audit,Datastore.AllocateSpace,VM.GuestAgent.Audit,VM.GuestAgent.Unrestricted,VM.Migrate,SDN.Audit"'), r['commands'])
r = call({'action': 'setup', 'token_id': TOKEN, 'secret': SECRET, 'endpoints': DEAD + ',' + EP, 'trust': {EP: FP}})
check('Connect works with a dead first node (reported)', r.get('ok') is True and r['vms'] == len(VMS) and DEAD in r['offline'][0], r)
check('Over-privileged token warned', r['too_much'] == ['Sys.Modify', 'VM.PowerMgmt'] and 'more than HyperX RMM needs' in r['warning'], r)
PVE['perms'] = {'/': dict(FULL)}
r = call({'action': 'setup', 'token_id': TOKEN, 'secret': SECRET, 'endpoints': EP + ',' + DEAD, 'trust': {EP: FP}})
check('One role, every feature ready, no warning', r.get('ok') is True and r['warning'] is None and r['too_much'] == [] and all(f['ok'] for f in r['features']), r)
cfg = json.loads((TMP / 'state' / 'config.json').read_text())
check('Config file is owner-only', oct((TMP / 'state' / 'config.json').stat().st_mode & 0o777) == '0o600')
check('Certificate pinned', cfg['pins'] == {EP: FP})
st = call({'action': 'status'})
check('Status never returns the secret', SECRET not in json.dumps(st) and st['token_id'] == TOKEN and st['configured'])
r = call({'action': 'setup', 'token_id': TOKEN, 'secret': '', 'endpoints': EP + ',' + DEAD})
check('Re-save without retyping secret keeps it', r.get('ok') is True, r)

v = call({'action': 'vms'})
check('Name match: DASH01 -> VM 104', v['hosts']['DASH01']['vmid'] == 104 and v['hosts']['DASH01']['match'] == 'name')
check('FQDN VM name matches short host', v['hosts']['DC01']['vmid'] == 110)
check('Containers match too', v['hosts']['POM01']['type'] == 'lxc')
check('Duplicate VM names are ambiguous', v['hosts']['WEB01']['vmid'] is None and v['hosts']['WEB01']['match'] == 'ambiguous')
check('Templates never match', 'TMPL01' not in v['hosts'])
d = call({'action': 'vm', 'host': 'dash01'})
check('VM detail', d['vm']['vmid'] == 104 and d['vm']['node'] == 'pve1' and d['snapshots'] == [] and d['match'] == 'name', d)
d = call({'action': 'vm', 'host': 'NOTVM01'})
check('Unmatched host lists link candidates (no templates, no linked VMs)', d['vm'] is None and {c['vmid'] for c in d['candidates']} == {130, 131, 200}, d)
check('Invalid host refused', 'error' in call({'action': 'vm', 'host': '../etc'}))

r = call({'action': 'snapshot', 'host': 'DASH01', 'wait': True, 'note': 'before SQL', 'actor': 'chris'})
check('Snapshot taken and listed', r.get('vmid') == 104 and re.fullmatch(r'hx-[0-9]{8}-[0-9]{6}', r['snapshot']) and SNAPS[104][0]['name'] == r['snapshot'], r)
check('Snapshot description names the user and note', 'chris' in SNAPS[104][0]['description'] and 'before SQL' in SNAPS[104][0]['description'])
PVE['task_forbidden'] = True
r = call({'action': 'snapshot', 'host': 'POM01', 'wait': True, 'actor': 'chris'})
check('Works without task-status permission (lock fallback), LXC', r.get('vmid') == 120 and len(SNAPS[120]) == 1, r)
PVE['task_forbidden'] = False
PVE['fail_next'] = True
r = call({'action': 'snapshot', 'host': 'DASH01', 'wait': True})
check('Failed Proxmox task reported', 'storage error' in r.get('error', ''), r)
LOCKS[104] = 'backup'
r = call({'action': 'snapshot', 'host': 'DASH01', 'wait': True})
check('Busy (backup lock) VM refused', 'lock: backup' in r.get('error', ''), r)
LOCKS.pop(104)
check('Ambiguous host refused', 'More than one' in call({'action': 'snapshot', 'host': 'WEB01', 'wait': True}).get('error', ''))

PVE['hold'] = 3
j = call({'action': 'snapshot', 'host': 'DC01', 'actor': 'chris'})
check('Background snapshot job starts', j.get('state') == 'running' and j.get('id'), j)
for _ in range(40):  # wait until the job holds the VM
    if call({'action': 'job', 'id': j['id']}).get('vmid'):
        break
    time.sleep(0.05)
r2 = call({'action': 'snapshot', 'host': 'DC01', 'wait': True})
PVE['hold'] = 0.6
check('Second snapshot of same VM refused while running', 'already running' in r2.get('error', '') or 'busy' in r2.get('error', ''), r2)
for _ in range(60):
    jj = call({'action': 'job', 'id': j['id']})
    if jj['state'] != 'running':
        break
    time.sleep(0.25)
check('Background job completes', jj['state'] == 'done' and jj['snapshot'] == SNAPS[110][0]['name'], jj)
check('Job visible on VM card', any(x['id'] == j['id'] for x in call({'action': 'vm', 'host': 'DC01'})['jobs']))

check('Delete refuses snapshots not made by Ops', 'Only snapshots made by HyperX RMM' in call({'action': 'delete', 'host': 'DASH01', 'name': 'before-upgrade'}).get('error', ''))
SNAPS[104].append({'name': 'manual1', 'snaptime': 1, 'description': 'made in Proxmox'})
d = call({'action': 'vm', 'host': 'DASH01'})
check('Proxmox-made snapshots listed but not deletable', {s['name']: s['ours'] for s in d['snapshots']}.get('manual1') is False)
name = SNAPS[104][0]['name']
j = call({'action': 'delete', 'host': 'DASH01', 'name': name, 'actor': 'chris'})
for _ in range(60):
    jj = call({'action': 'job', 'id': j['id']})
    if jj['state'] != 'running':
        break
    time.sleep(0.25)
check('Delete of an Ops snapshot', jj['state'] == 'done' and name not in [s['name'] for s in SNAPS[104]], jj)

# pre-patch with retention
call({'action': 'settings', 'keep': 2, 'prepatch': True})
names = []
for i in range(3):
    r = call({'action': 'prepatch', 'host': 'DASH01'})
    check('Pre-patch %d succeeds' % (i + 1), r['code'] == 0 and 'taken' in r['message'], r)
    time.sleep(1.05)
pre = [s['name'] for s in SNAPS[104] if s['name'].startswith('hxpre-')]
check('Retention keeps newest 2 pre-patch snapshots', len(pre) == 2 and 'removed old' in r['message'], (pre, r))
check('Retention leaves other snapshots alone', any(s['name'] == 'manual1' for s in SNAPS[104]))
check('Pre-patch: not a VM proceeds', call({'action': 'prepatch', 'host': 'PHYS01'}) == {'code': 0, 'message': 'PHYS01 is not a Proxmox VM; no snapshot needed'})
check('Pre-patch: ambiguous fails', call({'action': 'prepatch', 'host': 'WEB01'})['code'] == 1)
call({'action': 'settings', 'prepatch': False})
check('Pre-patch off: proceeds without snapshot', 'turned off' in call({'action': 'prepatch', 'host': 'DASH01'})['message'])
call({'action': 'settings', 'prepatch': True, 'keep': 3})
check('Settings validated', 'error' in call({'action': 'settings', 'keep': 99}) and 'error' in call({'action': 'settings', 'prepatch': 'yes'}))

check('Link: unknown VM refused', 'not found' in call({'action': 'link', 'host': 'WEB01', 'vmid': 4242}).get('error', ''))
call({'action': 'link', 'host': 'WEB01', 'vmid': 131})
check('Manual link resolves ambiguity', call({'action': 'vm', 'host': 'WEB01'})['vm']['vmid'] == 131)
call({'action': 'link', 'host': 'LEGACY01', 'vmid': 200})
check('Manual link for a differently named VM', call({'action': 'vms'})['hosts']['LEGACY01']['match'] == 'manual')
call({'action': 'link', 'host': 'DC01', 'vmid': 0})
check('Mark as not a VM', call({'action': 'vm', 'host': 'DC01'})['match'] == 'not_a_vm' and call({'action': 'prepatch', 'host': 'DC01'})['code'] == 0)
call({'action': 'link', 'host': 'DC01', 'vmid': 'auto'})
check('Back to name matching', call({'action': 'vm', 'host': 'DC01'})['vm']['vmid'] == 110)

# 1.3.0: recent backups in the device card
if True:
    saved_b = {k: list(v) for k, v in BACKUPS_M.items()}; saved_p = PVE['perms']
    PVE['perms'] = {'/vms': {'VM.Audit': 1, 'VM.Snapshot': 1, 'VM.Backup': 1}, '/storage/PBS1': {'Datastore.AllocateSpace': 1, 'Datastore.Audit': 1}}
    px.PERMS.update(at=0, data=None); px.BACKUPS.clear()
    now = int(time.time())
    BACKUPS_M[110] = [{'storage': 'PBS1', 'ctime': now - 86400 * k, 'vmid': 110, 'size': (k + 1) << 30, 'notes': 'nightly %d' % k,
                       'verification': {'state': 'ok' if k % 2 == 0 else 'failed'}, 'protected': 1 if k == 3 else 0} for k in range(7)]
    BACKUPS_M[110].append({'storage': 'local', 'ctime': now, 'vmid': 110, 'size': 1, 'notes': 'other storage'})
    BACKUPS_M[110].append({'storage': 'PBS1', 'ctime': now + 5, 'vmid': 999, 'size': 1, 'notes': 'another VM'})
    BACKUPS_M[110].append({'storage': 'PBS1', 'ctime': 'bad', 'vmid': 110})
    bk = call({'action': 'vm', 'host': 'DC01'})['backup']
    check('Recent backups: newest 5 of 7 on the PBS storage, newest first', bk['count'] == 7 and [b['notes'] for b in bk['recent']] == ['nightly %d' % k for k in range(5)], bk)
    check('Recent backups: other storages, other VMs and bad rows ignored', all(b['notes'] not in ('other storage', 'another VM') for b in bk['recent']) and bk['last'] == now, bk)
    check('Recent backups: size, verification and protection shown', bk['recent'][0]['size'] == 1 << 30 and bk['recent'][1]['verified'] == 'failed' and bk['recent'][3]['protected'] is True and bk['recent'][0]['protected'] is False, bk['recent'])
    BACKUPS_M[110] = []; px.BACKUPS.clear()
    bk = call({'action': 'vm', 'host': 'DC01'})['backup']
    check('Recent backups: none yet', bk['count'] == 0 and bk['recent'] == [] and bk['last'] is None, bk)
    BACKUPS_M.clear(); BACKUPS_M.update(saved_b); PVE['perms'] = saved_p; px.PERMS.update(at=0, data=None); px.BACKUPS.clear()

# All Devices: open snapshot per linked VM, cheap enough to refresh every 12 s
SAVED_SNAPS = {k: list(x) for k, x in SNAPS.items()}
for k in SNAPS:
    SNAPS[k][:] = []
SNAPS[104].append({'name': 'hx-list-1', 'snaptime': int(time.time()) - 60, 'description': ''})
px.SNAPS.clear(); px.CACHE['at'] = 0; PVE['requests'].clear()
v = call({'action': 'vms'})
h = v['hosts']
snap_gets = [r for r in PVE['requests'] if r[1].split('?')[0].endswith('/snapshot')]
check('List: open snapshot shown for DASH01', h['DASH01']['snapshots'] == len(SNAPS[104]) > 0 and h['DASH01']['snapshot_newest'] == max(SNAPS[104], key=lambda x: x['snaptime'])['name'] and h['DASH01']['snapshot_error'] is None, h['DASH01'])
check('List: no snapshot on DC01 / container', h['DC01']['snapshots'] == 0 and h['POM01']['snapshots'] == 0, h)
check('List: one inventory call plus one snapshot list per linked VM', len(snap_gets) == len({x['vmid'] for x in h.values() if x['vmid']}) and sum('/cluster/resources' in r[1] for r in PVE['requests']) == 1 and v['refresh'] == 10, PVE['requests'])
PVE['requests'].clear(); call({'action': 'vms'})
check('List: a second refresh within 10 s asks Proxmox nothing', PVE['requests'] == [], PVE['requests'])
SNAPS[110].append({'name': 'by-hand-list', 'snaptime': int(time.time()), 'description': 'made in Proxmox'})
call({'action': 'vms'})
check('List: snapshot made in Proxmox not shown before its 10 s are up', call({'action': 'vms'})['hosts']['DC01']['snapshots'] == 0)
for rec in px.SNAPS.values():
    rec['at'] -= 11
px.CACHE['at'] = 0
check('List: shown at the next refresh', call({'action': 'vms'})['hosts']['DC01']['snapshots'] == 1)
r = call({'action': 'snapshot', 'host': 'DC01', 'wait': True, 'actor': 'chris'})
check('List: snapshot taken from Ops shows at once', call({'action': 'vms'})['hosts']['DC01']['snapshots'] == 2 and call({'action': 'vms'})['hosts']['DC01']['snapshot_newest'] == r['snapshot'], r)
PVE['perms_saved'] = PVE['perms']; PVE['perms'] = {}
for rec in px.SNAPS.values():
    rec['at'] -= 11
px.CACHE['at'] = 0
hh = call({'action': 'vms'})
PVE['perms'] = PVE.pop('perms_saved')
check('List: a failed check keeps the last count and says so', 'error' in hh or (hh['hosts']['DC01']['snapshots'] == 2 and hh['hosts']['DC01']['snapshot_error']), hh)
for k in SNAPS:
    SNAPS[k][:] = SAVED_SNAPS[k]
px.SNAPS.clear(); px.CACHE['at'] = 0

# certificate change is refused
cfg = json.loads((TMP / 'state' / 'config.json').read_text()); good = cfg['pins'][EP]; cfg['pins'][EP] = 'AB:' * 31 + 'AB'; px.save(cfg); px.CACHE['at'] = 0
r = call({'action': 'vms'})
check('Changed certificate refused', 'certificate changed' in r.get('error', '') or 'No Proxmox node' in r.get('error', ''), r)
cfg['pins'][EP] = good; px.save(cfg)

# hook script (as Patch Center calls it)
hook = HOOKS / 'pre-patch-snapshot'
def run_hook(host, env=None):
    p = subprocess.run([sys.executable, '-I', str(hook), host], capture_output=True, text=True, timeout=120, env={**os.environ, **(env or {})})
    return p.returncode, p.stdout.splitlines()[0] if p.stdout else ''
rc, line = run_hook('DASH01')
check('Hook: snapshot taken, exit 0', rc == 0 and 'taken' in line, (rc, line))
rc, line = run_hook('PHYS01')
check('Hook: not a VM, exit 0', rc == 0 and 'not a Proxmox VM' in line, (rc, line))
check('Hook: usage errors exit 2', run_hook('bad;host')[0] == 2)
LOCKS[110] = 'backup'
rc, line = run_hook('DC01')
check('Hook: failure exits 1 with reason', rc == 1 and line.startswith('Snapshot failed') and len(line) <= 200, (rc, line))
LOCKS.pop(110)
rc, line = run_hook('DASH01', {'HXPX_SOCK': str(TMP / 'nothing.sock')})
check('Hook: connector down exits 3', rc == 3 and 'not reachable' in line, (rc, line))


# ------------------------------------------------------------------------------------------- 1.1.0: cleanup, delete all
call({'action': 'settings', 'keep': 1, 'cleanup': 60})
SNAPS[104][:] = [s for s in SNAPS[104] if not s['name'].startswith('hxpre-')]
px.pending_save([])
r = call({'action': 'prepatch', 'host': 'DASH01'})
pre1 = [s['name'] for s in SNAPS[104] if s['name'].startswith('hxpre-')]
check('Pre-patch keeps only 1 by default', r['code'] == 0 and len(pre1) == 1, (r, pre1))
pend = px.pending_load()
check('Pre-patch snapshot waits for the end of the update (24 h fallback)', len(pend) == 1 and pend[0]['name'] == pre1[0] and 23.9 * 3600 < pend[0]['delete_at'] - time.time() <= 24 * 3600, pend)
time.sleep(1.05)
r = call({'action': 'prepatch', 'host': 'DASH01'})
pre2 = [s['name'] for s in SNAPS[104] if s['name'].startswith('hxpre-')]
check('Second pre-patch replaces the first', len(pre2) == 1 and pre2 != pre1 and 'removed old ' + pre1[0] in r['message'], (r, pre2))
check('Replaced snapshot leaves the cleanup list', [x['name'] for x in px.pending_load()] == pre2, px.pending_load())
d = call({'action': 'vm', 'host': 'DASH01'})
row = next(s for s in d['snapshots'] if s['name'] == pre2[0])
check('Card shows the scheduled deletion', row.get('auto_delete') and d['cleanup'] == 60, row)
check('Post-patch for a host without a snapshot is harmless', call({'action': 'postpatch', 'host': 'PHYS01', 'state': 'succeeded'})['code'] == 0)
t0 = time.time()
r = call({'action': 'postpatch', 'host': 'DASH01', 'state': 'succeeded'})
x = px.pending_load()[0]
check('Post-patch schedules deletion 60 minutes later', r['code'] == 0 and 'in 60 minutes' in r['message'] and 3590 < x['delete_at'] - t0 <= 3601, (r, x))
r2 = call({'action': 'postpatch', 'host': 'DASH01', 'state': 'succeeded'})
check('Post-patch is idempotent', 'nothing to clean up' in r2['message'] and px.pending_load()[0]['delete_at'] == x['delete_at'])
check('Not deleted before its time', px.cleanup_once(time.time() + 3000) == [] and pre2[0] in [s['name'] for s in SNAPS[104]])
LOCKS[104] = 'backup'
res = px.cleanup_once(time.time() + 3700)
check('Busy VM: deletion retried later', res == [(pre2[0], 'failed')] and px.pending_load()[0].get('retry_at') and pre2[0] in [s['name'] for s in SNAPS[104]], res)
LOCKS.pop(104)
check('Retry waits 10 minutes', px.cleanup_once(time.time() + 3800) == [])
res = px.cleanup_once(time.time() + 3700 + 601)
check('Deleted automatically after the update', res == [(pre2[0], 'deleted')] and pre2[0] not in [s['name'] for s in SNAPS[104]] and px.pending_load() == [], res)
# failed update keeps the snapshot
call({'action': 'prepatch', 'host': 'DASH01'})
r = call({'action': 'postpatch', 'host': 'DASH01', 'state': 'failed'})
check('Failed update: snapshot kept for a rollback', 'kept because the update failed' in r['message'] and px.pending_load()[0]['delete_at'] is None, r)
check('Kept snapshot never auto-deleted', px.cleanup_once(time.time() + 30 * 86400) == [])
d = call({'action': 'vm', 'host': 'DASH01'})
check('Card explains why it is kept', any((s.get('auto_reason') or '').startswith('kept because') for s in d['snapshots']))
# unreported update falls back to 24 h
SNAPS[110][:] = []; px.pending_save([])
call({'action': 'prepatch', 'host': 'DC01'})
check('Unreported: kept for 24 hours', px.cleanup_once(time.time() + 23 * 3600) == [])
check('Unreported: deleted after 24 hours', px.cleanup_once(time.time() + 24 * 3600 + 5)[0][1] == 'deleted' and not SNAPS[110])
# cleanup minutes 0 = keep
call({'action': 'settings', 'cleanup': 0})
call({'action': 'prepatch', 'host': 'DC01'})
r = call({'action': 'postpatch', 'host': 'DC01', 'state': 'succeeded'})
check('Cleanup 0 keeps the snapshot', 'automatic deletion is off' in r['message'] and px.pending_load()[-1]['delete_at'] is None, r)
check('Cleanup setting validated', 'error' in call({'action': 'settings', 'cleanup': -1}) and 'error' in call({'action': 'settings', 'cleanup': True}))
call({'action': 'settings', 'cleanup': 60})
# post hook script
hook2 = HOOKS / 'post-patch-snapshot'
def run_post(*a, env=None):
    p = subprocess.run([sys.executable, '-I', str(hook2), *a], capture_output=True, text=True, timeout=60, env={**os.environ, **(env or {})})
    return p.returncode, p.stdout.splitlines()[0] if p.stdout else ''
call({'action': 'prepatch', 'host': 'POM01'})
rc, line = run_post('POM01', 'succeeded')
check('Post hook: schedules and exits 0', rc == 0 and 'deleted in 60 minutes' in line, (rc, line))
check('Post hook: usage errors exit 2', run_post('POM01')[0] == 2 and run_post('bad;h', 'succeeded')[0] == 2 and run_post('POM01', 'Bad State')[0] == 2)
check('Post hook: connector down exits 3', run_post('POM01', 'succeeded', env={'HXPX_SOCK': str(TMP / 'nothing.sock')})[0] == 3)
# delete all
SNAPS[104].append({'name': 'by-hand-2', 'snaptime': 2, 'description': 'made in Proxmox'})
names = [s['name'] for s in call({'action': 'vm', 'host': 'DASH01'})['snapshots']]
check('Delete all: needs the confirmed list', 'error' in call({'action': 'delete', 'all': True, 'host': 'DASH01', 'names': []}) and 'error' in call({'action': 'delete', 'all': True, 'host': 'DASH01', 'names': ['x;y']}))
SNAPS[104].append({'name': 'newer-than-popup', 'snaptime': int(time.time()) + 999, 'description': 'created after the popup'})
j = call({'action': 'delete', 'all': True, 'host': 'DASH01', 'names': names, 'actor': 'chris'})
for _ in range(80):
    jj = call({'action': 'job', 'id': j['id']})
    if jj['state'] != 'running':
        break
    time.sleep(0.25)
left = [s['name'] for s in SNAPS[104]]
check('Delete all removes every confirmed snapshot, also ones made in Proxmox', jj['state'] == 'done' and jj['done'] == len(names) and left == ['newer-than-popup'], (jj, left))
check('Delete all clears the cleanup list for that VM', not [x for x in px.pending_load() if x['vmid'] == 104])
SNAPS[104][:] = []

# ------------------------------------------------------------------------------------------- 1.3.0: backup now
PVE['perms'] = {'/': {'Sys.Audit': 1}, '/vms': {'VM.Audit': 1, 'VM.Snapshot': 1}}
px.PERMS.update(at=0, data=None); px.BACKUPS.clear()
d = call({'action': 'vm', 'host': 'DASH01'})
check('Backup not offered without the extra rights', d['backup']['allowed'] is False and 'VM.Backup on /vms' in d['backup']['missing'] and any('Datastore.AllocateSpace' in m for m in d['backup']['missing']), d['backup'])
j = call({'action': 'snapshot', 'backup': True, 'host': 'DASH01', 'actor': 'chris'})
for _ in range(40):
    jj = call({'action': 'job', 'id': j['id']})
    if jj['state'] != 'running':
        break
    time.sleep(0.25)
check('Backup without rights fails with the reason', jj['state'] == 'failed' and 'needs' in jj['error'], jj)
PVE['perms'] = {'/': {'Sys.Audit': 1}, '/vms': {'VM.Audit': 1, 'VM.Snapshot': 1, 'VM.Backup': 1}, '/storage/PBS1': {'Datastore.AllocateSpace': 1, 'Datastore.Audit': 1}}
r = call({'action': 'setup', 'token_id': TOKEN, 'secret': '', 'endpoints': EP})
check('Backup rights are not flagged as too much', r.get('ok') is True and r['warning'] is None, r)
d = call({'action': 'vm', 'host': 'DASH01'})
check('PBS storage found automatically, backup allowed', d['backup']['allowed'] is True and d['backup']['storage'] == 'PBS1' and d['backup']['last'] is None, d['backup'])
LOCKS[104] = 'snapshot'
j = call({'action': 'snapshot', 'backup': True, 'host': 'DASH01'})
for _ in range(40):
    jj = call({'action': 'job', 'id': j['id']})
    if jj['state'] != 'running':
        break
    time.sleep(0.25)
check('Busy VM: backup refused', jj['state'] == 'failed' and 'busy' in jj['error'], jj)
LOCKS.pop(104)
PVE['bhold'] = 8
j = call({'action': 'snapshot', 'backup': True, 'host': 'DASH01', 'actor': 'chris', 'note': 'before upgrade'})
check('Backup job starts', j.get('state') == 'running' and j['kind'] == 'backup', j)
seen = []
for _ in range(80):
    jj = call({'action': 'job', 'id': j['id']})
    if isinstance(jj.get('percent'), int):
        seen.append(jj['percent'])
    if jj['state'] != 'running':
        break
    time.sleep(0.25)
check('Backup finishes', jj['state'] == 'done' and jj['snapshot'] == 'PBS1', jj)
check('Backup progress reported from the task log', any(0 < x < 100 for x in seen) and jj['percent'] == 100, seen)
check('New backup listed as the last backup', call({'action': 'vm', 'host': 'DASH01'})['backup']['last'] and 'chris - before upgrade' in BACKUPS_M[104][-1]['notes'])
bk = call({'action': 'vm', 'host': 'DASH01'})['backup']
check('Recent backups listed, newest first, with size and note', bk['count'] == len(BACKUPS_M[104]) and bk['recent'][0]['time'] == bk['last'] and bk['recent'][0]['size'] == 3 << 30 and 'by chris' in bk['recent'][0]['notes'], bk)
PVE['bhold'] = 1
PVE['fail_next'] = True
j = call({'action': 'snapshot', 'backup': True, 'host': 'DASH01'})
for _ in range(40):
    jj = call({'action': 'job', 'id': j['id']})
    if jj['state'] != 'running':
        break
    time.sleep(0.25)
check('Failed backup reported', jj['state'] == 'failed' and 'job errors' in jj['error'], jj)
PVE['task_forbidden'] = True
n0 = len(BACKUPS_M[104])
j = call({'action': 'snapshot', 'backup': True, 'host': 'DASH01'})
for _ in range(60):
    jj = call({'action': 'job', 'id': j['id']})
    if jj['state'] != 'running':
        break
    time.sleep(0.25)
check('Backup works without task-status rights (lock + backup list)', jj['state'] == 'done' and len(BACKUPS_M[104]) == n0 + 1, jj)
PVE['task_forbidden'] = False
PVE['storages'].append({'storage': 'PBS02', 'type': 'pbs', 'active': 1}); PVE['perms']['/storage/PBS02'] = {'Datastore.AllocateSpace': 1}
px.BACKUPS.clear()
d = call({'action': 'vm', 'host': 'DASH01'})
check('Two PBS storages: asks to choose', d['backup']['allowed'] is False and 'Choose the backup storage' in (d['backup']['error'] or ''), d['backup'])
call({'action': 'settings', 'backup_storage': 'PBS02'})
check('Chosen storage used', call({'action': 'vm', 'host': 'DASH01'})['backup']['storage'] == 'PBS02' and call({'action': 'status'})['backup_storage'] == 'PBS02')
check('Storage name validated', 'error' in call({'action': 'settings', 'backup_storage': '../x'}))
call({'action': 'settings', 'backup_storage': ''})
PVE['storages'].pop(); PVE['perms'].pop('/storage/PBS02'); px.BACKUPS.clear()
check('Back to the only PBS storage', call({'action': 'vm', 'host': 'DASH01'})['backup']['storage'] == 'PBS1')


# ------------------------------------------------------------------------------------------- 2.0.0: Proxmox Backup Server
PBS_TOKEN = 'hyperx-rmm@pbs!rmm'; PBS_SECRET = '9a8b7c6d-1e2f-4a3b-8c9d-0123456789cd'
PBSM = {'perms': {'/': {'Datastore.Audit': True, 'Sys.Audit': True}}, 'verifies': [], 'perm_paths': [], 'verify_fail': False, 'verify_hold': 1.0}
PBS_TASKS = {}
NOW = int(time.time())


class PBSHandler(PVEHandler):
    def route(self, method):
        if self.headers.get('Authorization') != 'PBSAPIToken=%s:%s' % (PBS_TOKEN, PBS_SECRET):
            return self.out(401, 'authentication failure')
        u = urllib.parse.urlsplit(self.path); p = u.path[len('/api2/json'):]
        check('PBS is only read, except Verify Backup Now', method == 'GET' or (method == 'POST' and re.fullmatch(r'/admin/datastore/[^/]+/verify', p)), (method, self.path))
        if p == '/version':
            return self.out(200, {'version': '4.0.1'})
        if p == '/access/permissions':
            PBSM['perm_paths'].append(urllib.parse.parse_qs(u.query).get('path', [''])[0])
            return self.out(200, PBSM['perms'])
        m = re.fullmatch(r'/admin/datastore/([^/]+)/verify', p)
        if m and method == 'POST':
            form = dict(urllib.parse.parse_qsl(self.rfile.read(int(self.headers.get('Content-Length', '0'))).decode()))
            if not any(isinstance(v, dict) and v.get('Datastore.Verify') for k, v in PBSM['perms'].items() if k in ('/', '/datastore', '/datastore/' + m[1])):
                return self.out(403, 'permission check failed')
            PBSM['verifies'].append((m[1], form))
            upid = 'UPID:pbs:%08X:00000000:00000000:%08X:verify_snapshot:%s:%s:' % (secrets.randbits(32), int(time.time()), m[1], PBS_TOKEN)
            fail, hold = PBSM['verify_fail'], PBSM['verify_hold']
            PBS_TASKS[upid] = {'end': time.time() + hold, 'exit': 'verification failed - please check the log for details' if fail else 'OK'}
            vmid = int(form['backup-id'])

            def finish():
                time.sleep(hold)
                for b in BACKUPS_M.get(vmid, []):
                    if b['ctime'] == int(form['backup-time']):
                        b['verification'] = {'state': 'failed' if fail else 'ok'}
            threading.Thread(target=finish, daemon=True).start()
            return self.out(200, upid)
        m = re.fullmatch(r'/nodes/localhost/tasks/([^/]+)/(status|log)', p)
        if m:
            t = PBS_TASKS[urllib.parse.unquote(m[1])]
            if m[2] == 'status':
                return self.out(200, {'status': 'running'} if time.time() < t['end'] else {'status': 'stopped', 'exitstatus': t['exit']})
            lines = ['verify store1:vm/104/x', '  check qemu-server.conf.blob']
            if time.time() > t['end'] - 0.5:
                lines.append('  check drive-scsi0.img.fidx')
            if time.time() >= t['end'] and t['exit'] != 'OK':
                lines += ['can\'t verify chunk, load failed - store1/.chunks/abcd: No such file or directory', 'verification failed - please check the log for details']
            return self.out(200, [{'n': i + 1, 't': x} for i, x in enumerate(lines)])
        if p == '/admin/datastore':
            return self.out(200, [{'store': 'store1'}, {'store': 'store2'}])
        if p == '/status/datastore-usage':
            return self.out(200, [{'store': 'store1', 'used': 40 << 30, 'total': 100 << 30}])
        if p == '/admin/datastore/store1/snapshots':
            return self.out(200, [{'backup-type': 'vm', 'backup-id': '104', 'backup-time': NOW - 3600, 'size': 5 << 30, 'verification': {'state': 'ok'}},
                                  {'backup-type': 'vm', 'backup-id': '110', 'backup-time': NOW - 86400 * 3, 'size': 5 << 30},
                                  {'backup-type': 'ct', 'backup-id': '120', 'backup-time': NOW - 7200, 'size': 1 << 30, 'verification': {'state': 'failed'}},
                                  {'backup-type': 'host', 'backup-id': 'x', 'backup-time': NOW, 'size': 9}] +
                                 [{'backup-type': 'vm', 'backup-id': '104', 'backup-time': b['ctime'], 'files': [{'filename': f} for f in ('index.json.blob', 'qemu-server.conf.blob', 'drive-scsi0.img.fidx', 'client.log.blob')]}
                                  for b in BACKUPS_M.get(104, []) if b['storage'] == 'PBS1' and urllib.parse.parse_qs(u.query).get('backup-id') == ['104']])
        return self.out(404, 'no such path')


pbs_srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), PBSHandler)
pbs_srv.handle_error = lambda *a: None
pbs_srv.socket = ctx.wrap_socket(pbs_srv.socket, server_side=True)
threading.Thread(target=pbs_srv.serve_forever, daemon=True).start()
PEP = '127.0.0.1:%d' % pbs_srv.server_address[1]
check('PBS: bad token ID refused', 'error' in call({'action': 'pbs_setup', 'endpoint': PEP, 'token_id': 'root', 'secret': PBS_SECRET}))
r = call({'action': 'pbs_setup', 'endpoint': PEP, 'token_id': PBS_TOKEN, 'secret': PBS_SECRET})
check('PBS: self-signed certificate needs confirmation', r.get('confirm') == [{'endpoint': PEP, 'fingerprint': FP}], r)
r = call({'action': 'pbs_setup', 'endpoint': PEP, 'token_id': PBS_TOKEN, 'secret': '00000000-0000-0000-0000-000000000000', 'trust': {PEP: FP}})
check('PBS: wrong secret reported as 401', '401' in r.get('error', ''), r)
PBSM['perms'] = {'/datastore': {'Datastore.Audit': True}}
r = call({'action': 'pbs_setup', 'endpoint': PEP, 'token_id': PBS_TOKEN, 'secret': PBS_SECRET, 'trust': {PEP: FP}})
check('PBS: missing Audit on / reported', 'Sys.Audit' in r.get('error', '') and 'Datastore.Audit' in r['error'], r)
PBSM['perms'] = {'/': {'Datastore.Audit': False, 'Sys.Audit': False}}
r = call({'action': 'pbs_setup', 'endpoint': PEP, 'token_id': PBS_TOKEN, 'secret': PBS_SECRET, 'trust': {PEP: FP}, 'save': False})
check('PBS: privilege at / counts even when not propagated', r.get('ok') is True and r.get('tested') and call({'action': 'status'})['pbs']['configured'] is False, r)
check('PBS: datastores and the Proxmox VE storages that point at it', r['datastores'] == ['store1', 'store2'] and [(s['storage'], s['ours']) for s in r['storages']] == [('PBS1', True), ('offsite', False)], r)
PBSM['perms'] = {'/': {'Datastore.Audit': True, 'Sys.Audit': True}}
r = call({'action': 'pbs_setup', 'endpoint': PEP, 'token_id': PBS_TOKEN, 'secret': PBS_SECRET, 'trust': {PEP: FP}, 'actor': 'chris'})
st = call({'action': 'status'})
check('PBS: saved, pinned, secret never returned', r.get('ok') and st['pbs']['configured'] and st['pbs']['pinned'] and PBS_SECRET not in json.dumps(st), st['pbs'])
check('PBS: config file holds the secret, owner-only', json.loads((TMP / 'state' / 'config.json').read_text())['pbs']['secret'] == PBS_SECRET)
check('PBS commands: user and token both get Audit on /', "acl update / Audit --auth-id 'hyperx-rmm@pbs!rmm'" in st['pbs_commands']['create'] and 'generate-token hyperx-rmm@pbs rmm' in st['pbs_commands']['create'])

# read-only relay (the collector runs as root)
uid = os.getuid()
r = call({'action': 'read', 'target': 'pve', 'path': '/cluster/status'})
check('Relay: answers root only', ('data' in r) if uid == 0 else 'collector only' in r.get('error', ''), r)
for target, path in (('pve', '/nodes/pve1/qemu/104/agent/file-read?file=/etc/shadow'), ('pve', '/access/permissions'), ('pve', '/nodes/pve1/qemu/104/snapshot'),
                     ('pve', '/cluster/status/../../access'), ('pbs', '/admin/datastore/store1/prune'), ('nas', '/version')):
    try:
        px.read({'target': target, 'path': path}, 0); ok = False
    except px.Error:
        ok = True
    check('Relay refuses ' + target + ' ' + path, ok)
check('Relay reads PBS', px.read({'target': 'pbs', 'path': '/status/datastore-usage'}, 0)['data'][0]['store'] == 'store1')

# Health & recommendations (read-only): GET requests only, every gap reported, cached
class NoDNS:
    def forward(self, name):
        raise OSError('no DNS in tests')

    def reverse(self, ip):
        raise OSError('no DNS in tests')
px.HEALTH.Resolver = NoDNS
before = len(PVE['requests'])
r = call({'action': 'health', 'force': True, 'actor': 'chris'})
sent = PVE['requests'][before:]
check('Health: report with findings, summary and nodes', r.get('cached') is False and r['summary']['counts']['critical'] >= 0 and [n_['name'] for n_ in r['nodes']] == ['pve1', 'pve2'], r)
check('Health: only GET requests reach Proxmox', sent and all(m == 'GET' for m, _ in sent), sent[:5])
check('Health: two-node cluster without QDevice is flagged', any(f['check'] == 'cluster.two_node' for f in r['findings']), r['findings'][:5])
check('Health: missing DNS records are reported', any(f['check'] == 'dns.forward' and f['severity'] == 'warning' for f in r['findings']))
check('Health: unreadable paths are listed, not fatal', isinstance(r['unreadable'], list) and r['unreadable'])
check('Health: second request is served from the cache', call({'action': 'health'}).get('cached') is True)

# Networks & VLANs: read-only towards Proxmox; UniFi facts from root only; labels saved in the settings
before = len(PVE['requests'])
r = call({'action': 'networks', 'force': True})
check('Networks: report with guests and counts', isinstance(r.get('guests'), list) and 'counts' in r and r['unifi']['connected'] is False, r)
check('Networks: only GET requests reach Proxmox', all(m == 'GET' for m, _ in PVE['requests'][before:]))
r = call({'action': 'net_label', 'vlan': 20, 'label': 'Servers', 'actor': 'chris'})
check('Networks: VLAN label saved', r.get('ok') and json.loads((TMP / 'state' / 'config.json').read_text())['vlan_labels'] == {'20': 'Servers'}, r)
r = call({'action': 'unifi_facts', 'system': 'GW01', 'sites': []})
check('Networks: UniFi facts only from root', ('ok' in r) if os.getuid() == 0 else 'Command service only' in r.get('error', ''), r)
for path in ('/cluster/tasks', '/nodes/pve1/qemu/104/migrate', '/nodes/pve1/qemu/104/migrate?target=pve2', '/nodes/pve1/lxc/104/status/current',
             '/nodes/pve1/tasks/UPID:pve1:0000AAAA:qmigrate:104:root@pam:/status'):
    check('Relay allows the node maintenance read ' + path, any(rx.fullmatch(path) for rx in px.READ['pve']))
check('Relay refuses a task path with a traversal', not any(rx.fullmatch('/nodes/pve1/tasks/UPID:../../x/status') for rx in px.READ['pve']))
saved_perms = PVE['perms']; PVE['perms'] = {**saved_perms, '/vms/104': {'VM.Migrate': 1}}
mig = lambda **kw: call({'action': 'migrate', 'node': 'pve1', 'target': 'pve2', 'type': 'qemu', 'vmid': 104, **kw})
r = mig()
check('Migrate: root only (node maintenance in hxcommand)', ('upid' in r) if uid == 0 else 'node maintenance only' in r.get('error', ''), r)
if uid == 0:
    check('Migrate: running VM moves online to the target', PVE['migrations'][-1][:3] == ('pve1', 'qemu', 104) and PVE['migrations'][-1][3] == {'target': 'pve2', 'online': '1'}, PVE['migrations'])
    check('Migrate: local disks only when asked', mig(local_disks=True) and PVE['migrations'][-1][3].get('with-local-disks') == '1')
    check('Migrate: guest must be on the named node', 'not on that node' in mig(node='pve2', target='pve1').get('error', ''))
    check('Migrate: same node refused', 'Invalid nodes' in mig(target='pve1').get('error', ''))
    check('Migrate: invalid VM ID refused', 'Invalid guest' in call(dict(action='migrate', node='pve1', target='pve2', type='qemu', vmid='104; reboot')).get('error', ''))
PVE['perms'] = saved_perms
check('Relay reads node tasks', isinstance(px.read({'target': 'pve', 'path': '/nodes/pve2/tasks?typefilter=vzdump&source=archive&since=1&limit=100&start=0'}, 0)['data'], list))

sys.path.insert(0, str(REPO / 'src' / 'ops'))
import compliance
relay = lambda target, path: px.read({'target': target, 'path': path}, 0)['data']
b = compliance.backups(relay, call({'action': 'status'}), time.time())
rows = {x['vmid']: x for x in b['rows']}
check('Compliance: PBS1 scanned, the other backup server named', b['stores'] == ['PBS1'] and any('offsite' in n for n in b['notes']), b)
check('Compliance: fresh verified backup is current', rows[104]['level'] == 'healthy' and rows[104]['verification'] == 'Verified', rows[104])
check('Compliance: failed task after the newest backup is critical', rows[110]['level'] == 'critical' and b['failed_count'] == 1, rows[110])
check('Compliance: failed verification is critical', rows[120]['level'] == 'critical' and 'verification' in rows[120]['status'], rows[120])
check('Compliance: VM without backup flagged, templates left out', 130 in rows and 900 not in rows and rows[200]['status'] in ('No completed PBS backup', 'Backup visibility incomplete'), rows)
call({'action': 'settings', 'backup_exclude': [200]})
b = compliance.backups(relay, call({'action': 'status'}), time.time())
check('Compliance: excluded VM shown as excluded', {x['vmid']: x for x in b['rows']}[200]['level'] == 'disabled')
check('Settings: excluded list validated', 'error' in call({'action': 'settings', 'backup_exclude': ['x']}))
r = call({'action': 'pbs_forget', 'actor': 'chris'})
check('PBS: disconnect removes its secret only', r.get('ok') and 'pbs' not in json.loads((TMP / 'state' / 'config.json').read_text()) and call({'action': 'status'})['configured'])
r = call({'action': 'pbs_setup', 'endpoint': PEP, 'token_id': PBS_TOKEN, 'secret': PBS_SECRET, 'trust': {PEP: FP}})
check('PBS: connect again', r.get('ok'), r)

# ------------------------------------------------------------------------------------------- Verify Backup Now
AUDIT = []
px.audit_record = lambda *a: AUDIT.append(a)
px.VERIFY_EVERY = 0.2
check('PBS commands name the verify role per datastore', "acl update /datastore/DATASTORE DatastoreReader --auth-id 'hyperx-rmm@pbs!rmm'" in call({'action': 'status'})['pbs_commands']['verify'])
saved_perms = PVE['perms']
PVE['perms'] = {'/': {'Sys.Audit': 1}, '/vms': {'VM.Audit': 1, 'VM.Snapshot': 1, 'VM.Backup': 1}, '/storage/PBS1': {'Datastore.AllocateSpace': 1, 'Datastore.Audit': 1}}
px.PERMS.update(at=0, data=None); px.BACKUPS.clear(); px.PBS_PERMS.clear()
BACKUPS_M[104] = [{'storage': 'PBS1', 'ctime': NOW - 86400, 'volid': 'PBS1:backup/vm/104/a', 'vmid': 104, 'size': 1 << 30, 'verification': {'state': 'ok'}},
                  {'storage': 'PBS1', 'ctime': NOW - 60, 'volid': 'PBS1:backup/vm/104/b', 'vmid': 104, 'size': 1 << 30}]
bk = call({'action': 'vm', 'host': 'DASH01'})['backup']
vf = bk['verify']
check('Verify: offered for the newest backup that was never verified', vf and vf['time'] == NOW - 60 and bk['recent'][0]['verified'] is None, bk)
check('Verify: without Datastore.Verify the privilege, path and command are named',
      vf['allowed'] is False and vf['missing'] == ['Datastore.Verify on /datastore/store1'] and "acl update /datastore/store1 DatastoreReader --auth-id 'hyperx-rmm@pbs!rmm'" in vf['command']
      and 'acl update /datastore/store1 DatastoreReader --auth-id hyperx-rmm@pbs\n' in vf['command'] and '/datastore/store1' in PBSM['perm_paths'], vf)


def verify_job(when, actor='chris'):
    j = call({'action': 'verify', 'host': 'DASH01', 'time': when, 'actor': actor})
    for _ in range(80):
        jj = call({'action': 'job', 'id': j['id']}) if j.get('id') else j
        if jj.get('state') != 'running':
            break
        time.sleep(0.1)
    return j, jj


j, jj = verify_job(NOW - 60)
check('Verify: refused without the privilege, naming it', jj['state'] == 'failed' and 'Datastore.Verify on /datastore/store1' in jj['error'] and 'DatastoreReader' in jj['error'] and not PBSM['verifies'], jj)
check('Verify: the job belongs to the VM card even when refused', any(x['id'] == j['id'] for x in call({'action': 'vm', 'host': 'DASH01'})['jobs']))
check('Verify: request must name the backup', 'error' in call({'action': 'verify', 'host': 'DASH01'}) and 'error' in call({'action': 'verify', 'host': 'DASH01', 'time': 'x'}))
PBSM['perms'] = {'/': {'Datastore.Audit': True, 'Sys.Audit': True}, '/datastore/store1': {'Datastore.Audit': True, 'Datastore.Verify': True, 'Datastore.Read': True}}
px.PBS_PERMS.clear(); px.BACKUPS.clear()
vf = call({'action': 'vm', 'host': 'DASH01'})['backup']['verify']
check('Verify: allowed with DatastoreReader on the datastore', vf['allowed'] is True and vf['missing'] == [] and vf['command'] is None and vf['datastore'] == 'store1', vf)
_, jj = verify_job(NOW - 3600)
check('Verify: an older backup than the newest is refused', jj['state'] == 'failed' and 'newer backup' in jj['error'] and not PBSM['verifies'], jj)
j = call({'action': 'verify', 'host': 'DASH01', 'time': NOW - 60, 'actor': 'chris'})
check('Verify: job starts', j.get('state') == 'running' and j['kind'] == 'verify', j)
seen = []
for _ in range(80):
    jj = call({'action': 'job', 'id': j['id']})
    seen.append((jj.get('percent'), jj.get('detail')))
    if jj['state'] != 'running':
        break
    time.sleep(0.1)
check('Verify: runs on the datastore for exactly that snapshot, even if already verified meanwhile',
      PBSM['verifies'][-1] == ('store1', {'backup-type': 'vm', 'backup-id': '104', 'backup-time': str(NOW - 60), 'ignore-verified': 'false'}), PBSM['verifies'])
check('Verify: progress names the file being checked with a total', any(d and 'qemu-server.conf.blob (1 of 2)' in d for _, d in seen) and any(p == 0 for p, _ in seen), seen)
check('Verify: finishes OK', jj['state'] == 'done' and jj['percent'] == 100 and 'Verified OK' in jj['detail'], jj)
bk = call({'action': 'vm', 'host': 'DASH01'})['backup']
check('Verify: card shows the backup as verified and no longer offers the button', bk['recent'][0]['verified'] == 'ok' and bk['verify'] is None, bk)
check('Verify: result in the audit log', AUDIT and AUDIT[-1][0] == 'backup.verify' and AUDIT[-1][1] == 'chris' and 'DASH01 (VM 104' in AUDIT[-1][2] and AUDIT[-1][3] == 'ok', AUDIT)
_, jj = verify_job(NOW - 60)
check('Verify: an already verified backup is refused', jj['state'] == 'failed' and 'already verified' in jj['error'], jj)
BACKUPS_M[104].append({'storage': 'PBS1', 'ctime': NOW - 30, 'volid': 'PBS1:backup/vm/104/c', 'vmid': 104, 'size': 1 << 30})
px.BACKUPS.clear(); PBSM['verify_fail'] = True
_, jj = verify_job(NOW - 30)
check('Verify: a failed verification is reported with the reason', jj['state'] == 'failed' and 'failed verification' in jj['error'] and 'load failed' in jj['error'], jj)
check('Verify: failure in the audit log', AUDIT[-1][0] == 'backup.verify' and AUDIT[-1][3] == 'failed', AUDIT)
check('Verify: card shows the failed verification', call({'action': 'vm', 'host': 'DASH01'})['backup']['recent'][0]['verified'] == 'failed')
PBSM['verify_fail'] = False
BACKUPS_M[104].append({'storage': 'PBS1', 'ctime': NOW - 20, 'volid': 'PBS1:backup/vm/104/d', 'vmid': 104, 'size': 1 << 30})
px.BACKUPS.clear(); PBSM['verify_hold'] = 1.5
j1 = call({'action': 'verify', 'host': 'DASH01', 'time': NOW - 20, 'actor': 'chris'})
time.sleep(0.3)
_, jj = verify_job(NOW - 20)
check('Verify: one verification per VM at a time', jj['state'] == 'failed' and 'already running' in jj['error'], jj)
for _ in range(80):
    if call({'action': 'job', 'id': j1['id']})['state'] != 'running':
        break
    time.sleep(0.1)
PBSM['verify_hold'] = 1.0
saved_storage = call({'action': 'status'})['backup_storage']
PVE['storages'].append({'storage': 'offsite', 'type': 'pbs', 'active': 1}); PVE['perms']['/storage/offsite'] = {'Datastore.AllocateSpace': 1, 'Datastore.Audit': 1}
BACKUPS_M[104].append({'storage': 'offsite', 'ctime': NOW - 10, 'volid': 'offsite:backup/vm/104/e', 'vmid': 104, 'size': 1})
call({'action': 'settings', 'backup_storage': 'offsite'})
vf = call({'action': 'vm', 'host': 'DASH01'})['backup']['verify']
check('Verify: a storage on another backup server is not verified from here', vf['allowed'] is False and 'another backup server' in vf['error'], vf)
call({'action': 'settings', 'backup_storage': saved_storage or ''})
PVE['storages'].pop(); PVE['perms'].pop('/storage/offsite'); BACKUPS_M[104].pop()
BACKUPS_M[104].append({'storage': 'PBS1', 'ctime': NOW - 15, 'volid': 'PBS1:backup/vm/104/g', 'vmid': 104, 'size': 1 << 30})
call({'action': 'pbs_forget', 'actor': 'chris'})
vf = call({'action': 'vm', 'host': 'DASH01'})['backup']
check('Verify: without a connected backup server the card says how to connect it', 'Connect Proxmox Backup Server' in ((vf['verify'] or {}).get('error') or ''), vf)
r = call({'action': 'pbs_setup', 'endpoint': PEP, 'token_id': PBS_TOKEN, 'secret': PBS_SECRET, 'trust': {PEP: FP}})
check('PBS: connect again after the verify checks', r.get('ok'), r)
PVE['perms'] = saved_perms

# ------------------------------------------------------------------------------------------- installed Ops server
ops4_src = ops_file('ops4.py').read_text()
check('Ops relays the wizard actions', "'pbs_setup','pbs_forget','net_label'," in ops4_src)
js = (WEB / 'proxmox.js').read_text()
check('UI makes no external requests', not re.search(r'https?://', js) and 'eval(' not in js and 'innerHTML' not in js)
check('UI has no browser confirm() (uses its own popup)', 'confirm(' not in js and 'Delete all snapshots' in js)
check('UI: Verify Backup Now is a change control (hidden from Read-only) that names the backup', 'ch(snapBtn,bkBtn,vfBtn,allBtn' in js and "action:'verify',host:d.host,time:vf.time" in js and 'Verify Backup Now' in js)
check('Ops relays Verify Backup Now', "'verify'" in ops4_src.split('PROXMOX_POST=')[1].split(')')[0])
check('UI calls only /api/proxmox', set(re.findall(r"'/api/[a-z-]+", js)) == {"'/api/proxmox"}, set(re.findall(r"'/api/[a-z-]+", js)))
ops4 = load('hx_ops4_px_under_test', ops_file('ops4.py'), [REPO / 'src' / 'ops'])
ops4.PROXMOX_SOCK = px.SOCK
ops4.ADMIN_ACCESS = TMP / 'admin-access.json'; ops4.ADMIN_LIST = TMP / 'private-console.json'
ops4.ADMIN_LIST.write_text(json.dumps({'admin_ipv4': ['172.16.1.50/32']})); ops4.ADMIN_ACCESS.write_text(json.dumps({'mode': 'real-ip'}))
idmod = sys.modules['identity_session']; idmod.STATE = TMP / 'sessions.json'
tok = secrets.token_urlsafe(32)[:43]
idmod.STATE.write_text(json.dumps({hashlib.sha256(tok.encode()).hexdigest(): {'user': 'chris', 'expires': time.time() + 3600}}))
ops4.APP = TMP / 'opsapp'; (ops4.APP / 'web').mkdir(parents=True)
for f in ('proxmox.js', 'proxmox.css', 'pxsetup.js', 'pxsetup.css'):
    shutil.copy(WEB / f, ops4.APP / 'web' / f)
srv = ops4.http.server.ThreadingHTTPServer(('127.0.0.1', 0), ops4.Handler)
srv.allowed = {'127.0.0.1', '127.0.0.2'}; srv.lifecycle_proxy = '127.0.0.2'; srv.hosts = {'ops.example.com'}
threading.Thread(target=srv.serve_forever, daemon=True).start()
port = srv.server_address[1]
ADMIN = {'X-Real-IP': '172.16.1.50', 'Cookie': '__Host-hxops=' + tok}


def req(method, path, headers=None, body=None, peer='127.0.0.2', post_headers=True):
    c = http.client.HTTPConnection('127.0.0.1', port, timeout=60, source_address=(peer, 0))
    h = {'Host': 'ops.example.com', **(headers or {})}
    raw = None
    if method == 'POST':
        raw = json.dumps(body).encode()
        if post_headers:
            h.update({'Origin': 'https://ops.example.com', 'Content-Type': 'application/json', 'X-HX-Proxmox': '1'})
        h['Content-Length'] = str(len(raw))
    c.request(method, path, body=raw, headers=h)
    r = c.getresponse(); data = r.read(); c.close()
    try:
        return r.status, json.loads(data)
    except ValueError:
        return r.status, data


st, d = req('GET', '/api/proxmox/vm?host=DASH01', ADMIN)
check('Ops relays VM detail', st == 200 and d['vm']['vmid'] == 104, (st, d))
check('Ops serves proxmox.js', req('GET', '/proxmox.js', ADMIN)[0] == 200 and req('GET', '/proxmox.css', ADMIN)[0] == 200)
check('Ops: signed-out request refused', req('GET', '/api/proxmox/vms', {'X-Real-IP': '172.16.1.50'})[0] == 401)
check('Ops: non-admin workstation refused', req('GET', '/api/proxmox/vms', {**ADMIN, 'X-Real-IP': '172.16.1.77'})[0] == 403)
check('Ops: unknown proxmox path 404', req('GET', '/api/proxmox/secret', ADMIN)[0] == 404)
check('Ops GET never exposes the secret', SECRET not in json.dumps(req('GET', '/api/proxmox/status', ADMIN)[1]))
st, d = req('POST', '/api/proxmox', ADMIN, {'action': 'snapshot', 'host': 'DASH01', 'note': 'via ops', 'wait': True})
check('Ops POST starts a snapshot job as the signed-in user (wait stripped)', st == 200 and d.get('state') == 'running', (st, d))
for _ in range(60):
    st2, jj = req('GET', '/api/proxmox/job?id=' + d['id'], ADMIN)
    if jj.get('state') != 'running':
        break
    time.sleep(0.25)
check('Job polled through Ops completes', jj.get('state') == 'done', jj)
check('Snapshot attributed to Ops user', 'by chris' in next(s for s in SNAPS[104] if s['name'] == jj['snapshot'])['description'])
check('Ops POST without guard header refused', req('POST', '/api/proxmox', {**ADMIN, 'Origin': 'https://ops.example.com', 'Content-Type': 'application/json'}, {'action': 'forget'}, post_headers=False)[0] == 403)
c = http.client.HTTPConnection('127.0.0.1', port, timeout=10, source_address=('127.0.0.2', 0))
raw = b'{"action":"forget"}'
c.request('POST', '/api/proxmox', body=raw, headers={'Host': 'ops.example.com', 'Origin': 'https://evil.example', 'Content-Type': 'application/json', 'X-HX-Proxmox': '1', 'Content-Length': str(len(raw)), **ADMIN})
check('Ops POST cross-origin refused', c.getresponse().status == 403); c.close()
check('Ops POST not from proxy refused', req('POST', '/api/proxmox', ADMIN, {'action': 'status'}, peer='127.0.0.1')[0] == 403)
check('Ops POST read actions refused', req('POST', '/api/proxmox', ADMIN, {'action': 'prepatch', 'host': 'DASH01'})[0] == 400)
check('Ops POST non-admin refused', req('POST', '/api/proxmox', {**ADMIN, 'X-Real-IP': '172.16.1.77'}, {'action': 'forget'})[0] == 403)
check('Ops lifecycle POST path unchanged (still reaches its handler)', req('POST', '/api/other', ADMIN, {})[0] == 404)
SNAPS[110][:] = [{'name': 'a1', 'snaptime': 1, 'description': ''}, {'name': 'hx-20261215-101010', 'snaptime': 2, 'description': ''}]
st, d = req('POST', '/api/proxmox', ADMIN, {'action': 'delete', 'all': True, 'host': 'DC01', 'names': ['a1', 'hx-20261215-101010']})
for _ in range(60):
    st2, jj = req('GET', '/api/proxmox/job?id=' + d['id'], ADMIN)
    if jj.get('state') != 'running':
        break
    time.sleep(0.25)
check('Delete all works through the installed Ops (no Ops change needed)', st == 200 and jj.get('state') == 'done' and SNAPS[110] == [], (st, d, jj))
check('Post-patch is not reachable from the browser', req('POST', '/api/proxmox', ADMIN, {'action': 'postpatch', 'host': 'DC01', 'state': 'succeeded'})[0] == 400)
st, d = req('POST', '/api/proxmox', ADMIN, {'action': 'snapshot', 'backup': True, 'host': 'DC01'})
for _ in range(60):
    st2, jj = req('GET', '/api/proxmox/job?id=' + d['id'], ADMIN)
    if jj.get('state') != 'running':
        break
    time.sleep(0.25)
check('Backup now works through the installed Ops as the signed-in user (no Ops change)', st == 200 and jj.get('state') == 'done' and 'by chris' in BACKUPS_M[110][-1]['notes'], (st, d, jj))
st, d = req('POST', '/api/proxmox', ADMIN, {'action': 'pbs_setup', 'endpoint': PEP, 'token_id': PBS_TOKEN, 'secret': PBS_SECRET, 'trust': {PEP: FP}, 'save': False})
check('Wizard: PBS test through Ops', st == 200 and d.get('tested') is True, (st, d))
BACKUPS_M[104].append({'storage': 'PBS1', 'ctime': NOW - 5, 'volid': 'PBS1:backup/vm/104/f', 'vmid': 104, 'size': 1 << 30})
PVE['perms'] = {'/': {'Sys.Audit': 1}, '/vms': {'VM.Audit': 1, 'VM.Snapshot': 1, 'VM.Backup': 1}, '/storage/PBS1': {'Datastore.AllocateSpace': 1, 'Datastore.Audit': 1}}
px.PERMS.update(at=0, data=None); px.BACKUPS.clear()
st, d = req('POST', '/api/proxmox', ADMIN, {'action': 'verify', 'host': 'DASH01', 'time': NOW - 5})
for _ in range(80):
    st2, jj = req('GET', '/api/proxmox/job?id=' + d['id'], ADMIN)
    if jj.get('state') != 'running':
        break
    time.sleep(0.25)
check('Verify Backup Now works through Ops as the signed-in user', st == 200 and jj.get('state') == 'done' and AUDIT[-1][1] == 'chris' and PBSM['verifies'][-1][1]['backup-time'] == str(NOW - 5), (st, d, jj))
PVE['perms'] = saved_perms
check('Wizard: feature report through Ops', req('GET', '/api/proxmox/features', ADMIN)[1]['features'][0]['key'] == 'inventory')
check('Wizard: Ops serves pxsetup.js', req('GET', '/pxsetup.js', ADMIN)[0] == 200 and req('GET', '/pxsetup.css', ADMIN)[0] == 200)
check('Wizard: read relay is not reachable from the browser', req('POST', '/api/proxmox', ADMIN, {'action': 'read', 'target': 'pve', 'path': '/version'})[0] == 400)
if os.getuid() == 0:
    ops4._PX.update(at=0, v=None)
    x = ops4.pve_extra({})
    check('Collector: guests counted through the relay', x['guests']['qemu']['total'] == sum(v['type'] == 'qemu' and not v['template'] for v in VMS), x)
    check('Collector: PBS datastore usage through the relay', ops4.pbs_extra({}, {})[0]['name'] == 'store1')
    import native
    res, err = native.cluster(ops4, {})
    check('Collector: cluster status through the relay', res['quorum'] == 'Quorate' and res['nodes'] == '2 / 2', (res, err))
    rows, _, state = ops4.hosts_collect({}, {}, time.time())
    check('Collector: host rows through the relay', [r['name'] for r in rows] == ['pve1', 'pve2'], (rows, state))
pxjs = (WEB / 'pxsetup.js').read_text()
for major in (8, 9):
    m = re.search(r'%d:\[([^\]]*)\]' % major, pxjs)
    check('Wizard lists the same role privileges as the connector (VE %d)' % major, m and [x.strip("'") for x in m[1].split(',')] == px.role_privs(major), m and m[1])
check('Wizard makes no external requests', not re.search(r"fetch\('https?:", pxjs) and 'innerHTML' not in pxjs and 'eval(' not in pxjs)
st, d = req('POST', '/api/proxmox', ADMIN, {'action': 'forget'})
check('Forget removes the secret', st == 200 and 'secret' not in json.loads((TMP / 'state' / 'config.json').read_text()))
check('After forget: not configured', req('GET', '/api/proxmox/status', ADMIN)[1]['configured'] is False)
ops4.PROXMOX_SOCK = str(TMP / 'down.sock')
st, d = req('GET', '/api/proxmox/vm?host=DASH01', ADMIN)
check('Connector down: clear 503', st == 503 and 'hxproxmox' in d['error'], (st, d))
st, d = req('GET', '/api/proxmox/vms', ADMIN)
check('Connector not installed: All Devices just shows no Proxmox data', st == 200 and d['configured'] is False, (st, d))

shutil.rmtree(TMP, ignore_errors=True)
print('All %d HyperX RMM Proxmox checks passed.' % len(PASSED))
