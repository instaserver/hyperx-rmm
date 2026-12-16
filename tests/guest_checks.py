#!/usr/bin/env python3
"""Focused checks for the HyperX RMM Proxmox Install Agent (port of the HyperX Ops Proxmox 1.4.0 checks), run by
tests/test_proxmox.py.

Starts a mock Proxmox VE API with QEMU guest agent endpoints, a mock Linux guest that runs the connector's real guest
scripts with bash in a temporary folder (stub hostname, systemctl and ssh-keygen), a mock Windows guest, the real
provisioning helper against a temporary Sentinel registry, and the connector. Then drives Install Agent directly and
through the Ops web server code in src/ops. Never touches live state, a real VM or a real Proxmox.
"""
import base64, hashlib, http.client, http.server, importlib.util, json, os, pathlib, pwd, re, secrets, shutil, socket, ssl, stat, struct, subprocess, sys, tempfile, threading, time, urllib.parse
REPO = pathlib.Path(__file__).resolve().parent.parent
HERE = REPO / 'src' / 'proxmox'
WEB = REPO / 'src' / 'ops' / 'web'
sys.path.insert(0, str(REPO / 'tests'))
import helpers
helpers.load_settings({'ops_url': 'https://ops.example.com'})


def src(rel):
    """rel like 'agent-release/linux-install.template' or 'ops/sentinel/protocol.py'."""
    return REPO / 'src' / rel


TMP = pathlib.Path(tempfile.mkdtemp(prefix='hxguest-test-'))
PASSED = []


def check(name, ok, detail=''):
    if not ok:
        raise SystemExit('FAIL: ' + name + (' — ' + str(detail)[:600] if detail else ''))
    PASSED.append(name)


def load(name, path, extra=()):
    for p in extra:
        sys.path.insert(0, str(p))
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def pubkey():
    return 'ssh-ed25519 ' + base64.b64encode(struct.pack('>I', 11) + b'ssh-ed25519' + struct.pack('>I', 32) + secrets.token_bytes(32)).decode()


ME = pwd.getpwuid(os.getuid()).pw_name

# ------------------------------------------------------------------------------------------- fake DASH01 state
REL = TMP / 'release'; CUR = TMP / 'current'; SSHD = TMP / 'ssh'; SEN = TMP / 'sentinel'; HOME = TMP / 'hxsentinel'
for d in (REL, CUR, SSHD, SEN, HOME / '.ssh', HOME / 'inbox'):
    d.mkdir(parents=True)
for f in ('linux-install.template', 'windows-install.template', 'linux-run.py', 'linux-update.py', 'windows-run.ps1', 'windows-update.ps1', 'release.py', 'prepare_payload.py'):
    shutil.copy(src('agent-release/' + f), REL / f)
LAGENT = b"#!/usr/bin/env python3\nVERSION='1.8.0'\nprint('agent')\n" + b'#' * 70000 + b'\n'
WAGENT = b"$version='1.8.0'\n" + b'#' * 150000 + b'\n'
(CUR / 'linux-agent.py').write_bytes(LAGENT); (CUR / 'windows-agent.ps1').write_bytes(WAGENT)
(CUR / 'release.json').write_text(json.dumps({'schema': 1, 'versions': {'linux': '1.8.0', 'windows': '1.8.0'},
                                              'hashes': {'linux': hashlib.sha256(LAGENT).hexdigest(), 'windows': hashlib.sha256(WAGENT).hexdigest()}}))
subprocess.run(['openssl', 'genrsa', '-out', str(TMP / 'signing.key'), '3072'], check=True, capture_output=True)
(SSHD / 'ssh_host_ed25519_key.pub').write_text(pubkey() + ' root@dash01\n')
BOOTKEY = '-----BEGIN OPENSSH PRIVATE KEY-----\nSHARED-BOOTSTRAP-SECRET\n-----END OPENSSH PRIVATE KEY-----\n'
proto_src = src('ops/sentinel/protocol.py').read_text()
check('Installed Sentinel protocol has the expected registry home', proto_src.count("HOME=pathlib.Path('/var/lib/hxsentinel')") == 1)
(SEN / 'protocol.py').write_text(proto_src.replace("HOME=pathlib.Path('/var/lib/hxsentinel')", 'HOME=pathlib.Path(%r)' % str(HOME))
                            .replace("getpwnam('hxsentinel')", 'getpwnam(%r)' % ME))
proto = load('hx_protocol_test', SEN / 'protocol.py')
BOOT_PUB = base64.b64encode(struct.pack('>I', 11) + b'ssh-ed25519' + struct.pack('>I', 32) + b'B' * 32).decode()
DASH_PUB = pubkey().split()[1]
(HOME / '.ssh/authorized_keys').write_text(
    'restrict,command="/usr/bin/python3 %s enroll" ssh-ed25519 %s sentinel-bootstrap\n' % (proto.BIN, BOOT_PUB) +
    'restrict,command="/usr/bin/python3 %s report DASH01 linux" ssh-ed25519 %s sentinel-agent\n' % (proto.BIN, DASH_PUB))
check('Test registry is valid for the installed protocol', set(proto.enrolled()) == {'DASH01'})

os.environ.update(HXPV_SOCK=str(TMP / 'prov.sock'), HXPV_RELEASE_BASE=str(REL), HXPV_CURRENT=str(CUR), HXPV_SIGNING=str(TMP / 'signing.key'),
                  HXPV_SENTINEL=str(SEN), HXPV_SSH=str(SSHD), HXPV_CALLER=ME, HXPV_SENTINEL_USER=ME, HXPV_GROUP='nonexistent-group-hxpx',
                  HXPX_STATE=str(TMP / 'state'), HXPX_SOCK=str(TMP / 'px.sock'), HXPX_GROUP='nonexistent-group-hxpx',
                  HXPX_FLEET=str(TMP / 'fleet.json'), HXPX_PROVISION_SOCK=str(TMP / 'prov.sock'))
(TMP / 'fleet.json').write_text(json.dumps({'agents': [{'name': 'DASH01'}, {'name': 'DC01'}]}))

# ------------------------------------------------------------------------------------------- provisioning helper
pv = load('hxprovision_under_test', HERE / 'hxprovision.py')
for kind, guard in (('linux', "HyperX RMM Install Agent: the prepared agent identity is missing"), ('windows', 'HyperX RMM Install Agent: the prepared agent identity is missing')):
    inst = pv.installer(kind)
    t = inst['text']
    check('%s installer: every template marker filled' % kind, not re.search(r'__[A-Z]+__', t))
    check('%s installer: requires the identity Ops prepared (stock guard replaced)' % kind, guard in t and 'Agent identity already exists' not in t)
    blobs = re.findall(r"'([A-Za-z0-9+/=]{40,})'", t)
    decoded = b''.join(base64.b64decode(b) for b in blobs)
    check('%s installer: no private key inside (only agent, runner, updater, pins, public signing key)' % kind,
          b'PRIVATE KEY' not in decoded and b'SHARED-BOOTSTRAP-SECRET' not in decoded and (LAGENT if kind == 'linux' else WAGENT) in decoded, len(blobs))
    check('%s installer: SSH host pin and public signing key included' % kind, b'ops.example.com ssh-ed25519' in decoded and (b'BEGIN PUBLIC KEY' in decoded if kind == 'linux' else b'<RSAKeyValue>' in decoded))
    check('%s installer: checksum and version' % kind, inst['sha256'] == hashlib.sha256(t.encode()).hexdigest() and inst['version'] == '1.8.0')
    if kind == 'linux':
        (TMP / 'inst.sh').write_text(t)
        check('linux installer: bash -n', subprocess.run(['bash', '-n', str(TMP / 'inst.sh')]).returncode == 0)
        check('linux installer: no bootstrap file is written', 'base64 -d > "$B/bootstrap"' not in t)
    else:
        check('windows installer: no bootstrap.next is written', "Put 'bootstrap.next'" not in t)
good_tpl = (REL / 'linux-install.template').read_text()
(REL / 'linux-install.template').write_text(good_tpl.replace('Agent identity already exists', 'Identity exists'))
try:
    pv.installer('linux'); bad = None
except pv.Error as e:
    bad = str(e)
check('Changed installer template is refused (exact anchors)', bad and 'template changed' in bad, bad)
(REL / 'linux-install.template').write_text(good_tpl)
(CUR / 'linux-agent.py').write_bytes(LAGENT + b'#tampered\n')
try:
    pv.installer('linux'); bad = None
except pv.Error as e:
    bad = str(e)
check('Agent payload that differs from the release manifest is refused', bad and 'does not match' in bad, bad)
(CUR / 'linux-agent.py').write_bytes(LAGENT)


def perr(fn, *a):
    try:
        fn(*a)
    except pv.Error as e:
        return str(e)
    return None


k1 = pubkey()
r = pv.register('TEST01', 'linux', k1, 999, 'chris')
lines = (HOME / '.ssh/authorized_keys').read_text().splitlines()
check('Register: identity added in the exact Sentinel format', r['state'] == 'registered' and
      lines[-1] == 'restrict,command="/usr/bin/python3 %s report TEST01 linux" ssh-ed25519 %s sentinel-agent' % (proto.BIN, k1.split()[1]), lines[-1])
check('Register: a new registry lock belongs to the Sentinel user, not root', (HOME / '.ssh/registry.lock').stat().st_uid == pwd.getpwnam(ME).pw_uid)
check('Register: the registry still parses and lists it', proto.enrolled() == {'DASH01': 'linux', 'TEST01': 'linux'})
check('Register: bootstrap line untouched', any('sentinel-bootstrap' in l for l in lines) and oct((HOME / '.ssh/authorized_keys').stat().st_mode & 0o777) == '0o600')
check('Register: same identity again is fine', pv.register('TEST01', 'linux', k1)['state'] == 'already')
check('Register: another identity for an enrolled host refused', 'already enrolled with another identity' in (perr(pv.register, 'TEST01', 'linux', pubkey()) or ''))
check('Register: same key under a second host refused', 'another host name' in (perr(pv.register, 'TEST02', 'linux', k1) or ''))
check('Register: invalid host names refused', 'letters, digits and dashes' in (perr(pv.register, 'BAD_NAME', 'linux', pubkey()) or ''))
check('Register: the enrollment key itself refused', 'enrollment key' in (perr(pv.register, 'TEST03', 'linux', 'ssh-ed25519 ' + BOOT_PUB) or ''))
check('Register: invalid key refused', 'Invalid agent public key' in (perr(pv.register, 'TEST03', 'linux', 'ssh-rsa AAAA') or ''))
(HOME / 'revoked.txt').write_text('GONE01\n')
check('Register: revoked host refused', 'revoked' in (perr(pv.register, 'GONE01', 'windows', pubkey()) or ''))
check('Register: wrong platform refused', 'Unknown platform' in (perr(pv.register, 'TEST04', 'macos', pubkey()) or ''))
saved = list(pv.RATE); pv.RATE[:] = [time.time()] * pv.RATE_LIMIT
check('Register: rate limited', 'Too many' in (perr(pv.register, 'TEST05', 'linux', pubkey()) or ''))
pv.RATE[:] = saved
check('Helper: only root or the connector user may call it', pv.caller_ok(0) and pv.caller_ok(os.getuid()) and not pv.caller_ok(4242424))


def wait_listening(path):
    """The socket file appears at bind(), before listen(): wait until a connection is accepted, not just the file."""
    import socket
    for _ in range(100):
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.connect(path)
            time.sleep(0.05)   # let serve() finish setting the socket's mode
            return
        except OSError:
            time.sleep(0.1)


threading.Thread(target=pv.serve, daemon=True).start()
wait_listening(pv.SOCK)
check('Helper socket is group-only (0660)', oct(os.stat(pv.SOCK).st_mode & 0o777) == '0o660')
check('Helper answers over its socket', pv.request({'action': 'status'})['release'] == {'linux': '1.8.0', 'windows': '1.8.0'})
check('Helper refuses unknown actions', 'Unknown action' in pv.request({'action': 'shell'}).get('error', ''))

# ------------------------------------------------------------------------------------------- mock guests
GROOT = TMP / 'guest'; STUB = TMP / 'stub'; STUB.mkdir()
(STUB / 'hostname').write_text('#!/bin/sh\ncat %s\n' % (TMP / 'guest-hostname'))
(STUB / 'systemctl').write_text('#!/bin/sh\n[ -e %s ] && exit 0; exit 1\n' % (TMP / 'guest-timer'))
(STUB / 'ssh-keygen').write_text('''#!/usr/bin/env python3
import base64, os, secrets, struct, sys
a = sys.argv[1:]; f = a[a.index('-f') + 1]
if '-y' in a:
    print(open(f + '.pub').read().strip()); sys.exit(0)
open(f, 'w').write('-----BEGIN OPENSSH PRIVATE KEY-----\\nGUEST-OWN-KEY\\n-----END OPENSSH PRIVATE KEY-----\\n'); os.chmod(f, 0o600)
open(f + '.pub', 'w').write('ssh-ed25519 ' + base64.b64encode(struct.pack('>I', 11) + b'ssh-ed25519' + struct.pack('>I', 32) + secrets.token_bytes(32)).decode() + ' root@guest\\n')
''')
for f in STUB.iterdir():
    f.chmod(0o755)
for tool in ('ssh',):
    (STUB / tool).write_text('#!/bin/sh\nexit 0\n'); (STUB / tool).chmod(0o755)
(TMP / 'guest-hostname').write_text('web02\n')
GUEST = {'install_fail': False, 'writes': [], 'execs': [], 'win_prep': None, 'win_runs': [], 'exec_seconds': 0}
EXECS = {}


def map_guest(text):
    return text.replace('/opt/hyperx-agent', str(GROOT / 'opt/hyperx-agent')).replace('/root/', str(GROOT / 'root') + '/')


def run_linux(script):
    s = map_guest(script).replace('export PATH=', 'export PATH=%s:' % STUB, 1)
    if 'bash Install-HyperXAgent.sh' in s:
        fake = ("echo 'Installer stopped for this test'; false" if GUEST['install_fail'] else
                "bash -n Install-HyperXAgent.sh && grep -q 'HyperX RMM Install Agent: the prepared agent identity' Install-HyperXAgent.sh "
                "&& echo 'HyperX Operations Agent enrolled. Heartbeat accepted. Patch scan scheduled.'")
        s = s.replace('bash Install-HyperXAgent.sh 2>&1', fake)
    p = subprocess.run(['bash', '-s'], input=s.encode(), capture_output=True, timeout=60)
    return p.returncode, p.stdout.decode(), p.stderr.decode()


def run_windows(args):
    enc = args[args.index('-EncodedCommand') + 1]
    script = base64.b64decode(enc).decode('utf-16-le')
    GUEST['execs'].append(script)
    if 'HXPREP' in script:
        mode = re.search(r"\$mode='([a-z]+)'", script)[1]
        rand = re.search(r"HyperXRMMInstall-([0-9a-f]{16})", script)[1]
        if mode == 'prepare':
            GUEST['win_dir'] = 'C:\\ProgramData\\HyperXRMMInstall-' + rand
            GUEST.setdefault('win_pub', pubkey())
        d = {'host': 'APP02', 'os': 'windows', 'missing': '', 'state': 'identity' if GUEST.get('win_pub') else 'none', 'timer': 0, 'sentinel': 0, 'apt': 0,
             'pub': GUEST.get('win_pub', '')}
        return 0, 'HXPREP ' + json.dumps(d) + '\n', ''
    if 'Get-FileHash' in script:
        want = re.search(r"-ne '([0-9a-f]{64})'", script)[1]
        parts = sorted((f, c) for f, c in GUEST['writes'] if f.startswith(GUEST['win_dir'] + '\\part-'))
        got = hashlib.sha256(b''.join(c for _, c in parts)).hexdigest()
        GUEST['win_runs'].append((want, got))
        return (0, 'HyperX Operations Agent enrolled successfully.\n', '') if want == got else (91, 'Installer checksum mismatch; not run\n', '')
    return 0, '', ''


VMS = [dict(vmid=104, type='qemu', node='pve1', name='dash01', status='running', template=0, agent='1'),
       dict(vmid=130, type='qemu', node='pve1', name='web02', status='running', template=0, agent='enabled=1,fstrim_cloned_disks=1', os='debian', ostype='linux'),
       dict(vmid=140, type='qemu', node='pve2', name='APP-SERVER', status='running', template=0, agent='1', os='mswindows', ostype='windows'),
       dict(vmid=150, type='qemu', node='pve2', name='old01', status='stopped', template=0, agent='1'),
       dict(vmid=160, type='lxc', node='pve1', name='ct01', status='running', template=0),
       dict(vmid=170, type='qemu', node='pve1', name='noagent01', status='running', template=0, agent='0'),
       dict(vmid=180, type='qemu', node='pve1', name='down01', status='running', template=0, agent='1', down=True),
       dict(vmid=190, type='qemu', node='pve2', name='print-box', status='running', template=0, agent='1', os='debian', hostname='print_box'),
       dict(vmid=900, type='qemu', node='pve1', name='tmpl01', status='stopped', template=1)]
TOKEN = 'hyperx-rmm@pve!rmm'; SECRET = '4f2c8a1e-9b7d-4c3e-a5f6-0123456789ab'
PVE = {'perms': {'/': {'Sys.Audit': 1}, '/vms': {'VM.Audit': 1, 'VM.Snapshot': 1}}, 'version': '9.1.2', 'requests': []}


class PVEHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.0'

    def log_message(self, *a):
        pass

    def out(self, code, data=None):
        raw = json.dumps({'data': data} if code < 400 else {'message': data, 'data': None}).encode()
        self.send_response(code); self.send_header('Content-Type', 'application/json'); self.send_header('Content-Length', str(len(raw))); self.end_headers(); self.wfile.write(raw)

    def route(self, method):
        if self.headers.get('Authorization') != 'PVEAPIToken=%s=%s' % (TOKEN, SECRET):
            return self.out(401, 'authentication failure')
        u = urllib.parse.urlsplit(self.path); p = u.path[len('/api2/json'):]
        form = []
        if method == 'POST':
            n = int(self.headers.get('Content-Length', '0'))
            check('Every Proxmox POST stays under the 64 KiB API limit', n <= 64 * 1024, n)
            form = urllib.parse.parse_qsl(self.rfile.read(n).decode(), keep_blank_values=True)
        PVE['requests'].append((method, p))
        if p == '/version':
            return self.out(200, {'version': PVE['version']})
        if p == '/access/permissions':
            return self.out(200, PVE['perms'])
        if p == '/cluster/status':
            return self.out(200, [{'type': 'cluster', 'name': 'lab', 'quorate': 1, 'nodes': 2}, {'type': 'node', 'name': 'pve1', 'ip': '192.0.2.11', 'online': 1}, {'type': 'node', 'name': 'pve2', 'ip': '192.0.2.12', 'online': 1}])
        if p == '/cluster/resources':
            return self.out(200, [{k: v for k, v in x.items() if k not in ('agent', 'os', 'ostype', 'down', 'hostname')} for x in VMS])
        m = re.fullmatch(r'/nodes/([^/]+)/(qemu|lxc)/([0-9]+)/(config|snapshot|agent/[a-z-]+)', p)
        if not m:
            return self.out(404, 'no such path')
        vm = next((v for v in VMS if v['vmid'] == int(m[3])), None)
        if not vm or vm['node'] != m[1]:
            return self.out(500, 'Configuration file does not exist')
        if m[4] == 'config':
            return self.out(200, {'name': vm['name'], **({'agent': vm['agent']} if 'agent' in vm else {})})
        if m[4] == 'snapshot':
            return self.out(200, [{'name': 'current'}])
        cmd = m[4].split('/')[1]
        priv = 'VM.Monitor' if PVE['version'].startswith('8') else 'VM.GuestAgent.Unrestricted'
        if not PVE['perms'].get('/vms', {}).get(priv):
            return self.out(403, 'Permission check failed (/vms/%d, %s)' % (vm['vmid'], priv))
        if vm.get('down') or not str(vm.get('agent', '0')).startswith(('1', 'enabled=1')) or vm['status'] != 'running':
            return self.out(500, 'QEMU guest agent is not running')
        f = dict(form)
        if cmd == 'ping':
            return self.out(200, {'result': {}})
        if cmd == 'get-osinfo':
            return self.out(200, {'result': {'id': vm['os'], 'name': 'Microsoft Windows' if vm['os'] == 'mswindows' else 'Debian GNU/Linux',
                                             'pretty-name': 'Windows Server 2022 Standard' if vm['os'] == 'mswindows' else 'Debian GNU/Linux 12 (bookworm)'}})
        if cmd == 'get-host-name':
            return self.out(200, {'result': {'host-name': vm.get('hostname') or ('APP02' if vm['os'] == 'mswindows' else (TMP / 'guest-hostname').read_text().strip())}})
        if cmd == 'file-write':
            check('file-write sends pre-encoded content (encode=0)', f.get('encode') == '0', f.get('encode'))
            data = base64.b64decode(f['content'], validate=True)
            check('file-write content within the 60 KiB field limit', len(f['content']) <= 60 * 1024)
            GUEST['writes'].append((f['file'], data))
            if vm['ostype'] == 'linux':
                path = pathlib.Path(map_guest(f['file']))
                if not path.parent.is_dir():
                    return self.out(500, 'guest-file-open failed: No such file or directory')
                path.write_bytes(data)
            return self.out(200, None)
        if cmd == 'exec':
            args = [v for k, v in form if k == 'command']
            pid = len(EXECS) + 1000
            if vm['ostype'] == 'linux':
                check('Linux scripts go to bash on stdin', args == ['/bin/bash', '-s'] and f.get('input-data'), args)
                GUEST['execs'].append(f['input-data'])
                EXECS[pid] = dict(at=time.time(), res=run_linux(f['input-data']))
            else:
                check('Windows scripts run through Windows PowerShell with -EncodedCommand', args[0].lower().endswith('\\powershell.exe') and '-EncodedCommand' in args, args)
                EXECS[pid] = dict(at=time.time(), res=run_windows(args))
            return self.out(200, {'pid': pid})
        if cmd == 'exec-status':
            pid = int(urllib.parse.parse_qs(u.query)['pid'][0]); e = EXECS[pid]
            if time.time() - e['at'] < GUEST['exec_seconds']:
                return self.out(200, {'exited': 0})
            code, so, se = e['res']
            return self.out(200, {'exited': 1, 'exitcode': code, 'out-data': so, **({'err-data': se} if se else {})})
        return self.out(404, 'unknown agent command')

    def do_GET(self):
        self.route('GET')

    def do_POST(self):
        self.route('POST')


subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=pve-mock', '-keyout', str(TMP / 'k.pem'), '-out', str(TMP / 'c.pem')], check=True, capture_output=True)
pve_srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), PVEHandler)
pve_srv.handle_error = lambda *a: None
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(TMP / 'c.pem', TMP / 'k.pem')
pve_srv.socket = ctx.wrap_socket(pve_srv.socket, server_side=True)
threading.Thread(target=pve_srv.serve_forever, daemon=True).start()
EP = '127.0.0.1:%d' % pve_srv.server_address[1]
FP = ':'.join('%02X' % b for b in hashlib.sha256(ssl.PEM_cert_to_DER_cert((TMP / 'c.pem').read_text())).digest())

# ------------------------------------------------------------------------------------------- connector
px = load('hxproxmox_guest_test', HERE / 'hxproxmox.py')
check('Connector loads Install Agent from hxguest.py next to it', px.GUEST.px is not None and px.VERSION == '2.0.0')
px.GUEST.PROBE_TIMEOUT = 20
threading.Thread(target=px.serve, daemon=True).start()
wait_listening(px.SOCK)


def call(d):
    return px.request(d, 120)


def g(**d):
    return call(dict(action='snapshot', actor='chris', **d))


r = call({'action': 'setup', 'token_id': TOKEN, 'secret': SECRET, 'endpoints': EP, 'trust': {EP: FP}})
check('Connected to the mock Proxmox', r.get('ok') is True, r)
v = call({'action': 'vms'})
un = {x['vmid']: x for x in v['unmanaged']['vms']}
check('All Devices: VMs without an agent are listed (not agent VMs, not templates)', set(un) == {130, 140, 150, 160, 170, 180, 190}, sorted(un))
check('All Devices: list carries type, node and status', un[160]['type'] == 'lxc' and un[150]['status'] == 'stopped' and un[140]['node'] == 'pve2' and un[140]['name'] == 'APP-SERVER')
check('All Devices: existing host badges unchanged', v['hosts']['DASH01']['vmid'] == 104)
check('All Devices: missing install right reported (PVE 9 privilege)', v['unmanaged']['rights'] is False and v['unmanaged']['privilege'] == 'VM.GuestAgent.Unrestricted', v['unmanaged'])

c = g(guest='check', vmid=130)
check('Check: missing right explained with pveum commands', not c['ok'] and c['problems'][0]['code'] == 'rights' and 'VM.GuestAgent.Unrestricted' in c['rights']['give']
      and 'pveum role modify HyperXRMM' in c['rights']['give'] and 'take' not in c['rights'], c)
check('Check: never touches the guest without the right', not any('/agent/' in p for _, p in PVE['requests']))
PVE['version'] = '8.4.1'; px.GUEST.GUEST_CACHE.clear()
check('Rights commands for Proxmox 8 use VM.Monitor', 'VM.Monitor' in g(guest='rights')['give'])
PVE['version'] = '9.1.2'; px.GUEST.GUEST_CACHE.clear()
PVE['perms'] = {'/': {'Sys.Audit': 1}, '/vms': {'VM.Audit': 1, 'VM.Snapshot': 1, 'VM.GuestAgent.Audit': 1, 'VM.GuestAgent.Unrestricted': 1}}
px.PERMS.update(at=0, data=None)
check('All Devices: right present', call({'action': 'vms'})['unmanaged']['rights'] is True)

check('Check: container explained (no API to run commands in LXC)', g(guest='check', vmid=160)['problems'][0]['code'] == 'lxc')
check('Check: stopped VM', g(guest='check', vmid=150)['problems'][0]['code'] == 'stopped')
c = g(guest='check', vmid=170)
check('Check: guest agent turned off in Proxmox, with the fix', c['problems'][0]['code'] == 'agent_off' and 'QEMU Guest Agent' in c['problems'][0]['fix'], c)
c = g(guest='check', vmid=180)
check('Check: guest agent not answering, with the fix', c['problems'][0]['code'] == 'agent_down' and 'qemu-guest-agent' in c['problems'][0]['fix'], c)
c = g(guest='check', vmid=190)
check('Check: guest host name the agent cannot use explained', c['problems'][0]['code'] == 'hostname' and 'PRINT_BOX' in c['problems'][0]['text'], c)
check('Check: unknown VM refused', 'not found' in g(guest='check', vmid=4242).get('error', ''))
check('Check: invalid VM ID refused', 'Invalid VM ID' in g(guest='check', vmid='130; rm').get('error', ''))
c = g(guest='check', vmid=130)
check('Check: Linux guest ready (OS and host name from the guest agent)', c['ok'] and c['kind'] == 'linux' and c['host'] == 'WEB02' and 'Debian' in c['os'], c)
check('Check is read only inside the guest', not (GROOT / 'opt/hyperx-agent').exists() and (not (GROOT / 'root').exists() or not any((GROOT / 'root').iterdir())))
(STUB / 'openssl').write_text('#!/bin/sh\nexit 0\n'); (STUB / 'openssl').chmod(0o755)
saved_tools = px.GUEST.LINUX_TOOLS; px.GUEST.LINUX_TOOLS = saved_tools + ' hx-missing-tool'
c = g(guest='check', vmid=130)
check('Check: missing guest tools named', c['problems'][0]['code'] == 'tools' and 'hx-missing-tool' in c['problems'][0]['text'], c)
px.GUEST.LINUX_TOOLS = saved_tools

# Linux install
(GROOT / 'root').mkdir(parents=True, exist_ok=True)
(GROOT / 'opt/hyperx-agent').mkdir(parents=True); (GROOT / 'opt/hyperx-agent/bootstrap').write_text(BOOTKEY)  # left by an old interrupted installer
GUEST['exec_seconds'] = 1.5
j = g(guest='install', vmid=130)
check('Install starts as a background job for the VM', j.get('state') == 'running' and j.get('vmid') == 130, j)
check('Second install on the same VM refused while running', 'already running' in g(guest='install', vmid=130).get('error', ''))
seen = set()
for _ in range(200):
    jj = call({'action': 'job', 'id': j['id']})
    seen.add(jj.get('step'))
    if jj['state'] != 'running':
        break
    time.sleep(0.2)
GUEST['exec_seconds'] = 0
check('Linux install finished', jj['state'] == 'done' and 'Installed as WEB02' in jj['detail'], jj)
check('Install job reports its steps', {1, 4}.issubset(seen) and jj['step'] == 5, seen)
key = GROOT / 'opt/hyperx-agent/id_ed25519'
check('The agent identity was created inside the guest, owner-only', key.is_file() and oct(key.stat().st_mode & 0o777) == '0o600')
gpub = (GROOT / 'opt/hyperx-agent/id_ed25519.pub').read_text().split()[1]
check('DASH01 registered exactly the guest’s own public key', proto.registry()[1].get('WEB02') == {'kind': 'linux', 'key': gpub})
check('A shared bootstrap key left in the guest was removed', not (GROOT / 'opt/hyperx-agent/bootstrap').exists())
allw = b''.join(c for _, c in GUEST['writes'])
check('Nothing secret was written into the guest', b'PRIVATE KEY' not in allw and b'SHARED-BOOTSTRAP' not in allw and BOOTKEY.encode() not in allw)
check('Installer copied in pieces under the 64 KiB limit', len([w for w in GUEST['writes'] if '/part-' in w[0]]) >= 3)
check('Staging folder removed after the install', not any((GROOT / 'root').iterdir()), list((GROOT / 'root').iterdir()))
check('Every guest script was filled in', all('__' not in re.sub(r'\$__|__[a-z]', '', s) or 'HXPREP' in s for s in GUEST['execs']))
check('VM named like its host needs no manual link', 'WEB02' not in json.loads((TMP / 'state/config.json').read_text()).get('overrides', {}))
v = call({'action': 'vms'})
row = next(x for x in v['unmanaged']['vms'] if x['vmid'] == 130)
check('All Devices: the VM shows Installed until the fleet sees the agent', row['job']['state'] == 'done')
fleet = json.loads((TMP / 'fleet.json').read_text()); fleet['agents'].append({'name': 'WEB02'}); (TMP / 'fleet.json').write_text(json.dumps(fleet))
for j2 in px.JOBS.values():
    if j2.get('vmid') == 130:
        j2['ended'] -= 1000
px.CACHE['at'] = 0
v = call({'action': 'vms'})
check('All Devices: once the agent reports, the VM leaves the list and gets its badge', 130 not in {x['vmid'] for x in v['unmanaged']['vms']} and v['hosts']['WEB02']['vmid'] == 130)

# Windows install (VM name differs from the guest host name)
c = g(guest='check', vmid=140)
check('Check: Windows guest ready', c['ok'] and c['kind'] == 'windows' and c['host'] == 'APP02' and 'Windows Server' in c['os'], c)
j = g(guest='install', vmid=140)
for _ in range(200):
    jj = call({'action': 'job', 'id': j['id']})
    if jj['state'] != 'running':
        break
    time.sleep(0.2)
check('Windows install finished', jj['state'] == 'done', jj)
check('Windows: installer pieces joined and checksum verified before running', GUEST['win_runs'] and all(a == b for a, b in GUEST['win_runs']), GUEST['win_runs'])
check('Windows: pieces written into the private staging folder', all(f.startswith(GUEST['win_dir'] + '\\part-') for f, _ in GUEST['writes'] if 'HyperXRMMInstall' in f))
check('Windows: identity registered', proto.registry()[1].get('APP02') == {'kind': 'windows', 'key': GUEST['win_pub'].split()[1]})
check('Windows: VM APP-SERVER linked to APP02', json.loads((TMP / 'state/config.json').read_text())['overrides'].get('APP02') == 140)
wprep = next(s for s in GUEST['execs'] if "$mode='prepare'" in s)
check('Windows: prepare locks the agent folder to SYSTEM and Administrators before creating the key',
      wprep.index('Lock $base') < wprep.index('ssh-keygen failed') and "'S-1-5-18','S-1-5-32-544'" in wprep)

# Already installed (agent there, VM simply named differently)
(TMP / 'guest-hostname').write_text('web02\n'); (TMP / 'guest-timer').write_text('1')
VMS.append(dict(vmid=135, type='qemu', node='pve1', name='web-clone', status='running', template=0, agent='1', os='debian', ostype='linux'))
px.CACHE['at'] = 0
c = g(guest='check', vmid=135)
check('Check: agent already installed and reporting is recognised', c['ok'] and c.get('already') is True and c['host'] == 'WEB02', c)
(TMP / 'guest-timer').unlink()

# Failure: installer stops, everything is reported and cleaned up
VMS.append(dict(vmid=136, type='qemu', node='pve1', name='web03', status='running', template=0, agent='1', os='debian', ostype='linux'))
(TMP / 'guest-hostname').write_text('web03\n'); shutil.rmtree(GROOT / 'opt/hyperx-agent')
GUEST['install_fail'] = True; px.CACHE['at'] = 0
j = g(guest='install', vmid=136)
for _ in range(200):
    jj = call({'action': 'job', 'id': j['id']})
    if jj['state'] != 'running':
        break
    time.sleep(0.2)
GUEST['install_fail'] = False
check('Failed installer reported with its output', jj['state'] == 'failed' and 'Installer stopped for this test' in jj['error'] and 'exit 1' in jj['error'], jj)
check('Failed install: staging folder removed', not any((GROOT / 'root').iterdir()))
reg_before = proto.registry()[1].get('WEB03')
j = g(guest='install', vmid=136)
for _ in range(200):
    jj = call({'action': 'job', 'id': j['id']})
    if jj['state'] != 'running':
        break
    time.sleep(0.2)
check('Retry after a failed install succeeds with the identity registered the first time', jj['state'] == 'done' and proto.registry()[1].get('WEB03') == reg_before and reg_before, (jj, reg_before))

# Hide / unhide
g(guest='hide', vmid=190, hidden=True)
check('Hide a VM from the list', next(x for x in call({'action': 'vms'})['unmanaged']['vms'] if x['vmid'] == 190)['hidden'] is True)
g(guest='hide', vmid=190, hidden=False)
check('Unhide', next(x for x in call({'action': 'vms'})['unmanaged']['vms'] if x['vmid'] == 190)['hidden'] is False)
check('Hide validated', 'error' in g(guest='hide', vmid=190, hidden='yes'))

# Helper down
os.environ['HXPX_PROVISION_SOCK'] = px.GUEST.PROVISION_SOCK = str(TMP / 'down.sock')
VMS.append(dict(vmid=137, type='qemu', node='pve1', name='web04', status='running', template=0, agent='1', os='debian', ostype='linux'))
(TMP / 'guest-hostname').write_text('web04\n'); shutil.rmtree(GROOT / 'opt/hyperx-agent'); px.CACHE['at'] = 0
j = g(guest='install', vmid=137)
for _ in range(200):
    jj = call({'action': 'job', 'id': j['id']})
    if jj['state'] != 'running':
        break
    time.sleep(0.2)
check('Helper not running: clear error, guest staging cleaned', jj['state'] == 'failed' and 'hxproxmox-provision' in jj['error'] and not any((GROOT / 'root').iterdir()), jj)
px.GUEST.PROVISION_SOCK = str(TMP / 'prov.sock')

# ------------------------------------------------------------------------------------------- UI and the Ops web server
js = (WEB / 'proxmox.js').read_text()
check('UI: Install Agent section present', 'Proxmox VMs without the HyperX Agent' in js and "guest:'install'" in js and "guest:'check'" in js)
check('UI makes no external requests and no innerHTML', not re.search(r'https?://', js) and 'innerHTML' not in js and 'eval(' not in js)
check('UI calls only /api/proxmox', set(re.findall(r"'/api/[a-z-]+", js)) == {"'/api/proxmox"})
if True:
    ops4 = load('hx_ops4_guest_test', REPO / 'src' / 'ops' / 'ops4.py', [REPO / 'src' / 'ops'])
    ops4.PROXMOX_SOCK = px.SOCK
    ops4.ADMIN_ACCESS = TMP / 'admin-access.json'; ops4.ADMIN_LIST = TMP / 'private-console.json'
    ops4.ADMIN_LIST.write_text(json.dumps({'admin_ipv4': ['172.16.1.50/32']})); ops4.ADMIN_ACCESS.write_text(json.dumps({'mode': 'real-ip'}))
    idmod = sys.modules['identity_session']; idmod.STATE = TMP / 'sessions.json'
    tok = secrets.token_urlsafe(32)[:43]
    idmod.STATE.write_text(json.dumps({hashlib.sha256(tok.encode()).hexdigest(): {'user': 'chris', 'expires': time.time() + 3600}}))
    srv = ops4.http.server.ThreadingHTTPServer(('127.0.0.1', 0), ops4.Handler)
    srv.allowed = {'127.0.0.1', '127.0.0.2'}; srv.lifecycle_proxy = '127.0.0.2'; srv.hosts = {'ops.example.com'}
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]

    def req(method, path, body=None):
        cn = http.client.HTTPConnection('127.0.0.1', port, timeout=60, source_address=('127.0.0.2', 0))
        h = {'Host': 'ops.example.com', 'X-Real-IP': '172.16.1.50', 'Cookie': '__Host-hxops=' + tok}
        raw = None
        if method == 'POST':
            raw = json.dumps(body).encode()
            h.update({'Origin': 'https://ops.example.com', 'Content-Type': 'application/json', 'X-HX-Proxmox': '1', 'Content-Length': str(len(raw))})
        cn.request(method, path, body=raw, headers=h)
        rr = cn.getresponse(); data = rr.read(); cn.close()
        return rr.status, json.loads(data)
    st, d = req('GET', '/api/proxmox/vms')
    check('Ops relays the VM list with VMs without an agent', st == 200 and any(x['vmid'] == 190 for x in d['unmanaged']['vms']), (st, d))
    st, d = req('POST', '/api/proxmox', {'action': 'snapshot', 'guest': 'check', 'vmid': 190})
    check('Ops relays Install Agent requests unchanged (no Ops change or restart)', st == 200 and d['problems'][0]['code'] == 'hostname', (st, d))
    VMS.append(dict(vmid=138, type='qemu', node='pve1', name='web05', status='running', template=0, agent='1', os='debian', ostype='linux'))
    (TMP / 'guest-hostname').write_text('web05\n'); shutil.rmtree(GROOT / 'opt/hyperx-agent'); px.CACHE['at'] = 0
    st, d = req('POST', '/api/proxmox', {'action': 'snapshot', 'guest': 'install', 'vmid': 138})
    for _ in range(200):
        st2, jj = req('GET', '/api/proxmox/job?id=' + d['id'])
        if jj.get('state') != 'running':
            break
        time.sleep(0.2)
    check('Install Agent through Ops, logged as the signed-in user', jj.get('state') == 'done' and 'WEB05' in proto.enrolled(), jj)

shutil.rmtree(TMP, ignore_errors=True)
print('All %d Install Agent checks passed.' % len(set(PASSED)))
