#!/usr/bin/env python3
"""HyperX RMM first-run setup wizard.

Runs once, right after install, on https://<server>:8440 with a self-signed certificate. The installer prints the
address with a one-time code. The wizard asks for the HyperX RMM URL, the server and network details and the
first administrator, then writes the settings, publishes the URL through Nginx Proxy Manager with a self-signed
certificate, starts the services and publishes the agents. Trusted certificates are managed in Nginx Proxy Manager
afterwards (docs/CERTIFICATES.md). The wizard then stops itself for good (when the person presses Finish, or after
30 minutes).
"""
import hashlib, hmac, http.server, ipaddress, json, os, pathlib, re, secrets, shutil, socket, ssl, subprocess, sys
import tempfile, threading, time, traceback, urllib.parse

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import npm_api  # noqa: E402

OPT = pathlib.Path('/opt/hyperx-rmm')
ETC = pathlib.Path(os.environ.get('HXRMM_ETC', '/etc/hyperx-rmm'))
VAR = pathlib.Path(os.environ.get('HXRMM_VAR', '/var/lib/hyperx-rmm'))
SETUP = ETC / 'setup'
PORT = 8440
USER = re.compile(r'[a-z][a-z0-9_.-]{1,31}\Z')
DNS = re.compile(r'(?=.{1,253}\Z)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]\Z')
PRIVATE = [ipaddress.ip_network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')]
SERVICES = ('hxaudit.service', 'hxops-identity.service', 'hyperx-rmm-collect.timer', 'hyperx-rmm-ops.service', 'hxagent-fleet.timer',
            'hxsentinel.timer', 'hxcommand.service', 'hxremote-native.service', 'hxupdate-center.service',
            'hxagent-release.service', 'hxproxmox.service', 'hxproxmox-provision.service',
            'hyperx-rmm-backup.timer', 'hyperx-rmm-vuln.timer', 'hyperx-rmm-notify.timer',
            'hyperx-rmm-reports.timer', 'hyperx-rmm-automation.timer', 'hyperx-rmm-autofix.timer', 'hxapi.service', 'hyperx-rmm-webhooks.timer',
            'hxrelay.service', 'hyperx-rmm-help.timer', 'hxportal.service', 'hyperx-rmm-certs.timer',
            'hyperx-rmm-av.timer', 'hyperx-rmm-audit-verify.timer', 'hyperx-rmm-snmptrap.service')
PORTS = {'Dashboard': 61211, 'Identity': 8449, 'Command': 8447, 'Remote': 8448, 'Update Center': 8446, 'Agent release': 8445, 'API': 8450, 'Relay hub': 8451,
         'Client portal': 8452}
COOKIE = 'hxrmm-setup'


class Invalid(ValueError):
    pass


def need(ok, msg):
    if not ok:
        raise Invalid(msg)


# ---------------------------------------------------------------------------------------------------- validation

def networks(value, what, limit=8):
    """A list of private IPv4 networks from text (commas, spaces or new lines)."""
    items = [x for x in re.split(r'[\s,]+', str(value or '')) if x]
    need(1 <= len(items) <= limit, f'{what}: enter 1 to {limit} networks, such as 172.16.10.0/24')
    out = []
    for x in items:
        try:
            n = ipaddress.IPv4Network(x, strict=True)
        except ValueError:
            raise Invalid(f'{what}: {x} is not a network such as 172.16.10.0/24') from None
        need(any(n.subnet_of(p) for p in PRIVATE), f'{what}: {x} is not a private network')
        out.append(str(n))
    return out


def password_record(p):
    """Same record identity.py writes (PBKDF2-SHA256, 600,000 rounds)."""
    salt = secrets.token_hex(32)
    return {'salt': salt, 'hash': hashlib.pbkdf2_hmac('sha256', p.encode(), bytes.fromhex(salt), 600000).hex(), 'enabled': True}


def validate(form, client=None):
    """Turn the submitted form into a plan. Raises Invalid with a message for the person."""
    need(isinstance(form, dict), 'Invalid request')
    get = lambda k: str(form.get(k) or '').strip()
    url = get('ops_url').lower().rstrip('/')
    if url and '://' not in url:
        url = 'https://' + url
    u = urllib.parse.urlsplit(url)
    need(u.scheme == 'https' and u.hostname and not u.port and not u.username and u.path in ('', '/') and not u.query,
         'HyperX RMM URL: enter an address such as https://ops.example.com (no path or port)')
    host = u.hostname
    need(DNS.fullmatch(host), 'HyperX RMM URL: use a DNS name such as ops.example.com, not an IP address')
    try:
        ip = str(ipaddress.IPv4Address(get('server_ip')))
    except ValueError:
        raise Invalid('Server IP address: enter this server\'s IPv4 address on your network') from None
    admin = networks(form.get('admin_networks'), 'Administrator networks')
    if client and not in_networks(admin, client):
        raise Invalid(f'Administrator networks: your computer ({client}) is not in them, so HyperX RMM would refuse '
                      f'this browser after setup. Add its network, such as {client_network(client)}.')
    agents = networks(form.get('agent_networks') or form.get('admin_networks'), 'Agent networks', 32)
    domain = get('host_domain').strip('.').lower()
    need(not domain or DNS.fullmatch(domain), 'Agent DNS domain: enter a domain such as corp.example.com, or leave it empty')
    name = get('server_name') or socket.gethostname()
    need(len(name) <= 64 and name.isprintable(), 'Server name: up to 64 characters')
    user = get('username').lower()
    need(USER.fullmatch(user), 'Username: 2 to 32 lowercase letters, digits, dot, underscore or hyphen, starting with a letter')
    pw = str(form.get('password') or '')
    need(20 <= len(pw) <= 256, 'Password: at least 20 characters')
    need(pw == str(form.get('password2') or ''), 'The two passwords are different')
    settings = {'ops_url': 'https://' + host, 'server_ip': ip, 'admin_networks': admin, 'host_domain': domain,
                'server_name': name, 'bind': '127.0.0.1', 'proxy': '127.0.0.1', 'protected_hosts': [], 'server_address': ''}
    import hxsettings
    try:
        settings = hxsettings.normalize(settings)
    except ValueError as e:
        raise Invalid(str(e)) from None
    return {'settings': settings, 'host': host, 'agent_networks': agents, 'user': user, 'password': pw}


# ---------------------------------------------------------------------------------------------------- applying

def write(path, data, owner='root', group='root', mode=0o644):
    import grp, pwd
    path = pathlib.Path(path)
    if not isinstance(data, (str, bytes)):
        data = json.dumps(data, indent=2) + '\n'
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix='.' + path.name + '.')
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data.encode() if isinstance(data, str) else data)
            f.flush()
            os.fchown(f.fileno(), pwd.getpwnam(owner).pw_uid, grp.getgrnam(group).gr_gid)
            os.fchmod(f.fileno(), mode)
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def self_signed(host, days=825):
    with tempfile.TemporaryDirectory() as t:
        key, crt = pathlib.Path(t, 'k.pem'), pathlib.Path(t, 'c.pem')
        subprocess.run(['/usr/bin/openssl', 'req', '-x509', '-newkey', 'rsa:3072', '-nodes', '-days', str(days),
                        '-subj', '/CN=' + host, '-addext', 'subjectAltName=DNS:' + host,
                        '-keyout', str(key), '-out', str(crt)], check=True, capture_output=True, timeout=60)
        return crt.read_bytes(), key.read_bytes()


def port_open(port, timeout=1.0):
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=timeout):
            return True
    except OSError:
        return False


class Job:
    """Runs the setup steps in a thread and keeps a list of step results for the page to show."""

    def __init__(self):
        self.lock = threading.Lock()
        self.steps = []
        self.state = 'idle'   # idle | running | done | failed
        self.result = {}

    def view(self):
        with self.lock:
            return {'state': self.state, 'steps': [dict(s) for s in self.steps], 'result': dict(self.result)}

    def step(self, title):
        with self.lock:
            self.steps.append({'title': title, 'state': 'running', 'detail': ''})
            return len(self.steps) - 1

    def finish(self, i, state='done', detail=''):
        with self.lock:
            self.steps[i].update(state=state, detail=detail)

    def start(self, plan):
        with self.lock:
            if self.state in ('running', 'done'):
                return False
            self.state, self.steps, self.result = 'running', [], {}
        threading.Thread(target=self.run, args=(plan,), daemon=True).start()
        return True

    def run(self, plan):
        try:
            apply(plan, self)
            with self.lock:
                self.state = 'done'
        except Exception as e:  # shown to the person; the full trace goes to the journal
            traceback.print_exc()
            with self.lock:
                for s in self.steps:
                    if s['state'] == 'running':
                        s.update(state='failed', detail=str(e)[:400])
                self.state = 'failed'


def apply(plan, job, etc=ETC, var=VAR):
    s, nets, host = plan['settings'], plan['settings']['admin_networks'], plan['host']

    i = job.step('Save settings')
    write(etc / 'rmm.json', s)
    write(etc / 'identity' / 'private-console.json', {'admin_ipv4': nets})
    write(etc / 'update-center' / 'private-console.json', {'admin_ipv4': nets}, mode=0o600)
    write(etc / 'remote' / 'private-console.json', {'admin_ipv4': nets}, group='hxremote-native', mode=0o640)
    write(etc / 'ops-access' / 'admin-access.json', {'mode': 'hx', 'admin_ipv4': nets})
    write(etc / 'agent-release' / 'server.json', {'bind': '127.0.0.1', 'proxy': '127.0.0.1',
          'allowed_networks': plan['agent_networks'], 'excluded_clients': []}, group='hxagent-release', mode=0o640)
    job.finish(i)

    i = job.step('Create the administrator account')
    users_file = var / 'identity' / 'users.json'
    users = json.loads(users_file.read_text()) if users_file.exists() else {}
    users[plan['user']] = password_record(plan['password'])
    write(users_file, users, 'hxops-identity', 'hxops-session', 0o600)
    if not (var / 'identity' / 'sessions.json').exists():
        write(var / 'identity' / 'sessions.json', {}, 'hxops-identity', 'hxops-session', 0o640)
    rec = password_record(plan['password'])
    write(etc / 'update-center' / 'auth.json', {'salt': rec['salt'], 'hash': rec['hash'],
          'generation': secrets.token_hex(16)}, mode=0o600)
    job.finish(i, detail=plan['user'] + ' (two-factor sign-in is set up at the first sign-in)')

    i = job.step('Publish the HyperX RMM URL in Nginx Proxy Manager')
    creds = json.loads((etc / 'npm' / 'admin.json').read_text())
    npm = npm_api.Client()
    for _ in range(60):  # NPM needs a little while after its first start
        try:
            npm.login(creds['email'], creds['password'])
            break
        except npm_api.NPMError:
            time.sleep(3)
    else:
        raise RuntimeError('Could not sign in to Nginx Proxy Manager on this server')
    crt, key = self_signed(host)
    cert_id = npm.upload('HyperX RMM ' + host + ' (self-signed)', crt, key)
    import hxtls  # agents and enrollment commands pin this certificate until a trusted one replaces it
    hxtls.save(crt)
    advanced = npm_api.render(OPT / 'npm-templates', host, s['bind'], nets, plan['agent_networks'])
    proxy = npm.publish(host, cert_id, advanced)
    meta = proxy.get('meta') or {}
    if meta.get('nginx_online') is False:
        raise RuntimeError('Nginx rejected the configuration: ' + str(meta.get('nginx_err', ''))[:300])
    job.finish(i, detail='Self-signed certificate for now; a trusted one can be set in Nginx Proxy Manager')

    i = job.step('Start the HyperX RMM services')
    subprocess.run(['systemctl', 'enable', '--now', *SERVICES], check=True, capture_output=True, timeout=120)
    deadline = time.time() + 60
    while time.time() < deadline and not all(port_open(p) for p in PORTS.values()):
        time.sleep(2)
    down = [n for n, p in PORTS.items() if not port_open(p)]
    if down:
        raise RuntimeError('Not running: ' + ', '.join(down) + '. See journalctl -u hyperx-rmm-ops and the others.')
    job.finish(i)

    i = job.step('Publish the Windows and Linux agents')
    with tempfile.TemporaryDirectory() as out:
        subprocess.run(['/usr/bin/python3', str(OPT / 'agent-release' / 'prepare_payload.py'), out,
                        str(var / 'command' / 'command.key'), str(var / 'remote' / 'id_ed25519.pub')],
                       check=True, capture_output=True, timeout=60)
        r = subprocess.run(['/usr/bin/python3', str(OPT / 'agent-release' / 'release.py'), 'publish', out],
                           capture_output=True, text=True, timeout=120)
        if r.returncode and 'Changed payload requires a new version' not in r.stderr:
            raise RuntimeError('Agent publish failed: ' + (r.stderr or r.stdout)[-300:])
    job.finish(i, detail='Agent installers are offered in HyperX RMM once agent enrollment is turned on')

    i = job.step('Finish')
    # Remote shell, remote desktop, scripts and patching go through the Command service. The proxy host published
    # above only admits the administrator networks, which is what its "verify the external block" switch protects,
    # so commands start turned on. Command Center can still turn them off.
    if not (var / 'command' / 'enabled').exists():
        write(var / 'command' / 'enabled', '', mode=0o600)
    # Update Center installs HyperX RMM releases from its page (administrators on the administrator networks only).
    if not (etc / 'update-center' / 'enabled').exists():
        write(etc / 'update-center' / 'enabled', '', mode=0o600)
    write(etc / 'setup' / 'complete', time.strftime('%Y-%m-%dT%H:%M:%S%z') + '\n', mode=0o600)
    subprocess.run(['systemctl', 'disable', 'hyperx-rmm-setup.service'], capture_output=True, timeout=30)
    # The page shows the Nginx Proxy Manager details; the wizard stops when the person presses Finish or in 30 minutes.
    stop_later(1800)
    job.result.update(ops_url=s['ops_url'], npm_url=f'http://{s["server_ip"]}:81', npm_email=creds['email'],
                      npm_password=creds['password'])
    job.finish(i)


def stop_later(seconds):
    subprocess.run(['systemd-run', f'--on-active={int(seconds)}', '--unit=hyperx-rmm-setup-stop-' + secrets.token_hex(3),
                    'systemctl', 'stop', 'hyperx-rmm-setup.service'], capture_output=True, timeout=30)


# ---------------------------------------------------------------------------------------------------- defaults

def in_networks(nets, address):
    try:
        a = ipaddress.IPv4Address(address)
    except ValueError:
        return False
    return any(a in ipaddress.IPv4Network(n) for n in nets)


def client_network(address):
    """The /24 around a browser's address, offered as an administrator network."""
    return str(ipaddress.IPv4Network(f'{address}/24', strict=False))


def detect(client=None):
    """Suggestions for the form: this server's address, its network and its name, plus the browser's network."""
    ip, net = None, None
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as so:
            so.connect(('192.0.2.1', 9))
            ip = so.getsockname()[0]
        for link in json.loads(subprocess.run(['ip', '-j', '-4', 'addr'], capture_output=True, text=True, timeout=5).stdout):
            for a in link.get('addr_info', []):
                if a.get('local') == ip:
                    net = str(ipaddress.IPv4Interface(f'{ip}/{a["prefixlen"]}').network)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        pass
    fqdn = socket.getfqdn()
    admin = [net] if net else []
    try:
        if client and any(ipaddress.IPv4Address(client) in p for p in PRIVATE) and not in_networks(admin, client):
            admin.append(client_network(client))
    except ValueError:
        pass
    return {'server_ip': ip or '', 'admin_networks': '\n'.join(admin), 'server_name': socket.gethostname(),
            'host_domain': fqdn.split('.', 1)[1] if '.' in fqdn else ''}


# ---------------------------------------------------------------------------------------------------- web server

JOB = Job()
FILES = {'/': ('setup.html', 'text/html; charset=utf-8'), '/setup.js': ('setup.js', 'application/javascript'),
         '/setup.css': ('setup.css', 'text/css')}


def code():
    return (SETUP / 'code').read_text().strip()


def session_value():
    return hmac.new(code().encode(), b'hyperx-rmm-setup-session', 'sha256').hexdigest()


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = 'HyperX-RMM-Setup'
    sys_version = ''

    def log_message(self, fmt, *args):
        pass

    def send(self, status, body=b'', ctype='application/json', headers=()):
        if not isinstance(body, bytes):
            body = json.dumps(body).encode()
        self.send_response(status)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Content-Security-Policy', "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(body)

    def signed_in(self):
        raw = self.headers.get('Cookie', '')
        for part in raw.split(';'):
            k, _, v = part.strip().partition('=')
            if k == COOKIE and hmac.compare_digest(v, session_value()):
                return True
        return False

    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        if (SETUP / 'complete').exists() and JOB.state != 'done':
            self.send(410, b'Setup has finished. Open your HyperX RMM URL.', 'text/plain')
            return
        given = urllib.parse.parse_qs(u.query).get('code', [''])[0]
        if u.path == '/' and given:
            if hmac.compare_digest(given, code()):
                self.send(303, headers=[('Location', '/'), ('Set-Cookie',
                          f'{COOKIE}={session_value()}; Path=/; Secure; HttpOnly; SameSite=Strict')])
            else:
                time.sleep(2)
                self.send(403, b'Wrong setup code. Run hyperx-rmm-setup-url on the server to see it.', 'text/plain')
            return
        if u.path in FILES:
            if u.path == '/' and not self.signed_in():
                self.send(403, b'Open the setup link printed by the installer (run hyperx-rmm-setup-url on the server).', 'text/plain')
                return
            name, ctype = FILES[u.path]
            self.send(200, (HERE / name).read_bytes(), ctype)
            return
        if not self.signed_in():
            self.send(403, {'error': 'Open the setup link printed by the installer'})
            return
        if u.path == '/api/defaults':
            self.send(200, detect(self.client_address[0]))
        elif u.path == '/api/status':
            self.send(200, JOB.view())
        else:
            self.send(404, {'error': 'Not found'})

    def do_POST(self):
        u = urllib.parse.urlsplit(self.path)
        if not self.signed_in() or self.headers.get('Content-Type') != 'application/json':
            self.send(403, {'error': 'Open the setup link printed by the installer'})
            return
        origin = self.headers.get('Origin', '')
        if origin and urllib.parse.urlsplit(origin).netloc != self.headers.get('Host', ''):
            self.send(403, {'error': 'Invalid origin'})
            return
        try:
            n = int(self.headers.get('Content-Length', '0'))
            need(0 < n <= 16384, 'Invalid request')
            form = json.loads(self.rfile.read(n))
            if u.path == '/api/check':
                validate(form, self.client_address[0])
                self.send(200, {'ok': True})
            elif u.path == '/api/finish':
                need(JOB.state == 'done', 'Setup has not finished')
                stop_later(5)
                self.send(200, {'ok': True})
            elif u.path == '/api/apply':
                need(not (SETUP / 'complete').exists(), 'Setup has already finished')
                need(JOB.start(validate(form, self.client_address[0])), 'Setup is already running')
                self.send(202, {'ok': True})
            else:
                self.send(404, {'error': 'Not found'})
        except (Invalid, ValueError) as e:
            self.send(400, {'error': str(e)})


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True


def main():
    if (SETUP / 'complete').exists():
        print('Setup has finished; nothing to do.')
        return
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(SETUP / 'tls.crt', SETUP / 'tls.key')
    srv = Server(('0.0.0.0', PORT), Handler)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    print(f'HyperX RMM setup wizard on port {PORT}', flush=True)
    srv.serve_forever()


if __name__ == '__main__':
    main()
