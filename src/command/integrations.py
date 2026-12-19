"""HyperX RMM integrations 1.0.0: Portainer and Docker hosts, set up with wizards on the Integrations page.

Both are optional. The core installs and runs without them; Custom Patching Actions use them for the Portainer and
Docker steps.

Portainer (/etc/hyperx-rmm/integrations/portainer.json, root only, 0600)
    {"url": "https://portainer.example.com:9443", "token": "ptr_...", "pin": "<sha256 of a self-signed certificate>"|null,
     "added": ..., "added_by": ..., "inventory": {"checked": ..., "version": ..., "user": ..., "admin": true,
                                                  "environments": [{"id": 2, "name": "DOCKER01", "type": "docker"}],
                                                  "stacks": [{"id": 5, "name": "media", "environment": 2, "running": true}]}}
    The token is an access token (X-API-Key); it never leaves this file. A certificate that is not publicly trusted is
    pinned by its SHA-256 fingerprint after the administrator compared it in the wizard.

Docker hosts (/etc/hyperx-rmm/integrations/docker.json, root only, 0600)
    {"hosts": {"DOCKER01": {"added": ..., "added_by": ..., "checked": ..., "version": "26.1.5", "compose": "2.26.1",
                            "containers": [{"name": "web", "state": "running", "image": "nginx:1.27", "project": "site"}]}}}
    A Docker host is an enrolled Linux agent. RMM reaches Docker through the Script Library's audited path (root SSH with
    the managed trust): no Docker API port is opened and nothing is installed.
    HX INTEGRATIONS 1.2: a container on a Docker host can be restarted, started or stopped from the Integrations page.
    That needs the Device commands permission on the host, so a role that needs four-eyes approval for device commands
    waits for a second person first (hxrbac maps the route; hxapprovals keeps the request).
"""
import hashlib, http.client, json, os, pathlib, re, shlex, ssl, subprocess, time, urllib.parse
import storage_integrations  # Phase 5: Synology and the package mirror
import hxappdir  # RMM 1.0: Application directory editor
import vuln_settings  # HX VULNERABILITY INTELLIGENCE 1.0: Vulnerability feeds card
import check_settings  # HX CONFIG CHECKS 1.0: Configuration checks page settings
import ups_integration  # UPS (Network UPS Tools): status, alerts, shutdown plan
import siem_export, ticketing, intune_sync  # Enterprise: SIEM export, ticketing, Intune and Entra ID device sync
import appliance_integrations  # Home Assistant, OPNsense, pfSense, UniFi, TrueNAS (read only)
import hyperv_integration  # Hyper-V hosts' VMs, reported by the Windows agent (read only)
import m365_health  # Microsoft 365 tenant health: licences, MFA, risk (read only)

VERSION = '1.2.0'
DIR = pathlib.Path(os.environ.get('HX_INTEGRATIONS_DIR', '/etc/hyperx-rmm/integrations'))
PORTAINER = DIR / 'portainer.json'; DOCKER = DIR / 'docker.json'
HOST = re.compile(r'[A-Z0-9][A-Z0-9-]{0,62}\Z')
CONTAINER = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z')
TOKEN = re.compile(r'[A-Za-z0-9_=+/.-]{10,1024}\Z')
FPR = re.compile(r'[0-9a-f]{64}\Z')
ENV_TYPES = {1: 'docker', 2: 'docker (agent)', 4: 'docker (edge agent)'}
MAX_HOSTS = 50; MAX_CONTAINERS = 300
LEGACY_UID = 0  # patch-dependencies.json must belong to root (tests set their own uid)


class Problem(ValueError):
    """An error the wizard shows as it is. `detail` carries extra data (e.g. the certificate to trust)."""
    def __init__(self, msg, **detail): super().__init__(msg); self.detail = detail


def need(ok, msg, **detail):
    if not ok: raise Problem(msg, **detail)


# ---------------------------------------------------------------------------------------------- files
def _read(path):
    try:
        st = path.stat()
        if st.st_uid != os.getuid() and st.st_uid != 0: return None
        d = json.loads(path.read_text())
        return d if isinstance(d, dict) else None
    except (OSError, ValueError): return None


def _write(path, d):
    DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_name('.' + path.name + '.tmp')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f: json.dump(d, f, indent=1)
    os.chmod(tmp, 0o600); os.replace(tmp, path)


def portainer_settings(): return _read(PORTAINER)


def docker_settings(): return _read(DOCKER) or {'hosts': {}}


# ---------------------------------------------------------------------------------------------- Portainer
def clean_url(v):
    need(isinstance(v, str) and 0 < len(v) <= 300, 'Enter the Portainer address, for example https://portainer.example.com:9443')
    v = v.strip().rstrip('/')
    if '://' not in v: v = 'https://' + v
    u = urllib.parse.urlsplit(v)
    need(u.scheme == 'https', 'Portainer must be reached over HTTPS (it listens on 9443 by default)')
    need(u.hostname and not u.username and not u.password and not u.query and not u.fragment and u.path in ('', '/'), 'Enter only the address and port, for example https://portainer.example.com:9443')
    try: u.port
    except ValueError: raise Problem('Invalid port')
    return f'https://{u.netloc.lower()}'


def describe_cert(der):
    """Fingerprint plus subject, issuer and expiry (from openssl, best effort)."""
    out = dict(sha256=hashlib.sha256(der).hexdigest())
    try:
        pem = ssl.DER_cert_to_PEM_cert(der)
        p = subprocess.run(['/usr/bin/openssl', 'x509', '-noout', '-subject', '-issuer', '-enddate'], input=pem, capture_output=True, text=True, timeout=5)
        for line in p.stdout.splitlines():
            k, _, v = line.partition('=')
            if k in ('subject', 'issuer', 'notAfter'): out[k.lower()] = v.strip()
    except (OSError, ValueError, subprocess.SubprocessError): pass
    return out


def pretty(fpr): return ':'.join(fpr[i:i + 2] for i in range(0, len(fpr), 2)).upper()


class Portainer:
    """A small Portainer API client: access token in X-API-Key, no proxy, no redirects, optional certificate pin."""
    def __init__(self, url, token, pin=None, timeout=15):
        self.url = clean_url(url); self.token = token; self.pin = pin; self.timeout = timeout
        u = urllib.parse.urlsplit(self.url); self.host = u.hostname; self.port = u.port or 443

    @classmethod
    def configured(cls):
        s = portainer_settings()
        if not s or not s.get('url') or not s.get('token'): raise Problem('Portainer is not connected. Connect it on the Integrations page.')
        return cls(s['url'], s['token'], s.get('pin'))

    def _connect(self, timeout):
        if self.pin:
            ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
        else: ctx = ssl.create_default_context()
        c = http.client.HTTPSConnection(self.host, self.port, timeout=timeout, context=ctx)
        try: c.connect()
        except ssl.SSLCertVerificationError:
            c.close(); raise Problem('Portainer\'s certificate is not publicly trusted (self-signed or from an internal CA)', certificate=self.peer_cert())
        except (OSError, ssl.SSLError) as e:
            c.close(); raise Problem(f'Cannot reach {self.host}:{self.port} ({friendly(e)})')
        if self.pin:
            got = hashlib.sha256(c.sock.getpeercert(binary_form=True)).hexdigest()
            if got != self.pin:
                c.close(); raise Problem('Portainer presented a different certificate than the one you trusted. If it was renewed, run the Portainer wizard again.', certificate=self.peer_cert())
        return c

    def peer_cert(self):
        ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
        try:
            c = http.client.HTTPSConnection(self.host, self.port, timeout=10, context=ctx); c.connect()
            try: return describe_cert(c.sock.getpeercert(binary_form=True))
            finally: c.close()
        except (OSError, ssl.SSLError): return None

    def call(self, path, method='GET', body=None, auth=True, timeout=None):
        c = self._connect(timeout or self.timeout)
        try:
            headers = {'Accept': 'application/json', 'User-Agent': 'HyperX-RMM'}
            if auth: headers['X-API-Key'] = self.token
            data = json.dumps(body).encode() if body is not None else (b'' if method == 'POST' else None)
            if data is not None: headers['Content-Type'] = 'application/json'
            c.request(method, '/api' + path, body=data, headers=headers)
            r = c.getresponse(); raw = r.read(8 * 1024 * 1024 + 1)
            need(len(raw) <= 8 * 1024 * 1024, 'Portainer answer too large')
            if r.status in (401, 403): raise Problem('Portainer refused the access token (HTTP %d). Create a new token and run the wizard again.' % r.status)
            if r.status == 404: raise Problem(f'Portainer has no {path.split("?")[0]} (HTTP 404). Is this a Portainer 2.x address?')
            if not 200 <= r.status < 300:
                msg = ''
                try: msg = (json.loads(raw).get('message') or json.loads(raw).get('details') or '')[:200]
                except (ValueError, AttributeError): pass
                raise Problem(f'Portainer {method} {path.split("?")[0]}: HTTP {r.status}' + (f' ({msg})' if msg else ''))
            return json.loads(raw) if raw else None
        except (OSError, http.client.HTTPException) as e:
            raise Problem(f'Portainer {method} {path.split("?")[0]} failed ({friendly(e)})')
        except ValueError as e:
            if isinstance(e, Problem): raise
            raise Problem('Portainer sent an answer that is not JSON. Is this the Portainer address?')
        finally: c.close()

    # ---- read
    def version(self):
        for path in ('/system/status', '/status'):
            try:
                d = self.call(path, auth=False)
                if isinstance(d, dict) and d.get('Version'): return str(d['Version'])[:40]
            except Problem as e:
                if 'HTTP 404' not in str(e): raise
        raise Problem('This address does not answer like Portainer 2.x (no /api/system/status)')

    def inventory(self):
        me = self.call('/users/me')
        need(isinstance(me, dict), 'Unexpected Portainer answer for the token\'s user')
        envs = self.call('/endpoints'); need(isinstance(envs, list), 'Unexpected Portainer environment list')
        stacks = self.call('/stacks'); need(isinstance(stacks, list), 'Unexpected Portainer stack list')
        env_rows = [dict(id=e['Id'], name=str(e.get('Name', ''))[:80], type=ENV_TYPES[e.get('Type')], up=e.get('Status') == 1)
                    for e in envs if isinstance(e, dict) and type(e.get('Id')) is int and e.get('Type') in ENV_TYPES]
        ids = {e['id'] for e in env_rows}
        st_rows = [dict(id=s['Id'], name=str(s['Name'])[:80], environment=s['EndpointId'], running=s.get('Status') == 1)
                   for s in stacks if isinstance(s, dict) and type(s.get('Id')) is int and s.get('Type') == 2 and s.get('EndpointId') in ids and isinstance(s.get('Name'), str)]
        return dict(checked=time.time(), version=self.version(), user=str(me.get('Username', ''))[:80], admin=me.get('Role') == 1,
                    environments=sorted(env_rows, key=lambda e: e['name'].lower()), stacks=sorted(st_rows, key=lambda s: s['name'].lower()))

    def env_id(self, name):
        rows = self.call('/endpoints'); need(isinstance(rows, list), 'Unexpected Portainer environment list')
        m = [e['Id'] for e in rows if isinstance(e, dict) and str(e.get('Name', '')).split('.')[0].lower() == str(name).split('.')[0].lower()]
        need(len(m) == 1, f'Portainer has {"no" if not m else "more than one"} environment named {name}')
        return m[0]

    def stacks(self, env):
        rows = self.call('/stacks'); need(isinstance(rows, list), 'Unexpected Portainer stack list')
        return {s['Name']: s for s in rows if isinstance(s, dict) and s.get('EndpointId') == env and s.get('Type') == 2}

    def containers(self, env, project):
        q = urllib.parse.urlencode({'all': '1', 'filters': json.dumps({'label': ['com.docker.compose.project=' + project]})})
        rows = self.call(f'/endpoints/{int(env)}/docker/containers/json?{q}'); need(isinstance(rows, list), 'Unexpected Docker container list from Portainer')
        live = {}; running = {}
        for c in rows:
            labels = c.get('Labels') or {}; svc = labels.get('com.docker.compose.service') or (c.get('Names') or ['?'])[0]
            if labels.get('com.docker.compose.project') != project: continue
            if c.get('State') not in ('exited', 'dead', 'created'): live[svc] = live.get(svc, 0) + 1
            if c.get('State') == 'running': running[svc] = running.get(svc, 0) + 1
        return live, running

    def stack_action(self, stack, env, action):
        need(action in ('start', 'stop'), 'Invalid stack action')
        self.call(f'/stacks/{int(stack)}/{action}?endpointId={int(env)}', 'POST', timeout=120)


def friendly(e):
    s = str(e)
    if isinstance(e, ssl.SSLError): return 'TLS error: ' + (getattr(e, 'reason', None) or s)[:80]
    if 'Name or service not known' in s or 'nodename nor servname' in s or 'No address associated' in s: return 'name not found'
    if isinstance(e, ConnectionRefusedError): return 'connection refused'
    if isinstance(e, TimeoutError) or 'timed out' in s: return 'timed out'
    if isinstance(e, OSError) and e.errno == 113: return 'no route to host'
    return type(e).__name__


def portainer_test(d):
    """Wizard step: check an address and token. Returns what Portainer shows, or the certificate to trust."""
    url = clean_url(d.get('url')); token = d.get('token')
    need(isinstance(token, str) and TOKEN.fullmatch(token.strip()), 'Paste the access token (it usually starts with ptr_)')
    pin = d.get('pin') or None
    need(pin is None or isinstance(pin, str) and FPR.fullmatch(pin), 'Invalid certificate fingerprint')
    p = Portainer(url, token.strip(), pin)
    inv = p.inventory()
    return dict(url=url, pin=pin, inventory=inv)


def portainer_save(d, actor):
    r = portainer_test(d)
    _write(PORTAINER, dict(url=r['url'], token=d['token'].strip(), pin=r['pin'], added=time.time(), added_by=actor, inventory=r['inventory']))
    return r


def portainer_refresh():
    s = portainer_settings(); need(s, 'Portainer is not connected')
    inv = Portainer(s['url'], s['token'], s.get('pin')).inventory()
    s['inventory'] = inv; _write(PORTAINER, s); return inv


def portainer_public():
    s = portainer_settings()
    if not s: return dict(configured=False)
    return dict(configured=True, url=s.get('url'), pinned=pretty(s['pin']) if s.get('pin') else None, added=s.get('added'), added_by=s.get('added_by'), inventory=s.get('inventory') or {})


def read_legacy(path):
    """HyperX Ops' /etc/hyperx-rmm/patch-dependencies.json (root-only), checked as Patch Center 1.5.0 did."""
    st = path.stat()
    need(st.st_uid == LEGACY_UID and st.st_mode & 0o077 == 0, 'it must be root-owned with mode 0600')
    d = json.loads(path.read_text())
    need(isinstance(d, dict) and isinstance(d.get('host'), str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}', d['host']), 'invalid host')
    d['portainer_url'] = clean_url(d.get('portainer_url', ''))
    stacks = d.get('stacks')
    need(isinstance(stacks, dict) and 1 <= len(stacks) <= 8 and all(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}', k) and isinstance(v, dict) and all(isinstance(v.get(x), str) and v[x] for x in ('mount', 'share', 'probe')) for k, v in stacks.items()), 'invalid stacks')
    for k in ('smb', 'docker_host', 'share_server'): need(isinstance(d.get(k), str) and 0 < len(d[k]) <= 253, k + ' missing')
    need(isinstance(d.get('token'), str) and TOKEN.fullmatch(d['token']), 'invalid Portainer token')
    d['host'] = d['host'].split('.')[0].upper()
    return d


# ---------------------------------------------------------------------------------------------- Docker hosts
PROBE = r"""command -v docker >/dev/null 2>&1 || { echo 'HXERR Docker is not installed on this device (no docker command)'; exit 3; }
v=$(docker version --format '{{.Server.Version}}' 2>&1) || { echo "HXERR The Docker engine does not answer: $(printf %s "$v" | tail -n 1)"; exit 4; }
echo "HXVERSION $v"
echo "HXCOMPOSE $(docker compose version --short 2>/dev/null || true)"
docker ps -a --format 'HXC {{.Names}}	{{.State}}	{{.Image}}	{{.Label "com.docker.compose.project"}}' | head -n 300
"""


def parse_probe(out):
    err = next((ln[6:].strip() for ln in out.splitlines() if ln.startswith('HXERR ')), None)
    if err: raise Problem(err)
    version = next((ln[10:].strip() for ln in out.splitlines() if ln.startswith('HXVERSION ')), '')
    need(version, 'Docker did not report its version: ' + (out.strip().splitlines() or ['no output'])[-1][:200])
    compose = next((ln[10:].strip() for ln in out.splitlines() if ln.startswith('HXCOMPOSE ')), '')
    rows = []
    for ln in out.splitlines():
        if not ln.startswith('HXC '): continue
        parts = ln[4:].split('\t')
        if len(parts) < 4 or not CONTAINER.fullmatch(parts[0]): continue
        rows.append(dict(name=parts[0], state=parts[1][:20], image=parts[2][:120], project=parts[3][:80] if parts[3] and CONTAINER.fullmatch(parts[3]) else ''))
    return dict(version=version[:40], compose=compose[:40], containers=sorted(rows, key=lambda r: (r['project'] or '~', r['name']))[:MAX_CONTAINERS])


def docker_check(host, kinds, broker):
    """Run the read-only probe on an enrolled Linux agent through the Script Library path."""
    need(isinstance(host, str) and HOST.fullmatch(host), 'Choose a device')
    need(kinds.get(host) == 'linux', f'{host} is not an enrolled Linux agent. Docker hosts must be Linux devices with the HyperX agent.')
    d = broker({'op': 'run', 'host': host, 'name': 'Integrations: check Docker', 'shell': 'bash', 'body': PROBE, 'timeout': 60,
                'actor': 'Integrations', 'target': 'Docker host check'}, 300)
    out = d.get('output') or ''
    if d.get('state') not in ('success', 'failed'): raise Problem(d.get('message') or 'The check did not run on ' + host)
    return dict(parse_probe(out), checked=time.time())


def docker_add(host, kinds, broker, actor):
    info = docker_check(host, kinds, broker)
    s = docker_settings(); hosts = s.setdefault('hosts', {})
    need(host in hosts or len(hosts) < MAX_HOSTS, f'At most {MAX_HOSTS} Docker hosts')
    old = hosts.get(host) or {}
    hosts[host] = dict(info, added=old.get('added') or time.time(), added_by=old.get('added_by') or actor)
    _write(DOCKER, s); return hosts[host]


CONTAINER_ACTIONS = {'restart': 'Restart', 'start': 'Start', 'stop': 'Stop'}


def docker_container(host, name, action, kinds, broker, actor):
    """Restart, start or stop one container of a Docker host, then read the host again. Returns the host's new state."""
    hosts = docker_settings().get('hosts', {})
    need(host in hosts, f'{host} is not a Docker host')
    need(action in CONTAINER_ACTIONS, 'Choose restart, start or stop')
    need(isinstance(name, str) and CONTAINER.fullmatch(name), 'Choose a container')
    need(any(c.get('name') == name for c in hosts[host].get('containers') or []), f'{name} is not a container on {host}; check the host again')
    need(kinds.get(host) == 'linux', f'{host} is no longer an enrolled Linux agent')
    body = ('out=$(docker %s -- %s 2>&1) || { echo "HXERR $(printf %%s "$out" | tail -n 1)"; exit 5; }\n' % (action, shlex.quote(name))) + PROBE
    d = broker({'op': 'run', 'host': host, 'name': f'Integrations: {action} container {name}', 'shell': 'bash', 'body': body,
                'timeout': 120, 'actor': actor, 'target': f'Docker container {name}'}, 300)
    if d.get('state') not in ('success', 'failed'): raise Problem(d.get('message') or 'The action did not run on ' + host)
    info = parse_probe(d.get('output') or '')
    s = docker_settings(); old = s.setdefault('hosts', {}).get(host)
    if old is not None:
        s['hosts'][host] = dict(old, **info, checked=time.time()); _write(DOCKER, s)
    now = next((c for c in info['containers'] if c['name'] == name), None)
    return dict(host=host, container=name, action=action, state=now['state'] if now else 'gone')


def docker_remove(host):
    s = docker_settings(); need(host in s.get('hosts', {}), 'Not a Docker host')
    del s['hosts'][host]; _write(DOCKER, s)


def docker_public():
    return dict(hosts=docker_settings().get('hosts', {}))


# ---------------------------------------------------------------------------------------------- web
def start_enterprise(C, log):
    """Background work of the enterprise integrations (each does nothing until it is set up)."""
    siem_export.start(log); ticketing.start(log); intune_sync.start(C.registered, log); appliance_integrations.start(log, C.registered); hyperv_integration.start(log, C.registered); m365_health.start(log)


def web(h, post, path, actor, C, broker, in_use, log):
    """Served by hxcommand under /updates/command/integrations/ after its private-network, workstation and sign-in checks.
    broker(req, timeout): the Remote broker's action socket. in_use(kind, name): actions that use a connection."""
    prefix = C.PREFIX + 'integrations/'; sub = path[len(prefix):]
    files = {'': ('integrations.html', 'text/html; charset=utf-8'), 'integrations.js': ('integrations.js', 'application/javascript'), 'integrations.css': ('integrations.css', 'text/css'),
             'integrations-storage.js': ('integrations-storage.js', 'application/javascript'), 'integrations-vuln.js': ('integrations-vuln.js', 'application/javascript'), 'integrations-ups.js': ('integrations-ups.js', 'application/javascript'),
             'integrations-enterprise.js': ('integrations-enterprise.js', 'application/javascript'), 'integrations-appliances.js': ('integrations-appliances.js', 'application/javascript'), 'integrations-hyperv.js': ('integrations-hyperv.js', 'application/javascript'), 'integrations-m365.js': ('integrations-m365.js', 'application/javascript')}
    if not post and sub in files:
        f, mime = files[sub]; h.reply(200, (C.APP / f).read_bytes(), mime); return
    if h.headers.get('X-HX-Integrations') != '1': raise ValueError('Request guard missing')
    who = actor['user'] + ' @ ' + h.headers.get('X-HX-Client', '?')
    try:
        if not post and sub == 'api/state':
            kinds = C.registered()
            agents = [dict(name=n, kind=k) for n, k in sorted(kinds.items()) if k == 'linux']
            h.reply(200, dict(version=VERSION, portainer=portainer_public(), docker=docker_public(), agents=agents, vuln=vuln_settings.public(), ups=ups_integration.state(kinds), siem=siem_export.public(), tickets=ticketing.public(), intune=intune_sync.public(), appliances=appliance_integrations.public(), hyperv=hyperv_integration.public(kinds), m365=m365_health.public(), **storage_integrations.state())); return
        if not post and sub == 'api/apps': h.reply(200, hxappdir.load()); return  # Application directory (editor and page)
        if not (post and sub.startswith('api/')): raise ValueError('Unknown route')
        if h.headers.get('Origin') != 'https://' + C.HOST: raise ValueError('Invalid origin')
        d = h.data(262144 if sub == 'api/apps/save' else 8192); r = sub[4:]
        if r == 'apps/save':
            try: out = hxappdir.save(d.get('links'), who)
            except hxappdir.Invalid as e: raise Problem(str(e))
            log(who, f'Application directory saved: {len(out["links"])} applications'); h.reply(200, out); return
        if r.startswith(('synology/', 'mirror/')): storage_integrations.web(h, r, d, who, log); return  # Phase 5: Synology, package mirror
        if r.startswith('vuln/'): vuln_settings.web(h, r, d, who, log); return  # HX VULNERABILITY INTELLIGENCE 1.0
        if r.startswith('checks/'): check_settings.web(h, r, d, who, log); return  # HX CONFIG CHECKS 1.0
        if r.startswith('ups/'): ups_integration.web(h, r[4:], d, who, C.registered()); return  # UPS (NUT)
        if r.startswith('siem/'): siem_export.web(h, r[5:], d, who, log); return  # SIEM export (syslog, CEF or JSON)
        if r.startswith('tickets/'): ticketing.web(h, r[8:], d, who, log); return  # Jira, ServiceNow, Zendesk, webhook
        if r.startswith('intune/'): intune_sync.web(h, r[7:], d, who, log, C.registered()); return  # Intune and Entra ID (read only)
        if r.startswith('appliances/'): appliance_integrations.web(h, r[11:], d, who, log); return  # Home Assistant, OPNsense, pfSense, UniFi, TrueNAS
        if r.startswith('hyperv/'): hyperv_integration.web(h, r[7:], d, who, log, C.registered()); return  # Hyper-V (agent reports, read only)
        if r.startswith('m365/'): m365_health.web(h, r[5:], d, who, log); return  # Microsoft 365 tenant health (read only)
        if r == 'portainer/test': out = portainer_test(d)
        elif r == 'portainer/save':
            out = portainer_save(d, who); log(who, 'Portainer connected: ' + out['url'])
        elif r == 'portainer/refresh': out = dict(inventory=portainer_refresh())
        elif r == 'portainer/remove':
            used = in_use('portainer', None)
            need(not used, 'These patching actions use Portainer steps; remove those steps first: ' + ', '.join(used[:5]))
            PORTAINER.unlink(missing_ok=True); out = dict(ok=True); log(who, 'Portainer disconnected')
        elif r == 'docker/container':
            host = d.get('host'); need(isinstance(host, str) and HOST.fullmatch(host), 'Choose a device')
            out = docker_container(host, d.get('container'), d.get('action'), C.registered(), broker, who)
            log(who, f'Docker container {out["container"]} on {host}: {out["action"]} ({out["state"]} now)')
        elif r in ('docker/check', 'docker/add', 'docker/remove'):
            host = d.get('host'); need(isinstance(host, str) and HOST.fullmatch(host), 'Choose a device')
            if r == 'docker/check': out = docker_check(host, C.registered(), broker)
            elif r == 'docker/add': out = docker_add(host, C.registered(), broker, who); log(who, 'Docker host added: ' + host)
            else:
                used = in_use('docker', host)
                need(not used, f'These patching actions use Docker steps on {host}; remove those steps first: ' + ', '.join(used[:5]))
                docker_remove(host); out = dict(ok=True); log(who, 'Docker host removed: ' + host)
        else: raise ValueError('Unknown route')
        h.reply(200, out)
    except Problem as e:
        h.reply(400, dict(error=str(e), **e.detail))
