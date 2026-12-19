#!/usr/bin/env python3
"""Cloudflare Tunnel: reach HyperX RMM from the internet without opening a port, behind Cloudflare Access.

HyperX RMM normally answers only the private administrator networks, and every service refuses requests that
carry Cloudflare headers. With the tunnel turned on (Integrations › Cloudflare Tunnel, or this command), one more
way in is accepted, and only this one:

  browser ── [Cloudflare Access] ── Cloudflare ── cloudflared on this server ── Nginx Proxy Manager
                                                   (127.0.0.1)                   (same proxy host)

Two modes. Without Cloudflare Access (access: false) the dashboard and the client portal are public: only the
HyperX RMM sign-in (and two-factor) protects them. With Cloudflare Access, the checks below apply as well.

- cloudflared runs as hyperx-rmm-tunnel.service with the tunnel token from /etc/hyperx-rmm/tunnel/token.env
  (root, 0600). The token is never written anywhere else and never shown again.
- Nginx Proxy Manager lets requests with Cloudflare headers through only when they come from cloudflared on this
  server (127.0.0.1); it then passes the visitor's address (CF-Connecting-IP) as X-HX-Client.
- Behind Cloudflare Access, every service checks, on every request, the Cloudflare Access token (Cf-Access-Jwt-Assertion: RS256, signed by
  the team's current keys, for this Access application's AUD tag, not expired) with edge_client() below. Without a
  valid token the request is refused, whatever its address. The normal HyperX RMM sign-in (and two-factor) follows.
- The client portal (/portal/) may optionally skip Cloudflare Access, so customers sign in with their portal account.
- Agents and their downloads never use the tunnel: they keep their SSH channel and the agent networks.

Files (no secrets except the token):
  /etc/hyperx-rmm/tunnel.json          enabled, access, team, aud, portal_open, since (root, 0644)
  /etc/hyperx-rmm/tunnel/keys.json     the team's Access signing keys, refreshed hourly (root, 0644)
  /etc/hyperx-rmm/tunnel/token.env     TUNNEL_TOKEN=... (root, 0600)

  hyperx-rmm-tunnel status
  hyperx-rmm-tunnel setup --no-access                             reads the tunnel token from standard input
  hyperx-rmm-tunnel setup --team NAME --aud TAG [--portal-open]   the same, behind Cloudflare Access
  hyperx-rmm-tunnel disable
  hyperx-rmm-tunnel keys                refresh the Access signing keys (hyperx-rmm-tunnel-keys.timer)
"""
import argparse, base64, hashlib, hmac, ipaddress, json, os, pathlib, re, secrets, shutil, subprocess, sys, tempfile, time
import urllib.error, urllib.request

ETC = pathlib.Path(os.environ.get('HXRMM_ETC', '/etc/hyperx-rmm'))
VAR = pathlib.Path(os.environ.get('HXRMM_VAR', '/var/lib/hyperx-rmm'))
OPT = pathlib.Path(os.environ.get('HXRMM_OPT', '/opt/hyperx-rmm'))
CONF = ETC / 'tunnel.json'
DIR = ETC / 'tunnel'
KEYS = DIR / 'keys.json'
TOKEN = DIR / 'token.env'
UNIT = 'hyperx-rmm-tunnel.service'
OWN_UNIT = 'cloudflared.service'          # what 'cloudflared service install' creates
TIMER = 'hyperx-rmm-tunnel-keys.timer'
METRICS = '127.0.0.1:20241'          # cloudflared --metrics; /ready answers 200 once a connection to Cloudflare is up
LOOPBACK = '127.0.0.1'               # where cloudflared connects to Nginx Proxy Manager from
SKEW = 60                            # seconds of clock difference accepted on exp and nbf
APT_KEY = 'https://pkg.cloudflare.com/cloudflare-main.gpg'
APT_KEYRING = pathlib.Path('/usr/share/keyrings/cloudflare-main.gpg')
APT_LIST = pathlib.Path('/etc/apt/sources.list.d/cloudflared.list')
APT_LINE = 'deb [signed-by=/usr/share/keyrings/cloudflare-main.gpg] https://pkg.cloudflare.com/cloudflared any main\n'
TEAM = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z')
AUD = re.compile(r'[0-9a-f]{64}\Z')
# DigestInfo prefix of SHA-256 for RSASSA-PKCS1-v1_5 (RFC 8017, section 9.2)
SHA256_INFO = bytes.fromhex('3031300d060960864801650304020105000420')


class Invalid(ValueError):
    pass


# ------------------------------------------------------------------------------------------------- settings

def team_name(value):
    """The Zero Trust team name, from 'example', 'example.cloudflareaccess.com' or its https URL."""
    v = str(value or '').strip().lower()
    v = re.sub(r'^https?://', '', v).split('/', 1)[0]
    if v.endswith('.cloudflareaccess.com'):
        v = v[:-len('.cloudflareaccess.com')]
    if not TEAM.match(v):
        raise Invalid('Team name: enter the Zero Trust team name, such as "example" from example.cloudflareaccess.com')
    return v


def aud_tag(value):
    v = str(value or '').strip().lower()
    if not AUD.match(v):
        raise Invalid('Application Audience (AUD) tag: copy the 64-character tag from the Access application')
    return v


def tunnel_token(value):
    """A remotely-managed tunnel's token: base64 JSON with the account (a), tunnel id (t) and secret (s).
    Accepts the bare token or the whole 'cloudflared service install <token>' command that Cloudflare shows."""
    v = str(value or '').strip().split()
    v = v[-1] if v else ''
    if not re.fullmatch(r'[A-Za-z0-9+/_=-]{60,1000}', v):
        raise Invalid('Tunnel token: paste the token, or the whole "cloudflared service install ..." command')
    try:
        d = json.loads(base64.b64decode(v + '=' * (-len(v) % 4), altchars=b'-_' if ('-' in v or '_' in v) else None))
        ok = isinstance(d, dict) and all(isinstance(d.get(k), str) and d.get(k) for k in ('a', 't', 's'))
    except (ValueError, TypeError):
        ok = False
    if not ok:
        raise Invalid('Tunnel token: this is not a Cloudflare Tunnel token')
    return v


_cache = {}


def _cached(path, parse):
    """Read a small JSON file once per change (services call this on every request)."""
    try:
        st = path.stat()
    except OSError:
        _cache.pop(path, None)
        return None
    sig = (st.st_mtime_ns, st.st_size, st.st_ino)
    hit = _cache.get(path)
    if hit and hit[0] == sig:
        return hit[1]
    try:
        value = parse(json.loads(path.read_text()))
    except (OSError, ValueError, TypeError, KeyError):
        value = None
    _cache[path] = (sig, value)
    return value


def _conf(d):
    if not isinstance(d, dict) or d.get('enabled') is not True:
        return None
    if d.get('access') is False:   # no Cloudflare Access: everyone reaches the sign-in pages
        return {'access': False, 'team': '', 'aud': '', 'portal_open': True}
    return {'access': True, 'team': team_name(d['team']), 'aud': aud_tag(d['aud']), 'portal_open': d.get('portal_open') is True}


def _keys(d):
    out = {}
    for k in (d.get('keys') or [])[:16]:
        if k.get('kty') == 'RSA' and isinstance(k.get('kid'), str) and k.get('alg', 'RS256') == 'RS256':
            n, e = _int(k['n']), _int(k['e'])
            if n.bit_length() >= 2048 and e in (3, 65537):
                out[k['kid']] = (n, e)
    return out


def settings():
    """The tunnel settings when the tunnel is on, else None."""
    return _cached(CONF, _conf)


# ---------------------------------------------------------------------------------------- Access token check

def _b64(s):
    s = s.encode('ascii') if isinstance(s, str) else s
    return base64.urlsafe_b64decode(s + b'=' * (-len(s) % 4))


def _int(s):
    return int.from_bytes(_b64(s), 'big')


def rsa_ok(n, e, message, signature):
    """RSASSA-PKCS1-v1_5 with SHA-256: the whole encoded block is compared, so no parsing shortcuts are possible."""
    k = (n.bit_length() + 7) // 8
    if len(signature) != k:
        return False
    s = int.from_bytes(signature, 'big')
    if s >= n:
        return False
    em = pow(s, e, n).to_bytes(k, 'big')
    t = SHA256_INFO + hashlib.sha256(message).digest()
    if k < len(t) + 11:
        return False
    expected = b'\x00\x01' + b'\xff' * (k - len(t) - 3) + b'\x00' + t
    return hmac.compare_digest(em, expected)


def verify(token, keys, team, aud, now=None):
    """The claims of a valid Cloudflare Access token for this application, else None."""
    try:
        if not isinstance(token, str) or len(token) > 8192 or token.count('.') != 2:
            return None
        h, p, s = token.split('.')
        head = json.loads(_b64(h))
        if head.get('alg') != 'RS256' or head.get('kid') not in keys:
            return None
        n, e = keys[head['kid']]
        if not rsa_ok(n, e, (h + '.' + p).encode('ascii'), _b64(s)):
            return None
        c = json.loads(_b64(p))
        now = time.time() if now is None else now
        auds = c.get('aud') if isinstance(c.get('aud'), list) else [c.get('aud')]
        if c.get('iss') != f'https://{team}.cloudflareaccess.com' or aud not in auds:
            return None
        if not isinstance(c.get('exp'), (int, float)) or now > c['exp'] + SKEW:
            return None
        if isinstance(c.get('nbf'), (int, float)) and now < c['nbf'] - SKEW:
            return None
        return c
    except (ValueError, TypeError, KeyError, AttributeError, UnicodeError):
        return None


def _all(headers, name):
    for getter in ('get_all', 'getall'):
        f = getattr(headers, getter, None)
        if f:
            try:
                return [str(v) for v in (f(name) or [])]
            except KeyError:
                return []
    v = headers.get(name) if hasattr(headers, 'get') else None
    return [] if v is None else [str(v)]


def edge_client(peer, headers, proxy, host, portal=False):
    """The visitor's address when this request came through the Cloudflare Tunnel and may be served; else None.

    peer: the TCP peer (Nginx Proxy Manager); proxy and host: hxsettings.PROXY and OPS_HOST. portal: the request is for
    the client portal, which may skip Cloudflare Access when the administrator chose so."""
    try:
        c = settings()
        if not c or str(peer) != str(proxy):
            return None
        hosts = _all(headers, 'Host')
        if len(hosts) != 1 or hosts[0].lower() != str(host).lower():
            return None
        transport, client, edge = _all(headers, 'X-HX-Transport'), _all(headers, 'X-HX-Client'), _all(headers, 'CF-Connecting-IP')
        if transport != [LOOPBACK] or len(client) != 1 or edge != client:
            return None
        address = ipaddress.ip_address(client[0].strip())
        if address.is_loopback or address.is_unspecified:
            return None
        if not c['access'] or (portal and c['portal_open']):
            return str(address)
        token = _all(headers, 'Cf-Access-Jwt-Assertion')
        keys = _cached(KEYS, _keys)
        if len(token) != 1 or not keys or not verify(token[0], keys, c['team'], c['aud']):
            return None
        return str(address)
    except (ValueError, TypeError):
        return None


def nginx_values():
    """Placeholders for packaging/npm/*.conf.tmpl, by the tunnel state (used by npm_api.render)."""
    guard = ['if ($http_cf_connecting_ip != "") { return 403; }', 'if ($http_cf_connecting_ipv6 != "") { return 403; }',
             'if ($http_cf_ray != "") { return 403; }', 'if ($http_cf_visitor != "") { return 403; }',
             'if ($http_cf_worker != "") { return 403; }', 'if ($http_true_client_ip != "") { return 403; }',
             'if ($http_cf_access_jwt_assertion != "") { return 403; }']
    if not settings():
        return {'{{EDGE_GUARD}}': '\n    '.join(guard), '{{HX_CLIENT}}': '$remote_addr', '{{ALLOW_TUNNEL}}': ''}
    # Cloudflare headers are accepted only from cloudflared on this server; the services then check the Access token.
    marks = ['if ($%s != "") { set $hx_edge "e"; }' % v for v in
             ('http_cf_connecting_ip', 'http_cf_connecting_ipv6', 'http_cf_ray', 'http_cf_visitor', 'http_cf_worker',
              'http_true_client_ip', 'http_cf_access_jwt_assertion')]
    lines = ['# HX CLOUDFLARE TUNNEL 1.0: Cloudflare headers only from cloudflared on this server (hyperx-rmm-tunnel)',
             'set $hx_edge "";', 'set $hx_client $remote_addr;', *marks,
             'if ($realip_remote_addr != "%s") { set $hx_edge "${hx_edge}x"; }' % LOOPBACK,
             'if ($hx_edge = "ex") { return 403; }',
             'if ($hx_edge = "e") { set $hx_client $http_cf_connecting_ip; }']
    return {'{{EDGE_GUARD}}': '\n    '.join(lines), '{{HX_CLIENT}}': '$hx_client', '{{ALLOW_TUNNEL}}': 'allow %s;' % LOOPBACK}


# ------------------------------------------------------------------------------------------- root actions

def _write(path, text, mode):
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix='.' + path.name + '.')
    try:
        with os.fdopen(fd, 'wb' if isinstance(text, bytes) else 'w') as f:
            os.fchmod(f.fileno(), mode)
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        pathlib.Path(tmp).unlink(missing_ok=True)
        raise


def _fetch(url, limit=1024 * 1024, timeout=20):
    req = urllib.request.Request(url, headers={'User-Agent': 'HyperX-RMM'})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = r.read(limit + 1)
    if len(data) > limit:
        raise RuntimeError(url + ' answered too much data')
    return data


def refresh_keys(team, fetch=_fetch):
    """Download the team's Access signing keys. Raises RuntimeError with a readable reason."""
    url = f'https://{team}.cloudflareaccess.com/cdn-cgi/access/certs'
    try:
        d = json.loads(fetch(url))
    except urllib.error.HTTPError as e:
        raise RuntimeError(f'Cloudflare Access answered {e.code} for the team "{team}". Check the team name.') from None
    except (urllib.error.URLError, OSError) as e:
        raise RuntimeError(f'Could not reach {team}.cloudflareaccess.com: {getattr(e, "reason", e)}') from None
    except ValueError:
        raise RuntimeError(f'{team}.cloudflareaccess.com did not answer with signing keys') from None
    if not _keys(d):
        raise RuntimeError(f'{team}.cloudflareaccess.com listed no usable signing keys')
    _write(KEYS, json.dumps({'team': team, 'fetched': int(time.time()), 'keys': d['keys']}, indent=2) + '\n', 0o644)
    return len(_keys(d))


def cloudflared_version(runner=subprocess.run):
    exe = shutil.which('cloudflared')
    if not exe:
        return ''
    try:
        out = runner([exe, '--version'], capture_output=True, text=True, timeout=20).stdout
    except (OSError, subprocess.SubprocessError):
        return ''
    m = re.search(r'(\d{4}\.\d+\.\d+)', out or '')
    return m.group(1) if m else 'unknown'


def install_cloudflared(runner=subprocess.run, fetch=_fetch):
    """cloudflared from Cloudflare's own Debian repository (it is kept up to date with the system's updates)."""
    if cloudflared_version(runner):
        return False
    _write(APT_KEYRING, fetch(APT_KEY, limit=64 * 1024), 0o644)
    _write(APT_LIST, APT_LINE, 0o644)
    env = dict(os.environ, DEBIAN_FRONTEND='noninteractive')
    for cmd in (['apt-get', 'update', '-o', 'Dir::Etc::sourcelist=' + str(APT_LIST), '-o', 'Dir::Etc::sourceparts=-',
                 '-o', 'APT::Get::List-Cleanup=0'],
                ['apt-get', 'install', '-y', '--no-install-recommends', 'cloudflared']):
        r = runner(cmd, capture_output=True, text=True, timeout=600, env=env)
        if r.returncode:
            raise RuntimeError('Could not install cloudflared: ' + ((r.stderr or r.stdout or '')[-300:]).strip())
    return True


def ready(fetch=_fetch):
    try:
        fetch(f'http://{METRICS}/ready', limit=4096, timeout=3)
        return True
    except (OSError, urllib.error.URLError, RuntimeError):
        return False


def _publish():
    """Render the proxy host's locations again (they read the tunnel state through npm_api.render)."""
    sys.path.insert(0, str(OPT / 'common'))
    import hxnetworks
    c = hxnetworks.current(ETC)
    hxnetworks.publish_proxy(c['admin'], c['agents'], ETC, OPT)


def _save_conf(d):
    _write(CONF, json.dumps(d, indent=2) + '\n', 0o644)
    _cache.pop(CONF, None)


def read_conf():
    try:
        d = json.loads(CONF.read_text())
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def setup(team, aud, token=None, portal_open=False, step=print, runner=subprocess.run, publish=_publish,
          fetch=_fetch, wait=30, access=True):
    """Turn the tunnel on, or change its settings. token may be None to keep the saved one. access=False publishes
    the sign-in pages to everyone: only the HyperX RMM sign-in protects them."""
    team, aud = (team_name(team), aud_tag(aud)) if access else ('', '')
    token = tunnel_token(token) if token else None
    if not token and not TOKEN.exists():
        raise Invalid('Tunnel token: paste the token of your tunnel')
    step('Install cloudflared from Cloudflare\'s package repository')
    install_cloudflared(runner, fetch)
    if access:
        step('Read the signing keys of your Cloudflare Access team')
        refresh_keys(team, fetch)
    old = read_conf()
    if token:
        step('Save the tunnel token on this server (readable by root only)')
        DIR.mkdir(mode=0o755, parents=True, exist_ok=True)
        _write(TOKEN, 'TUNNEL_TOKEN=' + token + '\n', 0o600)
    step('Let the tunnel through Nginx Proxy Manager' + (' (only with a valid Cloudflare Access token)' if access else ''))
    _save_conf({'enabled': True, 'access': bool(access), 'team': team, 'aud': aud, 'portal_open': bool(portal_open) or not access,
                'since': old.get('since') if old.get('enabled') else int(time.time())})
    try:
        publish()
    except Exception:
        _save_conf(old) if old else CONF.unlink(missing_ok=True)
        raise
    step('Start the tunnel')
    # A connector installed by hand with "cloudflared service install" would run the same tunnel twice.
    if pathlib.Path('/etc/systemd/system/' + OWN_UNIT).exists():
        runner(['systemctl', 'disable', '--now', OWN_UNIT], capture_output=True, text=True, timeout=120)
        step('Stopped the cloudflared service that was installed by hand; HyperX RMM runs the tunnel now')
    timer = ['systemctl', 'enable', '--now', TIMER] if access else ['systemctl', 'disable', '--now', TIMER]
    for cmd in (['systemctl', 'daemon-reload'], timer, ['systemctl', 'enable', UNIT], ['systemctl', 'restart', UNIT]):
        r = runner(cmd, capture_output=True, text=True, timeout=120)
        if r.returncode:
            raise RuntimeError(' '.join(cmd[1:]) + ' failed: ' + ((r.stderr or '')[-300:]).strip())
    for _ in range(max(1, wait)):
        if ready(fetch):
            return status(runner, fetch)
        time.sleep(1)
    raise RuntimeError('cloudflared started but has no connection to Cloudflare yet. Check that the token belongs to '
                       'this tunnel and that the server may reach the internet on port 7844 (journalctl -u ' + UNIT + ').')


def disable(step=print, runner=subprocess.run, publish=_publish):
    """Turn the tunnel off: stop cloudflared, forget the token and close the proxy rules again."""
    step('Stop the tunnel')
    for cmd in (['systemctl', 'disable', '--now', UNIT], ['systemctl', 'disable', '--now', TIMER]):
        runner(cmd, capture_output=True, text=True, timeout=120)
    TOKEN.unlink(missing_ok=True)
    step('Close Nginx Proxy Manager to Cloudflare again')
    old = read_conf()
    if old:
        _save_conf(dict(old, enabled=False))
    publish()
    return status(runner)


def status(runner=subprocess.run, fetch=_fetch):
    d = read_conf()
    try:
        k = json.loads(KEYS.read_text())
        fetched = k.get('fetched') if k.get('team') == d.get('team') else None
    except (OSError, ValueError, AttributeError):
        fetched = None
    try:
        active = runner(['systemctl', 'is-active', UNIT], capture_output=True, text=True, timeout=20).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        active = 'unknown'
    on = d.get('enabled') is True
    return {'enabled': on, 'access': d.get('access') is not False, 'team': d.get('team', ''), 'aud': d.get('aud', ''), 'portal_open': d.get('portal_open') is True,
            'since': d.get('since') if on else None, 'token_saved': TOKEN.exists(), 'service': active,
            'connected': on and active == 'active' and ready(fetch), 'keys_fetched': fetched,
            'cloudflared': cloudflared_version(runner)}


# ------------------------------------------------------------------------------------------- jobs from Update Center

def job_dir(var=VAR):
    return var / 'update-center' / 'tunnel'


def job_path(job_id, var=VAR):
    if not re.fullmatch(r'[0-9a-f]{16}', job_id or ''):
        raise Invalid('Invalid job')
    return job_dir(var) / (job_id + '.json')


def _save_job(path, job):
    _write(path, json.dumps(job, indent=2), 0o600)


def latest_job(var=VAR):
    try:
        files = sorted(job_dir(var).glob('*.json'), key=lambda p: p.stat().st_mtime, reverse=True)
        job = json.loads(files[0].read_text()) if files else None
    except (OSError, ValueError):
        return None
    return job


def start_job(action, data, operator, client, var=VAR, launch=None):
    """Called by Update Center: check the request, keep the token in a root-only file and run it in its own unit."""
    if action not in ('setup', 'disable'):
        raise Invalid('Unknown action')
    data = data if isinstance(data, dict) else {}
    job = {'action': action, 'state': 'queued', 'created': time.time(), 'operator': str(operator)[:64],
           'client': str(client)[:45], 'steps': [], 'error': ''}
    token = None
    if action == 'setup':
        job['access'] = data.get('access') is not False
        job['team'], job['aud'] = (team_name(data.get('team')), aud_tag(data.get('aud'))) if job['access'] else ('', '')
        job['portal_open'] = data.get('portal_open') is True
        token = tunnel_token(data['token']) if data.get('token') else None
        if not token and not TOKEN.exists():
            raise Invalid('Tunnel token: paste the token of your tunnel')
    running = latest_job(var)
    if running and running.get('state') in ('queued', 'running') and time.time() - running.get('created', 0) < 900:
        raise Invalid('A tunnel change is already running')
    d = job_dir(var)
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    for old in sorted(d.glob('*.json'), key=lambda p: p.stat().st_mtime)[:-10]:
        old.unlink(missing_ok=True)
    for old in d.glob('*.token'):
        old.unlink(missing_ok=True)
    job['id'] = secrets.token_hex(8)
    path = job_path(job['id'], var)
    if token:
        _write(path.with_suffix('.token'), token, 0o600)   # never in the job record, which the page reads back
    _save_job(path, job)
    cmd = ['systemd-run', '--quiet', '--collect', '--unit=hyperx-rmm-tunnel-setup-' + job['id'],
           '--description=HyperX RMM Cloudflare Tunnel change', '/usr/bin/python3', '-I', str(OPT / 'common' / 'hxtunnel.py'),
           'run', job['id']]
    r = (launch or subprocess.run)(cmd, capture_output=True, text=True, timeout=60)
    if r.returncode:
        path.unlink(missing_ok=True)
        path.with_suffix('.token').unlink(missing_ok=True)
        raise RuntimeError('Could not start the tunnel change: ' + (r.stderr or r.stdout)[-300:])
    return job


def run_job(job_id, var=VAR, **kw):
    path = job_path(job_id, var)
    job = json.loads(path.read_text())
    secret = path.with_suffix('.token')
    try:
        token = secret.read_text().strip() if secret.exists() else None
    finally:
        secret.unlink(missing_ok=True)
    job['state'] = 'running'
    _save_job(path, job)

    def step(text):
        job['steps'].append(text)
        _save_job(path, job)
    try:
        if job['action'] == 'setup':
            setup(job['team'], job['aud'], token, job.get('portal_open') is True, step=step, access=job.get('access') is not False, **kw)
        else:
            disable(step=step, **{k: v for k, v in kw.items() if k in ('runner', 'publish')})
        job['state'] = 'done'
    except Exception as e:  # every failure is shown on the page
        job['state'] = 'failed'
        job['error'] = str(e)[:500]
    job['finished'] = time.time()
    _save_job(path, job)
    return job


# ---------------------------------------------------------------------------------------------------- console

def main(argv=None):
    p = argparse.ArgumentParser(prog='hyperx-rmm-tunnel', description='Cloudflare Tunnel for HyperX RMM.')
    sub = p.add_subparsers(dest='cmd', required=True)
    sub.add_parser('status', help='show the tunnel state')
    s = sub.add_parser('setup', help='turn the tunnel on or change it; the token is read from standard input')
    s.add_argument('--no-access', action='store_true', help='no Cloudflare Access: everyone reaches the sign-in pages')
    s.add_argument('--team', help='Zero Trust team name (example for example.cloudflareaccess.com)')
    s.add_argument('--aud', help='Application Audience (AUD) tag of the Access application')
    s.add_argument('--portal-open', action='store_true', help='let /portal/ skip Cloudflare Access')
    s.add_argument('--keep-token', action='store_true', help='keep the saved tunnel token')
    sub.add_parser('disable', help='turn the tunnel off')
    sub.add_parser('keys', help='refresh the Cloudflare Access signing keys')
    r = sub.add_parser('run', help=argparse.SUPPRESS)
    r.add_argument('job')
    a = p.parse_args(argv)
    if os.geteuid() != 0:
        sys.exit('Run as root.')
    try:
        if a.cmd == 'status':
            print(json.dumps(status(), indent=2))
        elif a.cmd == 'setup':
            token = None
            if not a.keep_token:
                if sys.stdin.isatty():
                    print('Paste the tunnel token (or the "cloudflared service install ..." command), then Enter:')
                token = sys.stdin.readline()
            if not a.no_access and not (a.team and a.aud):
                p.error('give --team and --aud, or --no-access')
            print(json.dumps(setup(a.team, a.aud, token, a.portal_open, step=lambda t: print('• ' + t), access=not a.no_access), indent=2))
        elif a.cmd == 'disable':
            disable(step=lambda t: print('• ' + t))
            print('Cloudflare Tunnel is off. HyperX RMM answers only the administrator networks again.')
        elif a.cmd == 'keys':
            c = settings()
            if not c:
                return 0
            print(f'{refresh_keys(c["team"])} signing keys saved')
        elif a.cmd == 'run':
            return 0 if run_job(a.job)['state'] == 'done' else 1
    except (Invalid, RuntimeError) as e:
        sys.exit(str(e))
    return 0


if __name__ == '__main__':
    sys.exit(main())
