# HX SSL AUTOMATION 1.0.0: the Linux side of Certificate Management. Sent by the Remote broker over the managed root
# SSH trust and run once with python3 (3.6 or later, standard library only). The broker puts one line in front of this
# file: HX_ARGS = '<Base64 JSON>', the operation and its data (certificates, keys, paths), which this program reads as
# data and never runs through a shell. The answer is one line, MARK + JSON, on stdout.
#
# discover      certificates that nginx, Apache, HAProxy, lighttpd, Postfix, Dovecot, Proxmox VE, Cockpit and certbot
#               use, with the files and the names they serve. Only certificates leave the device, never keys.
# deploy        write the certificate, chain and key where the server expects them (the old files are kept as .hxbak),
#               check the server's configuration, reload it; when the check or the reload fails the old files are put
#               back and the server is reloaded again
# http01_put    an ACME HTTP-01 answer in <web root>/.well-known/acme-challenge/<token>; http01_remove deletes it
# trust_ca      the internal CA in the system trust store (update-ca-certificates or update-ca-trust); untrust_ca
import base64, glob, hashlib, json, os, re, shutil, subprocess, sys, tempfile, time

MARK = '@@HXTOOL@@'
ENV = {'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8', 'SYSTEMD_PAGER': '', 'SYSTEMD_COLORS': '0'}
CERT = re.compile(r'-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----')
KEYBLOCK = re.compile(r'-----BEGIN [A-Z ]*PRIVATE KEY-----')
MAX_FILE = 512 * 1024
FORBIDDEN = ('/proc/', '/sys/', '/dev/', '/run/', '/boot/', '/bin/', '/sbin/', '/lib', '/usr/bin/', '/usr/sbin/',
             # HX SECURITY REVIEW 1.7.0: places where a file decides who signs in, what runs or how the system starts
             '/usr/lib', '/usr/libexec/', '/usr/local/bin/', '/usr/local/sbin/', '/usr/local/lib', '/etc/passwd', '/etc/shadow',
             '/etc/group', '/etc/gshadow', '/etc/sudoers', '/etc/pam.d/', '/etc/security/', '/etc/ssh/', '/etc/systemd/',
             '/etc/init.d/', '/etc/rc', '/etc/cron', '/etc/anacrontab', '/var/spool/cron/', '/etc/profile', '/etc/bash',
             '/etc/environment', '/etc/ld.so', '/etc/modprobe.d/', '/etc/modules', '/etc/udev/', '/etc/apt/', '/etc/yum',
             '/etc/dnf/', '/etc/hyperx', '/opt/hyperx', '/var/lib/hyperx', '/etc/hxrmm', '/opt/hxrmm', '/var/lib/hxrmm', '/opt/hxagent', '/opt/hxhelp', '/var/lib/hxhelp', '/root/.ssh/', '/etc/polkit-1/', '/etc/fstab',
             '/etc/hosts', '/etc/resolv.conf', '/etc/nsswitch.conf', '/etc/login.defs', '/etc/default/')
# A file that is already there is replaced only when it holds a certificate, a key or a PFX (or is empty), so a place
# in the list can never overwrite a configuration file, a program or a user's keys.
DER = (b'\x30\x82', b'\x30\x83', b'\x30\x84')
NOT_SERVICES = ('.target', '.socket', '.mount', '.automount', '.swap', '.timer', '.path', '.slice', '.scope', '.device')
UNIT = re.compile(r'[A-Za-z0-9@_:-][A-Za-z0-9@_.:-]{0,71}\Z')
# Fixed places for servers that have one.
FIXED = {'proxmox': {'cert_path': '/etc/pve/local/pveproxy-ssl.pem', 'key_path': '/etc/pve/local/pveproxy-ssl.key'},
         'cockpit': {'cert_path': '/etc/cockpit/ws-certs.d/50-hyperx.cert', 'key_path': '/etc/cockpit/ws-certs.d/50-hyperx.key'}}
TOKEN = re.compile(r'[A-Za-z0-9_-]{16,256}\Z')


class Refused(Exception):
    pass


def need(ok, message):
    if not ok:
        raise Refused(message)


def which(name):
    return shutil.which(name, path=ENV['PATH'])


def run(args, timeout=90):
    try:
        p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, env=ENV, timeout=timeout)
    except FileNotFoundError:
        return 127, args[0] + ' is not installed'
    except subprocess.TimeoutExpired:
        return 124, args[0] + ' did not finish in time'
    return p.returncode, p.stdout.decode('utf-8', 'replace')


def text(v, n):
    return re.sub(r'[\x00-\x1f\x7f]', ' ', str(v or '')).strip()[:n]


def active(unit):
    if not which('systemctl'):
        return None
    return run(['systemctl', 'is-active', unit], 15)[1].strip() == 'active'


def read(path):
    try:
        if os.path.getsize(path) > MAX_FILE:
            return ''
        with open(path, 'r', encoding='utf-8', errors='replace') as f:
            return f.read()
    except OSError:
        return ''


def certs_in(path):
    """The certificates (never keys) in a PEM file."""
    return [m.group(0) for m in CERT.finditer(read(path))]


def sha256_of(pem):
    body = ''.join(pem.strip().splitlines()[1:-1])
    return hashlib.sha256(base64.b64decode(body)).hexdigest().upper()


# ----------------------------------------------------------------------------------------------------- discovery
def strip_comments(t):
    return '\n'.join(line.split('#', 1)[0] for line in t.splitlines())


def nginx_sites():
    """[(names, listen, cert, key, file)] from nginx -T (every included file, as nginx reads them)."""
    if not which('nginx'):
        return []
    rc, out = run(['nginx', '-T'], 60)
    if rc != 0 and 'configuration file' not in out:
        return []
    sites, cur_file = [], ''
    stack = []
    for raw in out.splitlines():
        m = re.match(r'# configuration file (.+):$', raw)
        if m:
            cur_file = m.group(1)
            continue
        line = raw.split('#', 1)[0].strip()
        if not line:
            continue
        for tok in re.findall(r'[^;{}]+[;{]|}', line):
            tok = tok.strip()
            if tok.endswith('{'):
                name = tok[:-1].strip().split()
                stack.append({'block': name[0] if name else '', 'names': [], 'listen': [], 'cert': '', 'key': '', 'file': cur_file})
            elif tok == '}':
                b = stack.pop() if stack else None
                if b and b['block'] == 'server' and b['cert']:
                    sites.append(b)
            elif stack:
                parts = tok.rstrip(';').split()
                if not parts:
                    continue
                b = next((x for x in reversed(stack) if x['block'] == 'server'), None)
                if not b:
                    continue
                if parts[0] == 'server_name':
                    b['names'] += [x for x in parts[1:] if x != '_']
                elif parts[0] == 'listen':
                    b['listen'].append(' '.join(parts[1:]))
                elif parts[0] == 'ssl_certificate' and len(parts) > 1 and not b['cert']:
                    b['cert'] = parts[1].strip('"\'')
                elif parts[0] == 'ssl_certificate_key' and len(parts) > 1 and not b['key']:
                    b['key'] = parts[1].strip('"\'')
    return sites


def apache_files():
    pats = ['/etc/apache2/sites-enabled/*', '/etc/apache2/conf-enabled/*', '/etc/apache2/apache2.conf', '/etc/httpd/conf/httpd.conf',
            '/etc/httpd/conf.d/*.conf', '/etc/apache2/vhosts.d/*.conf']
    out = []
    for p in pats:
        out += [f for f in sorted(glob.glob(p)) if os.path.isfile(f)]
    return out


def apache_sites():
    sites = []
    for f in apache_files():
        cur = None
        for line in strip_comments(read(f)).splitlines():
            s = line.strip()
            m = re.match(r'<VirtualHost\s+([^>]+)>', s, re.I)
            if m:
                cur = {'names': [], 'listen': [m.group(1).strip()], 'cert': '', 'key': '', 'chain': '', 'file': f}
                continue
            if re.match(r'</VirtualHost>', s, re.I):
                if cur and cur['cert']:
                    sites.append(cur)
                cur = None
                continue
            if cur is None:
                continue
            parts = s.split()
            if not parts:
                continue
            k = parts[0].lower()
            v = parts[1].strip('"\'') if len(parts) > 1 else ''
            if k in ('servername', 'serveralias'):
                cur['names'] += parts[1:]
            elif k == 'sslcertificatefile':
                cur['cert'] = v
            elif k == 'sslcertificatekeyfile':
                cur['key'] = v
            elif k == 'sslcertificatechainfile':
                cur['chain'] = v
    return sites


def haproxy_sites():
    out = []
    f = '/etc/haproxy/haproxy.cfg'
    section = ''
    for line in strip_comments(read(f)).splitlines():
        s = line.strip()
        m = re.match(r'(frontend|listen)\s+(\S+)', s)
        if m:
            section = m.group(2)
        if s.startswith('bind ') and ' crt ' in ' ' + s + ' ':
            parts = s.split()
            for i, p in enumerate(parts):
                if p == 'crt' and i + 1 < len(parts):
                    path = parts[i + 1]
                    files = sorted(glob.glob(os.path.join(path, '*.pem')))[:50] if os.path.isdir(path) else [path]
                    for x in files:
                        out.append({'names': [section], 'listen': [parts[1]], 'cert': x, 'key': x, 'file': f})
    return out


def lighttpd_sites():
    out = []
    for f in sorted(glob.glob('/etc/lighttpd/*.conf') + glob.glob('/etc/lighttpd/conf-enabled/*.conf')):
        t = strip_comments(read(f))
        for m in re.finditer(r'ssl\.pemfile\s*=\s*"([^"]+)"', t):
            key = re.search(r'ssl\.privkey\s*=\s*"([^"]+)"', t)
            out.append({'names': [os.path.basename(f)], 'listen': [], 'cert': m.group(1), 'key': key.group(1) if key else m.group(1), 'file': f})
    return out


def mail_sites():
    out = []
    if which('postconf'):
        rc, o = run(['postconf', '-h', 'smtpd_tls_cert_file', 'smtpd_tls_key_file', 'myhostname'], 20)
        lines = o.splitlines()
        if rc == 0 and len(lines) >= 2 and lines[0].strip():
            out.append({'server': 'postfix', 'names': [lines[2].strip()] if len(lines) > 2 else [], 'listen': ['smtp'], 'cert': lines[0].strip(),
                        'key': lines[1].strip(), 'file': '/etc/postfix/main.cf'})
    if which('doveconf'):
        rc, o = run(['doveconf', '-h', 'ssl_cert'], 20)
        rc2, o2 = run(['doveconf', '-h', 'ssl_key'], 20)
        if rc == 0 and o.strip().startswith('<'):
            out.append({'server': 'dovecot', 'names': [], 'listen': ['imap'], 'cert': o.strip()[1:], 'key': o2.strip()[1:] if o2.strip().startswith('<') else '',
                        'file': '/etc/dovecot/conf.d/10-ssl.conf'})
    return out


def discover(a):
    found, servers = [], []

    def add(server, s, usage=None):
        pems = certs_in(s['cert']) if s.get('cert') else []
        if not pems:
            return
        loc = '%s %s' % (server, s['cert'])
        paths = {'cert_path': s['cert']}
        if s.get('key') and s['key'] != s['cert']:
            paths['key_path'] = s['key']
        elif s.get('key') == s['cert']:
            paths = {'combined_path': s['cert']}
        if s.get('chain'):
            paths['chain_path'] = s['chain']
        found.append({'location': loc, 'kind': server, 'usage': usage or ', '.join(s.get('names') or s.get('listen') or [])[:300], 'paths': paths,
                      'pem': pems[0], 'chain_length': len(pems) - 1, 'fullchain': len(pems) > 1, 'config': s.get('file', '')})

    for name, fn, unit in (('nginx', nginx_sites, 'nginx'), ('apache', apache_sites, 'apache2' if os.path.isdir('/etc/apache2') else 'httpd'),
                           ('haproxy', haproxy_sites, 'haproxy'), ('lighttpd', lighttpd_sites, 'lighttpd')):
        try:
            sites = fn()
        except Exception:
            sites = []
        if which(name if name != 'apache' else ('apache2' if which('apache2') else 'httpd')) or sites:
            servers.append({'server': name, 'running': active(unit), 'sites': [{'names': s['names'][:20], 'cert': s['cert'], 'key': s.get('key', '')} for s in sites][:100]})
        for s in sites:
            add(name, s)
    for s in mail_sites():
        servers.append({'server': s['server'], 'running': active(s['server']), 'sites': []})
        add(s['server'], s)
    if os.path.exists('/etc/pve/local'):
        servers.append({'server': 'proxmox', 'running': active('pveproxy'), 'sites': []})
        for p, k in (('/etc/pve/local/pveproxy-ssl.pem', '/etc/pve/local/pveproxy-ssl.key'), ('/etc/pve/local/pve-ssl.pem', '/etc/pve/local/pve-ssl.key')):
            if os.path.exists(p):
                add('proxmox', {'cert': p, 'key': k, 'names': ['Proxmox VE web interface']})
                break
    if os.path.isdir('/etc/cockpit/ws-certs.d'):
        servers.append({'server': 'cockpit', 'running': active('cockpit.socket'), 'sites': []})
        for p in sorted(glob.glob('/etc/cockpit/ws-certs.d/*.cert') + glob.glob('/etc/cockpit/ws-certs.d/*.crt'))[:10]:
            key = re.sub(r'\.(cert|crt)$', '.key', p)
            add('cockpit', {'cert': p, 'key': key if os.path.exists(key) else p, 'names': ['Cockpit']})
    for p in sorted(glob.glob('/etc/letsencrypt/live/*/cert.pem'))[:100]:
        add('certbot', {'cert': p, 'names': [os.path.basename(os.path.dirname(p))]}, 'certbot (renews itself)')
    for p in sorted(glob.glob('/etc/ssl/hxrmm/*/*.pem') + glob.glob('/etc/ssl/hyperx/*/*.pem'))[:200]:   # hyperx: HyperX RMM 1.x
        if 'privkey' not in p and 'combined' not in p:
            add('hyperx', {'cert': p, 'names': [os.path.basename(os.path.dirname(p))]}, 'Installed by HX RMM')
    return {'found': found, 'servers': servers, 'platform': 'linux'}


# ------------------------------------------------------------------------------------------------------- installing
def check_path(p, what='Path'):
    need(isinstance(p, str) and p.startswith('/') and 1 < len(p) <= 255 and '\x00' not in p, what + ' must be a full path')
    need('..' not in p.split('/'), what + ' must not contain ..')
    need(not p.startswith(FORBIDDEN), what + ' is in a system folder')
    real = os.path.realpath(os.path.dirname(p))
    need(not (real + '/').startswith(FORBIDDEN) and not os.path.join(real, os.path.basename(p)).startswith(FORBIDDEN), what + ' is in a system folder')
    need(os.path.basename(p) not in ('authorized_keys', 'authorized_keys2', '.bashrc', '.profile', '.bash_profile'), what + ' is a sign-in file')
    return p


def replaceable(path):
    """True when there is no file at path yet, or the file there holds only certificate material."""
    if not os.path.lexists(path):
        return True
    if os.path.islink(path) or not os.path.isfile(path):
        return False
    with open(path, 'rb') as f:
        head = f.read(65536)
    return not head.strip() or b'-----BEGIN ' in head or head.startswith(DER)


class Files:
    """Writes files atomically, keeping the old ones (as .hxbak) until commit(); rollback() puts them back."""
    def __init__(self):
        self.done = []

    def write(self, path, data, mode, group=None):
        check_path(path)
        need(replaceable(path), '%s already exists and is not a certificate, key or PFX file; choose another path' % path)
        d = os.path.dirname(path)
        if not os.path.isdir(d):
            os.makedirs(d, 0o755 if mode != 0o600 else 0o750)
        old = os.path.exists(path)
        bak = path + '.hxbak'
        if old:
            shutil.copy2(path, bak)
        fd, tmp = tempfile.mkstemp(dir=d, prefix='.hx-')
        try:
            with os.fdopen(fd, 'wb') as f:
                f.write(data if isinstance(data, bytes) else data.encode())
            gid = -1
            if group:
                import grp
                try:
                    gid = grp.getgrnam(group).gr_gid
                except KeyError:
                    raise Refused('Group %s does not exist on the device' % group)
            os.chown(tmp, 0, gid)
            os.chmod(tmp, mode if not group or mode != 0o600 else 0o640)
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        self.done.append((path, bak if old else None))

    def rollback(self):
        for path, bak in reversed(self.done):
            try:
                if bak:
                    os.replace(bak, path)
                else:
                    os.unlink(path)
            except OSError:
                pass

    def commit(self):
        pass   # the .hxbak files stay: the previous certificate, for a manual way back


TESTS = {
    'nginx': (['nginx', '-t'], 'nginx', 'reload'),
    'apache': (['apachectl', 'configtest'], None, 'reload'),
    'haproxy': (['haproxy', '-c', '-f', '/etc/haproxy/haproxy.cfg'], 'haproxy', 'reload'),
    'lighttpd': (['lighttpd', '-tt', '-f', '/etc/lighttpd/lighttpd.conf'], 'lighttpd', 'restart'),
    'postfix': (['postfix', 'check'], 'postfix', 'reload'),
    'dovecot': (['doveconf', '-n'], 'dovecot', 'reload'),
    'proxmox': (None, 'pveproxy', 'restart'),
    'cockpit': (None, 'cockpit', 'restart'),
}


def apache_unit():
    return 'apache2' if os.path.isdir('/etc/apache2') or which('apache2') else 'httpd'


def deploy(a):
    kind = a.get('target')
    opts = a.get('options') or {}
    cert, chain, key = a.get('cert') or '', a.get('chain') or '', a.get('key') or ''
    need(CERT.match(cert.strip()) and KEYBLOCK.search(key), 'Missing certificate or key')
    full = cert.rstrip('\n') + '\n' + chain
    paths = dict(FIXED.get(kind) or {}, **{k: v for k, v in opts.items() if k.endswith('_path') and v})
    need(paths, 'No file paths for this place')
    if opts.get('reload'):   # only a service: never a target (reboot.target, poweroff.target), a socket or a mount
        unit = opts['reload']
        need(isinstance(unit, str) and UNIT.match(unit) and not unit.startswith('-') and not unit.endswith(NOT_SERVICES), 'Invalid service name')
    group = opts.get('group')
    files = Files()
    steps = []
    try:
        if kind == 'haproxy':
            files.write(check_path(paths['combined_path']), full + key, 0o600, group)
        elif kind == 'file':
            if paths.get('cert_path'):
                files.write(check_path(paths['cert_path']), full if opts.get('fullchain') else cert, 0o644, group)
            if paths.get('chain_path'):
                files.write(check_path(paths['chain_path']), chain, 0o644, group)
            if paths.get('fullchain_path'):
                files.write(check_path(paths['fullchain_path']), full, 0o644, group)
            if paths.get('key_path'):
                files.write(check_path(paths['key_path']), key, 0o600, group)
            if paths.get('combined_path'):
                files.write(check_path(paths['combined_path']), full + key, 0o600, group)
            if paths.get('pfx_path'):
                need(a.get('pfx'), 'Missing PFX')
                files.write(check_path(paths['pfx_path']), base64.b64decode(a['pfx']), 0o600, group)
                steps.append('PFX password: kept on the server (export the certificate as PFX to choose your own)')
        else:
            need(paths.get('cert_path') and paths.get('key_path'), 'Missing the certificate or key path')
            if kind == 'apache' and paths.get('chain_path'):
                files.write(check_path(paths['cert_path']), cert, 0o644, group)
                files.write(check_path(paths['chain_path']), chain, 0o644, group)
            else:
                files.write(check_path(paths['cert_path']), full, 0o644, group)
            files.write(check_path(paths['key_path']), key, 0o600, group if kind not in ('proxmox',) else None)
        steps.append('Wrote %d file%s' % (len(files.done), '' if len(files.done) == 1 else 's'))
        test, unit, how = TESTS.get(kind, (None, None, 'reload'))
        if kind == 'apache':
            unit = apache_unit()
            if not which('apachectl') and which('apache2ctl'):
                test = ['apache2ctl', 'configtest']
        if opts.get('reload'):
            unit, how = opts['reload'], 'reload'
        if test and which(test[0]):
            rc, out = run(test, 60)
            if rc != 0:
                files.rollback()
                raise Refused('The %s configuration check failed, so the old files were put back: %s' % (kind, text(out[-400:], 400)))
            steps.append('Configuration check passed')
        if unit and which('systemctl'):
            rc, out = run(['systemctl', how if how == 'restart' else 'reload-or-restart', unit], 120)
            if rc != 0:
                files.rollback()
                run(['systemctl', 'reload-or-restart', unit], 120)
                raise Refused('%s could not be reloaded, so the old files were put back: %s' % (unit, text(out[-300:], 300)))
            steps.append('%s %s' % ('Restarted' if how == 'restart' else 'Reloaded', unit))
        files.commit()
    except Refused:
        raise
    except OSError as e:
        files.rollback()
        raise Refused('Could not write the files (%s); the old ones were put back' % text(e, 200))
    first = paths.get('cert_path') or paths.get('combined_path') or paths.get('fullchain_path')
    got = sha256_of(certs_in(first)[0]) if first and certs_in(first) else sha256_of(cert)
    return {'ok': True, 'sha256': got, 'steps': steps, 'message': '; '.join(steps)}


# ---------------------------------------------------------------------------------------------------------- HTTP-01
def challenge_dir(webroot):
    check_path(webroot, 'Web root')
    need(os.path.isdir(webroot), 'The web root %s does not exist on the device' % webroot)
    return os.path.join(webroot, '.well-known', 'acme-challenge')


def http01_put(a):
    d = challenge_dir(a.get('webroot'))
    tok = a.get('token') or ''
    need(TOKEN.match(tok), 'Invalid token')
    content = a.get('content') or ''
    need(re.fullmatch(r'[A-Za-z0-9_.-]{20,600}', content), 'Invalid content')
    os.makedirs(d, 0o755, exist_ok=True)
    # The web root may belong to the web server's user: never follow a link it put there (HX SECURITY REVIEW 1.7.0)
    need(not os.path.islink(d) and not (os.path.realpath(d) + '/').startswith(FORBIDDEN), 'The challenge folder is a link; remove it')
    fd = os.open(os.path.join(d, tok), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644)
    with os.fdopen(fd, 'w') as f:
        os.fchmod(f.fileno(), 0o644)
        f.write(content)
    return {'ok': True, 'message': 'Challenge file written'}


def http01_remove(a):
    d = challenge_dir(a.get('webroot'))
    tok = a.get('token') or ''
    need(TOKEN.match(tok), 'Invalid token')
    try:
        os.unlink(os.path.join(d, tok))
    except FileNotFoundError:
        pass
    return {'ok': True, 'message': 'Challenge file removed'}


# ------------------------------------------------------------------------------------------------------- trust store
def trust_places():
    if which('update-ca-certificates') and os.path.isdir('/usr/local/share/ca-certificates'):
        return '/usr/local/share/ca-certificates', 'crt', ['update-ca-certificates']
    if which('update-ca-trust') and os.path.isdir('/etc/pki/ca-trust/source/anchors'):
        return '/etc/pki/ca-trust/source/anchors', 'pem', ['update-ca-trust', 'extract']
    if which('trust') and os.path.isdir('/etc/ca-certificates/trust-source/anchors'):
        return '/etc/ca-certificates/trust-source/anchors', 'crt', ['trust', 'extract-compat']
    raise Refused('No system trust store tool found (update-ca-certificates or update-ca-trust)')


def trust(a, remove=False):
    pem = a.get('pem') or ''
    need(CERT.fullmatch(pem.strip()), 'Invalid CA certificate')
    d, ext, cmd = trust_places()
    name = 'hyperx-' + re.sub(r'[^a-z0-9-]+', '-', (a.get('name') or 'internal-ca').lower()).strip('-')[:50] + '.' + ext
    path = os.path.join(d, name)
    if remove:
        try:
            os.unlink(path)
        except FileNotFoundError:
            return {'ok': True, 'message': 'The internal CA was not in the trust store'}
    else:
        with open(path, 'w') as f:
            f.write(pem.strip() + '\n')
        os.chmod(path, 0o644)
    rc, out = run(cmd, 120)
    need(rc == 0, '%s failed: %s' % (cmd[0], text(out[-300:], 300)))
    return {'ok': True, 'message': ('Removed from' if remove else 'Added to') + ' the system trust store (%s)' % d}


OPS = {'discover': discover, 'deploy': deploy, 'http01_put': http01_put, 'http01_remove': http01_remove,
       'trust_ca': trust, 'untrust_ca': lambda a: trust(a, True)}


def main():
    try:
        a = json.loads(base64.b64decode(HX_ARGS).decode())  # noqa: F821 (the broker defines HX_ARGS above this file)
        need(a.get('tool') == 'certs' and a.get('action') in OPS, 'This action is not available on Linux')
        answer = OPS[a['action']](a)
    except Refused as e:
        answer = {'error': str(e)}
    except Exception as e:
        answer = {'error': '%s: %s' % (type(e).__name__, text(e, 300))}
    sys.stdout.write('\n' + MARK + json.dumps(answer) + '\n')


main()
