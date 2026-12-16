#!/usr/bin/env python3
"""HyperX RMM agent provisioning helper 2.0.0 (port of HyperX Ops Proxmox 1.4.0).

The only root part of Install Agent. The Proxmox connector (user hxproxmox) asks it for two things over
/run/hyperx-provision/provision.sock (root:hxops-proxmox 0660, and the caller must be the hxproxmox user):

  installer {kind}                         -> the current signed-channel agent installer for linux or windows,
                                              built by hxagent-release's own code (release.py), but WITHOUT the shared enrollment
                                              (bootstrap) key: no enrollment secret ever goes into a VM.
  register {host, kind, public_key, vmid}  -> adds the agent identity (public key) that Install Agent created inside
                                              the VM to the Sentinel registry, exactly as a bootstrap enrollment
                                              would (same forced command, same checks, revoked hosts refused).

The private key never leaves the VM. Nothing here talks to the network.

Usage: hxprovision.py serve | status
"""
import base64, hashlib, json, os, pathlib, pwd, re, socket, socketserver, subprocess, sys, threading, time, importlib.util

VERSION = '2.0.0'
SOCK = os.getenv('HXPV_SOCK', '/run/hyperx-provision/provision.sock')
RELEASE_BASE = pathlib.Path(os.getenv('HXPV_RELEASE_BASE', '/opt/hyperx-rmm/agent-release'))      # templates, runners
CURRENT = pathlib.Path(os.getenv('HXPV_CURRENT', '/var/lib/hyperx-rmm/agent-release/current'))    # published payloads
SIGNING = pathlib.Path(os.getenv('HXPV_SIGNING', '/etc/hyperx-rmm/agent-release/signing.key'))
SENTINEL = pathlib.Path(os.getenv('HXPV_SENTINEL', '/opt/hyperx-rmm/ops/sentinel'))
SSH_DIR = pathlib.Path(os.getenv('HXPV_SSH', '/etc/ssh'))
SERVER = os.getenv('HXPV_SERVER', '')   # empty: hxsettings.SERVER_ADDRESS, as the agent release uses
CALLER = os.getenv('HXPV_CALLER', 'hxproxmox')
PLATFORMS = {'linux': ('linux-agent.py', 'linux-install.template', 'linux-run.py', 'linux-update.py'),
             'windows': ('windows-agent.ps1', 'windows-install.template', 'windows-run.ps1', 'windows-update.ps1')}
# The stock installers refuse to run when an identity exists without a bootstrap key. Install Agent creates the
# identity first and registers it, so its copy of the installer requires exactly that state instead.
EDITS = {
    'linux': [
        ('[[ ! -e $B/id_ed25519 || -e $B/bootstrap ]] || { echo "Agent identity already exists; use its update mechanism, not this installer."; exit 1; }',
         "[[ -f $B/id_ed25519 && ! -e $B/bootstrap ]] || { echo 'HyperX RMM Install Agent: the prepared agent identity is missing'; exit 1; }"),
        ("if [[ ! -f $B/id_ed25519 || -f $B/bootstrap ]]; then printf '%s' '' | base64 -d > \"$B/bootstrap\"; fi",
         '# HyperX RMM Install Agent: identity registered by the RMM server; no enrollment key in this installer.'),
    ],
    'windows': [
        ('if((Test-Path "$base\\id_ed25519") -and -not((Test-Path "$base\\bootstrap") -or (Test-Path "$base\\bootstrap.next"))){throw "Agent identity already exists; use its update mechanism, not this installer."}',
         'if(-not(Test-Path "$base\\id_ed25519") -or (Test-Path "$base\\bootstrap") -or (Test-Path "$base\\bootstrap.next")){throw \'HyperX RMM Install Agent: the prepared agent identity is missing\'}'),
        ('if(-not(Test-Path "$base\\id_ed25519") -or (Test-Path "$base\\bootstrap")){Put \'bootstrap.next\' \'\'}',
         '# HyperX RMM Install Agent: identity registered by the RMM server; no enrollment key in this installer.'),
    ],
}
RATE = []           # register calls in the last hour
RATE_LIMIT = 30
LOCK = threading.Lock()


class Error(Exception):
    pass


def need(ok, msg):
    if not ok:
        raise Error(msg)


def log(msg):
    print(msg, flush=True)


def protocol():
    """The Sentinel registry code that every other part of HyperX RMM uses (loaded fresh, so it is always the installed one)."""
    spec = importlib.util.spec_from_file_location('hx_sentinel_protocol', SENTINEL / 'protocol.py')
    m = importlib.util.module_from_spec(spec)
    sys.dont_write_bytecode = True  # read-only system; never leave a cache next to the Sentinel code
    spec.loader.exec_module(m)
    return m


def run(*args):
    return subprocess.check_output(args, timeout=30)


def b64(x):
    return base64.b64encode(x).decode('ascii')


def release_module():
    """hxagent-release's own publisher code, so Install Agent builds exactly the installer a download would get."""
    spec = importlib.util.spec_from_file_location('hx_agent_release', RELEASE_BASE / 'release.py')
    m = importlib.util.module_from_spec(spec)
    sys.dont_write_bytecode = True
    saved = sys.path[:]
    sys.path.insert(0, str(RELEASE_BASE))  # prepare_payload.render_text, next to release.py
    try:
        spec.loader.exec_module(m)
    finally:
        sys.path[:] = saved
    return m


def server_address():
    if SERVER:
        return SERVER
    import hxsettings
    return hxsettings.SERVER_ADDRESS


def pins():
    lines = []
    for p in sorted(SSH_DIR.glob('ssh_host_*_key.pub')):
        bits = p.read_text().split()
        if len(bits) >= 2:
            lines.append('%s %s %s' % (server_address(), bits[0], bits[1]))
    need(lines, 'No SSH host keys found on this server')
    return ('\n'.join(lines) + '\n').encode()


def installer(kind):
    need(kind in PLATFORMS, 'Unknown platform')
    payload = PLATFORMS[kind][0]
    try:
        rel = json.loads((CURRENT / 'release.json').read_text())
        code = (CURRENT / payload).read_bytes()
        r = release_module()
        public = r.key_material(SIGNING)[0 if kind == 'linux' else 1]
        # No enrollment (bootstrap) key: an empty one, and the edits below make the installer require the
        # identity Install Agent created and registered instead.
        text = r.build_installer(kind, code, pins(), b'', public, base=RELEASE_BASE).decode()
    except (OSError, ValueError, subprocess.SubprocessError, ImportError, AttributeError) as e:
        raise Error('The published agent release cannot be read (%s). Publish an agent release first.' % str(e)[:160])
    need(hashlib.sha256(code).hexdigest() == (rel.get('hashes') or {}).get(kind), 'The published %s agent does not match its release manifest' % kind)
    for old, new in EDITS[kind]:
        need(text.count(old) == 1, 'Installer template changed; Install Agent needs an update')
        text = text.replace(old, new)
    raw = text.encode()
    return dict(kind=kind, version=(rel.get('versions') or {}).get(kind), text=text, sha256=hashlib.sha256(raw).hexdigest(), size=len(raw))


def register(host, kind, public_key, vmid=None, actor=''):
    p = protocol()
    need(isinstance(host, str) and p.HOST.fullmatch(host), 'Host name must use only letters, digits and dashes (the agent naming rule)')
    need(kind in ('linux', 'windows'), 'Unknown platform')
    try:
        key = p.key_blob(public_key)
    except ValueError as e:
        raise Error('Invalid agent public key from the VM (%s)' % e)
    now = time.time()
    with LOCK:
        RATE[:] = [t for t in RATE if now - t < 3600]
        need(len(RATE) < RATE_LIMIT, 'Too many agent registrations in the last hour; try again later')
        RATE.append(now)
    user = pwd.getpwnam(os.getenv('HXPV_SENTINEL_USER', 'hxsentinel'))
    lock = p.HOME / '.ssh/registry.lock'
    if not lock.exists():  # created by us as root it would lock the agents' own receiver out of the registry
        try:
            fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            os.fchown(fd, user.pw_uid, user.pw_gid)
            os.close(fd)
        except FileExistsError:
            pass
    with p.locked():
        lines, agents, boots = p.registry()
        need(key not in boots, 'This key is the enrollment key; refused')
        deny = p.HOME / 'revoked.txt'
        need(not deny.exists() or host not in p.read_text(deny).splitlines(),
             '%s was revoked in HyperX RMM. Allow a replacement first (hxsentinelctl allow-replacement %s).' % (host, host))
        if host in agents:
            need(agents[host] == {'kind': kind, 'key': key},
                 '%s is already enrolled with another identity. If this VM replaces it, revoke the old one first '
                 '(hxsentinelctl revoke %s, then allow-replacement %s).' % (host, host, host))
            return dict(state='already', host=host)
        need(len(agents) < p.MAX_AGENTS, 'Agent limit reached')
        need(all(x['key'] != key for x in agents.values()), 'This identity is already enrolled under another host name')
        lines.append('restrict,command="/usr/bin/python3 %s report %s %s" ssh-ed25519 %s sentinel-agent' % (p.BIN, host, kind, key))
        p.atomic(p.AUTH, '\n'.join(lines) + '\n', owner=(user.pw_uid, user.pw_gid))
        need(p.enrolled().get(host) == kind, 'The Sentinel registry did not accept the identity')
    log('Registered %s (%s) from Proxmox VM %s for %s' % (host, kind, vmid, str(actor)[:64]))
    return dict(state='registered', host=host)


def status():
    out = dict(version=VERSION)
    try:
        rel = json.loads((CURRENT / 'release.json').read_text())
        out.update(release=rel.get('versions'), published=rel.get('published'))
    except (OSError, ValueError):
        out.update(release=None)
    return out


def handle(d):
    need(isinstance(d, dict), 'Invalid request')
    a = d.get('action')
    if a == 'status':
        return status()
    if a == 'installer':
        return installer(d.get('kind'))
    if a == 'register':
        return register(d.get('host'), d.get('kind'), d.get('public_key'), d.get('vmid'), d.get('actor', ''))
    raise Error('Unknown action')


def caller_ok(uid):
    if uid == 0:
        return True
    try:
        return uid == pwd.getpwnam(CALLER).pw_uid
    except KeyError:
        return False


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


class Handler(socketserver.StreamRequestHandler):
    timeout = 60

    def handle(self):
        try:
            cred = self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
            uid = int.from_bytes(cred[4:8], sys.byteorder)
        except OSError:
            uid = -1
        try:
            need(caller_ok(uid), 'Only the Proxmox connector may use this')
            r = handle(json.loads(self.rfile.readline(16 * 1024)))
        except Error as e:
            r = dict(error=str(e))
        except ValueError:
            r = dict(error='Invalid request')
        except Exception as e:
            log('Internal error: %r' % e)
            r = dict(error='Internal error in the provisioning helper; see journalctl -u hxproxmox-provision')
        try:
            self.wfile.write(json.dumps(r).encode() + b'\n')
        except OSError:
            pass


def serve():
    import grp
    p = pathlib.Path(SOCK)
    p.parent.mkdir(exist_ok=True)
    try:
        p.unlink()
    except FileNotFoundError:
        pass
    old = os.umask(0o117)
    srv = Server(SOCK, Handler)
    os.umask(old)
    try:
        os.chown(SOCK, -1, grp.getgrnam(os.getenv('HXPV_GROUP', 'hxops-proxmox')).gr_gid)
    except (KeyError, PermissionError):
        pass
    os.chmod(SOCK, 0o660)
    log('HyperX RMM provisioning helper %s listening on %s' % (VERSION, SOCK))
    srv.serve_forever()


def request(d, timeout=60):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect(SOCK)
        s.sendall(json.dumps(d).encode() + b'\n')
        with s.makefile('rb') as f:
            return json.loads(f.readline(8 * 1024 * 1024))


if __name__ == '__main__':
    a = sys.argv[1] if len(sys.argv) > 1 else ''
    if a == 'serve':
        serve()
    elif a == 'status':
        print(json.dumps(request({'action': 'status'}), indent=1))
    else:
        print(__doc__.strip())
        sys.exit(2)
