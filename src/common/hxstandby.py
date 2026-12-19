#!/usr/bin/env python3
"""HX RMM warm standby: a second server that restores the primary's nightly self-backup on a schedule.

The standby is a normal HX RMM install that never finishes its own setup. Every hour it asks the primary, over
SSH with a pinned host key, for the newest self-backup archive (still encrypted), and when there is a new one it checks
it and restores it with HX RMM kept stopped. It reports what it restored on every visit, so the primary shows the
standby's lag on Administration > High availability and Sentinel warns when it falls behind.

Failover is never automatic. A person runs `hxrmm-standby promote` on the standby, which starts HX RMM there.
Agents already carry the standby's address as a fallback server (see hxha.py), and the standby has the primary's SSH
host keys, so they reconnect without being enrolled again.

  On the standby                                     On the primary
  1. hxrmm-standby init                         2. hxrmm-standby allow 'ssh-ed25519 ...' --name NAME
  3. hxrmm-standby connect hxstandby1:...           (prints the connect line for step 3)

Files on the standby (outside the folders a restore replaces)
  /etc/hxrmm-standby/       standby.json, id_ed25519 (pull key), known_hosts (primary's pinned key), backup.key
  /var/lib/hxrmm-standby/   status.json, incoming archives
Files on the primary
  /var/lib/hxstandby/.ssh/authorized_keys   (root, 0644) one forced-command key per standby
  /var/lib/hxstandby/outbox/                (root:hxstandby, 0750) the newest archive, published after each backup
  /var/lib/hxstandby/report/report.json     written by the forced command: what the standby last restored
"""
import base64, datetime, fcntl, getpass, hashlib, json, os, pathlib, re, shutil, socket, subprocess, sys, time

ETC = pathlib.Path(os.environ.get('HX_STANDBY_ETC', '/etc/hxrmm-standby'))
STATE = pathlib.Path(os.environ.get('HX_STANDBY_STATE', '/var/lib/hxrmm-standby'))
HOME = pathlib.Path(os.environ.get('HX_STANDBY_HOME', '/var/lib/hxstandby'))
CONFIG = ETC / 'standby.json'
KEY = ETC / 'id_ed25519'
KNOWN = ETC / 'known_hosts'
BACKUP_KEY = ETC / 'backup.key'
STATUS = STATE / 'status.json'
INCOMING = STATE / 'incoming'
AUTH = HOME / '.ssh' / 'authorized_keys'
OUTBOX = HOME / 'outbox'
REPORT_DIR = HOME / 'report'
SERVE = '/usr/bin/python3 -I /opt/hxrmm/common/hxstandby.py serve'
ALIAS = 'hxrmm-primary'
NAME = re.compile(r'[A-Z0-9][A-Z0-9-]{0,62}\Z')
ARCHIVE = re.compile(r'(?:hyperx-rmm|hxrmm)-\d{8}-\d{6}\.hxbak\Z')
def stamp(name):
    """Sort key for self-backup archives: the time in the name (hyperx-rmm-... from 1.x and hxrmm-... sort together)."""
    m = re.search(r'(\d{8}-\d{6})\.hxbak\Z', str(name))
    return m.group(1) if m else str(name)

CODE = 'hxstandby1:'
AGENT_KEYS = pathlib.Path('/var/lib/hxsentinel/.ssh/authorized_keys')
FENCED = AGENT_KEYS.with_name('authorized_keys.standby')
TIMER = 'hxrmm-standby.timer'
REQUEST_MAX = 65536


class Problem(Exception):
    pass


def need(ok, msg):
    if not ok:
        raise Problem(msg)


def atomic(path, data, mode=0o600):
    path = pathlib.Path(path)
    tmp = path.with_name('.' + path.name + '.tmp')
    with open(tmp, 'wb') as f:
        f.write(data.encode() if isinstance(data, str) else data)
        f.flush(); os.fchmod(f.fileno(), mode); os.fsync(f.fileno())
    os.replace(tmp, path)


def read_json(path, default=None):
    try:
        d = json.loads(pathlib.Path(path).read_text())
        return d if isinstance(d, dict) else default
    except (OSError, ValueError):
        return default


def when(ts):
    return datetime.datetime.fromtimestamp(ts).strftime('%Y-%m-%d %H:%M') if isinstance(ts, (int, float)) else '-'


def ed25519(line):
    """'ssh-ed25519 BASE64' from a public key line (comment dropped), or Problem."""
    p = (line or '').strip().split()
    need(len(p) >= 2 and p[0] == 'ssh-ed25519', 'Expected an ssh-ed25519 public key')
    try:
        b = base64.b64decode(p[1], validate=True)
    except ValueError:
        raise Problem('The public key is not valid base64')
    need(len(b) == 51 and b[4:15] == b'ssh-ed25519', 'Not an Ed25519 public key')
    return 'ssh-ed25519 ' + p[1]


# ================================================================================================ primary side
def auth_lines():
    try:
        return [l for l in AUTH.read_text().splitlines() if l.strip()]
    except FileNotFoundError:
        return []


def entry(name, key):
    return f'restrict,command="{SERVE} {name}" {key} hyperx-standby'


def write_auth(lines):
    AUTH.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    atomic(AUTH, ''.join(l + '\n' for l in lines), 0o644)     # root-owned: the standby account cannot change it


def sidecar(path):
    return pathlib.Path(str(path) + '.json')


def _own(path):
    """root:hxstandby, so the standby account can read the archive (it stays encrypted)."""
    try:
        shutil.chown(path, 'root', 'hxstandby')
    except (LookupError, PermissionError):
        pass


def publish(path=None, log=print):
    """Put the newest archive in the outbox the standby pulls from (only when a standby is paired)."""
    import hxbackup
    if not auth_lines() or not OUTBOX.is_dir():
        return None
    if path is None:
        rows = hxbackup.archives(hxbackup.settings()['directory'])
        if not rows:
            return None
        path = rows[0]['path']
    src = pathlib.Path(path)
    need(ARCHIVE.fullmatch(src.name) is not None, 'Not a self-backup archive')
    header = hxbackup.read_header(src)
    dest = OUTBOX / src.name
    if not dest.exists():
        tmp = OUTBOX / ('.' + src.name + '.tmp')
        h = hashlib.sha256()
        with open(src, 'rb') as fi, open(tmp, 'wb') as fo:
            for b in iter(lambda: fi.read(1 << 20), b''):
                h.update(b); fo.write(b)
            os.fchmod(fo.fileno(), 0o640)
        _own(tmp)
        meta = {'name': src.name, 'size': src.stat().st_size, 'sha256': h.hexdigest(), 'created': header.get('created'),
                'version': header.get('version'), 'key_id': header.get('key_id')}
        atomic(sidecar(tmp.with_name(src.name)), json.dumps(meta), 0o640)
        _own(sidecar(tmp.with_name(src.name)))
        os.replace(tmp, dest)
    for p in OUTBOX.iterdir():                       # only the newest archive waits for the standby
        if p.name not in (dest.name, sidecar(dest).name):
            p.unlink()
    log(f'Ready for the standby: {dest.name}')
    return dest


def newest():
    best = None
    for p in [*OUTBOX.glob('hyperx-rmm-*.hxbak'), *OUTBOX.glob('hxrmm-*.hxbak')]:
        meta = read_json(sidecar(p))
        if ARCHIVE.fullmatch(p.name) and meta and meta.get('name') == p.name and (best is None or stamp(p.name) > stamp(best[0].name)):
            best = (p, meta)
    return best


def clean_report(name, r, now):
    """The standby's report, field by field (it comes from another server)."""
    r = r if isinstance(r, dict) else {}

    def num(k):
        v = r.get(k)
        return v if type(v) in (int, float) and 0 <= v <= now + 86400 else None

    def txt(k, n=200):
        v = r.get(k)
        return ''.join(c for c in v if c.isprintable())[:n] if isinstance(v, str) else None
    restored = txt('restored_name', 64)
    return {'name': name, 'reported': now, 'restored_name': restored if restored and ARCHIVE.fullmatch(restored) else None,
            'restored_created': num('restored_created'), 'restored_at': num('restored_at'), 'last_sync': num('last_sync'),
            'ok': r.get('ok') if isinstance(r.get('ok'), bool) else None, 'error': txt('error'), 'version': txt('version', 40),
            'address': txt('address', 253), 'role': 'standby'}


def serve(name, stdin=None, stdout=None, now=None):
    """The forced command (runs as hxstandby): record the standby's report, then send the newest archive if it is new."""
    stdin = stdin or sys.stdin.buffer
    stdout = stdout or sys.stdout.buffer
    need(NAME.fullmatch(name or '') is not None, 'Invalid standby name')
    raw = stdin.readline(REQUEST_MAX + 1)
    need(0 < len(raw) <= REQUEST_MAX, 'Invalid request')
    req = json.loads(raw)
    need(isinstance(req, dict) and req.get('op') in ('pull', 'report', 'ping'), 'Invalid request')
    now = time.time() if now is None else now
    if req['op'] == 'ping':
        stdout.write(json.dumps({'ok': True, 'name': name}).encode() + b'\n'); stdout.flush(); return
    REPORT_DIR.mkdir(mode=0o755, exist_ok=True)
    atomic(REPORT_DIR / 'report.json', json.dumps(clean_report(name, req.get('report'), now)), 0o644)
    if req['op'] == 'report':
        stdout.write(json.dumps({'ok': True}).encode() + b'\n'); stdout.flush(); return
    got = newest()
    if not got:
        stdout.write(json.dumps({'ok': True, 'archive': None}).encode() + b'\n'); stdout.flush(); return
    path, meta = got
    send = req.get('have') != meta['name']
    stdout.write(json.dumps({'ok': True, 'archive': meta, 'send': send}).encode() + b'\n')
    if send:
        with open(path, 'rb') as f:
            shutil.copyfileobj(f, stdout, 1 << 20)
    stdout.flush()


def allow(pub, name, address=None, agent_port=22, primary_address=None):
    """Pair a standby: let its key pull backups, list it as the agents' fallback server, print the connect line."""
    import hxha, hxsettings
    need(NAME.fullmatch(name or '') is not None, 'Give the standby a name: letters, digits and dashes (for example STANDBY01)')
    key = ed25519(pub)
    lines = [l for l in auth_lines() if f' {name}"' not in l and key not in l]
    lines.append(entry(name, key))
    need(len(lines) <= 4, 'Up to 4 standby servers')
    write_auth(lines)
    if address:
        cfg = hxha.load()
        e = {'address': hxha.address(address, 'Standby address'), 'port': hxha.port(agent_port)}
        if e not in cfg['fallback_servers']:
            cfg['fallback_servers'].append(e)
            hxha.save(cfg)
    publish(log=lambda m: None)
    hostkey = ed25519(pathlib.Path('/etc/ssh/ssh_host_ed25519_key.pub').read_text())
    code = CODE + base64.urlsafe_b64encode(json.dumps(
        {'primary': primary_address or hxsettings.SERVER_ADDRESS, 'port': 22, 'hostkey': hostkey, 'name': name},
        separators=(',', ':')).encode()).decode()
    record('standby.allow', name, {'address': address or ''})
    return code


def revoke(name):
    lines = auth_lines()
    left = [l for l in lines if f' {name}"' not in l]
    need(len(left) < len(lines), 'No standby named ' + name)
    write_auth(left)
    if not left:
        for p in OUTBOX.iterdir() if OUTBOX.is_dir() else ():
            p.unlink()
    record('standby.revoke', name, {})


def record(action, target, detail):
    try:
        import hxaudit
        hxaudit.record('standby', action, (os.environ.get('SUDO_USER') or 'root') + ' (console)', 'console', target, 'ok', detail, wait=True)
    except Exception:
        pass


# ================================================================================================ standby side
def config():
    return read_json(CONFIG, {}) or {}


def status():
    return read_json(STATUS, {}) or {}


def set_status(**change):
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    s = status(); s.update(change); atomic(STATUS, json.dumps(s, indent=2), 0o600)
    return s


def init():
    ETC.mkdir(mode=0o700, parents=True, exist_ok=True)
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not KEY.exists():
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'hyperx-standby', '-f', str(KEY)], check=True, timeout=30)
    return ' '.join(KEY.with_suffix('.pub').read_text().split()[:2])


def decode(code):
    need(isinstance(code, str) and code.startswith(CODE), 'Paste the whole line that hxrmm-standby allow printed')
    try:
        d = json.loads(base64.urlsafe_b64decode(code[len(CODE):].encode()))
    except ValueError:
        raise Problem('The connect code is damaged; copy it again')
    import hxha
    need(isinstance(d, dict) and NAME.fullmatch(str(d.get('name'))) is not None, 'The connect code is damaged')
    return {'primary': hxha.address(d.get('primary'), 'Primary address'), 'port': hxha.port(d.get('port')),
            'hostkey': ed25519(d.get('hostkey')), 'name': d['name']}


def connect(code, backup_key, address=None):
    import hxbackup, hxha
    need(KEY.exists(), 'Run hxrmm-standby init first')
    d = decode(code)
    need(config().get('role') != 'primary', 'This server was promoted; it cannot become a standby again without a reinstall')
    atomic(KNOWN, f'{ALIAS} {d["hostkey"]}\n', 0o600)
    atomic(BACKUP_KEY, hxbackup.format_key(backup_key) + '\n', 0o600)
    cfg = {'role': 'standby', 'name': d['name'], 'primary': d['primary'], 'port': d['port'],
           'address': hxha.address(address, 'This server\'s address') if address else '', 'connected': time.time()}
    atomic(CONFIG, json.dumps(cfg, indent=2), 0o600)
    return cfg


def ssh_args(cfg, timeout=15):
    return ['ssh', '-F', '/dev/null', '-T', '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes', '-o', 'StrictHostKeyChecking=yes',
            '-o', 'UserKnownHostsFile=' + str(KNOWN), '-o', 'GlobalKnownHostsFile=/dev/null', '-o', 'HostKeyAlias=' + ALIAS,
            '-o', f'ConnectTimeout={timeout}', '-o', 'ServerAliveInterval=15', '-o', 'ServerAliveCountMax=4',
            '-o', 'ClearAllForwardings=yes', '-i', str(KEY), '-p', str(cfg['port']), 'hxstandby@' + cfg['primary']]


def report(cfg):
    import hxbackup
    s = status()
    return {'restored_name': s.get('restored_name'), 'restored_created': s.get('restored_created'), 'restored_at': s.get('restored_at'),
            'last_sync': s.get('last_sync'), 'ok': s.get('ok'), 'error': s.get('error'), 'version': hxbackup.installed_version(),
            'address': cfg.get('address') or socket.getfqdn()}


def ping(cfg, timeout=8):
    """True when the primary answers on its standby account."""
    try:
        r = subprocess.run(ssh_args(cfg, timeout), input=b'{"op":"ping"}\n', capture_output=True, timeout=timeout + 15)
        return r.returncode == 0 and json.loads(r.stdout or b'{}').get('ok') is True
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def pull(cfg, have, popen=subprocess.Popen):
    """Ask the primary for its newest archive. Returns (meta, path or None)."""
    INCOMING.mkdir(mode=0o700, parents=True, exist_ok=True)
    proc = popen(ssh_args(cfg), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        proc.stdin.write(json.dumps({'op': 'pull', 'have': have, 'report': report(cfg)}).encode() + b'\n'); proc.stdin.close()
        head = proc.stdout.readline(REQUEST_MAX + 1)
        need(head.endswith(b'\n'), 'The primary did not answer (%s)' % (proc.stderr.read(400).decode(errors='replace').strip() or 'no reply'))
        r = json.loads(head)
        need(isinstance(r, dict) and r.get('ok') is True, 'The primary refused the request')
        meta = r.get('archive')
        if not meta or not r.get('send'):
            proc.stdout.read(); return meta, None
        need(isinstance(meta, dict) and ARCHIVE.fullmatch(str(meta.get('name'))) and type(meta.get('size')) is int
             and 0 < meta['size'] < 1 << 40 and re.fullmatch(r'[0-9a-f]{64}', str(meta.get('sha256'))), 'Invalid archive details')
        part = INCOMING / (meta['name'] + '.part')
        h = hashlib.sha256(); n = 0
        with open(part, 'wb') as f:
            os.fchmod(f.fileno(), 0o600)
            while True:
                b = proc.stdout.read(min(1 << 20, meta['size'] + 1 - n))
                if not b:
                    break
                n += len(b); need(n <= meta['size'], 'The primary sent more than announced')
                h.update(b); f.write(b)
        need(n == meta['size'] and h.hexdigest() == meta['sha256'], 'The archive arrived incomplete or changed; it will be fetched again')
        path = INCOMING / meta['name']
        os.replace(part, path)
        return meta, path
    finally:
        try:
            proc.wait(timeout=60)
        except subprocess.TimeoutExpired:
            proc.kill()


def fence(log=print):
    """Until promotion the standby refuses agents: their keys are set aside, so they keep using the primary."""
    if AGENT_KEYS.exists():
        os.replace(AGENT_KEYS, FENCED)
    AGENT_KEYS.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    atomic(AGENT_KEYS, '', 0o600)
    try:
        shutil.chown(AGENT_KEYS, 'hxsentinel', 'hxsentinel')
    except (LookupError, PermissionError):
        pass
    log('Agent logins stay closed on this standby until it is promoted.')


def sync(log=print, restore=None, pull_fn=None):
    """One scheduled visit: report, fetch the newest archive if it is new, restore it with HX RMM stopped."""
    import hxbackup
    cfg = config()
    need(cfg.get('role') == 'standby', 'This server is not a standby (run hxrmm-standby connect first)'
         if cfg.get('role') != 'primary' else 'This server was promoted; it no longer syncs')
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock = open(STATE / 'sync.lock', 'w')
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        lock.close(); raise Problem('A sync is already running')
    restore = restore or hxbackup.restore
    now = time.time()
    try:
        meta, path = (pull_fn or pull)(cfg, status().get('restored_name') or '')
        if path is None:
            set_status(last_sync=now, ok=True, error=None, primary_newest=(meta or {}).get('name'))
            log('Nothing new: the standby already has ' + (status().get('restored_name') or 'no backup (the primary has none yet)'))
            return None
        log(f'Fetched {meta["name"]} ({meta["size"]} bytes). Restoring with HX RMM stopped...')
        key = hxbackup.load_key(BACKUP_KEY)
        need(hxbackup.read_header(path).get('key_id') == hxbackup.key_id(key),
             'The backup key on this standby does not match the primary\'s; run hxrmm-standby connect again')
        info = restore(path, key, log=log, standby=True)
        fence(log)
        path.unlink(missing_ok=True)
        set_status(last_sync=now, ok=True, error=None, restored_name=meta['name'], restored_created=info.get('created'),
                   restored_at=time.time(), restored_version=info.get('version'), primary_newest=meta['name'],
                   problems=info.get('problems') or [])
        # Tell the primary right away (the next visit would otherwise be an hour later).
        try:
            subprocess.run(ssh_args(cfg), input=json.dumps({'op': 'report', 'report': report(cfg)}).encode() + b'\n',
                           capture_output=True, timeout=60)
        except (OSError, subprocess.SubprocessError):
            pass
        return info
    except Exception as e:
        msg = str(e) if isinstance(e, (Problem, hxbackup.Problem)) else f'{type(e).__name__}: {e}'
        set_status(last_sync=now, ok=False, error=msg[:300])
        for p in INCOMING.glob('*') if INCOMING.is_dir() else ():
            p.unlink()
        raise
    finally:
        lock.close()


def lag_text(s, now=None):
    import hxha
    lg = hxha.lag(s, now)
    return 'no backup restored yet' if lg is None else hxha.hours(lg) + ' behind'


def promote(name_confirm, primary_is_down=False, run_cmd=None, log=print, ping_fn=None, units=None):
    """Turn this standby into the primary. Never automatic: a person runs it and types the standby's name."""
    import hxbackup, hxha
    run_cmd = run_cmd or (lambda *a: subprocess.run(a, capture_output=True, text=True, timeout=300))
    cfg = config(); s = status()
    need(cfg.get('role') == 'standby', 'This server is not a standby')
    need(s.get('restored_name'), 'This standby has not restored a backup yet; there is nothing to promote')
    need(name_confirm == cfg['name'], 'Type the standby\'s name (%s) to confirm' % cfg['name'])
    if not primary_is_down and (ping_fn or ping)(cfg):
        raise Problem('The primary (%s) still answers. Power it off or disconnect it first, so two servers never run at the same '
                      'time, or pass --primary-is-down if you are sure nobody can reach it any more.' % cfg['primary'])
    log(f'Promoting {cfg["name"]}: restored backup {s["restored_name"]} ({lag_text(s)}).')
    if FENCED.exists():
        os.replace(FENCED, AGENT_KEYS)
        try:
            shutil.chown(AGENT_KEYS, 'hxsentinel', 'hxsentinel')
        except (LookupError, PermissionError):
            pass
    units = units if units is not None else hxbackup.services()
    prov = 'import sys; sys.path.insert(0, "/opt/hxrmm/installer"); import provision; '
    problems = []
    for cmd in [('systemctl', 'disable', '--now', TIMER),
                ('/usr/bin/python3', '-I', '-c', prov + 'provision.ensure_npm()'),
                ('systemctl', 'daemon-reload'),
                ('systemctl', 'enable', '--now', *units)]:
        r = run_cmd(*cmd)
        if getattr(r, 'returncode', 0):
            problems.append(' '.join(cmd[:3]) + ': ' + ((getattr(r, 'stderr', '') or '').strip().splitlines() or ['failed'])[-1][:200])
    # Agents try this server first from now on, and no longer the old primary.
    if cfg.get('address'):
        try:
            ha = hxha.load()
            ha['primary'] = cfg['address']
            ha['fallback_servers'] = [f for f in ha['fallback_servers'] if f['address'] != cfg['address']]
            hxha.save(ha)
        except Exception as e:
            problems.append('Agent server list: ' + str(e)[:200])
    cfg.update(role='primary', promoted=time.time())
    atomic(CONFIG, json.dumps(cfg, indent=2), 0o600)
    record('standby.promote', cfg['name'], {'restored': s['restored_name'], 'lag': lag_text(s)})
    return problems


def repoint(address=None, resolve=socket.gethostbyname_ex):
    """After a failover: where agents and people must now find this server. Optionally make ADDRESS the agents' primary."""
    import hxha, hxsettings
    cfg = config()
    need(cfg.get('role') != 'standby', 'Promote this standby first (hxrmm-standby promote)')
    lines = []
    if address:
        ha = hxha.load()
        ha['primary'] = hxha.address(address, 'Address')
        ha['fallback_servers'] = [f for f in ha['fallback_servers'] if f['address'] != ha['primary']]
        hxha.save(ha)
        record('standby.repoint', ha['primary'], {})
        lines.append(f'Agents now try {ha["primary"]} first (they learn it on their next command channel visit).')
    mine = set()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sk:
            sk.connect(('192.0.2.1', 9)); mine.add(sk.getsockname()[0])     # no packet is sent
    except OSError:
        pass
    for label, name in (('HX RMM URL', hxsettings.OPS_HOST.split(':')[0]), ('Agent SSH address', hxsettings.SERVER_ADDRESS)):
        try:
            got = set(resolve(name)[2])
        except OSError:
            got = set()
        ok = bool(got & mine) if mine else False
        lines.append(f'{label} {name}: resolves to {", ".join(sorted(got)) or "nothing"}; '
                     + ('points at this server.' if ok else f'change its DNS record to {", ".join(sorted(mine)) or "this server"}.'))
    return lines


# ================================================================================================ command line
USAGE = """hxrmm-standby: warm standby for HX RMM (see docs/HIGH-AVAILABILITY.md)

On the standby server
  hxrmm-standby init                          make the standby's key and print it
  hxrmm-standby connect CODE [--address A] [--key-file PATH]
                                                   pair with the primary (CODE comes from 'allow'); asks for the backup key
  hxrmm-standby sync                          fetch and restore the newest backup now (the timer does it hourly)
  hxrmm-standby status                        what was restored, and how far behind it is
  hxrmm-standby promote [--primary-is-down]   make this standby the primary (asks you to type its name)
  hxrmm-standby repoint [--address A]         after promotion: check DNS; make A the address agents try first

On the primary server
  hxrmm-standby allow 'ssh-ed25519 ...' --name NAME [--address A] [--primary-address P]
                                                   let a standby pull backups; A is the standby's address for agents
  hxrmm-standby revoke NAME                   stop a standby from pulling backups
  hxrmm-standby list                          paired standby servers and the last report
"""


def _opt(args, name):
    if name in args:
        i = args.index(name)
        need(i + 1 < len(args), name + ' needs a value')
        v = args[i + 1]; del args[i:i + 2]
        return v
    return None


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ('-h', '--help', 'help'):
        print(USAGE); return 0
    cmd = args.pop(0)
    if cmd == 'serve':                                    # forced command, as hxstandby
        serve(args[0] if args else '')
        return 0
    import hxbackup, hxha
    need(os.geteuid() == 0, 'Run as root (sudo hxrmm-standby ...)')
    os.umask(0o077)
    if cmd == 'init':
        pub = init()
        print('Standby key created. On the PRIMARY server run:\n')
        print(f"    sudo hxrmm-standby allow '{pub}' --name {socket.gethostname().split('.')[0].upper()} --address {socket.getfqdn()}\n")
        print('It prints a line starting with "sudo hxrmm-standby connect". Run that line here.')
    elif cmd == 'allow':
        name = _opt(args, '--name'); address = _opt(args, '--address'); paddr = _opt(args, '--primary-address')
        need(len(args) == 1, "Use: hxrmm-standby allow 'ssh-ed25519 ...' --name NAME [--address A]")
        code = allow(args[0], (name or '').upper(), address, primary_address=paddr)
        print(f'{name.upper()} may now pull backups' + (f'; agents will use {address} when this server does not answer.' if address else '.'))
        print('On the STANDBY server run:\n\n    sudo hxrmm-standby connect ' + code + '\n')
    elif cmd == 'revoke':
        need(len(args) == 1, 'Use: hxrmm-standby revoke NAME'); revoke(args[0].upper()); print('Revoked.')
    elif cmd == 'list':
        r = hxha.standby_report()
        for n in hxha.paired():
            print(n + ('  last report ' + when(r.get('reported')) + ', ' + lag_text(r) if r and r.get('name') == n else '  no report yet'))
        h = hxha.standby_health()
        print('Health: ' + (' - '.join(h) if h else 'no standby paired'))
    elif cmd == 'connect':
        address = _opt(args, '--address'); keyfile = _opt(args, '--key-file')
        need(len(args) == 1, 'Use: hxrmm-standby connect CODE')
        key = hxbackup.load_key(keyfile) if keyfile else hxbackup.parse_key(getpass.getpass("The primary's backup key (HXBK-..., shown there by hxrmm-backup key): "))
        cfg = connect(args[0], key, address)
        print(f'Paired with {cfg["primary"]} as {cfg["name"]}. Fetching the newest backup...')
        r = subprocess.run(['systemctl', 'enable', TIMER], capture_output=True, text=True)
        if r.returncode:
            print('Could not turn on the hourly sync: ' + (r.stderr.strip() or 'systemctl failed'))
        else:
            subprocess.run(['systemctl', 'start', TIMER], capture_output=True)
        sync()
        print('The standby is ready. It checks for a new backup every hour: hxrmm-standby status')
    elif cmd == 'sync':
        sync()
    elif cmd == 'status':
        cfg = config(); s = status()
        print(json.dumps({'role': cfg.get('role', 'not paired'), 'name': cfg.get('name'), 'primary': cfg.get('primary'),
                          'restored': s.get('restored_name'), 'restored_backup_made': when(s.get('restored_created')),
                          'lag': lag_text(s), 'last_sync': when(s.get('last_sync')), 'last_sync_ok': s.get('ok'),
                          'error': s.get('error'), 'problems': s.get('problems') or []}, indent=2))
    elif cmd == 'promote':
        down = '--primary-is-down' in args
        cfg = config(); s = status()
        need(cfg.get('role') == 'standby', 'This server is not a standby')
        print(f'This makes {cfg.get("name")} the HX RMM server, with the backup {s.get("restored_name")} '
              f'(made {when(s.get("restored_created"))}, {lag_text(s)}). Changes since then are not here.')
        print('Make sure the old primary is off and stays off: two servers must never run at the same time.')
        typed = input(f'Type {cfg.get("name")} to promote this standby: ').strip()
        problems = promote(typed, down)
        print('Promoted. HX RMM is running here.')
        for p in problems:
            print('  needs attention: ' + p)
        print('\nNext: point people and agents here. Run: sudo hxrmm-standby repoint')
    elif cmd == 'repoint':
        for line in repoint(_opt(args, '--address')):
            print(line)
    else:
        print(USAGE); return 2
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (Problem, ValueError, OSError, subprocess.SubprocessError, KeyboardInterrupt) as e:
        print('hxrmm-standby: ' + (str(e) or 'cancelled'), file=sys.stderr)
        sys.exit(1)
