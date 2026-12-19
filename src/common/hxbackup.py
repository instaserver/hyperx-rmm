#!/usr/bin/env python3
"""HX RMM self-backup: an encrypted archive of the server's own settings, keys and databases.

Every night (hxrmm-backup.timer) the server writes one archive to /var/backups/hxrmm, keeps the newest
ones, and can copy each archive to a Synology NAS, a Proxmox Backup Server or an S3 bucket (see hxbackup_targets).
`restore` puts an archive back onto a clean Debian 13 server that has the same (or a newer) release installed.

What an archive holds
  /etc/hxrmm            settings, Nginx Proxy Manager credentials, agent-release signing key, integrations,
                             the secrets vault key (vault/vault.key), the IT documentation key (itdocs/itdocs.key)
  /var/lib/hxrmm        SQLite databases (copied with SQLite's online backup API, so services keep running),
                             including the secrets vault (values stay encrypted) and device documentation,
                             command signing key, remote broker key, Nginx Proxy Manager data and certificates
  /var/lib/hxsentinel        agent SSH keys (authorized_keys) and the enrollment registry
  /etc/ssh/ssh_host_*        the server's SSH host keys, which every agent has pinned
Program files are not in it: they come from the release. Release downloads, upgrade rollbacks and logs are skipped.

Archive format (file name hxrmm-YYYYMMDD-HHMMSS.hxbak)
  line 1   HXRMM-BACKUP-1
  line 2   JSON header: created, host, version, key id, salt (readable without the key, used by `list`)
  body     gzip tar, encrypted by openssl enc AES-256-CTR (PBKDF2), passphrase = HMAC-SHA256(key, "enc" + salt)
  trailer  32 bytes HMAC-SHA256(HMAC-SHA256(key, "mac" + salt), everything before it): any change is detected
The tar ends with hxrmm-backup.json, the SHA-256 of every file, which `verify` checks.

The backup key
  /etc/hxrmm/backup/backup.key (root, 0600), made at install. It is NOT inside the archives: without it no
  archive can be opened. `hxrmm-backup key` shows it; keep a copy somewhere safe away from this server.

Settings: /etc/hxrmm/backup/backup.json (root, 0600)
  {"enabled": true, "keep": 14, "directory": "/var/backups/hxrmm", "max_age_hours": 36, "targets": {...}}
Status:   /var/lib/hxrmm/self-backup/status.json (no secrets; read by Sentinel and the Backups page)
"""
import datetime, fnmatch, getpass, hashlib, hmac, json, os, pathlib, re, secrets, shutil, socket, sqlite3, stat
import subprocess, sys, tarfile, tempfile, threading, time

MAGIC = b'HXRMM-BACKUP-1\n'
FORMAT = 1
SUFFIX = '.hxbak'
NAME = re.compile(r'(?:hyperx-rmm|hxrmm)-(\d{8}-\d{6})\.hxbak\Z')
ETC = pathlib.Path(os.environ.get('HX_BACKUP_ETC', '/etc/hxrmm/backup'))
CONFIG = ETC / 'backup.json'
KEY = ETC / 'backup.key'
STATE = pathlib.Path(os.environ.get('HX_BACKUP_STATE', '/var/lib/hxrmm/self-backup'))
STATUS = STATE / 'status.json'
LOCK = STATE / 'run.lock'
OPT = pathlib.Path('/opt/hxrmm')
UNIT = 'hxrmm-backup.service'
OPENSSL = os.environ.get('HX_OPENSSL', '/usr/bin/openssl')
CIPHER = ['-aes-256-ctr', '-pbkdf2', '-iter', '10000', '-md', 'sha256']
MANIFEST = 'hxrmm-backup.json'
MANIFESTS = (MANIFEST, 'hyperx-rmm-backup.json')   # 1.x archives carry the old name
SQLITE_MAGIC = b'SQLite format 3\x00'

DEFAULTS = {'enabled': True, 'keep': 14, 'directory': '/var/backups/hxrmm', 'max_age_hours': 36, 'targets': {}}

# What goes in (paths relative to /). /etc/ssh contributes only its host keys.
SOURCES = ('etc/hxrmm', 'var/lib/hxrmm', 'var/lib/hxsentinel', 'etc/ssh')
ONLY = {'etc/ssh': ('ssh_host_*',)}
EXCLUDE = ('etc/hxrmm/backup/backup.key',          # never inside the archives it opens
           'var/lib/hxrmm/self-backup',             # this tool's own state
           'var/lib/hxrmm/backups',                 # program backups for Update Center rollbacks
           'var/lib/hxrmm/upgrade-work',
           'var/lib/hxrmm/update-center/downloads', # release archives (downloaded again when needed)
           'var/lib/hxrmm/update-center/uploads',
           'var/lib/hxrmm/update-inhibit',
           'var/lib/hxrmm/npm/data/logs',
           'var/lib/hxrmm/vuln/feeds',               # public vulnerability feeds, downloaded again
           'var/lib/hxrmm/vuln/osv.db',
           'var/lib/hxrmm/shared-recordings')       # portal copies of recordings kept in remote/recordings
EXCLUDE_NAMES = ('*-wal', '*-shm', '*-journal')        # SQLite side files: the online backup copy is complete
# A restore writes only below these (and refuses links that leave them).
RESTORE_TOPS = ('etc/hxrmm', 'var/lib/hxrmm', 'var/lib/hxsentinel')
RESTORE_SSH = re.compile(r'etc/ssh/ssh_host_[a-z0-9_]+_key(\.pub)?\Z')


class Problem(Exception):
    """A failure with a message for the administrator."""


def need(ok, msg):
    if not ok:
        raise Problem(msg)


# ---------------------------------------------------------------------------------------------- files and settings
def atomic(path, data, mode=0o600):
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name('.' + path.name + '.' + secrets.token_hex(4))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data.encode() if isinstance(data, str) else data)
            f.flush(); os.fsync(f.fileno())
        os.chmod(tmp, mode); os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink()


def normalize(raw):
    """Validate backup.json; fills defaults. Raises Problem."""
    d = dict(DEFAULTS)
    if isinstance(raw, dict):
        d.update({k: v for k, v in raw.items() if k in DEFAULTS})
    need(isinstance(d['enabled'], bool), 'enabled must be true or false')
    need(type(d['keep']) is int and 1 <= d['keep'] <= 365, 'Keep between 1 and 365 backups')
    need(type(d['max_age_hours']) is int and 2 <= d['max_age_hours'] <= 24 * 14, 'The alert age must be 2 to 336 hours')
    need(isinstance(d['directory'], str) and d['directory'].startswith('/') and '..' not in d['directory'].split('/')
         and len(d['directory']) < 200, 'The backup folder must be an absolute path')
    for top in ('/etc/hxrmm', '/var/lib/hxrmm', '/var/lib/hxsentinel', '/opt/hxrmm'):
        need(not (d['directory'] + '/').startswith(top + '/'), 'The backup folder must be outside ' + top)
    need(isinstance(d['targets'], dict), 'targets must be an object')
    return d


def settings(path=None):
    try:
        raw = json.loads((path or CONFIG).read_text())
    except FileNotFoundError:
        raw = {}
    except (OSError, ValueError) as e:
        raise Problem(f'Cannot read {path or CONFIG}: {e}')
    return normalize(raw)


def save_settings(d, path=None):
    d = normalize(d)
    atomic(path or CONFIG, json.dumps(d, indent=2) + '\n', 0o600)
    update_status(lambda s: s.update(public_settings(d)))
    return d


def public_settings(d):
    """The part of the settings the status file (and so Sentinel and the page) may show."""
    import hxbackup_targets as T
    return {'enabled': d['enabled'], 'keep': d['keep'], 'directory': d['directory'], 'max_age_hours': d['max_age_hours'],
            'targets': {k: T.public(k, v) for k, v in sorted(d['targets'].items()) if k in T.KINDS}}


def read_status(path=None):
    try:
        d = json.loads((path or STATUS).read_text())
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


_status_lock = threading.Lock()


def update_status(change, path=None):
    path = path or STATUS
    with _status_lock:
        s = read_status(path)
        change(s)
        atomic(path, json.dumps(s, indent=2, allow_nan=False) + '\n', 0o644)
        return s


# ---------------------------------------------------------------------------------------------- the key
def parse_key(text):
    """Accept the key as written by `key` (64 hex digits, any grouping)."""
    h = re.sub(r'[\s:-]', '', str(text or '')).lower()
    if h.startswith('hxbk'):
        h = h[4:]
    need(re.fullmatch(r'[0-9a-f]{64}', h) is not None, 'That is not an HX RMM backup key (64 hexadecimal digits)')
    return bytes.fromhex(h)


def format_key(key):
    h = key.hex()
    return 'HXBK-' + '-'.join(h[i:i + 8] for i in range(0, 64, 8)).upper()


def key_id(key):
    return hmac.new(key, b'HX RMM backup key id', hashlib.sha256).hexdigest()[:16]


def load_key(path=None):
    path = path or KEY
    try:
        return parse_key(pathlib.Path(path).read_text())
    except FileNotFoundError:
        raise Problem(f'No backup key at {path}. Run: hxrmm-backup key --create')


def ensure_key(path=None):
    """Create the backup key once. Returns (key, created)."""
    path = pathlib.Path(path or KEY)
    if path.exists():
        return load_key(path), False
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    key = secrets.token_bytes(32)
    atomic(path, format_key(key) + '\n', 0o600)
    return key, True


def subkey(key, label, salt):
    return hmac.new(key, label + salt, hashlib.sha256).digest()


# ---------------------------------------------------------------------------------------------- openssl
def _openssl(mode, passphrase, stdin, stdout):
    r, w = os.pipe()
    try:
        os.write(w, passphrase.encode() + b'\n')
    finally:
        os.close(w)
    try:
        return subprocess.Popen([OPENSSL, 'enc', mode, *CIPHER, '-pass', f'fd:{r}'], stdin=stdin, stdout=stdout,
                                stderr=subprocess.PIPE, pass_fds=(r,))
    finally:
        os.close(r)


# ---------------------------------------------------------------------------------------------- creating
def excluded(rel):
    if any(rel == e or rel.startswith(e + '/') for e in EXCLUDE):
        return True
    return any(fnmatch.fnmatchcase(rel.rsplit('/', 1)[-1], p) for p in EXCLUDE_NAMES)


def is_sqlite(path):
    try:
        with open(path, 'rb') as f:
            return f.read(16) == SQLITE_MAGIC
    except OSError:
        return False


def sqlite_copy(src, dest):
    """Consistent copy of a live database (SQLite online backup API), checked with quick_check."""
    s = sqlite3.connect(f'file:{src}?mode=ro', uri=True, timeout=60)
    try:
        d = sqlite3.connect(dest)
        try:
            s.backup(d, pages=4096, sleep=0.05)
            ok = d.execute('PRAGMA quick_check').fetchone()[0]
            need(ok == 'ok', f'{src}: SQLite reports {ok}')
        finally:
            d.close()
    finally:
        s.close()


class _Hashing:
    def __init__(self, f):
        self.f, self.h = f, hashlib.sha256()

    def read(self, n=-1):
        b = self.f.read(n); self.h.update(b); return b


def walk(root):
    """(relative path, absolute path) of every file, directory and link to back up, parents first."""
    root = pathlib.Path(root)
    for src in SOURCES:
        top = root / src
        if not top.is_dir():
            continue
        only = ONLY.get(src)
        if only:
            for p in sorted(top.iterdir()):
                if p.is_file() and not p.is_symlink() and any(fnmatch.fnmatchcase(p.name, x) for x in only):
                    yield f'{src}/{p.name}', p
            continue
        yield src, top
        for dirpath, dirs, files in os.walk(top):
            base = pathlib.Path(dirpath)
            relbase = base.relative_to(root).as_posix()
            dirs[:] = sorted(d for d in dirs if not excluded(f'{relbase}/{d}'))
            for name in sorted(dirs) + sorted(files):
                rel = f'{relbase}/{name}'
                if not excluded(rel):
                    yield rel, base / name


def write_tar(tf, root, staging, meta):
    """Add every file to the open tar stream; the manifest goes last."""
    files, sqlite_dbs, total = {}, [], 0
    for rel, path in walk(root):
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            continue
        if stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode):
            tf.addfile(tf.gettarinfo(str(path), rel))
            continue
        if not stat.S_ISREG(st.st_mode):
            continue                                   # sockets, pipes
        source, db = path, is_sqlite(path)
        if db:
            source = pathlib.Path(staging) / f'db-{len(sqlite_dbs)}.sqlite3'
            sqlite_copy(path, source)
            sqlite_dbs.append(rel)
        try:
            with open(source, 'rb') as f:
                ti = tf.gettarinfo(str(path), rel)       # owner, mode and time of the original
                ti.size = os.fstat(f.fileno()).st_size
                h = _Hashing(f)
                tf.addfile(ti, h)
        except FileNotFoundError:
            continue
        finally:
            if db:
                source.unlink(missing_ok=True)
        files[rel] = h.h.hexdigest(); total += ti.size
    meta = dict(meta, files=files, sqlite=sqlite_dbs, bytes=total)
    raw = json.dumps(meta, indent=1, sort_keys=True).encode()
    ti = tarfile.TarInfo(MANIFEST); ti.size = len(raw); ti.mtime = int(time.time()); ti.mode = 0o600
    import io
    tf.addfile(ti, io.BytesIO(raw))
    return meta


def installed_version(root='/'):
    try:
        return (pathlib.Path(root) / 'opt/hxrmm/VERSION').read_text().strip() or 'development'
    except OSError:
        return 'development'


def server_label():
    try:
        import hxsettings
        return hxsettings.OPS_HOST
    except Exception:
        return socket.gethostname()


def create(key, directory, root='/', now=None, version=None, host=None):
    """Write one archive into directory. Returns its description (name, path, size, sha256, files, ...)."""
    now = now or time.time()
    need((pathlib.Path(root) / 'etc/hxrmm').is_dir(), 'Nothing to back up: /etc/hxrmm is missing. Is HX RMM installed?')
    directory = pathlib.Path(directory)
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(directory, 0o700)
    stamp = datetime.datetime.fromtimestamp(now, datetime.timezone.utc).strftime('%Y%m%d-%H%M%S')
    name = f'hxrmm-{stamp}{SUFFIX}'
    final = directory / name
    need(not final.exists(), f'{final} already exists')
    salt = secrets.token_bytes(16)
    version = version or installed_version(root)
    header = {'format': FORMAT, 'created': round(now), 'host': host or server_label(), 'version': version,
              'key_id': key_id(key), 'salt': salt.hex(), 'cipher': 'openssl aes-256-ctr pbkdf2 + hmac-sha256'}
    meta = {k: header[k] for k in ('format', 'created', 'host', 'version')}
    tmp = directory / ('.' + name + '.part')
    staging = tempfile.mkdtemp(prefix='.staging-', dir=directory)
    mac = hmac.new(subkey(key, b'mac', salt), digestmod=hashlib.sha256)
    digest = hashlib.sha256()
    try:
        with open(tmp, 'xb') as out:
            os.chmod(tmp, 0o600)

            def put(b):
                out.write(b); mac.update(b); digest.update(b)
            put(MAGIC); put(json.dumps(header, sort_keys=True).encode() + b'\n')
            proc = _openssl('-e', subkey(key, b'enc', salt).hex(), subprocess.PIPE, subprocess.PIPE)
            result, failure = {}, []

            def produce():
                try:
                    with tarfile.open(fileobj=proc.stdin, mode='w|gz', format=tarfile.PAX_FORMAT) as tf:
                        result.update(write_tar(tf, root, staging, meta))
                except BaseException as e:                      # reported after openssl has finished
                    failure.append(e)
                finally:
                    try:
                        proc.stdin.close()
                    except OSError:
                        pass
            t = threading.Thread(target=produce, daemon=True); t.start()
            for chunk in iter(lambda: proc.stdout.read(1 << 20), b''):
                put(chunk)
            t.join(); err = proc.stderr.read().decode(errors='replace'); proc.wait()
            proc.stdout.close(); proc.stderr.close()
            if failure:
                raise failure[0]
            need(proc.returncode == 0, 'openssl could not encrypt the archive: ' + err.strip()[-300:])
            tag = mac.digest(); out.write(tag); digest.update(tag)
            out.flush(); os.fsync(out.fileno())
        os.replace(tmp, final)
    finally:
        tmp.unlink(missing_ok=True)
        shutil.rmtree(staging, ignore_errors=True)
    return {'name': name, 'path': str(final), 'size': final.stat().st_size, 'sha256': digest.hexdigest(),
            'created': header['created'], 'version': version, 'files': len(result['files']),
            'databases': len(result['sqlite']), 'bytes': result['bytes']}


# ---------------------------------------------------------------------------------------------- reading
def read_header(path):
    with open(path, 'rb') as f:
        need(f.read(len(MAGIC)) == MAGIC, f'{path} is not an HX RMM backup')
        line = f.readline(4096)
        try:
            h = json.loads(line)
        except ValueError:
            raise Problem(f'{path} has a damaged header')
        need(isinstance(h, dict) and h.get('format') == FORMAT, f'{path} uses a backup format this release does not know')
        need(re.fullmatch(r'[0-9a-f]{32}', str(h.get('salt', ''))) is not None, f'{path} has a damaged header')
        h['_offset'] = len(MAGIC) + len(line)
        return h


def check_mac(path, key, header):
    size = os.path.getsize(path)
    need(size > header['_offset'] + 32, f'{path} is truncated')
    need(header.get('key_id') == key_id(key), f'{path} was made with a different backup key (key id {header.get("key_id")}, '
                                              f'this key is {key_id(key)})')
    salt = bytes.fromhex(header['salt'])
    mac = hmac.new(subkey(key, b'mac', salt), digestmod=hashlib.sha256)
    left = size - 32
    with open(path, 'rb') as f:
        while left:
            b = f.read(min(1 << 20, left))
            need(b, f'{path} is truncated')
            mac.update(b); left -= len(b)
        tag = f.read(32)
    need(hmac.compare_digest(mac.digest(), tag), f'{path} is damaged or was changed: its checksum does not match')


def _decrypted(path, key, header):
    """Context: an openssl process whose stdout is the archive's tar.gz."""
    salt = bytes.fromhex(header['salt'])
    proc = _openssl('-d', subkey(key, b'enc', salt).hex(), subprocess.PIPE, subprocess.PIPE)
    size = os.path.getsize(path)

    def feed():
        try:
            with open(path, 'rb') as f:
                f.seek(header['_offset'])
                left = size - header['_offset'] - 32
                while left > 0:
                    b = f.read(min(1 << 20, left))
                    if not b:
                        break
                    proc.stdin.write(b); left -= len(b)
        except (BrokenPipeError, OSError):
            pass
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass
    t = threading.Thread(target=feed, daemon=True); t.start()
    return proc, t


def _finish(proc, t):
    try:
        proc.stdout.read()
    except OSError:
        pass
    t.join(); err = proc.stderr.read().decode(errors='replace'); proc.wait()
    proc.stdout.close(); proc.stderr.close()
    need(proc.returncode == 0, 'openssl could not decrypt the archive: ' + err.strip()[-300:])


def verify(path, key, deep=True):
    """Check the archive's checksum; deep also decrypts it, checks every file's SHA-256 and every database."""
    path = str(path)
    header = read_header(path)
    check_mac(path, key, header)
    out = {'name': os.path.basename(path), 'created': header['created'], 'version': header['version'],
           'host': header.get('host'), 'key_id': header['key_id'], 'size': os.path.getsize(path), 'deep': deep}
    if not deep:
        return out
    proc, t = _decrypted(path, key, header)
    seen, manifest, checked = {}, None, 0
    with tempfile.TemporaryDirectory(prefix='hxbackup-verify-') as tmp:
        try:
            with tarfile.open(fileobj=proc.stdout, mode='r|gz') as tf:
                for m in tf:
                    if m.name in MANIFESTS:
                        manifest = json.loads(tf.extractfile(m).read(64 * 1024 * 1024))
                        continue
                    if not m.isreg():
                        continue
                    f = tf.extractfile(m); h = hashlib.sha256(); db = None; first = True
                    for chunk in iter(lambda: f.read(1 << 20), b''):
                        if first and chunk.startswith(SQLITE_MAGIC):
                            db = open(os.path.join(tmp, 'check.sqlite3'), 'wb')
                        first = False
                        h.update(chunk)
                        if db:
                            db.write(chunk)
                    seen[m.name] = h.hexdigest()
                    if db:
                        db.close()
                        c = sqlite3.connect(os.path.join(tmp, 'check.sqlite3'))
                        try:
                            ok = c.execute('PRAGMA quick_check').fetchone()[0]
                        finally:
                            c.close()
                        os.unlink(os.path.join(tmp, 'check.sqlite3'))
                        need(ok == 'ok', f'{m.name} in the archive is a damaged database ({ok})')
                        checked += 1
        except (tarfile.TarError, EOFError, OSError, ValueError) as e:
            raise Problem(f'The archive could not be read after decrypting: {e}')
        finally:
            _finish(proc, t)
    need(isinstance(manifest, dict) and isinstance(manifest.get('files'), dict), 'The archive has no file list (incomplete)')
    need(set(seen) == set(manifest['files']), 'The archive does not hold the files its list names')
    for name, digest in manifest['files'].items():
        need(seen[name] == digest, f'{name} in the archive does not match its checksum')
    out.update(files=len(seen), databases=checked, bytes=manifest.get('bytes'))
    return out


def archives(directory):
    """Archives in directory, newest first: name, path, size, created, version (from the header)."""
    out = []
    try:
        entries = list(pathlib.Path(directory).iterdir())
    except OSError:
        return out
    for p in entries:
        if NAME.fullmatch(p.name) and p.is_file():
            row = {'name': p.name, 'path': str(p), 'size': p.stat().st_size}
            try:
                h = read_header(p); row.update(created=h['created'], version=h['version'], key_id=h['key_id'])
            except (Problem, OSError):
                row.update(created=None, version=None, damaged=True)
            out.append(row)
    import hxbackup_targets as T
    return sorted(out, key=lambda r: T.stamp(r['name']), reverse=True)


def prune(directory, keep, protect=()):
    """Delete the oldest archives beyond keep. Returns the names removed."""
    gone = []
    for row in archives(directory)[keep:]:
        if row['name'] in protect:
            continue
        pathlib.Path(row['path']).unlink(missing_ok=True); gone.append(row['name'])
    return gone


# ---------------------------------------------------------------------------------------------- the nightly run
def health(status, now=None):
    """(level, message) for Sentinel: critical when the last run failed or the newest backup is too old."""
    now = now or time.time()
    if not status:
        return 'unknown', 'No backup has run yet'
    if status.get('enabled') is False:
        return 'warning', 'Nightly self-backup is turned off (Administration › Backups)'
    limit = int(status.get('max_age_hours') or 36) * 3600
    ok = status.get('last_success') or {}
    last = status.get('last_attempt') or {}
    since = ok.get('finished') or status.get('initialized')
    if last and last.get('ok') is False and (last.get('finished') or 0) >= (ok.get('finished') or 0):
        return 'critical', 'The last backup failed: ' + str(last.get('error') or 'unknown error')[:200]
    if since is None:
        return 'unknown', 'No backup has run yet'
    age = now - since
    if age > limit:
        if not ok:
            return 'critical', f'No backup has been made since the server was installed {age / 3600:.0f} hours ago'
        return 'critical', f'The newest backup is {age / 3600:.0f} hours old (limit {limit // 3600} hours)'
    if not ok:
        return 'unknown', 'Waiting for the first nightly backup'
    failed = [k for k, v in (ok.get('copies') or {}).items() if isinstance(v, dict) and v.get('ok') is False]
    if failed:
        import hxbackup_targets as T
        names = ', '.join(T.LABELS.get(k, k) for k in sorted(failed))
        return 'warning', f'Backup saved on the server, but the copy to {names} failed'
    return 'healthy', f'Last backup {age / 3600:.0f} hours ago'


class Busy(Problem):
    pass


def run(cfg=None, scheduled=False, copy=True, log=print, root='/', now=None):
    """One backup: archive, local retention, copies. Records the outcome in status.json. Returns the archive info."""
    import fcntl
    import hxbackup_targets as T
    STATE.mkdir(mode=0o755, parents=True, exist_ok=True)
    lock = open(LOCK, 'w')
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        lock.close(); raise Busy('A backup is already running')
    started = time.time()
    try:
        cfg = cfg or settings()
        update_status(lambda s: s.update(public_settings(cfg), running={'started': started, 'scheduled': scheduled}))
        if scheduled and not cfg['enabled']:
            log('Nightly self-backup is turned off; nothing to do.')
            update_status(lambda s: s.pop('running', None))
            return None
        try:
            key = load_key()
            info = create(key, cfg['directory'], root=root, now=now)
            log(f'Backup written: {info["path"]} ({info["size"]} bytes, {info["files"]} files, {info["databases"]} databases)')
            removed = prune(cfg['directory'], cfg['keep'], protect=(info['name'],))
            for name in removed:
                log('Removed old backup ' + name)
            copies = {}
            if copy:
                for kind, target in sorted(cfg['targets'].items()):
                    if kind not in T.KINDS or not isinstance(target, dict) or target.get('enabled') is False:
                        continue
                    try:
                        msg = T.copy(kind, target, info['path'], cfg['keep'])
                        copies[kind] = {'ok': True, 'message': msg, 'at': time.time()}
                        log(f'Copied to {T.LABELS[kind]}: {msg}')
                    except Exception as e:                         # one target failing never loses the local backup
                        copies[kind] = {'ok': False, 'message': T.friendly(e), 'at': time.time()}
                        log(f'Copy to {T.LABELS[kind]} failed: {T.friendly(e)}')
            info = dict(info, started=started, finished=time.time(), ok=True, copies=copies, scheduled=scheduled)

            def done(s):
                s.pop('running', None); s['last_attempt'] = info; s['last_success'] = info
            update_status(done)
            try:                              # a paired warm standby pulls the newest archive (hxstandby.py)
                import hxstandby
                hxstandby.publish(info['path'], log=log)
            except Exception as e:
                log(f'Standby copy not prepared: {type(e).__name__}: {e}')
            return info
        except Exception as e:
            msg = str(e) if isinstance(e, Problem) else f'{type(e).__name__}: {e}'
            fail = {'started': started, 'finished': time.time(), 'ok': False, 'error': msg[:500], 'scheduled': scheduled}

            def failed(s):
                s.pop('running', None); s['last_attempt'] = fail
            update_status(failed)
            raise
    finally:
        lock.close()


# ---------------------------------------------------------------------------------------------- restoring
def version_key(v):
    m = re.fullmatch(r'(\d+)\.(\d+)\.(\d+)-Build(\d+)', str(v or ''))
    return tuple(int(x) for x in m.groups()) if m else None


def services(root='/'):
    """Units of the installed release (provision.SERVICES), timers first so nothing starts behind our back."""
    try:
        text = (pathlib.Path(root) / 'opt/hxrmm/installer/provision.py').read_text()
        m = re.search(r'^SERVICES = \(([^)]*)\)', text, re.M)
        units = re.findall(r"'([\w.-]+\.(?:service|timer))'", m.group(1))
    except (OSError, AttributeError):
        units = []
    return sorted(units, key=lambda u: not u.endswith('.timer'))


# Archives made before HX RMM 2.0 hold the old folder names; they restore into the new ones.
LEGACY_TOPS = {'etc/hyperx-rmm': 'etc/hxrmm', 'var/lib/hyperx-rmm': 'var/lib/hxrmm'}


def modern_name(name):
    for old, new in LEGACY_TOPS.items():
        if name == old or name.startswith(old + '/'):
            return new + name[len(old):]
    return name


def member_ok(m):
    """Only regular files, directories and links inside the HX RMM folders (and SSH host keys)."""
    name = m.name
    if name.startswith('/') or '\\' in name or any(p in ('', '.', '..') for p in name.split('/')):
        return False
    if RESTORE_SSH.fullmatch(name):
        return m.isreg()
    if not any(name == t or name.startswith(t + '/') for t in RESTORE_TOPS):
        return False
    if m.issym():
        target = os.path.normpath(os.path.join(os.path.dirname(name), m.linkname))
        return not m.linkname.startswith('/') and any(target == t or target.startswith(t + '/') for t in RESTORE_TOPS)
    return m.isreg() or m.isdir()


def extract(path, key, root):
    """Decrypt and unpack the archive below root, keeping owners (by name), modes and times."""
    header = read_header(path)
    proc, t = _decrypted(path, key, header)
    count = 0
    try:
        with tarfile.open(fileobj=proc.stdout, mode='r|gz') as tf:
            for m in tf:
                if m.name in MANIFESTS:
                    continue
                m.name = modern_name(m.name)
                need(member_ok(m), f'The archive holds an unexpected entry: {m.name[:200]}')
                m.mode &= 0o7777 & ~0o7000             # no set-id bits
                tf.extract(m, root, set_attrs=True, numeric_owner=False, filter='fully_trusted')
                count += 1
    finally:
        _finish(proc, t)
    return count


def restore(path, key, root='/', run_cmd=None, log=print, allow_older=False, standby=False):
    """Put an archive back: stop HX RMM, keep the current files aside, unpack, start everything again.

    The current folders are kept as <folder>.pre-restore-<time> so a restore can be undone by hand.

    standby=True is the warm standby's scheduled restore (hxstandby.py): HX RMM stays stopped and disabled, Nginx
    Proxy Manager is not started, and the previous folders are removed once the new ones are in place."""
    run_cmd = run_cmd or (lambda *a: subprocess.run(a, capture_output=True, text=True, timeout=300))
    root = pathlib.Path(root)
    path = str(pathlib.Path(path).resolve())
    for top in RESTORE_TOPS:
        need(not path.startswith(str(root / top) + '/'), f'Copy the archive out of /{top} first (for example to /root)')
    need((root / 'opt/hxrmm/installer/provision.py').exists(),
         'HX RMM is not installed. Install the same release first (see docs/BACKUP.md), then restore.')
    log('Checking the archive...')
    info = verify(path, key, deep=True)
    log(f'Archive OK: made {datetime.datetime.fromtimestamp(info["created"]).strftime("%Y-%m-%d %H:%M")} on {info["host"]} '
        f'by HX RMM {info["version"]}, {info["files"]} files, {info["databases"]} databases.')
    have, want = version_key(installed_version(root)), version_key(info['version'])
    if have and want and have < want and not allow_older:
        raise Problem(f'This server runs HX RMM {installed_version(root)}, older than the backup ({info["version"]}). '
                      f'Install {info["version"]} or newer first.')
    stamp = time.strftime('%Y%m%d-%H%M%S')
    units = services(root)
    log('Stopping HX RMM...')
    run_cmd('systemctl', 'stop', *units, 'hxrmm-setup.service', 'hxrmm-backup.timer')
    run_cmd('docker', 'stop', 'hxrmm-npm')
    moved = []
    for top in RESTORE_TOPS:
        p = root / top
        if p.exists():
            aside = p.with_name(p.name + '.pre-restore-' + stamp)
            p.rename(aside); moved.append((p, aside))
    ssh_aside = root / 'etc/ssh' / ('pre-restore-' + stamp)
    for old in sorted((root / 'etc/ssh').glob('ssh_host_*')) if (root / 'etc/ssh').is_dir() else []:
        ssh_aside.mkdir(mode=0o700, exist_ok=True)
        shutil.copy2(old, ssh_aside / old.name)
    try:
        log('Restoring files...')
        n = extract(path, key, root)
        kdir = root / 'etc/hxrmm/backup'
        kdir.mkdir(mode=0o700, parents=True, exist_ok=True)
        atomic(kdir / 'backup.key', format_key(key) + '\n', 0o600)
    except BaseException:
        log('Restore failed; putting the previous files back.')
        for p, aside in moved:
            if p.exists():
                shutil.rmtree(p, ignore_errors=True)
            aside.rename(p)
        for old in sorted(ssh_aside.glob('ssh_host_*')) if ssh_aside.is_dir() else []:
            shutil.copy2(old, root / 'etc/ssh' / old.name)
        if not standby:
            run_cmd('docker', 'start', 'hxrmm-npm')
            run_cmd('systemctl', 'start', *units)
        raise
    log(f'Restored {n} files. ' + ('HX RMM stays stopped (standby).' if standby else 'Starting HX RMM...'))
    # Accounts, folders and Nginx Proxy Manager as the installed release lays them out (its compose file and image).
    prov = 'import sys; sys.path.insert(0, "/opt/hxrmm/installer"); import provision; '
    steps = [('/usr/bin/python3', '-I', '-c', prov + 'provision.ensure_accounts(); provision.ensure_dirs()'),
             ('/usr/bin/python3', '-I', '-c', prov + 'provision.ensure_npm()'),
             ('systemctl', 'daemon-reload'),
             ('systemctl', 'restart', 'ssh.service')]
    if standby:
        steps = [steps[0], steps[2], steps[3], ('systemctl', 'disable', *units, 'hxrmm-setup.service')]
    elif (root / 'etc/hxrmm/setup/complete').exists():
        steps += [('systemctl', 'disable', '--now', 'hxrmm-setup.service'), ('systemctl', 'enable', '--now', *units)]
    else:
        steps += [('systemctl', 'enable', '--now', 'hxrmm-setup.service')]
    problems = []
    for cmd in steps:
        r = run_cmd(*cmd)
        if getattr(r, 'returncode', 0):
            what = {'ensure_dirs()': 'Accounts and folders', 'ensure_npm()': 'Nginx Proxy Manager'}.get(
                cmd[-1].rsplit('provision.', 1)[-1], ' '.join(cmd[:4]))
            lines = [x for x in (getattr(r, 'stderr', '') or getattr(r, 'stdout', '') or '').strip().splitlines() if x.strip()]
            problems.append(what + ': ' + (lines[-1][:200] if lines else 'failed'))
    # The secrets vault needs its own key (both are in the archive): say so now rather than when a script runs.
    try:
        import hxvault
        why = hxvault.pair_problem(root / 'etc/hxrmm/vault/vault.key', root / 'var/lib/hxrmm/remote/vault/vault.sqlite3')
        if why:
            problems.append(why + ' (scripts that use secrets will fail; see docs/VAULT.md)')
    except Exception as e:
        problems.append('Secrets vault: could not be checked (%s)' % type(e).__name__)
    try:   # HX ENDPOINT SECURITY 1.0.0: disk encryption recovery keys use the same key
        import hxrecovery
        why = hxrecovery.pair_problem(root / 'etc/hxrmm/vault/vault.key', root / 'var/lib/hxrmm/remote/vault/recovery.sqlite3')
        if why:
            problems.append(why + ' (stored BitLocker, FileVault and LUKS keys cannot be shown; see docs/ENDPOINT-SECURITY.md)')
    except Exception as e:
        problems.append('Recovery keys: could not be checked (%s)' % type(e).__name__)
    try:   # HX SSL AUTOMATION 1.0.0: private keys, ACME account keys and DNS tokens of Certificate Management
        import hxcerts
        why = hxcerts.pair_problem(root / 'etc/hxrmm/vault/vault.key', root / 'var/lib/hxrmm/remote/vault/certs.sqlite3')
        if why:
            problems.append(why + ' (certificates cannot be renewed or installed; see docs/SSL-AUTOMATION.md)')
    except Exception as e:
        problems.append('Certificates: could not be checked (%s)' % type(e).__name__)
    try:   # HX LOCAL ADMIN PASSWORDS 1.0.0: local administrator passwords use the same key
        import hxlaps
        why = hxlaps.pair_problem(root / 'etc/hxrmm/vault/vault.key', root / 'var/lib/hxrmm/remote/vault/laps.sqlite3')
        if why:
            problems.append(why + ' (stored local administrator passwords cannot be shown; see docs/LOCAL-ADMIN-PASSWORDS.md)')
    except Exception as e:
        problems.append('Local admin passwords: could not be checked (%s)' % type(e).__name__)
    try:   # HX IT DOCS 1.0: the IT documentation passwords need their own key the same way
        import hxitdocs
        why = hxitdocs.pair_problem(root / 'etc/hxrmm/itdocs/itdocs.key', root / 'var/lib/hxrmm/itdocs/itdocs.sqlite3')
        if why:
            problems.append(why + ' (passwords cannot be shown; see docs/IT-DOCS.md)')
    except Exception as e:
        problems.append('IT documentation: could not be checked (%s)' % type(e).__name__)
    old_ip = this_ip = None
    try:
        old_ip = json.loads((root / 'etc/hxrmm/rmm.json').read_text()).get('server_ip')
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(('192.0.2.1', 9)); this_ip = s.getsockname()[0]       # no packet is sent
    except (OSError, ValueError, AttributeError):
        pass
    if old_ip and this_ip and old_ip != this_ip and not standby:
        problems.append(f'The backup comes from a server at {old_ip}; this one is {this_ip}. Agents trust the old address: '
                        f'give this server {old_ip}, or change the address with the setup and Settings pages and update the agents.')
    if problems:
        log('Some steps need attention:\n  ' + '\n  '.join(problems))
    try:
        STATE.mkdir(mode=0o755, parents=True, exist_ok=True)
        update_status(lambda s: s.update(restored={'at': time.time(), 'from': info['name'], 'version': info['version']}))
    except OSError:
        pass
    if standby:                       # the standby restores every night: keep only the newest copy
        for _, aside in moved:
            shutil.rmtree(aside, ignore_errors=True)
        shutil.rmtree(ssh_aside, ignore_errors=True)
        log('Done.')
        return dict(info, restored_files=n, kept=[], problems=problems)
    log('Done. The previous files are kept in ' + ', '.join(str(a) for _, a in moved) +
        (f' and {ssh_aside}' if ssh_aside.exists() else '') + '; delete them once everything works.')
    return dict(info, restored_files=n, kept=[str(a) for _, a in moved], problems=problems)


# ---------------------------------------------------------------------------------------------- command line
USAGE = """hxrmm-backup: back up and restore this HX RMM server

  hxrmm-backup create                     make a backup now (and copy it to the configured targets)
  hxrmm-backup list                       backups on this server, newest first
  hxrmm-backup verify [FILE|latest]       check an archive: checksum, every file, every database
  hxrmm-backup restore FILE [--key-file PATH] [--yes]
                                               put a backup back (onto a clean server with HX RMM installed)
  hxrmm-backup status                     last backup, settings and targets
  hxrmm-backup key                        show the backup key (keep a copy away from this server)
  hxrmm-backup set [--keep N] [--enable|--disable] [--max-age-hours H] [--directory PATH]
  hxrmm-backup target add s3|synology|pbs  set up a copy target (asks for each value)
  hxrmm-backup target test|remove KIND
"""


def human(n):
    for unit in ('bytes', 'KB', 'MB', 'GB', 'TB'):
        if n < 1024 or unit == 'TB':
            return f'{n:.0f} {unit}' if unit == 'bytes' else f'{n:.1f} {unit}'
        n /= 1024


def when(ts):
    return datetime.datetime.fromtimestamp(ts).strftime('%Y-%m-%d %H:%M') if ts else '-'


def _key_from(args, archive=None):
    """--key-file, else this server's key when it made the archive, else ask (restoring onto a new server)."""
    if '--key-file' in args:
        i = args.index('--key-file')
        need(i + 1 < len(args), '--key-file needs a path')
        p = args[i + 1]; del args[i:i + 2]
        return load_key(p)
    if KEY.exists():
        key = load_key()
        if archive is None or read_header(archive).get('key_id') == key_id(key):
            return key
        print('This backup was made on another server (or with an earlier key). Enter the key that server showed with'
              ' hxrmm-backup key.')
    return parse_key(getpass.getpass('Backup key (HXBK-...): '))


def _option(args, name, conv=str):
    if name in args:
        i = args.index(name)
        need(i + 1 < len(args), name + ' needs a value')
        v = args[i + 1]; del args[i:i + 2]
        try:
            return conv(v)
        except ValueError:
            raise Problem(f'Invalid value for {name}: {v}')
    return None


def cli_target(args):
    import hxbackup_targets as T
    need(len(args) == 2 and args[0] in ('add', 'test', 'remove') and args[1] in T.KINDS,
         'Use: hxrmm-backup target add|test|remove ' + '|'.join(T.KINDS))
    op, kind = args
    cfg = settings()
    if op == 'remove':
        cfg['targets'].pop(kind, None); save_settings(cfg); print(f'{T.LABELS[kind]} removed.'); return
    if op == 'test':
        need(kind in cfg['targets'], f'{T.LABELS[kind]} is not set up'); print(T.test(kind, cfg['targets'][kind])); return
    old = cfg['targets'].get(kind) or {}
    fields = {}
    print(f'{T.LABELS[kind]}: press Enter to keep the value in brackets.')
    for name, label, secret in T.FIELDS[kind]:
        cur = old.get(name)
        if secret:
            v = getpass.getpass(f'{label}{" [unchanged]" if cur else ""}: ')
        else:
            v = input(f'{label}{f" [{cur}]" if cur not in (None, "") else ""}: ').strip()
        fields[name] = v if v != '' else ('' if secret else cur)
    try:
        target = T.check(kind, fields, old)
    except T.CertificateProblem as e:
        c = e.certificate or {}
        print(f'{e}\n  SHA-256 {c.get("sha256", "?")}\n  {c.get("subject", "")}\n  issued by {c.get("issuer", "")}')
        need(input('Trust this certificate? Type yes: ').strip().lower() == 'yes', 'Not saved')
        fields['pin'] = c.get('sha256')
        target = T.check(kind, fields, old)
    cfg['targets'][kind] = target
    save_settings(cfg)
    print(f'{T.LABELS[kind]} saved and tested. Every backup is now copied there.')


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ('-h', '--help', 'help'):
        print(USAGE); return 0
    cmd = args.pop(0)
    need(os.geteuid() == 0, 'Run as root (sudo hxrmm-backup ...)')
    os.umask(0o077)
    if cmd == 'create':
        scheduled = '--scheduled' in args
        info = run(scheduled=scheduled, copy='--no-copy' not in args)
        if info:
            failed = [k for k, v in info['copies'].items() if not v['ok']]
            return 3 if failed else 0
    elif cmd == 'list':
        cfg = settings(); rows = archives(cfg['directory'])
        if not rows:
            print(f'No backups in {cfg["directory"]} yet.')
        for r in rows:
            print(f'{r["name"]}  {human(r["size"]):>9}  {when(r.get("created"))}  {r.get("version") or "damaged"}')
    elif cmd == 'verify':
        files = [a for i, a in enumerate(args) if not a.startswith('--') and (i == 0 or args[i - 1] != '--key-file')]
        target = files[0] if files else 'latest'
        if target == 'latest':
            rows = archives(settings()['directory']); need(rows, 'There is no backup to verify yet')
            target = rows[0]['path']
        key = _key_from(args, target)
        v = verify(target, key, deep=True)
        print(f'{v["name"]}: OK. {v["files"]} files and {v["databases"]} databases match their checksums '
              f'(HX RMM {v["version"]}, {when(v["created"])}).')
    elif cmd == 'restore':
        yes = '--yes' in args
        allow = '--allow-older' in args
        args = [a for a in args if a not in ('--yes', '--allow-older')]
        files = [a for i, a in enumerate(args) if not a.startswith('--') and (i == 0 or args[i - 1] != '--key-file')]
        need(len(files) == 1, 'Use: hxrmm-backup restore FILE [--key-file PATH] [--yes]')
        read_header(files[0])
        key = _key_from(args, files[0])
        need(len(args) == 1, 'Use: hxrmm-backup restore FILE [--key-file PATH] [--yes]')
        if not yes:
            print('This replaces every HX RMM setting, key and database on this server with the backup.')
            need(input('Type restore to continue: ').strip() == 'restore', 'Nothing changed')
        restore(args[0], key, allow_older=allow)
    elif cmd == 'status':
        s = read_status(); lev, msg = health(s)
        print(json.dumps(dict(s, health={'level': lev, 'message': msg}), indent=2))
    elif cmd == 'key':
        if '--create' in args:
            _, created = ensure_key(); print('Backup key created.' if created else 'A backup key already exists; it was kept.')
        key = load_key()
        print('HX RMM backup key (needed to restore any backup of this server):\n')
        print('    ' + format_key(key) + '\n')
        print(f'Key id {key_id(key)}. Store it in your password manager, away from this server. The backups do not contain it.')
    elif cmd == 'set':
        cfg = settings()
        keep = _option(args, '--keep', int); hours = _option(args, '--max-age-hours', int); d = _option(args, '--directory')
        if keep is not None: cfg['keep'] = keep
        if hours is not None: cfg['max_age_hours'] = hours
        if d is not None: cfg['directory'] = d
        if '--enable' in args: cfg['enabled'] = True
        if '--disable' in args: cfg['enabled'] = False
        save_settings(cfg)
        print(json.dumps(public_settings(cfg), indent=2))
    elif cmd == 'target':
        cli_target(args)
    elif cmd == 'init':                                   # called by the installer
        _, created = ensure_key()
        cfg = settings()
        update_status(lambda s: (s.update(public_settings(cfg)), s.setdefault('initialized', time.time())))
        if created:
            print('HX RMM backup key created. Show it with: hxrmm-backup key')
    else:
        print(USAGE); return 2
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (Problem, OSError, subprocess.SubprocessError, KeyboardInterrupt) as e:
        print('hxrmm-backup: ' + (str(e) or 'cancelled'), file=sys.stderr)
        sys.exit(1)
