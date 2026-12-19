#!/usr/bin/env python3
"""HyperX RMM endpoint file backup: files and folders of Windows and Linux devices, encrypted on the device, kept in
S3-compatible storage or on a Proxmox Backup Server, on a schedule, with restore from the device page.

How a run works
  hxcommand (root) keeps the storage targets, the plan of each device and the run history, and starts each run, on
  schedule or when an administrator asks, through the Remote broker's local action socket (the same path Patch Center's
  patching actions use). The broker runs a generated script on the device like any Script Library script: Linux as root
  over the managed SSH trust, Windows as SYSTEM in the agent's PowerShell session, with a time limit, recorded in the
  script run history and the session audit. Nothing is installed on the device and nothing stays behind there.

  The script carries the device program (hxfilebackup_device.py for Linux, hxfilebackup_device.ps1 for Windows) and
  the job as JSON: paths, exclusions, where to write, which old archives to delete. It names two secrets from the
  secrets vault, as HX_SECRET_<NAME>: the storage secret (S3 secret access key, or PBS API token secret) and the
  encryption key (a passphrase for S3, a PBS key file for Proxmox Backup Server). The broker reads them, writes one
  audit record per secret per run first, hands them to that run only and masks them in the output it keeps. This
  server never sees a value.

  S3 (Linux and Windows): one tar.gz per run, encrypted on the device (AES-256-CBC with an HMAC-SHA256 seal, the format
  is described in hxfilebackup_device.py) and streamed as a multipart upload: no temporary copy on the device. Windows
  reads open files from a shadow copy (VSS) when it can.
  PBS (Linux): proxmox-backup-client on the device (Proxmox's pbs-client package), client-side encrypted, one .pxar per
  folder, deduplicated by the server, pruned to the newest N snapshots.

Where things are
  /etc/hyperx-rmm/file-backup/targets.json             storage targets (no secrets: vault names only), root 0600
  /var/lib/hyperx-rmm/command/file-backup.sqlite3      plans, runs, recovery points (hxcommand state)

Command line (root on the server; read-only):
    hxfilebackup.py status      plans, the last run of each and what is due
    hxfilebackup.py points HOST recovery points of one device
"""
from contextlib import contextmanager
import base64, datetime, json, os, pathlib, re, secrets, sqlite3, sys, time

ETC = pathlib.Path(os.environ.get('HX_FILEBACKUP_ETC', '/etc/hyperx-rmm/file-backup'))
TARGETS = ETC / 'targets.json'
DB = pathlib.Path(os.environ.get('HX_FILEBACKUP_DB', '/var/lib/hyperx-rmm/command/file-backup.sqlite3'))
VAULT_DB = pathlib.Path(os.environ.get('HX_VAULT_DB', '/var/lib/hyperx-rmm/remote/vault/vault.sqlite3'))
HERE = pathlib.Path(__file__).resolve().parent

HOST = re.compile(r'[A-Z0-9][A-Z0-9-]{0,62}\Z')
TARGET_ID = re.compile(r't[0-9a-f]{8}\Z')
RUN_ID = re.compile(r'[0-9a-f]{16}\Z')
SECRET = re.compile(r'[A-Z][A-Z0-9_]{0,47}\Z')       # hxvault.NAME
KINDS = ('s3', 'pbs')
LABELS = {'s3': 'S3 storage', 'pbs': 'Proxmox Backup Server'}
MAX_TARGETS, MAX_PATHS, MAX_EXCLUDES, MAX_POINTS = 20, 32, 64, 2000
HOURS = (1, 2, 4, 8, 12)                             # time limit of one run
GRACE = 12 * 3600                                    # a missed slot is tried again for this long
RETRY = 15 * 60
MAX_RUNNING = 3
KEEP_RUNS = 5000
DAYS = ('Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun')
FINAL = ('success', 'warning', 'failed', 'interrupted', 'missed', 'cancelled')


class Error(ValueError):
    """A request that cannot be done; the message is safe to show to the person."""


def need(ok, msg):
    if not ok:
        raise Error(msg)


def _text(v, what, lo=1, hi=200, pattern=None):
    v = '' if v is None else v
    need(isinstance(v, str), what + ' must be text')
    v = v.strip()
    need(lo <= len(v) <= hi and not any(ord(c) < 32 or ord(c) == 127 for c in v), '%s must be %d–%d characters' % (what, lo, hi) if lo else what + ' is too long')
    if pattern and v:
        need(re.fullmatch(pattern, v) is not None, what + ' is not valid')
    return v


def host_of(v):
    need(isinstance(v, str) and HOST.fullmatch(v), 'Invalid device')
    return v


# ---------------------------------------------------------------------------------------------- storage targets
def load_targets():
    try:
        d = json.loads(TARGETS.read_text())
        return [t for t in d.get('targets', []) if isinstance(t, dict) and TARGET_ID.fullmatch(str(t.get('id')))]
    except FileNotFoundError:
        return []
    except (OSError, ValueError, AttributeError):
        raise Error('The storage target settings cannot be read (%s)' % TARGETS)


def save_targets(rows):
    ETC.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = TARGETS.with_name('.targets.json.tmp')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump({'targets': rows}, f, indent=1, sort_keys=True)
        f.flush(); os.fsync(f.fileno())
    os.replace(tmp, TARGETS)


def target(tid):
    t = next((t for t in load_targets() if t['id'] == tid), None)
    need(t, 'That storage target no longer exists')
    return t


def clean_target(d, old=None):
    """A target's settings from the page. Secrets are never here: only the names of vault secrets."""
    import hxbackup_targets as HBT    # the self-backup's S3 and PBS field rules
    need(isinstance(d, dict), 'Invalid request')
    kind = d.get('kind') if not old else old['kind']
    need(kind in KINDS, 'Choose S3 storage or Proxmox Backup Server')
    fields = {k: d.get(k) for k, _, s in HBT.FIELDS[kind] if not s and k not in ('keep', 'backup_id')}
    secret_field = HBT.SECRETS[kind][0]
    try:
        t = HBT.validate(kind, dict(fields, **{secret_field: 'from the vault'}))
    except HBT.Problem as e:
        raise Error(str(e))
    for k in (secret_field, 'keep', 'enabled', 'pin', 'backup_id'):
        t.pop(k, None)
    if kind == 's3':
        # Object names stay plain (letters, digits, - _ . /) so every S3 client signs them the same way.
        need(re.fullmatch(r'[A-Za-z0-9_./-]{0,200}', t['prefix']) is not None and '..' not in t['prefix'].split('/'),
             'Folder inside the bucket may use letters, digits, - _ . and /')
    out = dict(t, kind=kind, id=old['id'] if old else 't' + secrets.token_hex(4),
               name=_text(d.get('name'), 'Name', 1, 60),
               secret_name=_text(d.get('secret_name'), 'Vault secret with the ' + ('secret access key' if kind == 's3' else 'API token secret'), 1, 48, SECRET.pattern[:-2]),
               key_name=_text(d.get('key_name'), 'Vault secret with the encryption ' + ('passphrase' if kind == 's3' else 'key file'), 1, 48, SECRET.pattern[:-2]))
    need(out['secret_name'] != out['key_name'], 'The storage secret and the encryption key must be two different vault secrets')
    return out


def public_target(t, vault=None):
    where = ('%s/%s' % (t.get('bucket', ''), t.get('prefix', ''))).rstrip('/') + (' at ' + t['endpoint'] if t.get('endpoint') else ' (Amazon S3)') \
        if t['kind'] == 's3' else '%s on %s' % (t.get('datastore', ''), t.get('server', '')) + (' (namespace %s)' % t['namespace'] if t.get('namespace') else '')
    missing = None if vault is None else [n for n in (t['secret_name'], t['key_name']) if n not in vault]
    return dict(t, label=LABELS[t['kind']], where=where, vault_missing=missing,
                platforms=['linux', 'windows'] if t['kind'] == 's3' else ['linux'])


def vault_names():
    """Names of the secrets in the vault (never values), or None when the vault cannot be read."""
    if not VAULT_DB.exists():
        return set()
    try:
        c = sqlite3.connect('file:%s?mode=ro' % VAULT_DB, uri=True, timeout=2)
        try:
            return {r[0] for r in c.execute('SELECT name FROM secrets')}
        finally:
            c.close()
    except sqlite3.Error:
        return None


def save_target(d, actor):
    rows = load_targets()
    old = next((t for t in rows if t['id'] == d.get('id')), None) if d.get('id') else None
    need(old or not d.get('id'), 'That storage target no longer exists')
    t = clean_target(d, old)
    need(not any(x['name'].lower() == t['name'].lower() and x['id'] != t['id'] for x in rows), 'Another storage target has that name')
    if not old:
        need(len(rows) < MAX_TARGETS, 'Up to %d storage targets' % MAX_TARGETS)
    t['updated'] = time.time(); t['updated_by'] = actor
    rows = [t if x['id'] == t['id'] else x for x in rows] if old else rows + [t]
    save_targets(rows)
    return t


def delete_target(tid):
    rows = load_targets()
    need(any(t['id'] == tid for t in rows), 'That storage target no longer exists')
    with db() as c:
        used = sorted({r['host'] for r in c.execute('SELECT host FROM plans WHERE target=? UNION SELECT host FROM image_plans WHERE target=?', (tid, tid))})
    need(not used, 'Still used by the backup plan of ' + ', '.join(sorted(used)[:5]) + ('…' if len(used) > 5 else ''))
    save_targets([t for t in rows if t['id'] != tid])


# ---------------------------------------------------------------------------------------------- database
SCHEMA = '''
CREATE TABLE IF NOT EXISTS plans(host TEXT PRIMARY KEY, platform TEXT NOT NULL, target TEXT NOT NULL, paths TEXT NOT NULL,
  excludes TEXT NOT NULL, days TEXT NOT NULL, at TEXT NOT NULL, keep INTEGER NOT NULL, hours INTEGER NOT NULL, vss INTEGER NOT NULL,
  enabled INTEGER NOT NULL, updated REAL NOT NULL, updated_by TEXT NOT NULL, last_slot REAL NOT NULL DEFAULT 0, retry_at REAL NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS runs(id TEXT PRIMARY KEY, host TEXT NOT NULL, op TEXT NOT NULL, trigger TEXT NOT NULL, actor TEXT NOT NULL,
  target TEXT NOT NULL, created REAL NOT NULL, started REAL, finished REAL, state TEXT NOT NULL, message TEXT NOT NULL DEFAULT '',
  result TEXT, script_run TEXT, point INTEGER, job TEXT);
CREATE INDEX IF NOT EXISTS runs_host ON runs(host, created);
CREATE TABLE IF NOT EXISTS points(id INTEGER PRIMARY KEY AUTOINCREMENT, host TEXT NOT NULL, target TEXT NOT NULL, kind TEXT NOT NULL,
  platform TEXT NOT NULL, created REAL NOT NULL, location TEXT NOT NULL, size INTEGER, files INTEGER, bytes INTEGER, archives TEXT,
  paths TEXT NOT NULL, run TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'present');
CREATE INDEX IF NOT EXISTS points_host ON points(host, target, created);
CREATE TABLE IF NOT EXISTS image_plans(host TEXT PRIMARY KEY, platform TEXT NOT NULL, target TEXT NOT NULL, disks TEXT NOT NULL,
  days TEXT NOT NULL, at TEXT NOT NULL, keep INTEGER NOT NULL, hours INTEGER NOT NULL, enabled INTEGER NOT NULL, updated REAL NOT NULL,
  updated_by TEXT NOT NULL, last_slot REAL NOT NULL DEFAULT 0, retry_at REAL NOT NULL DEFAULT 0);
'''


@contextmanager
def db():
    DB.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    c = sqlite3.connect(DB, timeout=10, isolation_level=None)
    c.row_factory = sqlite3.Row
    try:
        c.executescript(SCHEMA)
        yield c
    finally:
        c.close()


def setup():
    """At service start: runs cut off by a restart can never finish."""
    with db() as c:
        now = time.time()
        c.execute("UPDATE runs SET state='interrupted', finished=?, message='The Command service restarted during the run' "
                  "WHERE state IN ('queued','running')", (now,))


# ---------------------------------------------------------------------------------------------- plans
def clean_paths(v, platform, what='paths'):
    need(isinstance(v, list), 'Invalid list of ' + what)
    out = []
    for p in v:
        need(isinstance(p, str), 'Invalid path')
        p = p.strip()
        if not p:
            continue
        need(len(p) <= 1000 and not any(ord(c) < 32 for c in p), 'A path is too long or has characters that are not allowed')
        if platform == 'windows':
            need(re.fullmatch(r'[A-Za-z]:\\[^<>"|?*]*', p) is not None, '%s is not a full Windows path such as C:\\Users\\Public\\Documents' % p)
            p = p[0].upper() + p[1:].rstrip('\\') if len(p) > 3 else p[0].upper() + ':\\'
            parts = p[3:].split('\\') if len(p) > 3 else []
        else:
            need(p.startswith('/'), '%s is not a full Linux path such as /etc or /srv/data' % p)
            p = '/' + p.strip('/') if p != '/' else '/'
            need('//' not in p, '%s is not a valid path' % p)
            parts = p.strip('/').split('/') if p != '/' else []
        need('..' not in parts and '.' not in parts, '%s is not a valid path' % p)
        if p not in out:
            out.append(p)
    return out


def clean_plan(d, platform):
    need(isinstance(d, dict), 'Invalid request')
    tid = d.get('target'); need(isinstance(tid, str) and TARGET_ID.fullmatch(tid), 'Choose a storage target')
    t = target(tid)
    need(platform in public_target(t)['platforms'], 'Proxmox Backup Server has no Windows client: choose S3 storage for Windows devices')
    paths = clean_paths(d.get('paths'), platform)
    need(paths, 'Add at least one folder or file to back up')
    need(len(paths) <= MAX_PATHS, 'Up to %d paths' % MAX_PATHS)
    if t['kind'] == 'pbs':
        need('/' not in paths, 'Choose folders below /, for example /etc and /home: Proxmox Backup Server stores one archive per folder')
    ex = d.get('excludes') or []
    need(isinstance(ex, list) and len(ex) <= MAX_EXCLUDES, 'Up to %d exclusions' % MAX_EXCLUDES)
    ex = [_text(x, 'Exclusion', 1, 200) for x in ex if isinstance(x, str) and x.strip()]
    days = d.get('days')
    need(isinstance(days, list) and days and all(type(x) is int and 0 <= x <= 6 for x in days), 'Choose at least one day')
    at = d.get('at'); need(isinstance(at, str) and re.fullmatch(r'([01][0-9]|2[0-3]):[0-5][0-9]', at), 'Choose a time such as 01:30')
    keep = d.get('keep'); need(type(keep) is int and 1 <= keep <= 365, 'Keep between 1 and 365 backups')
    hours = d.get('hours', 4); need(type(hours) is int and hours in HOURS, 'Invalid time limit')
    return dict(platform=platform, target=tid, paths=paths, excludes=ex, days=sorted(set(days)), at=at, keep=keep, hours=hours,
                vss=d.get('vss', True) is not False, enabled=d.get('enabled', True) is not False)


def plan_row(r):
    if r is None:
        return None
    p = dict(r)
    for k in ('paths', 'excludes', 'days'):
        p[k] = json.loads(p[k])
    p['vss'] = bool(p['vss']); p['enabled'] = bool(p['enabled'])
    return p


def plan(host):
    with db() as c:
        return plan_row(c.execute('SELECT * FROM plans WHERE host=?', (host_of(host),)).fetchone())


def save_plan(host, platform, d, actor, now=None):
    host = host_of(host); need(platform in ('linux', 'windows'), 'File backup supports Windows and Linux devices')
    p = clean_plan(d, platform); now = now or time.time()
    with db() as c:
        old = c.execute('SELECT last_slot FROM plans WHERE host=?', (host,)).fetchone()
        # A new or changed schedule starts with the next slot, not with one that has already passed today.
        c.execute('INSERT OR REPLACE INTO plans(host,platform,target,paths,excludes,days,at,keep,hours,vss,enabled,updated,updated_by,last_slot,retry_at) '
                  'VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,0)',
                  (host, platform, p['target'], json.dumps(p['paths']), json.dumps(p['excludes']), json.dumps(p['days']), p['at'], p['keep'],
                   p['hours'], int(p['vss']), int(p['enabled']), now, actor, max(slot(p, now) or 0, old['last_slot'] if old else 0)))
    return plan(host)


def delete_plan(host):
    with db() as c:
        need(c.execute('DELETE FROM plans WHERE host=?', (host_of(host),)).rowcount == 1, 'This device has no backup plan')


# ---------------------------------------------------------------------------------------------- schedule
def _local(ts):
    return datetime.datetime.fromtimestamp(ts)


def slot(p, now):
    """The newest scheduled time at or before now (server local time), within the last 8 days; None if none."""
    h, m = map(int, p['at'].split(':'))
    day = _local(now).date()
    for back in range(8):
        d = day - datetime.timedelta(days=back)
        if d.weekday() in p['days']:
            t = datetime.datetime.combine(d, datetime.time(h, m)).timestamp()
            if t <= now:
                return t
    return None


def next_slot(p, now):
    h, m = map(int, p['at'].split(':'))
    day = _local(now).date()
    for ahead in range(9):
        d = day + datetime.timedelta(days=ahead)
        if d.weekday() in p['days']:
            t = datetime.datetime.combine(d, datetime.time(h, m)).timestamp()
            if t > now:
                return t
    return None


def due(now=None):
    """[(plan, slot)] that should start now: their slot has not been handled and any retry delay has passed."""
    now = now or time.time(); out = []
    with db() as c:
        busy = {r['host'] for r in c.execute("SELECT host FROM runs WHERE state IN ('queued','running')")}
        for r in c.execute('SELECT * FROM plans WHERE enabled=1 ORDER BY host'):
            p = plan_row(r); s = slot(p, now)
            if s is None or s <= p['last_slot'] or p['host'] in busy or now < p['retry_at']:
                continue
            out.append((p, s))
    return out


def slot_done(host, s, table='plans'):
    """The plan (file backup plans, or image_plans) has handled its slot s."""
    need(table in ('plans', 'image_plans'), 'Invalid plan table')
    with db() as c:
        c.execute('UPDATE %s SET last_slot=?, retry_at=0 WHERE host=?' % table, (s, host))


def retry_later(host, when, table='plans'):
    need(table in ('plans', 'image_plans'), 'Invalid plan table')
    with db() as c:
        c.execute('UPDATE %s SET retry_at=? WHERE host=?' % table, (when, host))


def give_up(host, s, why, now=None):
    """A slot that could not start within GRACE: recorded as missed, the plan moves on to its next slot."""
    now = now or time.time()
    p = plan(host)
    with db() as c:
        c.execute('UPDATE plans SET last_slot=?, retry_at=0 WHERE host=?', (s, host))
        c.execute('INSERT INTO runs(id,host,op,trigger,actor,target,created,started,finished,state,message) VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                  (secrets.token_hex(8), host, 'backup', 'schedule', 'Schedule', p['target'] if p else '', now, None, now, 'missed', why[:500]))


# ---------------------------------------------------------------------------------------------- jobs and scripts
def _stamp(ts):
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime('%Y%m%d-%H%M%S')


def job_for(op, host, p, t, now, point=None, restore=None):
    """The job the device program gets (no secrets in it)."""
    tgt = {k: t.get(k, '') for k in (('endpoint', 'region', 'bucket', 'prefix', 'access_key') if t['kind'] == 's3' else
                                      ('server', 'port', 'datastore', 'namespace', 'auth_id', 'fingerprint'))}
    tgt['kind'] = t['kind']
    job = {'v': 1, 'op': op, 'host': host, 'target': tgt, 'secret_env': 'HX_SECRET_' + t['secret_name'], 'key_env': 'HX_SECRET_' + t['key_name']}
    base = (t.get('prefix') or '') + host + '/'
    if op == 'test':
        job['key'] = base + '.hyperx-write-test'
    elif op == 'backup':
        job.update(paths=p['paths'], excludes=p['excludes'], keep=p['keep'], time=int(now), vss=p['vss'], platform=p['platform'])
        if t['kind'] == 's3':
            job['key'] = base + '%s-%s.hxfb' % (host, _stamp(now))
            job['delete'] = expired(host, t['id'], p['keep'])
    elif op == 'restore':
        job.update(location=point['location'], dest=restore['dest'], only=restore.get('only') or [], archives=restore.get('archives') or [])
    return job


def expired(host, tid, keep):
    """S3 archives to delete once this run's archive is safely stored, so that keep remain."""
    with db() as c:
        rows = [r['location'] for r in c.execute("SELECT location FROM points WHERE host=? AND target=? AND kind='s3' AND state='present' "
                                                 "ORDER BY created DESC", (host, tid))]
    return rows[max(0, keep - 1):]


def _program(name):
    return (HERE / name).read_text()


def script(platform, job, t):
    """(shell, script name, body) for the Remote broker. The body names the two vault secrets as HX_SECRET_<NAME>."""
    spec = base64.b64encode(json.dumps(job, separators=(',', ':')).encode()).decode()
    title = {'backup': 'File backup', 'restore': 'File restore', 'test': 'File backup storage test'}[job['op']]
    name = '%s · %s' % (title, t['name'])
    s, k = 'HX_SECRET_' + t['secret_name'], 'HX_SECRET_' + t['key_name']
    if platform == 'linux':
        program = _program('hxfilebackup_device.py')
        need('\nHXFB_PROGRAM\n' not in program, 'Device program is not valid')
        body = ('#!/bin/bash\n# HyperX RMM %s for %s, generated by the server (docs/FILE-BACKUP.md).\n'
                '# Vault secrets for this run: $%s (storage) and $%s (encryption key)\n'
                "command -v python3 >/dev/null 2>&1 || { echo 'Failed: python3 is not installed on this device'; "
                "echo 'HXFB-RESULT {\"ok\":false,\"error\":\"python3 is not installed on this device\"}'; exit 2; }\n"
                "HXFB_JOB='%s' exec python3 -I - <<'HXFB_PROGRAM'\n%s\nHXFB_PROGRAM\n") % (title.lower(), job['host'], s, k, spec, program)
        shell = 'bash'
    else:
        need(t['kind'] == 's3', 'Windows devices back up to S3 storage only')
        program = _program('hxfilebackup_device.ps1')
        body = program.replace('__HXFB_SECRETS__', '$hxfbSecret = $env:%s\n$hxfbKey = $env:%s' % (s, k), 1).replace('__HXFB_JOB__', spec, 1)
        shell = 'powershell'
    need(len(body.encode()) <= 64 * 1024, 'The generated script is larger than the Script Library allows (too many paths?)')
    return shell, name[:80], body


def parse_result(output):
    """The device program's HXFB-RESULT line from the end of the run's output, or None."""
    for line in reversed((output or '').splitlines()):
        line = line.strip()
        if line.startswith('HXFB-RESULT '):
            try:
                d = json.loads(line[len('HXFB-RESULT '):])
            except ValueError:
                return None
            return d if isinstance(d, dict) and isinstance(d.get('ok'), bool) else None
    return None


def default_restore_folder(platform, now):
    stamp = datetime.datetime.fromtimestamp(now).strftime('%Y%m%d-%H%M%S')
    return 'C:\\HyperX-Restore\\' + stamp if platform == 'windows' else '/var/tmp/hyperx-restore/' + stamp


def clean_restore(d, point, platform, now):
    """Where and what to restore: {'dest': path or '' / '/' for the original locations, 'only': [...], 'archives': [...]}."""
    need(isinstance(d, dict), 'Invalid request')
    mode = d.get('mode', 'folder'); need(mode in ('folder', 'original'), 'Choose where to restore')
    out = {}
    if mode == 'original':
        need(point['kind'] == 's3', 'Proxmox Backup Server archives are restored into a new folder')
        need(d.get('confirm') == 'OVERWRITE', 'Type OVERWRITE to confirm that files at their original location will be replaced')
        out['dest'] = '' if platform == 'windows' else '/'
    else:
        folder = d.get('folder') or default_restore_folder(platform, now)
        p = clean_paths([folder], platform, 'folders')
        need(p and p[0] not in ('/', 'C:\\') and not re.fullmatch(r'[A-Z]:\\', p[0]), 'Choose a folder to restore into')
        out['dest'] = p[0]
    if point['kind'] == 's3':
        only = clean_paths(d.get('only') or [], point['platform'], 'paths')
        need(len(only) <= MAX_PATHS, 'Up to %d paths' % MAX_PATHS)
        # Archive names: Linux /etc/x -> etc/x, Windows C:\Users -> C/Users (see the device programs).
        out['only'] = [x.lstrip('/') if point['platform'] == 'linux' else x[0] + '/' + x[3:].replace('\\', '/') for x in only]
    else:
        have = json.loads(point['archives'] or '[]')
        pick = d.get('archives') or have
        need(isinstance(pick, list) and pick and all(a in have for a in pick), 'Choose which folders to restore')
        out['archives'] = pick
    return out


# ---------------------------------------------------------------------------------------------- runs
def new_run(host, op, trigger, actor, tid, job=None, point=None, now=None):
    now = now or time.time(); rid = secrets.token_hex(8)
    with db() as c:
        c.execute('BEGIN IMMEDIATE')
        try:
            need(not c.execute("SELECT 1 FROM runs WHERE host=? AND state IN ('queued','running')", (host,)).fetchone(),
                 'A file backup or restore is already running on ' + host)
            need(c.execute("SELECT count(*) FROM runs WHERE state IN ('queued','running')").fetchone()[0] < MAX_RUNNING + 2,
                 'Too many file backups are running; try again when one has finished')
            c.execute('INSERT INTO runs(id,host,op,trigger,actor,target,created,state,point,job) VALUES(?,?,?,?,?,?,?,?,?,?)',
                      (rid, host, op, trigger, actor, tid, now, 'queued', point, json.dumps(job) if job else None))
            n = c.execute('SELECT count(*) FROM runs').fetchone()[0]
            if n > KEEP_RUNS:
                c.execute("DELETE FROM runs WHERE id IN (SELECT id FROM runs WHERE state IN (%s) ORDER BY created LIMIT ?)" % ','.join('?' * len(FINAL)),
                          FINAL + (n - KEEP_RUNS,))
            c.execute('COMMIT')
        except BaseException:
            c.execute('ROLLBACK'); raise
    return rid


def mark(rid, **f):
    with db() as c:
        c.execute('UPDATE runs SET %s WHERE id=?' % ','.join(k + '=?' for k in f), list(f.values()) + [rid])


def finish(rid, answer, now=None):
    """Record what the broker reported for a run (answer: {'state','message','output','run'}); returns the run's state."""
    now = now or time.time()
    with db() as c:
        run = dict(c.execute('SELECT * FROM runs WHERE id=?', (rid,)).fetchone())
    res = parse_result(answer.get('output', ''))
    if res is None:
        state = 'cancelled' if answer.get('state') == 'cancelled' else 'failed'
        msg = answer.get('message') or 'The device program did not report a result'
        if answer.get('state') == 'timeout':
            msg = 'Stopped at the time limit. ' + (answer.get('message') or '')
    elif not res['ok']:
        state, msg = 'failed', str(res.get('error') or 'Failed')[:500]
    else:
        state = 'warning' if res.get('skipped') or res.get('refused') or res.get('failed') or res.get('warnings') else 'success'
        msg = summary(run['op'], res)
        src = json.loads(run['job'] or '{}').get('source') if run['op'] == 'restore' else None
        if src and src != run['host']:
            msg += ' (backup of %s)' % src
    point = None
    with db() as c:
        c.execute('BEGIN IMMEDIATE')
        try:
            if res and res['ok'] and run['op'] == 'image':     # HX IMAGE BACKUP 1.0
                job = json.loads(run['job'] or '{}')
                m = res.get('manifest') if isinstance(res.get('manifest'), dict) else {}
                disks = ['%s %s' % (d.get('model') or 'disk %s' % d.get('n'), d.get('size')) for d in m.get('disks') or [] if isinstance(d, dict)]
                cur = c.execute('INSERT INTO points(host,target,kind,platform,created,location,size,files,bytes,archives,paths,run) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',
                                (run['host'], run['target'], 'image', job.get('platform', 'linux'), job.get('time') or now, str(res.get('location', ''))[:1000],
                                 res.get('size'), res.get('files'), res.get('bytes'), json.dumps(m), json.dumps(disks), rid))
                point = cur.lastrowid
                gone = [x for x in res.get('deleted') or [] if isinstance(x, str)]
                if gone:
                    c.execute("UPDATE points SET state='expired' WHERE host=? AND kind='image' AND location IN (%s)" % ','.join('?' * len(gone)), [run['host']] + gone)
            if res and res['ok'] and run['op'] == 'backup':
                job = json.loads(run['job'] or '{}'); t = job.get('target', {})
                cur = c.execute('INSERT INTO points(host,target,kind,platform,created,location,size,files,bytes,archives,paths,run) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',
                                (run['host'], run['target'], t.get('kind', ''), job.get('platform', 'linux'),
                                 job.get('time') or now, str(res.get('location', ''))[:1000], res.get('size'), res.get('files'), res.get('bytes'),
                                 json.dumps(res.get('archives')) if res.get('archives') else None, json.dumps(job.get('paths', [])), rid))
                point = cur.lastrowid
                gone = [x for x in res.get('deleted') or [] if isinstance(x, str)]
                if gone:
                    c.execute("UPDATE points SET state='expired' WHERE host=? AND kind='s3' AND location IN (%s)" % ','.join('?' * len(gone)), [run['host']] + gone)
                if t.get('kind') == 'pbs' and res.get('pruned'):
                    keep = int(job.get('keep') or 0)
                    old = [r['id'] for r in c.execute("SELECT id FROM points WHERE host=? AND target=? AND state='present' ORDER BY created DESC", (run['host'], run['target']))][keep:]
                    if old:
                        c.execute("UPDATE points SET state='expired' WHERE id IN (%s)" % ','.join('?' * len(old)), old)
                over = c.execute("SELECT count(*) FROM points WHERE state='expired'").fetchone()[0] - MAX_POINTS
                if over > 0:
                    c.execute("DELETE FROM points WHERE id IN (SELECT id FROM points WHERE state='expired' ORDER BY created LIMIT ?)", (over,))
            c.execute('UPDATE runs SET state=?, finished=?, message=?, result=?, script_run=?, point=COALESCE(?, point) WHERE id=?',
                      (state, now, msg[:500], json.dumps(res) if res else None, answer.get('run'), point, rid))
            c.execute('COMMIT')
        except BaseException:
            c.execute('ROLLBACK'); raise
    return state


def summary(op, r):
    def size(n):
        n = float(n or 0)
        for u in ('bytes', 'KB', 'MB', 'GB', 'TB'):
            if n < 1024 or u == 'TB':
                return ('%d %s' % (n, u)) if u == 'bytes' else '%.1f %s' % (n, u)
            n /= 1024
    if op == 'backup':
        if r.get('archives'):
            return 'Backed up %d folder(s) as %s' % (len(r['archives']), r.get('location', ''))
        return '%s files, %s stored%s' % (r.get('files', 0), size(r.get('size')), '; %d skipped (see the run output)' % r['skipped'] if r.get('skipped') else '')
    if op == 'image':
        w = r.get('warnings') or []
        return '%s partition(s): %s read, %s stored%s' % (r.get('files', 0), size(r.get('bytes')), size(r.get('size')),
                                                          ('; ' + str(w[0])[:150] + (' (and %d more warnings)' % (len(w) - 1) if len(w) > 1 else '')) if w else '')
    if op == 'image_test':
        return 'Storage reachable; %s disk(s) would be imaged (see the run output)' % r.get('disks', 0)
    if op == 'restore':
        if r.get('archives'):
            return 'Restored %s into %s' % (', '.join(r['archives']), r.get('dest', ''))
        extra = ''.join(['; %d refused' % r['refused'] if r.get('refused') else '', '; %d could not be written' % r['failed'] if r.get('failed') else ''])
        return 'Restored %s files into %s%s' % (r.get('files', 0), r.get('dest', ''), extra)
    return 'Storage reachable from the device'


def runs(host=None, limit=50):
    with db() as c:
        q = 'SELECT id,host,op,trigger,actor,target,created,started,finished,state,message,script_run,point FROM runs'
        rows = c.execute(q + (' WHERE host=?' if host else '') + ' ORDER BY created DESC LIMIT ?', ((host, limit) if host else (limit,))).fetchall()
    return [dict(r) for r in rows]


def points(host, all_states=False):
    with db() as c:
        rows = c.execute("SELECT * FROM points WHERE host=? AND kind!='image'" + ('' if all_states else " AND state='present'") + ' ORDER BY created DESC LIMIT 400',
                         (host_of(host),)).fetchall()
    out = []
    for r in rows:
        d = dict(r); d['paths'] = json.loads(d['paths']); d['archives'] = json.loads(d['archives']) if d['archives'] else None
        out.append(d)
    return out


def point(pid, host):
    need(type(pid) is int, 'Choose a backup to restore')
    with db() as c:
        r = c.execute("SELECT * FROM points WHERE id=? AND host=? AND kind!='image' AND state='present'", (pid, host_of(host))).fetchone()
    need(r, 'That backup is no longer available')
    return dict(r)


def overview(now=None):
    """Every plan with its last backup run and next slot (for the fleet list and Sentinel-style checks)."""
    now = now or time.time(); out = []
    with db() as c:
        for r in c.execute('SELECT * FROM plans ORDER BY host'):
            p = plan_row(r)
            last = c.execute("SELECT state,finished,message FROM runs WHERE host=? AND op='backup' AND state IN (%s) ORDER BY created DESC LIMIT 1"
                             % ','.join('?' * len(FINAL)), (p['host'],) + FINAL).fetchone()
            ok = c.execute("SELECT max(finished) FROM runs WHERE host=? AND op='backup' AND state IN ('success','warning')", (p['host'],)).fetchone()[0]
            out.append(dict(host=p['host'], platform=p['platform'], target=p['target'], enabled=p['enabled'], next=next_slot(p, now) if p['enabled'] else None,
                            last_state=last['state'] if last else None, last_finished=last['finished'] if last else None,
                            last_message=last['message'] if last else '', last_success=ok))
    return out


# ---------------------------------------------------------------------------------------------- command line
def main(argv):
    if argv[:1] == ['status']:
        for r in overview():
            print('%-20s %-8s %-10s last %-11s %s  next %s' % (r['host'], r['platform'], r['target'], r['last_state'] or '-',
                                                               _local(r['last_finished']).strftime('%Y-%m-%d %H:%M') if r['last_finished'] else '-',
                                                               _local(r['next']).strftime('%Y-%m-%d %H:%M') if r['next'] else '-'))
        return 0
    if argv[:1] == ['points'] and len(argv) == 2:
        for p in points(argv[1].upper(), True):
            print('%5d %s %-8s %-4s %s %s' % (p['id'], _local(p['created']).strftime('%Y-%m-%d %H:%M'), p['state'], p['kind'], p['location'], p['size'] or ''))
        return 0
    print(__doc__.split('Command line', 1)[1].strip())
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
