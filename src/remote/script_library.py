"""HX SCRIPT LIBRARY 1.1.0: saved PowerShell and Bash scripts, run on one device or a group of devices.

1.1.0 adds versions (every saved change is kept and can be compared, run or restored), typed parameters
(script_params.py), results gathered across every device of a run (identical outputs grouped, HX_RESULT key=value
lines collected into a table), and a bundled set of starter scripts (starter/catalog.json).

Lives inside the Remote broker (hxremote-native) and reuses its two existing, already-authorised paths:
  * Linux: root SSH with the managed, lease-based trust (same key, pinned host key and options as the terminal,
    without a terminal). The script is copied to a private temporary file and run with a time limit; closing the
    connection stops it and everything it started.
  * macOS (HX MACOS MANAGEMENT 1.0): a signed one-time script_open ticket. The Mac agent opens one more connection
    over its enrolled SSH identity and Command hands that stream here; the script is sent with its SHA-256 and runs as
    root with /bin/bash and a time limit. Closing the stream stops it and everything it started (see MacSession).
  * Windows: the signed one-time shell_open ticket from Remote Native 2.4.0 (agent 1.4.9 or later, PowerShell
    policy). The script runs as NT AUTHORITY\\SYSTEM in a child PowerShell started by script_runner.ps1; when the
    session closes, the agent's job object ends every process it started.
Nothing new is installed on devices, no agent or Command change, no new port. Patch Center's patching actions run
their device steps through the same code, asked over a root-only local socket (Library.serve_actions). Same guard as every Remote route:
Ops session, administrator workstation, LAN/proxy headers, Origin on every change.

Every script run on every device is written to the remote session audit (Users > Remote session audit) with the
Ops user, workstation, device, script name, start, end and result, and kept with its full script text and output
(first 32 KB and last 96 KB per device) in /var/lib/hyperx-rmm/remote/scripts/library.sqlite3.
"""
import asyncio, base64, hashlib, json, logging, math, os, pathlib, re, secrets, socket, sqlite3, struct, time
from aiohttp import web
import hxvault  # HX SECRETS VAULT 1.0.0: secrets put in front of a script at run time (src/common/hxvault.py)
import hxfields  # HX CUSTOM FIELDS 1.1: custom field values in front of a script, HX_FIELD lines saved back
import script_params as SP  # HX SCRIPT LIBRARY 1.1.0: typed parameters
import win_seal  # HX SEALED HAND-OVER 1.0: secrets reach Windows as encrypted input, never as script text

MARK = 'HX SCRIPT LIBRARY 1.1.0'
APP = pathlib.Path(__file__).resolve().parent
STARTER = pathlib.Path(os.environ.get('HX_SCRIPTS_STARTER', str(APP / 'starter')))
DIR = pathlib.Path(os.environ.get('HX_SCRIPTS_DIR', '/var/lib/hyperx-rmm/remote/scripts'))
DISABLED = pathlib.Path(os.environ.get('HX_SCRIPTS_DISABLED', '/etc/hyperx-rmm/remote/script-library.disabled'))
LOG = logging.getLogger('hyperx-remote')
NAME = re.compile(r'[A-Z0-9][A-Z0-9-]{0,62}\Z')
ID = re.compile(r'[0-9a-f]{16}\Z')
SHELLS = {'powershell': 'PowerShell', 'bash': 'Bash'}
KIND_SHELL = {'linux': 'bash', 'windows': 'powershell', 'macos': 'bash'}
KIND_LABEL = {'linux': 'Linux', 'windows': 'Windows', 'macos': 'macOS'}
MAX_BODY = 64 * 1024; MAX_HOSTS = 100; MAX_GROUP = 200; MAX_SCRIPTS = 500; MAX_GROUPS = 100
KEEP_HEAD = 32 * 1024; KEEP_TAIL = 96 * 1024; KEEP_RUNS = 500; KEEP_DAYS = 180; DB_LIMIT = 512 * 1024 * 1024
PER_RUN = 5; GLOBAL = 10; MAX_ACTIVE_RUNS = 3
TIMEOUTS = (60, 300, 600, 1800, 3600)
# Patch Center (hxcommand, root) asks for step scripts here; see Library.serve_actions.
ACTION_SOCKET = os.environ.get('HX_ACTION_SOCKET', '/run/hyperx-remote/actions.sock')
ACTION_PEERS = {0} | ({int(os.environ['HX_ACTION_PEER_UID'])} if os.environ.get('HX_ACTION_PEER_UID', '').isdigit() else set())
ACTION_OUTPUT = 8 * 1024
LINUX_PATH = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
HOST_FINAL = ('success', 'failed', 'timeout', 'error', 'cancelled', 'skipped', 'interrupted')
KEEP_VERSIONS = 100       # saved versions kept per script (the current one is always kept)
CATEGORY = 40
# A line "HX_RESULT key=value" in a script's output becomes a column of the run's results table.
RESULT_LINE = re.compile(r'^[ \t]*HX_RESULT[ \t]+([A-Za-z][A-Za-z0-9_.-]{0,39})[ \t]*=[ \t]*(.*?)[ \t]*$', re.M)
MAX_RESULTS = 20; MAX_RESULT_VALUE = 200


class Refused(Exception):
    pass


def need(ok, message):
    if not ok:
        raise Refused(message)


# ---------------------------------------------------------------------------------------------------------- storage
def db():
    c = sqlite3.connect(DIR / 'library.sqlite3', timeout=10, isolation_level=None)
    c.row_factory = sqlite3.Row
    c.execute('PRAGMA foreign_keys=ON')
    c.execute('PRAGMA temp_store=MEMORY')  # the Remote unit may have a read-only /tmp
    return c


def setup():
    DIR.mkdir(mode=0o700, exist_ok=True)
    with db() as c:
        c.execute('PRAGMA journal_mode=WAL')
        c.executescript('''
CREATE TABLE IF NOT EXISTS scripts(id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, description TEXT NOT NULL, shell TEXT NOT NULL,
  body TEXT NOT NULL, created REAL NOT NULL, created_by TEXT NOT NULL, updated REAL NOT NULL, updated_by TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS groups(id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, hosts TEXT NOT NULL, updated REAL NOT NULL, updated_by TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS runs(id TEXT PRIMARY KEY, script_id TEXT, script_name TEXT NOT NULL, shell TEXT NOT NULL, body TEXT NOT NULL, sha256 TEXT NOT NULL,
  target TEXT NOT NULL, operator TEXT NOT NULL, client TEXT NOT NULL, timeout INTEGER NOT NULL, created REAL NOT NULL, finished REAL, state TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS run_hosts(run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE, host TEXT NOT NULL, kind TEXT, state TEXT NOT NULL,
  exit_code INTEGER, started REAL, finished REAL, message TEXT NOT NULL DEFAULT '', output BLOB NOT NULL DEFAULT x'', output_bytes INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(run_id, host));
CREATE INDEX IF NOT EXISTS runs_created ON runs(created);
CREATE TABLE IF NOT EXISTS script_versions(script_id TEXT NOT NULL REFERENCES scripts(id) ON DELETE CASCADE, version INTEGER NOT NULL,
  name TEXT NOT NULL, description TEXT NOT NULL, shell TEXT NOT NULL, body TEXT NOT NULL, params TEXT NOT NULL, category TEXT NOT NULL,
  saved REAL NOT NULL, saved_by TEXT NOT NULL, note TEXT NOT NULL DEFAULT '', PRIMARY KEY(script_id, version));
''')
        # HX SCRIPT LIBRARY 1.1.0: versions, parameters, categories, starter scripts, run versions and results.
        add = {'scripts': (('version', 'INTEGER NOT NULL DEFAULT 1'), ('params', "TEXT NOT NULL DEFAULT '[]'"),
                           ('category', "TEXT NOT NULL DEFAULT ''"), ('starter', 'TEXT'), ('starter_version', 'INTEGER')),
               'runs': (('version', 'INTEGER'), ('params', "TEXT NOT NULL DEFAULT '{}'")),
               'run_hosts': (('results', "TEXT NOT NULL DEFAULT '{}'"),)}
        for table, cols in add.items():
            have = {r['name'] for r in c.execute(f'PRAGMA table_info({table})')}
            for col, decl in cols:
                if col not in have:
                    c.execute(f'ALTER TABLE {table} ADD COLUMN {col} {decl}')
        # Scripts saved before versions existed become version 1 of their own history.
        c.execute("""INSERT OR IGNORE INTO script_versions(script_id,version,name,description,shell,body,params,category,saved,saved_by,note)
                     SELECT id,version,name,description,shell,body,params,category,updated,updated_by,'' FROM scripts""")
        # Runs cut off by a broker restart can never finish: say so instead of showing them as running forever.
        now = time.time()
        c.execute("UPDATE run_hosts SET state='interrupted',finished=?,message='Remote service restarted during the run' WHERE state IN ('queued','running')", (now,))
        c.execute("UPDATE runs SET state='interrupted',finished=? WHERE state='running'", (now,))


def prune(c):
    cut = time.time() - KEEP_DAYS * 86400
    c.execute("DELETE FROM runs WHERE state!='running' AND (created<? OR id NOT IN (SELECT id FROM runs ORDER BY created DESC LIMIT ?))", (cut, KEEP_RUNS))
    try:
        size = (DIR / 'library.sqlite3').stat().st_size
    except OSError:
        size = 0
    while size > DB_LIMIT:
        row = c.execute("SELECT id FROM runs WHERE state!='running' ORDER BY created LIMIT 1").fetchone()
        if not row:
            break
        c.execute('DELETE FROM runs WHERE id=?', (row['id'],))
        size -= 4 * 1024 * 1024
    if size > DB_LIMIT:
        c.execute('VACUUM')


def keep(data):
    """First 32 KB and last 96 KB, with a note in between."""
    if len(data) <= KEEP_HEAD + KEEP_TAIL:
        return bytes(data)
    return bytes(data[:KEEP_HEAD]) + f'\n[... {len(data) - KEEP_HEAD - KEEP_TAIL} bytes not kept ...]\n'.encode() + bytes(data[-KEEP_TAIL:])


# ------------------------------------------------------------------------------------------------------- validation
def text(v, lo, hi, what, multiline=False):
    need(isinstance(v, str) and lo <= len(v) <= hi, what + f' must be {lo}–{hi} characters')
    bad = [ch for ch in v if (ord(ch) < 32 and not (multiline and ch in '\t\r\n')) or ord(ch) == 127 or 0xD800 <= ord(ch) <= 0xDFFF]
    need(not bad, what + ' contains characters that are not allowed')
    return v.strip() if not multiline else v


def script_fields(d):
    need(isinstance(d, dict), 'Invalid request')
    name = text(d.get('name'), 1, 80, 'Name').strip()
    need(name, 'Name is required')
    desc = text(d.get('description', ''), 0, 500, 'Description', True)
    shell = d.get('shell')
    need(shell in SHELLS, 'Choose PowerShell or Bash')
    body = text(d.get('body'), 1, MAX_BODY, 'Script', True).replace('\r\n', '\n')
    need(len(body.encode()) <= MAX_BODY and body.strip(), 'Script is empty or larger than 64 KB')
    return name, desc, shell, body


def script_extras(d):
    """HX SCRIPT LIBRARY 1.1.0: (parameters, category, change note) of a script being saved."""
    try:
        params = SP.definitions(d.get('params'))
    except SP.Invalid as e:
        raise Refused(str(e))
    category = text(d.get('category') or '', 0, CATEGORY, 'Category').strip()
    note = text(d.get('note') or '', 0, 200, 'Change note').strip()
    return params, category, note


def results_of(output):
    """{key: value} from the HX_RESULT key=value lines of a device's output (the last value of a key wins)."""
    out = {}
    t = output.decode('utf-8', 'replace') if isinstance(output, (bytes, bytearray)) else output or ''
    for k, v in RESULT_LINE.findall(t.replace('\r', '')):
        if k in out or len(out) < MAX_RESULTS:
            out[k] = v[:MAX_RESULT_VALUE]
    return out


def fingerprint(host, output):
    """Output with the device's own name replaced, trimmed: devices that answered the same thing compare equal."""
    t = bytes(output).decode('utf-8', 'replace').replace('\r\n', '\n').strip()
    t = re.sub(re.escape(host), '<device>', t, flags=re.I) if host else t
    t = re.sub(r'[ \t]+\n', '\n', t)
    return hashlib.sha256(t.encode()).hexdigest()[:16], t


def aggregate(hosts):
    """Devices of one run grouped by result and identical output, and the HX_RESULT values across devices.
    Only device lists are sent (no counts), so a role limited to clients sees only its own devices in every group."""
    groups = {}
    for h in hosts:
        if h['state'] in ('queued', 'running'):
            continue
        fp, t = fingerprint(h['host'], h['output_raw'])
        key = (h['state'], h['exit_code'], fp)
        g = groups.setdefault(key, {'state': h['state'], 'exit_code': h['exit_code'], 'message': h['message'], 'sample': t[:4096],
                                    'truncated': len(t) > 4096, 'hosts': []})
        g['hosts'].append(h['host'])
    order = {'failed': 0, 'error': 1, 'timeout': 2, 'interrupted': 3, 'success': 4, 'cancelled': 5, 'skipped': 6}
    out = sorted(groups.values(), key=lambda g: (order.get(g['state'], 9), -len(g['hosts'])))
    keys, values = [], {}
    for h in hosts:
        for k, v in h['results'].items():
            if k not in values:
                keys.append(k); values[k] = {}
            values[k].setdefault(v, []).append(h['host'])
    results = [{'key': k, 'values': [{'value': v, 'hosts': hs} for v, hs in sorted(values[k].items(), key=lambda x: -len(x[1]))]} for k in keys]
    return out, results


def load_starter():
    """The bundled starter scripts: catalog.json plus one script file each. Broken entries are left out."""
    try:
        cat = json.loads((STARTER / 'catalog.json').read_text())
    except (OSError, ValueError):
        return []
    out = []
    for e in cat.get('scripts', []) if isinstance(cat, dict) else []:
        try:
            key = e['key']
            need(isinstance(key, str) and re.fullmatch(r'[a-z0-9][a-z0-9-]{1,60}', key), 'key')
            f = STARTER / e['file']
            need(f.parent == STARTER and f.suffix in ('.ps1', '.sh'), 'file')
            body = f.read_text()
            name, desc, shell, body = script_fields({'name': e['name'], 'description': e.get('description', ''), 'shell': e['shell'], 'body': body})
            need((shell == 'bash') == (f.suffix == '.sh'), 'language')
            params, category, _ = script_extras({'params': e.get('params', []), 'category': e.get('category', '')})
            version = e.get('version', 1)
            need(type(version) is int and version >= 1, 'version')
            need(not hxvault.references(body), 'secret')
            out.append({'key': key, 'name': name, 'description': desc, 'shell': shell, 'body': body, 'params': params,
                        'category': category, 'version': version})
        except (KeyError, TypeError, OSError, Refused) as x:
            LOG.warning('Starter script left out (%s): %s', getattr(x, 'args', [''])[0], str(e)[:80] if not isinstance(e, dict) else e.get('key'))
    return out


def host_list(v, limit, what='devices'):
    need(isinstance(v, list) and len(v) <= limit and all(isinstance(h, str) and NAME.fullmatch(h) for h in v), f'Invalid list of {what}')
    need(len(set(v)) == len(v), 'A device is listed twice')
    return sorted(v)


# ----------------------------------------------------------------------------------------------------- the library
class Library:
    def __init__(self, broker, g):
        self.broker = broker; self.g = g
        self.runs = {}            # run id -> {'cancel': asyncio.Event, 'hosts': set, 'tasks': [...]}
        self.busy = {}            # host -> run id
        self.slots = None; self.error = None
        self.masks = {}           # (run id, host) -> function that masks secret values in output (HX SECRETS VAULT 1.0.0)
        try:
            setup()
        except Exception as e:  # never stop the Remote broker (terminals, desktops) because of the library
            self.error = f'Script library storage unavailable: {type(e).__name__}'
            LOG.error('%s (%s): %s', self.error, DIR, str(e)[:200])

    # ---- helpers from the broker -------------------------------------------------------------------------------
    def operator(self, r):
        return self.broker.session(r)[1][1]

    def fleet(self, now):
        try:
            data = self.g['read'](self.g['FLEET'])
        except (OSError, ValueError):
            return None, []
        rows = data.get('agents') if isinstance(data, dict) else None
        rows = [x for x in rows if isinstance(x, dict) and isinstance(x.get('name'), str) and NAME.fullmatch(x['name']) and x.get('kind') in KIND_SHELL] if isinstance(rows, list) else []
        return data, rows

    def status(self, host, kind, data, now):
        """(shell, reason): the language this device can run now, or why not."""
        g = self.g
        try:
            if kind == 'linux' and g['eligible'](host, data, now):
                if g['trust_ready'](host, now) or g['linux_agent_ready'](host, data, 'script', now):   # HX LINUX AGENT CHANNEL 1.0
                    return 'bash', None
                return None, 'No SSH trust and no agent channel (update the agent to 1.9.0, or check that scripts are not turned off on the device)'
            if kind == 'windows' and g['eligible'](host, data, now, 'windows'):
                return ('powershell', None) if g['agent_shell_ready'](host, data) else (None, 'Needs HyperX agent 1.0.0 or later with PowerShell enabled in HyperX RMM')
            if kind == 'macos' and g['eligible'](host, data, now, 'macos'):
                return ('bash', None) if g['mac_script_ready'](host, data) else (None, 'Needs the HyperX agent with its command channel (update the Mac\'s agent), and macOS scripts on in HyperX RMM')
        except (OSError, ValueError, TypeError, AttributeError, KeyError):
            pass
        return None, 'Offline or not reporting'

    def route(self, host, kind=None):
        """Authoritative check right before running, exactly as the terminal does it."""
        if kind == 'macos':
            try:
                data = self.g['read'](self.g['FLEET']); now = time.time()
                return 'bash' if self.g['eligible'](host, data, now, 'macos') and self.g['mac_script_ready'](host, data) else None
            except (OSError, ValueError, TypeError, AttributeError, KeyError):
                return None
        return {'ssh': 'bash', 'agent': 'bash'}.get(self.linux_path(host)) or self.windows_route(host)

    def windows_route(self, host):
        try:
            r = self.g['connection'](host, time.time())
        except (OSError, ValueError, TypeError, AttributeError, KeyError):
            r = None
        return 'powershell' if r and r[0] == 'windows-agent' else None

    def linux_path(self, host):
        """How a Linux device is reached right now: 'ssh' (trust lease), 'agent' (HX LINUX AGENT CHANNEL 1.0: a script
        stream through its agent) or None."""
        try:
            now = time.time(); r = self.g['connection'](host, now)
            if r and r[0] == 'linux':
                return 'ssh'
            data = self.g['read'](self.g['FLEET'])
            if self.g['eligible'](host, data, now) and self.g['linux_agent_ready'](host, data, 'script', now):
                return 'agent'
        except (OSError, ValueError, TypeError, AttributeError, KeyError):
            pass
        return None

    # ---- read side ---------------------------------------------------------------------------------------------
    def state(self, operator):
        now = time.time(); data, rows = self.fleet(now)
        hosts = []
        for x in sorted(rows, key=lambda x: x['name']):
            shell, why = self.status(x['name'], x['kind'], data, now) if data else (None, 'Device list unavailable')
            hosts.append({'name': x['name'], 'kind': x['kind'], 'version': x.get('reported_version'), 'online': x.get('online') is True,
                          'shell': shell, 'reason': why, 'busy': x['name'] in self.busy})
        with db() as c:
            scripts = [dict(r) for r in c.execute('''SELECT id,name,description,shell,length(body) AS size,created,created_by,updated,updated_by,
                                                     version,params,category,starter,starter_version FROM scripts ORDER BY name COLLATE NOCASE''')]
            groups = [dict(r, hosts=json.loads(r['hosts'])) for r in c.execute('SELECT id,name,hosts,updated,updated_by FROM groups ORDER BY name COLLATE NOCASE')]
            last = {r['script_id']: r['created'] for r in c.execute('SELECT script_id,max(created) AS created FROM runs GROUP BY script_id')}
        for s in scripts:
            s['last_run'] = last.get(s['id'])
            s['params'] = SP.load(s['params'])
        return {'operator': operator, 'disabled': DISABLED.exists(), 'hosts': hosts, 'scripts': scripts, 'groups': groups,
                'starter': self.starter_state(scripts),
                'limits': {'body': MAX_BODY, 'hosts': MAX_HOSTS, 'timeouts': TIMEOUTS, 'params': SP.MAX_PARAMS, 'param_types': SP.TYPES}}

    def script(self, sid):
        need(isinstance(sid, str) and ID.fullmatch(sid), 'Invalid script')
        with db() as c:
            row = c.execute('SELECT * FROM scripts WHERE id=?', (sid,)).fetchone()
            need(row, 'Script not found')
            versions = c.execute('SELECT count(*) FROM script_versions WHERE script_id=?', (sid,)).fetchone()[0]
        return dict(row, params=SP.load(row['params']), versions=versions)

    # ---- versions (HX SCRIPT LIBRARY 1.1.0) --------------------------------------------------------------------
    def versions(self, sid):
        need(isinstance(sid, str) and ID.fullmatch(sid), 'Invalid script')
        with db() as c:
            need(c.execute('SELECT 1 FROM scripts WHERE id=?', (sid,)).fetchone(), 'Script not found')
            rows = [dict(r) for r in c.execute('''SELECT v.version,v.name,v.shell,v.saved,v.saved_by,v.note,length(v.body) AS size,v.params,
                                                  (SELECT count(*) FROM runs WHERE script_id=v.script_id AND version=v.version) AS runs
                                                  FROM script_versions v WHERE v.script_id=? ORDER BY v.version DESC''', (sid,))]
        for r in rows:
            r['params'] = len(SP.load(r['params']))
        return {'versions': rows}

    def version(self, sid, v):
        need(isinstance(sid, str) and ID.fullmatch(sid), 'Invalid script')
        try:
            v = int(v)
        except (TypeError, ValueError):
            raise Refused('Invalid version')
        with db() as c:
            row = c.execute('SELECT * FROM script_versions WHERE script_id=? AND version=?', (sid, v)).fetchone()
        need(row, 'Version not found (only the newest 100 are kept)')
        return dict(row, params=SP.load(row['params']))

    def history(self, limit=200, script=None):
        with db() as c:
            q = '''SELECT r.id,r.script_id,r.script_name,r.shell,r.target,r.operator,r.client,r.timeout,r.created,r.finished,r.state,r.version,r.params,
                   count(h.host) AS total, sum(h.state='success') AS success, sum(h.state IN ('failed','timeout','error','interrupted')) AS failed,
                   sum(h.state IN ('queued','running')) AS pending, sum(h.state IN ('skipped','cancelled')) AS skipped
                   FROM runs r LEFT JOIN run_hosts h ON h.run_id=r.id'''
            args = ()
            if script:
                q += ' WHERE r.script_id=?'; args = (script,)
            q += ' GROUP BY r.id ORDER BY r.created DESC LIMIT ?'
            out = [dict(r) for r in c.execute(q, args + (limit,))]
        for r in out:
            r['params'] = json.loads(r['params'] or '{}')
        return out

    def run_detail(self, run_id):
        need(isinstance(run_id, str) and ID.fullmatch(run_id), 'Invalid run')
        with db() as c:
            run = c.execute('SELECT * FROM runs WHERE id=?', (run_id,)).fetchone()
            need(run, 'Run not found (it may have been removed from history)')
            hosts = []
            for h in c.execute('SELECT host,kind,state,exit_code,started,finished,message,output,output_bytes,results FROM run_hosts WHERE run_id=? ORDER BY host', (run_id,)):
                d = dict(h); d['output_raw'] = bytes(d['output']); d['output'] = d['output_raw'].decode('utf-8', 'replace')
                d['results'] = json.loads(d['results'] or '{}'); hosts.append(d)
        groups, results = aggregate(hosts)
        for d in hosts:
            del d['output_raw']
        run = dict(run); run['params'] = json.loads(run['params'] or '{}')
        return {'run': run, 'hosts': hosts, 'groups': groups, 'results': results}

    def output(self, run_id, host):
        need(isinstance(run_id, str) and ID.fullmatch(run_id) and isinstance(host, str) and NAME.fullmatch(host), 'Invalid request')
        with db() as c:
            row = c.execute('SELECT h.output,r.script_name FROM run_hosts h JOIN runs r ON r.id=h.run_id WHERE h.run_id=? AND h.host=?', (run_id, host)).fetchone()
        need(row, 'Output not found')
        return bytes(row['output']), row['script_name']

    # ---- library changes ---------------------------------------------------------------------------------------
    def save_script(self, d, operator, admin=True, starter=None):
        name, desc, shell, body = script_fields(d)
        params, category, note = script_extras(d)
        # HX SECURITY REVIEW 1.2.0: the vault is Administrator-only, and a script that names a secret receives its value
        # on the device (where the script can print or send it anywhere). Only an Administrator may save one.
        need(admin or not hxvault.references(body), 'Only an Administrator can save a script that uses secrets from the vault (HX_SECRET_...)')
        sid = d.get('id'); now = time.time(); pj = json.dumps(params, separators=(',', ':'))
        with db() as c:
            try:
                c.execute('BEGIN IMMEDIATE')
                if sid:
                    need(isinstance(sid, str) and ID.fullmatch(sid), 'Invalid script')
                    cur = c.execute('SELECT * FROM scripts WHERE id=?', (sid,)).fetchone()
                    need(cur, 'Script not found')
                    same = (cur['name'], cur['description'], cur['shell'], cur['body'], SP.load(cur['params']), cur['category']) == (name, desc, shell, body, params, category)
                    if same and starter is None:
                        c.execute('COMMIT')
                        return sid
                    version = cur['version'] + 1
                    c.execute('UPDATE scripts SET name=?,description=?,shell=?,body=?,params=?,category=?,version=?,updated=?,updated_by=? WHERE id=?',
                              (name, desc, shell, body, pj, category, version, now, operator, sid))
                else:
                    need(c.execute('SELECT count(*) FROM scripts').fetchone()[0] < MAX_SCRIPTS, 'The library is full (500 scripts)')
                    sid = secrets.token_hex(8); version = 1
                    c.execute('''INSERT INTO scripts(id,name,description,shell,body,created,created_by,updated,updated_by,version,params,category)
                                 VALUES(?,?,?,?,?,?,?,?,?,?,?,?)''', (sid, name, desc, shell, body, now, operator, now, operator, version, pj, category))
                if starter is not None:
                    c.execute('UPDATE scripts SET starter=?,starter_version=? WHERE id=?', (starter[0], starter[1], sid))
                c.execute('''INSERT OR REPLACE INTO script_versions(script_id,version,name,description,shell,body,params,category,saved,saved_by,note)
                             VALUES(?,?,?,?,?,?,?,?,?,?,?)''', (sid, version, name, desc, shell, body, pj, category, now, operator, note))
                c.execute('DELETE FROM script_versions WHERE script_id=? AND version<=?', (sid, version - KEEP_VERSIONS))
                c.execute('COMMIT')
            except sqlite3.IntegrityError:
                c.execute('ROLLBACK')
                raise Refused('A script with this name already exists')
            except BaseException:
                if c.in_transaction:
                    c.execute('ROLLBACK')
                raise
        LOG.info('Script saved id=%s version=%s name=%r shell=%s params=%s operator=%s sha256=%s', sid, version, name, shell, len(params), operator,
                 hashlib.sha256(body.encode()).hexdigest()[:16])
        return sid

    def restore(self, d, operator, admin=True):
        """Save an older version again as the newest one (its history stays as it was)."""
        need(isinstance(d, dict) and set(d) <= {'id', 'version'}, 'Invalid request')
        old = self.version(d.get('id'), d.get('version'))
        with db() as c:
            cur = c.execute('SELECT version FROM scripts WHERE id=?', (d['id'],)).fetchone()
        need(cur, 'Script not found')
        need(old['version'] != cur['version'], 'This is already the current version')
        return self.save_script({'id': d['id'], 'name': old['name'], 'description': old['description'], 'shell': old['shell'], 'body': old['body'],
                                 'params': old['params'], 'category': old['category'], 'note': f"Restored version {old['version']}"}, operator, admin=admin)

    # ---- starter scripts (HX SCRIPT LIBRARY 1.1.0) -------------------------------------------------------------
    def starter_state(self, scripts):
        have = {s['starter']: s for s in scripts if s.get('starter')}
        out = []
        for e in load_starter():
            mine = have.get(e['key'])
            out.append({'key': e['key'], 'name': e['name'], 'description': e['description'], 'shell': e['shell'], 'category': e['category'],
                        'version': e['version'], 'params': len(e['params']), 'script': mine['id'] if mine else None,
                        'update': bool(mine and (mine['starter_version'] or 0) < e['version'])})
        return out

    def starter_body(self, key):
        for e in load_starter():
            if e['key'] == key:
                return e
        raise Refused('Starter script not found')

    def import_starter(self, d, operator, admin=True):
        """Add (or update) the chosen starter scripts. Returns what happened to each."""
        need(isinstance(d, dict) and set(d) <= {'keys'} and isinstance(d.get('keys'), list) and 1 <= len(d['keys']) <= 200, 'Choose starter scripts')
        catalog = {e['key']: e for e in load_starter()}
        need(catalog, 'The starter scripts are missing from this install')
        with db() as c:
            have = {r['starter']: dict(r) for r in c.execute('SELECT id,name,starter,starter_version FROM scripts WHERE starter IS NOT NULL')}
            names = {r['name'].lower(): r['id'] for r in c.execute('SELECT id,name FROM scripts')}
        added, updated, skipped = [], [], []
        for key in dict.fromkeys(d['keys']):
            e = catalog.get(key) if isinstance(key, str) else None
            if not e:
                skipped.append({'key': str(key)[:60], 'reason': 'Not a starter script'}); continue
            mine = have.get(key)
            fields = {'name': e['name'], 'description': e['description'], 'shell': e['shell'], 'body': e['body'], 'params': e['params'], 'category': e['category']}
            try:
                if mine:
                    if (mine['starter_version'] or 0) >= e['version']:
                        skipped.append({'key': key, 'reason': 'Already up to date'}); continue
                    fields['name'] = mine['name']   # keep a name the user changed
                    self.save_script(dict(fields, id=mine['id'], note=f"Starter script updated to version {e['version']}"), operator, admin, starter=(key, e['version']))
                    updated.append(key)
                else:
                    if e['name'].lower() in names:
                        skipped.append({'key': key, 'reason': 'A script with this name already exists'}); continue
                    self.save_script(dict(fields, note='Added from the starter scripts'), operator, admin, starter=(key, e['version']))
                    added.append(key)
            except Refused as x:
                skipped.append({'key': key, 'reason': str(x)})
        LOG.info('Starter scripts imported added=%s updated=%s skipped=%s operator=%s', len(added), len(updated), len(skipped), operator)
        return {'added': added, 'updated': updated, 'skipped': skipped}

    def delete_script(self, d, operator):
        sid = d.get('id') if isinstance(d, dict) else None
        need(isinstance(sid, str) and ID.fullmatch(sid), 'Invalid script')
        with db() as c:
            row = c.execute('SELECT name FROM scripts WHERE id=?', (sid,)).fetchone()
            need(row, 'Script not found')
            c.execute('DELETE FROM scripts WHERE id=?', (sid,))
        LOG.info('Script deleted id=%s name=%r operator=%s (its run history is kept)', sid, row['name'], operator)

    def save_group(self, d, operator):
        need(isinstance(d, dict), 'Invalid request')
        name = text(d.get('name'), 1, 60, 'Group name').strip()
        need(name and not name.lower().startswith('all '), 'Choose a group name (names starting with "All " are built in)')
        hosts = host_list(d.get('hosts'), MAX_GROUP)
        need(hosts, 'Add at least one device to the group')
        gid = d.get('id'); now = time.time()
        with db() as c:
            try:
                if gid:
                    need(isinstance(gid, str) and ID.fullmatch(gid), 'Invalid group')
                    need(c.execute('UPDATE groups SET name=?,hosts=?,updated=?,updated_by=? WHERE id=?', (name, json.dumps(hosts), now, operator, gid)).rowcount == 1, 'Group not found')
                else:
                    need(c.execute('SELECT count(*) FROM groups').fetchone()[0] < MAX_GROUPS, 'Too many groups (100)')
                    gid = secrets.token_hex(8)
                    c.execute('INSERT INTO groups VALUES(?,?,?,?,?)', (gid, name, json.dumps(hosts), now, operator))
            except sqlite3.IntegrityError:
                raise Refused('A group with this name already exists')
        LOG.info('Script host group saved id=%s name=%r devices=%s operator=%s', gid, name, len(hosts), operator)
        return gid

    def delete_group(self, d, operator):
        gid = d.get('id') if isinstance(d, dict) else None
        need(isinstance(gid, str) and ID.fullmatch(gid), 'Invalid group')
        with db() as c:
            need(c.execute('DELETE FROM groups WHERE id=?', (gid,)).rowcount == 1, 'Group not found')
        LOG.info('Script host group deleted id=%s operator=%s', gid, operator)

    # ---- running -----------------------------------------------------------------------------------------------
    def start(self, d, operator, client):
        need(not DISABLED.exists(), 'Script runs are turned off on the RMM server (script-library.disabled)')
        need(isinstance(d, dict) and set(d) <= {'script', 'hosts', 'timeout', 'target', 'confirm', 'params', 'version'}, 'Invalid request')
        need(d.get('confirm') is True, 'Confirm the run')
        sid = d.get('script'); need(isinstance(sid, str) and ID.fullmatch(sid), 'Choose a script')
        hosts = host_list(d.get('hosts'), MAX_HOSTS)
        need(hosts, 'Choose at least one device')
        timeout = d.get('timeout'); need(type(timeout) is int and timeout in TIMEOUTS, 'Invalid time limit')
        target = d.get('target', '')
        target = text(target, 0, 80, 'Target') if target else ', '.join(hosts[:3]) + (f' +{len(hosts) - 3}' if len(hosts) > 3 else '')
        need(sum(1 for x in self.runs.values() if not x['done']) < MAX_ACTIVE_RUNS, 'Three runs are already in progress; wait for one to finish')
        s = self.pick(sid, d.get('version'))
        s['values'] = self.values(s, d.get('params'))
        now = time.time(); data, rows = self.fleet(now)
        kinds = {x['name']: x['kind'] for x in rows}
        rid = secrets.token_hex(8); plan = []
        for h in hosts:
            kind = kinds.get(h)
            if h in self.busy:
                plan.append((h, kind, 'skipped', 'Another script run is using this device'))
            elif kind is None:
                plan.append((h, None, 'skipped', 'Not in the agent list'))
            elif KIND_SHELL[kind] != s['shell']:
                plan.append((h, kind, 'skipped', f"{SHELLS[s['shell']]} script; this is a {KIND_LABEL[kind]} device"))
            else:
                shell, why = self.status(h, kind, data, now) if data else (None, 'Device list unavailable')
                plan.append((h, kind, 'queued', '') if shell else (h, kind, 'skipped', why))
        need(any(p[2] == 'queued' for p in plan), 'None of the chosen devices can run this script now: ' + '; '.join(f'{p[0]}: {p[3]}' for p in plan[:3]))
        queued, job = self.record(rid, s, plan, target, operator, client, timeout, now)
        LOG.info('Script run started run=%s script=%r version=%s shell=%s operator=%s client=%s devices=%s skipped=%s timeout=%ss params=%r', rid, s['name'],
                 s['version'], s['shell'], operator, client, len(queued), len(plan) - len(queued), timeout, SP.describe(s['values'])[:300])
        job['task'] = asyncio.get_running_loop().create_task(self.execute(rid, s, [(h, k) for h, k, *_ in queued], timeout, operator, client))
        return rid

    def pick(self, sid, version=None):
        """The script to run: its current version, or an older one kept in its history (HX SCRIPT LIBRARY 1.1.0)."""
        need(isinstance(sid, str) and ID.fullmatch(sid), 'Choose a script')
        need(version is None or (type(version) is int and version >= 1), 'Invalid version')
        with db() as c:
            s = c.execute('SELECT * FROM scripts WHERE id=?', (sid,)).fetchone()
            need(s, 'Script not found')
            s = dict(s)
            if version is not None and version != s['version']:
                v = c.execute('SELECT * FROM script_versions WHERE script_id=? AND version=?', (sid, version)).fetchone()
                need(v, f'Version {version} of this script is no longer kept')
                s.update(name=v['name'], shell=v['shell'], body=v['body'], params=v['params'], version=v['version'])
        s['defs'] = SP.load(s.get('params'))
        return s

    @staticmethod
    def values(s, given):
        try:
            return SP.resolve(s['defs'], given)
        except SP.Invalid as e:
            raise Refused(str(e))

    def record(self, rid, s, plan, target, operator, client, timeout, now):
        """Write a new run and its devices, and mark the queued devices busy."""
        with db() as c:
            c.execute('BEGIN IMMEDIATE')
            c.execute('''INSERT INTO runs(id,script_id,script_name,shell,body,sha256,target,operator,client,timeout,created,finished,state,version,params)
                         VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                      (rid, s['id'], s['name'], s['shell'], s['body'], hashlib.sha256(s['body'].encode()).hexdigest(), target, operator, client, timeout,
                       now, None, 'running', s.get('version'), json.dumps(s.get('values') or {}, separators=(',', ':'))))
            c.executemany('INSERT INTO run_hosts(run_id,host,kind,state,message,finished) VALUES(?,?,?,?,?,?)',
                          [(rid, h, k, st, m, now if st == 'skipped' else None) for h, k, st, m in plan])
            prune(c)
            c.execute('COMMIT')
        queued = [p for p in plan if p[2] == 'queued']
        for h, *_ in queued:
            self.busy[h] = rid
        job = {'cancel': asyncio.Event(), 'done': False, 'hosts': {h for h, *_ in queued}}
        self.runs[rid] = job
        return queued, job

    # ---- Patch Center: one script on one device, asked over the local action socket ---------------------------
    def scripts_brief(self):
        with db() as c:
            return [dict(r) for r in c.execute('SELECT id,name,shell FROM scripts ORDER BY name COLLATE NOCASE')]

    async def run_for_action(self, d):
        """Run a saved script (by id) or a step script generated by Patch Center or File backup on one device and wait
        for it. Recorded in the library's run history and the session audit like any other run, with the caller's operator."""
        need(not DISABLED.exists(), 'Script runs are turned off on the RMM server (script-library.disabled)')
        need(isinstance(d, dict) and set(d) <= {'op', 'host', 'script', 'name', 'shell', 'body', 'timeout', 'actor', 'target'}, 'Invalid request')
        host = d.get('host'); need(isinstance(host, str) and NAME.fullmatch(host), 'Invalid device')
        timeout = d.get('timeout'); need(type(timeout) is int and 30 <= timeout <= 43200, 'Invalid time limit')  # 12 h: file backups (HX FILE BACKUP 1.0)
        actor = text(d.get('actor', 'Patch Center'), 1, 80, 'Operator'); target = text(d.get('target', host), 1, 80, 'Target')
        if d.get('script') is not None:
            sid = d['script']; need(isinstance(sid, str) and ID.fullmatch(sid), 'Invalid script')
            try:
                s = self.pick(sid)
            except Refused:
                raise Refused('The saved script no longer exists in the Script Library')
            # A patching step runs a saved script with its default parameter values (HX SCRIPT LIBRARY 1.1.0).
            gone = SP.missing(s['defs'])
            need(not gone, 'The script needs a value for ' + ', '.join(gone) + '; give the parameter a default in the Script Library')
            s['values'] = self.values(s, {})
        else:
            name, _, shell, body = script_fields({'name': d.get('name'), 'shell': d.get('shell'), 'body': d.get('body')})
            s = {'id': None, 'name': name, 'shell': shell, 'body': body, 'version': None, 'defs': [], 'values': {}}
        need(len(self.runs) < 50, 'Too many script runs in progress')
        now = time.time(); data, rows = self.fleet(now)
        kind = {x['name']: x['kind'] for x in rows}.get(host)
        need(kind is not None, host + ' is not in the agent list')
        need(KIND_SHELL[kind] == s['shell'], f"{SHELLS[s['shell']]} script; {host} is a {KIND_LABEL[kind]} device")
        need(host not in self.busy, 'Another script run is using ' + host)
        shell, why = self.status(host, kind, data, now) if data else (None, 'Device list unavailable')
        need(shell, host + ': ' + (why or 'not reachable'))
        rid = secrets.token_hex(8)
        queued, job = self.record(rid, s, [(host, kind, 'queued', '')], target, actor, 'RMM server', timeout, now)
        LOG.info('Script run started run=%s script=%r shell=%s operator=%s device=%s timeout=%ss (patching action)', rid, s['name'], s['shell'], actor, host, timeout)
        await self.execute(rid, s, [(host, kind)], timeout, actor, 'RMM server')
        with db() as c:
            r = c.execute('SELECT state,exit_code,message,output FROM run_hosts WHERE run_id=? AND host=?', (rid, host)).fetchone()
        out = bytes(r['output']) if r else b''
        return {'run': rid, 'state': r['state'] if r else 'error', 'code': r['exit_code'] if r else None, 'message': r['message'] if r else 'Run record missing',
                'output': out[-ACTION_OUTPUT:].decode('utf-8', 'replace')}

    async def serve_actions(self):
        """Local socket for Patch Center (hxcommand, root only). One JSON request line, one JSON answer line.
        Closing the connection while a script runs cancels it on the device."""
        path = pathlib.Path(ACTION_SOCKET)
        if not path.parent.is_dir():
            LOG.warning('Patching action socket not started: %s is missing', path.parent); return None
        path.unlink(missing_ok=True)
        server = await asyncio.start_unix_server(self.action_client, str(path), limit=MAX_BODY * 2 + 4096)
        os.chmod(path, 0o600)
        LOG.info('Patching action socket ready at %s', path)
        return server

    async def action_client(self, reader, writer):
        task = None
        try:
            sock = writer.get_extra_info('socket')
            uid = struct.unpack('3i', sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]
            if uid not in ACTION_PEERS:
                LOG.warning('Patching action socket: refused peer uid=%s', uid); return
            line = await asyncio.wait_for(reader.readline(), 10)
            try:
                d = json.loads(line)
                need(isinstance(d, dict), 'Invalid request')
                if d.get('op') == 'scripts':
                    answer = {'scripts': self.scripts_brief(), 'disabled': DISABLED.exists()}
                elif d.get('op') == 'run':
                    task = asyncio.create_task(self.run_for_action(d))
                    gone = asyncio.create_task(reader.read(1))
                    done, _ = await asyncio.wait({task, gone}, return_when=asyncio.FIRST_COMPLETED)
                    if task not in done:  # Patch Center went away: stop the script on the device
                        for job in self.runs.values():
                            if d.get('host') in job['hosts']:
                                job['cancel'].set()
                        await asyncio.gather(task, return_exceptions=True)
                        return
                    gone.cancel()
                    answer = task.result()
                else:
                    raise Refused('Unknown operation')
            except (ValueError, Refused) as e:
                answer = {'error': str(e)[:300]}
            writer.write(json.dumps(answer).encode() + b'\n')
            await writer.drain()
        except Exception as e:
            LOG.warning('Patching action socket error %s: %s', type(e).__name__, str(e)[:200])
        finally:
            try:
                writer.close()
            except Exception:
                pass

    def cancel(self, d, operator):
        rid = d.get('id') if isinstance(d, dict) else None
        need(isinstance(rid, str) and ID.fullmatch(rid), 'Invalid run')
        job = self.runs.get(rid)
        need(job and not job['done'], 'This run is not in progress')
        job['cancel'].set()
        LOG.info('Script run cancel requested run=%s operator=%s', rid, operator)

    async def execute(self, rid, script, hosts, timeout, operator, client):
        if self.slots is None:
            self.slots = asyncio.Semaphore(GLOBAL)
        job = self.runs[rid]; mine = asyncio.Semaphore(PER_RUN)

        async def one(host, kind):
            async with mine, self.slots:
                await self.run_host(rid, script, host, kind, timeout, operator, client, job['cancel'])
        try:
            await asyncio.gather(*(one(h, k) for h, k in hosts), return_exceptions=True)
        finally:
            for h, _ in hosts:
                if self.busy.get(h) == rid:
                    del self.busy[h]
            job['done'] = True
            state = 'cancelled' if job['cancel'].is_set() else 'done'
            with db() as c:
                c.execute("UPDATE run_hosts SET state='cancelled',finished=?,message='Cancelled before it started' WHERE run_id=? AND state='queued'", (time.time(), rid))
                c.execute('UPDATE runs SET state=?,finished=? WHERE id=?', (state, time.time(), rid))
            LOG.info('Script run finished run=%s state=%s', rid, state)
            # Keep finished jobs out of memory; the database has everything.
            self.runs.pop(rid, None)

    def update(self, rid, host, **f):
        mask = self.masks.get((rid, host))
        if mask and 'output' in f:
            f['output'] = mask(f['output'])
        cols = ','.join(f'{k}=?' for k in f)
        with db() as c:
            c.execute(f'UPDATE run_hosts SET {cols} WHERE run_id=? AND host=?', (*f.values(), rid, host))

    async def run_host(self, rid, script, host, kind, timeout, operator, client, cancel):
        if cancel.is_set():
            return
        started = time.time(); sid = f'script-{rid}-{host}'
        self.update(rid, host, state='running', started=started)
        audit = self.g.get('session_audit')
        fake = type('R', (), {'headers': {'X-HX-Client': client}})()
        if audit:
            audit.start(sid, 'script', host, operator, fake, script=script['name'], run=rid)
        result = {'state': 'error', 'code': None, 'message': '', 'output': b''}
        sealed = None
        try:
            shell = self.route(host, kind)
            body = script['body']
            if shell != script['shell']:
                result['message'] = 'Device is no longer reachable for ' + SHELLS[script['shell']] + ' (offline, trust expired or policy changed)'
                return
            # HX SECRETS VAULT 1.0.0: the secrets this script mentions, read (and audited) for this device only. The
            # run history keeps the script as written; the values are masked in the output that is kept.
            names = hxvault.references(body)
            if names:
                try:
                    values = await asyncio.to_thread(hxvault.release, names, operator, client, host, script['name'], rid)
                except hxvault.Error as e:
                    result['message'] = str(e)[:300]
                    return
                self.masks[(rid, host)] = hxvault.masker(values)
                if shell == 'powershell':
                    sealed = hxvault.environment(values)   # HX SEALED HAND-OVER 1.0: never in the script text
                else:
                    body = hxvault.prepare(shell, body, values)
                del values
            # HX CUSTOM FIELDS 1.1: the device's (and its client's) custom field values the script mentions.
            try:
                fields = await asyncio.to_thread(hxfields.variables, host, body)
            except Exception as e:
                result['message'] = 'Custom fields unavailable: ' + type(e).__name__
                return
            body = hxfields.prepare(shell, body, fields)
            # HX SCRIPT LIBRARY 1.1.0: parameter values as variables in front (checked when the run started).
            body = SP.apply(shell, body, script.get('defs') or [], script.get('values') or {})
            if kind == 'macos' or (kind == 'linux' and self.linux_path(host) == 'agent'):
                await self.run_macos(rid, host, body, timeout, operator, cancel, result)
            elif shell == 'bash':
                await self.run_linux(rid, host, body, timeout, cancel, result)
            else:
                await self.run_windows(rid, host, body, timeout, operator, cancel, result, sealed)
        except asyncio.CancelledError:
            result.update(state='cancelled', message='Stopped')
            raise
        except Exception as e:  # one device must never break the others or the broker
            LOG.warning('Script run error run=%s host=%s %s: %s', rid, host, type(e).__name__, str(e)[:200])
            result.update(state='error', message=result['message'] or 'Unexpected error: ' + type(e).__name__)
        finally:
            out = result['output']
            mask = self.masks.get((rid, host))
            found = results_of(mask(bytes(out)) if mask else bytes(out))
            # HX CUSTOM FIELDS 1.1: HX_FIELD key=value lines are saved when the script succeeded.
            writes = hxfields.writes_of(mask(bytes(out)) if mask else bytes(out))
            if writes:
                if result['state'] == 'success':
                    saved = await asyncio.to_thread(hxfields.save, host, writes, 'Script %s on %s (%s)' % (script['name'][:60], host, operator[:40]))
                else:
                    saved = {k: 'not saved: the script did not succeed' for k in writes}
                found.update({'field.' + k: v[:MAX_RESULT_VALUE] for k, v in saved.items()})
            self.update(rid, host, state=result['state'], exit_code=result['code'], finished=time.time(), message=result['message'][:500],
                        output=keep(out) if len(out) > KEEP_HEAD + KEEP_TAIL else bytes(out), output_bytes=result.get('bytes', len(out)),
                        results=json.dumps(found, separators=(',', ':')))
            label = {'success': 'exit 0', 'failed': f"exit {result['code']}", 'timeout': 'timed out', 'cancelled': 'cancelled'}.get(result['state'], 'failure')
            if audit:
                audit.end(sid, 'script', host, operator, fake, time.time() - started, label, script=script['name'], run=rid)
            self.masks.pop((rid, host), None)
            LOG.info('Script run device done run=%s host=%s state=%s exit=%s duration=%ss bytes=%s', rid, host, result['state'], result['code'],
                     round(time.time() - started), result.get('bytes', len(out)))

    # ---- Linux: root SSH with the managed trust, no terminal ---------------------------------------------------
    def linux_args(self, host, size, timeout):
        args = list(self.g['ssh_args'](host))
        need(args[:3] == ['/usr/bin/setsid', '-c', '/usr/bin/ssh'] and '-tt' in args, 'Unexpected SSH settings')
        args = args[2:]; args[args.index('-tt')] = '-T'
        remote = ("umask 077; export PATH='" + LINUX_PATH + "' LANG=C.UTF-8; cd /root 2>/dev/null || cd /; "
                  "f=$(mktemp /tmp/.hx-script.XXXXXXXX) || exit 125; head -c " + str(size) + " >\"$f\"; exec 3<&0; "
                  "setsid -w timeout -k 10 " + str(timeout) + " /bin/bash \"$f\" </dev/null 3<&- 2>&1 & p=$!; "
                  "( cat <&3 >/dev/null; kill -TERM -\"$p\"; sleep 5; kill -KILL -\"$p\" ) >/dev/null 2>&1 & w=$!; "
                  "wait \"$p\"; rc=$?; kill \"$w\" 2>/dev/null; rm -f \"$f\"; exit \"$rc\"")
        return args + [remote]

    async def run_linux(self, rid, host, body, timeout, cancel, result):
        data = body.encode()
        proc = await asyncio.create_subprocess_exec(*self.linux_args(host, len(data), timeout), stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                                                    stderr=asyncio.subprocess.STDOUT, env={'PATH': '/usr/bin:/bin', 'HOME': str(self.g['HOME']), 'LANG': 'C.UTF-8'})
        out = bytearray(); total = 0; why = None; last = 0
        try:
            proc.stdin.write(data)
            await proc.stdin.drain()
        except (BrokenPipeError, ConnectionResetError):
            pass

        async def pump():
            nonlocal total, last
            while chunk := await proc.stdout.read(65536):
                total += len(chunk); out.extend(chunk)
                if len(out) > 4 * (KEEP_HEAD + KEEP_TAIL):
                    out[:] = keep(out)
                if time.monotonic() - last > 2:  # live output while it runs
                    last = time.monotonic(); self.update(rid, host, output=keep(out), output_bytes=total)
        reader = asyncio.create_task(pump()); stop = asyncio.create_task(cancel.wait())
        try:
            done, _ = await asyncio.wait({reader, stop}, timeout=timeout + 60, return_when=asyncio.FIRST_COMPLETED)
            if reader not in done:
                why = 'cancelled' if stop in done else 'timeout'
                # Closing stdin makes the device stop the script and everything it started.
                proc.stdin.close()
                try:
                    await asyncio.wait_for(asyncio.shield(reader), 15)
                except asyncio.TimeoutError:
                    pass
            await asyncio.wait_for(proc.wait(), 15)
        except asyncio.TimeoutError:
            pass
        finally:
            stop.cancel(); reader.cancel()
            if proc.returncode is None:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
                await proc.wait()
        code = proc.returncode
        result.update(output=bytes(out), bytes=total)
        if why == 'cancelled':
            result.update(state='cancelled', message='Cancelled; the script was stopped on the device')
        elif why == 'timeout' or code == 124:
            result.update(state='timeout', message=f'Stopped after the {timeout // 60} min time limit')
        elif code == 255:
            result.update(state='error', message='SSH connection failed (device unreachable or trust expired)')
        elif code == 125:
            result.update(state='error', message='Could not create a temporary file on the device')
        else:
            result.update(state='success' if code == 0 else 'failed', code=code)

    # ---- macOS and Linux: agent script stream (signed script_open ticket, HX MACOS MANAGEMENT 1.0 and HX LINUX AGENT
    # CHANNEL 1.0) -------------------------------------------------------------------------------------------------
    async def run_macos(self, rid, host, body, timeout, operator, cancel, result):
        g = self.g; actor = (operator[:40] + ' (script ' + rid[:8] + ')')
        try:
            sock = await asyncio.to_thread(g['request_mac_script'], host, actor)
        except g['AgentShellError'] as e:
            result.update(state='error', message='Agent refused the script: ' + str(e)[:200]); return
        sock.setblocking(False)
        reader, writer = await asyncio.open_connection(sock=sock, limit=1 << 20)
        session = MacSession(reader, writer, g['frame'])

        def live(out, total):
            self.update(rid, host, output=keep(out), output_bytes=total)
        work = asyncio.create_task(session.run(body.encode(), timeout, live)); stop = asyncio.create_task(cancel.wait())
        try:
            done, _ = await asyncio.wait({work, stop}, timeout=timeout + 120, return_when=asyncio.FIRST_COMPLETED)
            if work in done:
                result.update(work.result())
            elif stop in done:
                await session.stop()
                result.update(state='cancelled', output=bytes(session.out), bytes=session.total, message='Cancelled; the script was stopped on the device')
            else:
                result.update(state='timeout', output=bytes(session.out), bytes=session.total, message='No answer from the device within the time limit')
        except MacError as e:
            result.update(state='error', output=bytes(session.out), bytes=session.total, message=str(e))
        finally:
            stop.cancel(); work.cancel()
            await asyncio.gather(work, stop, return_exceptions=True)
            await session.close()

    # ---- Windows: agent PowerShell session (signed shell_open ticket) ------------------------------------------
    async def run_windows(self, rid, host, body, timeout, operator, cancel, result, sealed=None):
        g = self.g; actor = (operator[:40] + ' (script ' + rid[:8] + ')')
        try:
            sock = await asyncio.to_thread(g['request_agent_shell'], host, actor)
        except g['AgentShellError'] as e:
            result.update(state='error', message='Agent refused the session: ' + str(e)[:200]); return
        sock.setblocking(False)
        reader, writer = await asyncio.open_connection(sock=sock, limit=1 << 20)
        session = WinSession(reader, writer, g['frame'])
        work = asyncio.create_task(session.run(body, timeout, sealed)); stop = asyncio.create_task(cancel.wait())
        try:
            done, _ = await asyncio.wait({work, stop}, timeout=timeout + 240, return_when=asyncio.FIRST_COMPLETED)
            if work in done:
                result.update(work.result())
            elif stop in done:
                result.update(state='cancelled', message='Cancelled; the session was closed and the device stopped the script')
            else:
                result.update(state='timeout', message='No answer from the device within the time limit')
        except WinError as e:
            result.update(state='error', message=str(e))
        finally:
            stop.cancel(); work.cancel()
            await asyncio.gather(work, stop, return_exceptions=True)
            await session.close()


class MacError(Exception):
    pass


class MacSession:
    """One macOS agent script stream (HX MACOS MANAGEMENT 1.0). Frames are 3 bytes (kind, length) and a payload.
    Broker: b'HXSCRIPT1\\n', 3 = {"size","timeout","sha256"}, 0 = script bytes, 2 = stop. Agent: 0 = output,
    4 = {"state","code","message"} once the script ended."""
    CHUNK = 60000; LIVE = 2
    TRIM = True       # keep the head and tail of long output (a tool reads its whole answer: see device_tools)
    LIMIT = None      # with TRIM off: the most output accepted

    def __init__(self, reader, writer, frame):
        self.r = reader; self.w = writer; self.frame = frame; self.out = bytearray(); self.total = 0

    async def read_frame(self):
        try:
            head = await self.r.readexactly(3)
            kind, n = struct.unpack('>BH', head)
            return kind, await self.r.readexactly(n)
        except asyncio.IncompleteReadError:
            raise MacError('The script stream from the device ended early')

    async def run(self, body, timeout, live=None):
        self.w.write(b'HXSCRIPT1\n' + self.frame(3, json.dumps({'size': len(body), 'timeout': int(timeout), 'sha256': hashlib.sha256(body).hexdigest()}).encode()))
        for i in range(0, len(body), self.CHUNK):
            self.w.write(self.frame(0, body[i:i + self.CHUNK]))
        await self.w.drain()
        last = 0
        while True:
            kind, data = await self.read_frame()
            if kind == 0:
                self.total += len(data); self.out.extend(data)
                if not self.TRIM:
                    if self.LIMIT and len(self.out) > self.LIMIT:
                        raise MacError('The answer from the device was too large')
                elif len(self.out) > 4 * (KEEP_HEAD + KEEP_TAIL):
                    self.out[:] = keep(self.out)
                if live and time.monotonic() - last > self.LIVE:
                    last = time.monotonic(); live(self.out, self.total)
            elif kind == 4:
                try:
                    end = json.loads(data)
                    state, code, message = end['state'], end['code'], str(end.get('message') or '')[:300]
                except (ValueError, KeyError, TypeError):
                    raise MacError('Invalid end of script from the device')
                out = bytes(self.out)
                if state == 'done' and type(code) is int:
                    return {'state': 'success' if code == 0 else 'failed', 'code': code, 'message': '', 'output': out, 'bytes': self.total}
                if state == 'timeout':
                    return {'state': 'timeout', 'code': None, 'message': f'Stopped after the {max(1, timeout // 60)} min time limit', 'output': out, 'bytes': self.total}
                if state == 'cancelled':
                    return {'state': 'cancelled', 'code': None, 'message': 'Stopped on the device', 'output': out, 'bytes': self.total}
                return {'state': 'error', 'code': None, 'message': 'The device could not run the script: ' + message, 'output': out, 'bytes': self.total}
            else:
                raise MacError('Unexpected data from the device')

    async def stop(self):
        try:
            self.w.write(self.frame(2)); await asyncio.wait_for(self.w.drain(), 2)
        except Exception:
            pass

    async def close(self):
        try:
            self.w.close()
        except Exception:
            pass


ANSI = re.compile(rb'\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[P^_][^\x1b]*\x1b\\|\x1b[@-Z\\-_]|[\x00-\x08\x0b-\x1f\x7f]')


def plain(raw):
    """Console output without escape sequences or line breaks: markers survive wrapping and redraws."""
    return ANSI.sub(b'', bytes(raw)).replace(b'\r', b'').replace(b'\n', b'').decode('ascii', 'replace')


class WinError(Exception):
    pass


class WinSession:
    """Drives one agent PowerShell (ConPTY) session: type the script in, read the result back by batches."""
    LINE = 1000; BATCH = 40
    RUNNER = 'script_runner.ps1'   # HX DEVICE TOOLS 1.0.0 uses this driver with its own runner

    def __init__(self, reader, writer, frame):
        self.r = reader; self.w = writer; self.frame = frame; self.buf = bytearray(); self.event = asyncio.Event(); self.eof = False
        self.n = secrets.token_hex(8); self.pump = None

    async def _pump(self):
        try:
            while b := await self.r.read(65536):
                self.buf.extend(b)
                if len(self.buf) > 2 * 1024 * 1024:
                    del self.buf[:-262144]
                self.event.set()
        finally:
            self.eof = True; self.event.set()

    async def until(self, test, seconds, what):
        end = time.monotonic() + seconds
        while True:
            m = test(plain(self.buf))
            if m:
                return m
            if self.eof:
                raise WinError('The PowerShell session on the device ended early (' + what + ')')
            left = end - time.monotonic()
            if left <= 0:
                raise WinError('No answer from the device (' + what + ')')
            self.event.clear()
            try:
                await asyncio.wait_for(self.event.wait(), min(left, 2))
            except asyncio.TimeoutError:
                pass

    async def send(self, line):
        data = (line + '\r').encode()
        for i in range(0, len(data), 16384):
            self.w.write(self.frame(0, data[i:i + 16384]))
        await self.w.drain()

    @staticmethod
    def lines(var, data):
        b = base64.b64encode(data).decode()
        return [f"${var}=''"] + [f"${var}+='{b[i:i + WinSession.LINE]}'" for i in range(0, len(b), WinSession.LINE)]

    async def run(self, body, timeout, sealed=None):
        """Run body; sealed ({HX_NAME: value}) reaches the script's process as environment variables through the
        sealed hand-over (win_seal.py), never as script text."""
        if sealed:
            try:
                win_seal.check_env(sealed)
            except win_seal.SealError as e:
                raise WinError(str(e))
        self.w.write(b'HXSHELL1\n' + self.frame(1, struct.pack('>HH', 400, 160)))
        await self.w.drain()
        self.pump = asyncio.create_task(self._pump())
        # Wait for the first prompt (best effort: typed-ahead input is buffered by the console anyway).
        try:
            await self.until(lambda t: re.search(r'PS [^\[]{0,300}> ?$', t), 45, 'waiting for the prompt')
        except WinError:
            if self.eof:
                raise
        runner = win_seal.runner((APP / self.RUNNER).read_text(), bool(sealed)).replace('__NONCE__', self.n).replace('__TIMEOUT__', str(int(timeout)))
        lines = ['Remove-Module PSReadLine -ErrorAction SilentlyContinue'] + self.lines('hxS', body.encode()) + self.lines('hxR', runner.encode())
        lines.append("& ([ScriptBlock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($hxR))))")
        for line in lines[:-1]:
            await self.send(line)
        del self.buf[:]
        await self.send(lines[-1])
        if sealed:
            key_re = re.compile(r'\[HXK' + self.n + r'\|([A-Za-z0-9+/=]{300,1400})\|([A-Za-z0-9+/=]{1,12})\]')
            m = await self.until(key_re.search, 60, 'waiting for the key of the sealed hand-over')
            try:
                text = win_seal.seal(m[1], m[2], sealed)
            except win_seal.SealError as e:
                raise WinError(str(e))
            for line in win_seal.lines(text):
                await self.send(line)
            del text
        end_re = re.compile(r'\[HXE' + self.n + r'\|(-?\d{1,10})\|(done|timeout|error)\|(\d{1,6})\|([0-9a-f]{64})\|(\d{1,12})\]')
        m = await self.until(end_re.search, timeout + 120, 'waiting for the script to finish')
        code, state, count, sha, total = int(m[1]), m[2], int(m[3]), m[4], int(m[5])
        chunks = {}
        chunk_re = re.compile(r'\[HXO' + self.n + r'\|(\d{1,6})\|([A-Za-z0-9+/=]{1,240})\]')
        for attempt in range(4):
            missing = [i for i in range(count) if i not in chunks]
            if not missing:
                break
            for a, b in self.ranges(missing):
                del self.buf[:]
                await self.send(f'{a}-{b}')
                done_re = re.compile(r'\[HXB' + self.n + r'\|' + str(a) + '-' + str(b) + r'\]')
                try:
                    await self.until(done_re.search, 30, 'reading the output')
                except WinError:
                    if self.eof:
                        raise
                for i, part in chunk_re.findall(plain(self.buf)):
                    i = int(i)
                    if i < count and len(part) == (240 if i < count - 1 else len(part)):
                        chunks.setdefault(i, part)
        await self.send('Q')
        await self.send('exit')
        try:
            data = base64.b64decode(''.join(chunks[i] for i in range(count)), validate=True)
            ok = hashlib.sha256(data).hexdigest() == sha
        except (KeyError, ValueError):
            data, ok = b'', False
        if not ok:
            data = b'[The output could not be read back completely from the device; the exit code above is still correct.]'
        if state == 'error':
            return {'state': 'error', 'code': None, 'message': data.decode('utf-8', 'replace')[:500], 'output': b'', 'bytes': 0}
        if state == 'timeout':
            return {'state': 'timeout', 'code': None, 'message': f'Stopped after the {timeout // 60} min time limit', 'output': data, 'bytes': total}
        return {'state': 'success' if code == 0 else 'failed', 'code': code, 'message': '', 'output': data, 'bytes': total}

    @classmethod
    def ranges(cls, idx):
        out = []; i = 0
        while i < len(idx):
            a = idx[i]; j = i
            while j + 1 < len(idx) and idx[j + 1] == idx[j] + 1 and idx[j + 1] - a < cls.BATCH:
                j += 1
            out.append((a, idx[j])); i = j + 1
        return out

    async def close(self):
        try:
            self.w.write(self.frame(2)); await asyncio.wait_for(self.w.drain(), 2)
        except Exception:
            pass
        try:
            self.w.close()
        except Exception:
            pass
        if self.pump:
            self.pump.cancel()
            await asyncio.gather(self.pump, return_exceptions=True)


# ------------------------------------------------------------------------------------------------------------- HTTP
async def body(r, limit=MAX_BODY * 2 + 4096):
    """Read a JSON body directly from the stream (the Remote app keeps its 4 KB default for everything else)."""
    if r.content_length is not None and r.content_length > limit:
        raise web.HTTPRequestEntityTooLarge(max_size=limit, actual_size=r.content_length)
    data = bytearray()
    while chunk := await r.content.read(65536):
        data.extend(chunk)
        if len(data) > limit:
            raise web.HTTPRequestEntityTooLarge(max_size=limit, actual_size=len(data))
    try:
        d = json.loads(data)
    except ValueError:
        raise web.HTTPBadRequest(text='Invalid JSON')
    r['hx_body'] = d   # for the audit record (the stream can be read only once)
    return d


def routes(app, prefix, broker, g):
    lib = Library(broker, g)
    p = prefix + 'scripts/api/'

    def wrap(fn, post=False):
        async def handler(r):
            operator = lib.operator(r)
            if lib.error:
                return web.json_response({'error': lib.error}, status=503)
            try:
                d = await body(r) if post else None
                return web.json_response(await fn(r, d, operator))
            except Refused as e:
                return web.json_response({'error': str(e)}, status=400)
        return handler

    async def state(r, d, op): return lib.state(op)
    async def runs(r, d, op): return {'runs': lib.history(script=r.query.get('script') or None)}
    async def run(r, d, op): return lib.run_detail(r.query.get('id'))
    async def script(r, d, op): return lib.script(r.query.get('id'))
    def is_admin(r):
        import hxrbac  # HX SECURITY REVIEW 1.2.0: custom roles may edit scripts, but not ones that read vault secrets
        return hxrbac.is_admin(g['ops_identity'](r.headers))

    async def save_script(r, d, op):
        return {'id': lib.save_script(d, op, admin=is_admin(r))}
    # HX SCRIPT LIBRARY 1.1.0: versions and starter scripts. Restoring a version is saving it again, with the same rule.
    async def restore(r, d, op): return {'id': lib.restore(d, op, admin=is_admin(r))}
    async def import_starter(r, d, op): return lib.import_starter(d, op, admin=is_admin(r))
    async def versions(r, d, op): return lib.versions(r.query.get('id'))
    async def version(r, d, op): return lib.version(r.query.get('id'), r.query.get('v'))
    async def starter_script(r, d, op):
        e = lib.starter_body(r.query.get('key'))
        return {k: e[k] for k in ('key', 'name', 'description', 'shell', 'body', 'params', 'category', 'version')}
    async def delete_script(r, d, op): lib.delete_script(d, op); return {'ok': True}
    async def save_group(r, d, op): return {'id': lib.save_group(d, op)}
    async def delete_group(r, d, op): lib.delete_group(d, op); return {'ok': True}
    async def start(r, d, op): return {'id': lib.start(d, op, r.headers.get('X-HX-Client', '')[:45])}
    async def cancel(r, d, op): lib.cancel(d, op); return {'ok': True}

    async def output(r):
        try:
            data, name = lib.output(r.query.get('id'), r.query.get('host'))
        except Refused as e:
            raise web.HTTPNotFound(text=str(e))
        safe = re.sub(r'[^A-Za-z0-9._-]+', '-', name)[:60] or 'script'
        return web.Response(body=data, content_type='text/plain', charset='utf-8',
                            headers={'Content-Disposition': f'attachment; filename="{r.query["host"]}-{safe}-{r.query["id"]}.txt"'})

    # HX SECRETS VAULT 1.0.0: names and descriptions only; a value is never sent back. Administrators only.
    def admin_only(r):
        import hxrbac  # HX RMM ROLES 1.0.0: custom roles do not see the vault either
        if not hxrbac.is_admin(g['ops_identity'](r.headers)):
            raise Refused('Only an Administrator can see the secrets vault')

    async def vault_list(r, d, op):
        admin_only(r)
        return {'secrets': hxvault.listing(), 'status': hxvault.status(), 'limits': {'value': hxvault.MAX_VALUE}}

    async def vault_save(r, d, op):
        need(isinstance(d, dict) and set(d) <= {'name', 'secret', 'description'}, 'Invalid request')
        try:
            return await asyncio.to_thread(hxvault.put, d.get('name'), d.get('secret'), d.get('description', ''), op)
        except hxvault.Error as e:
            raise Refused(str(e))

    async def vault_delete(r, d, op):
        need(isinstance(d, dict), 'Invalid request')
        try:
            return hxvault.delete(d.get('name'))
        except hxvault.Error as e:
            raise Refused(str(e))

    app.router.add_get(p + 'vault', wrap(vault_list))
    app.router.add_post(p + 'vault', wrap(vault_save, True))
    app.router.add_post(p + 'vault/delete', wrap(vault_delete, True))
    for path, fn in (('state', state), ('runs', runs), ('run', run), ('script', script), ('versions', versions), ('version', version),
                     ('starter/script', starter_script)):
        app.router.add_get(p + path, wrap(fn))
    app.router.add_get(p + 'output', output)
    async def actions_socket(app):
        app['hx_action_server'] = await lib.serve_actions()
    app.on_startup.append(actions_socket)
    for path, fn in (('script', save_script), ('script/delete', delete_script), ('group', save_group), ('group/delete', delete_group),
                     ('run', start), ('run/cancel', cancel), ('script/restore', restore), ('starter/import', import_starter)):
        app.router.add_post(p + path, wrap(fn, True))
    return lib
