"""HX Patch Center 1.7.0: Windows, Linux and macOS patch management inside HX Command.

Approve updates, group hosts into rings with maintenance windows, install through the unified agent (Windows: native
Windows Update Agent, agent 1.7.0+; Linux: APT, DNF, Zypper and
pacman with exact package versions (pacman: one whole-system upgrade), agent 1.8.0+; macOS: softwareupdate by
label, HX MACOS MANAGEMENT 1.0, once the Mac's agent has its command channel) and follow results and restarts.
Proxmox VE nodes are not patched here (the agent refuses): their clusters and HA need a rolling, evacuating sequence.

Every endpoint action is an ordinary signed Command job (patch_scan, patch_inventory, patch_status,
patch_install:<run>:r<0|1>:<update ids>, patch_reboot:<run>) delivered over the agent's existing outbound
channel. An install ticket names the exact update IDs and the restart policy; the agent refuses anything else.
Patch Center adds no listener, account, port or NPM route: it is served by hxcommand under /updates/command/patches/
with the same private-network, administrator-workstation and Ops sign-in checks as the Command console.

Custom Patching Actions (patching_actions.py): steps before and after the restart of any device, built on the
Patching actions tab, including Portainer and Docker steps (integrations.py). HyperX Ops' single file-server sequence
(/etc/hxrmm/patch-dependencies.json) is turned into a File server action once, when Patch Center starts. They use the same states (stopping_services runs the before steps, starting_services the after
steps) and the same rule: if a before step fails, the device is not restarted.

Third-party applications (classification "Applications"): Windows agents list winget updates (Microsoft.WinGet.Client
module), Linux agents Flatpak (system installation) and Snap updates, next to the OS updates of the same scan. They use
the same approvals, rings and install tickets, and the agent installs exactly the approved version, commit or revision.
The classification auto-approval never covers them. The App catalog (app_catalog.py, 1.7.0) does, one application at a
time: approve by hand (the default), update automatically after a wait, or keep the installed version.
"""
import hxsettings as HXS, hxnotify
import patching_actions as PA, integrations as INT, app_catalog as AC
import json, urllib.parse, os, pathlib, re, secrets, sqlite3, stat, subprocess, sys, threading, time, traceback
from contextlib import contextmanager

VERSION = '1.7.0'; MARK = 'HX PATCH CENTER 1.7.0'
MIN_AGENT = {'windows': (1, 0, 0), 'linux': (1, 0, 0), 'macos': (1, 4, 0)}; MAX_UPDATES = 40; MAX_LINUX = 100; KINDS = ('windows', 'linux', 'macos'); MAX_RINGS = 8; MAX_HOSTS = 2000   # a selection can be every device (protocol.MAX_AGENTS)
# HyperX Ops matched its lab Proxmox nodes by name here. HX RMM agents refuse patch actions on Proxmox VE themselves.
LIFECYCLE_HOSTS = re.compile(r'(?!)')
HOOK = pathlib.Path('/usr/local/libexec/hxrmm/pre-patch-snapshot'); HOOK_TIMEOUT = 900
# Ops Proxmox 1.1.0+: told the final state of each run that took a pre-patch snapshot, so it can delete that snapshot later.
POST_HOOK = pathlib.Path('/usr/local/libexec/hxrmm/post-patch-snapshot'); POST_HOOK_TIMEOUT = 60
HOOK_ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'}
TICK = 15; STATUS_EVERY = 30; REBOOT_STATUS_EVERY = 10; STATUS_LOST = 30; SCAN_EVERY = 6 * 3600; FETCH_EVERY = 3 * 3600; FETCH_AFTER_SCAN = 600
RUN_TIMEOUT = 6 * 3600; REBOOT_TIMEOUT = 45 * 60; START_TIMEOUT = 10 * 60; WINDOW_TAIL = 20 * 60
ACTOR = 'Patch Center'
CLASSES = ('Security Updates', 'Critical Updates', 'Definition Updates', 'Update Rollups', 'Updates', 'Service Packs', 'Feature Packs', 'Tools', 'Upgrades', 'Applications')
MANUAL = ('Upgrades', 'Applications')  # never auto-approved by classification; applications follow the App catalog
APP_SOURCES = ('winget', 'flatpak', 'snap'); MAX_ROWS = 250; APP_VERSION = re.compile(r'[A-Za-z0-9][A-Za-z0-9._+~:-]{0,59}\Z')
DEFAULT_RINGS = [  # Schedules start off: nothing installs until an administrator turns a ring's window on.
    dict(name='Pilot', position=1, delay_days=0, schedule=0, days=[2], start='20:00', hours=4, reboot='if_required', parallel=5),
    dict(name='Broad', position=2, delay_days=3, schedule=0, days=[5], start='22:00', hours=6, reboot='if_required', parallel=10),
    dict(name='Critical servers', position=3, delay_days=7, schedule=0, days=[6], start='02:00', hours=4, reboot='never', parallel=1)]
HEX = re.compile(r'[0-9a-f]{32}\Z'); KB = re.compile(r'(KB[0-9]{1,9})?\Z'); RING = re.compile(r'[A-Za-z0-9][A-Za-z0-9 ._-]{0,31}\Z')
HHMM = re.compile(r'([01][0-9]|2[0-3]):([0-5][0-9])\Z'); VER = re.compile(r'(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\Z')
INSTALL = re.compile(r'patch_install:([0-9a-f]{32}):r([01]):([0-9a-f]{32}(?:,[0-9a-f]{32}){0,99})\Z'); REBOOT = re.compile(r'patch_reboot:([0-9a-f]{32})\Z')
ACTIVE = ('queued', 'snapshot', 'stopping_services', 'sending', 'installing', 'rebooting', 'starting_services')
ACTION_SOCKET = PA.BROKER_SOCKET
INHIBIT = HXS.UPDATE_INHIBIT  # held by Update Center while it installs a package
DEP_WAIT_MAX = 2 * 3600; AFTER_STOP = 30 * 60
LEGACY = pathlib.Path('/etc/hxrmm/patch-dependencies.json')  # HyperX Ops' file-server sequence, migrated at start
FINAL = ('succeeded', 'partial', 'failed', 'interrupted', 'timed_out', 'canceled', 'expired', 'skipped')
C = None; DB = None; PLOCK = threading.RLock(); WIRES = set(); WLOCK = threading.Lock(); STOP = threading.Event(); LAST_TICK = {'at': 0, 'error': None}
DEPS_BUSY = set(); DLOCK = threading.Lock()


class Error(ValueError): pass  # hxcommand's route() answers ValueError with HTTP 400 and the message


def need(ok, msg):
    if not ok: raise Error(msg)


def log(msg): print('Patch Center: ' + msg, flush=True)


# ---------------------------------------------------------------------------------------------- storage
@contextmanager
def db():
    c = sqlite3.connect(DB, timeout=10, isolation_level=None); c.row_factory = sqlite3.Row
    try: yield c
    finally: c.close()


def setup(path=None):
    global DB
    DB = path or (C.ROOT / 'patches.sqlite3')
    with db() as c:
        c.execute('PRAGMA journal_mode=WAL')
        c.executescript('''
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value TEXT);
CREATE TABLE IF NOT EXISTS rings(name TEXT PRIMARY KEY,position INTEGER,delay_days INTEGER,schedule INTEGER,days TEXT,start TEXT,hours INTEGER,reboot TEXT,parallel INTEGER);
CREATE TABLE IF NOT EXISTS members(host TEXT PRIMARY KEY,ring TEXT);
CREATE TABLE IF NOT EXISTS catalog(id TEXT PRIMARY KEY,kb TEXT,title TEXT,classification TEXT,severity TEXT,size REAL,reboot INTEGER,published INTEGER,first_seen REAL,last_seen REAL);
CREATE TABLE IF NOT EXISTS approvals(id TEXT PRIMARY KEY,state TEXT,at REAL,actor TEXT);
CREATE TABLE IF NOT EXISTS inventory(host TEXT PRIMARY KEY,fetched REAL,data TEXT);
CREATE TABLE IF NOT EXISTS hoststate(host TEXT PRIMARY KEY,scan_requested REAL DEFAULT 0,fetch_due REAL DEFAULT 0,fetched REAL DEFAULT 0,error TEXT);
CREATE TABLE IF NOT EXISTS pcjobs(job TEXT PRIMARY KEY,host TEXT,purpose TEXT,run TEXT,created REAL);
CREATE TABLE IF NOT EXISTS runs(id TEXT PRIMARY KEY,kind TEXT,host TEXT,ring TEXT,created REAL,actor TEXT,trigger TEXT,state TEXT,changed REAL,expires REAL,reboot TEXT,updates TEXT,wire TEXT,attempts INTEGER DEFAULT 0,last_poll REAL DEFAULT 0,boot_before INTEGER,status TEXT,snapshot TEXT,error TEXT,reboot_needed INTEGER DEFAULT 0,finished REAL,window TEXT);
CREATE INDEX IF NOT EXISTS runs_host ON runs(host,state);
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT,at REAL,actor TEXT,host TEXT,message TEXT);
CREATE TABLE IF NOT EXISTS actions(id TEXT PRIMARY KEY,name TEXT UNIQUE COLLATE NOCASE,before TEXT,after TEXT,created REAL,updated REAL,updated_by TEXT);
CREATE TABLE IF NOT EXISTS action_hosts(host TEXT PRIMARY KEY,action TEXT);
CREATE TABLE IF NOT EXISTS action_runs(id TEXT PRIMARY KEY,action TEXT,name TEXT,host TEXT,trigger TEXT,created REAL,finished REAL,phase TEXT,result TEXT,
  steps TEXT,vars TEXT,meta TEXT,error TEXT,attention INTEGER DEFAULT 0,notified TEXT);
CREATE INDEX IF NOT EXISTS action_runs_host ON action_runs(host,created);''')
        if 'deps' not in [r['name'] for r in c.execute('PRAGMA table_info(runs)')]: c.execute('ALTER TABLE runs ADD COLUMN deps TEXT')
        cols = [r['name'] for r in c.execute('PRAGMA table_info(catalog)')]
        if 'source' not in cols: c.execute("ALTER TABLE catalog ADD COLUMN source TEXT DEFAULT ''")
        if 'app' not in cols: c.execute("ALTER TABLE catalog ADD COLUMN app TEXT DEFAULT ''"); c.execute("ALTER TABLE catalog ADD COLUMN version TEXT DEFAULT ''")
        AC.setup(c)
        if not c.execute('SELECT 1 FROM rings').fetchone():
            for r in DEFAULT_RINGS: save_ring(c, r)
        if c.execute("SELECT 1 FROM settings WHERE key='auto_approve'").fetchone() is None:
            c.execute("INSERT INTO settings VALUES('auto_approve',?)", (json.dumps(['Security Updates', 'Critical Updates', 'Definition Updates']),))
            c.execute("INSERT INTO settings VALUES('paused','false')")
        for r in c.execute("SELECT host,wire FROM runs WHERE state='sending' AND wire IS NOT NULL"):
            WIRES.add((r['host'], r['wire']))


def setting(c, key, default=None):
    r = c.execute('SELECT value FROM settings WHERE key=?', (key,)).fetchone()
    return json.loads(r['value']) if r else default


def event(c, actor, host, message):
    c.execute('INSERT INTO events(at,actor,host,message) VALUES(?,?,?,?)', (time.time(), actor, host, message[:300]))
    log(f'{actor} {host or "-"} {message[:300]}')


def save_ring(c, r):
    c.execute('INSERT OR REPLACE INTO rings VALUES(?,?,?,?,?,?,?,?,?)', (r['name'], r['position'], r['delay_days'], int(r['schedule']), json.dumps(r['days']), r['start'], r['hours'], r['reboot'], r['parallel']))


def rings(c):
    out = []
    for r in c.execute('SELECT * FROM rings ORDER BY position,name'):
        d = dict(r); d['days'] = json.loads(d['days']); d['schedule'] = bool(d['schedule']); out.append(d)
    return out


# ---------------------------------------------------------------------------------------------- hosts
def version(v): return tuple(map(int, v.split('.'))) if isinstance(v, str) and VER.fullmatch(v) else None


def hosts():
    """Enrolled Windows and Linux agents from the Command fleet view, with Patch Center readiness."""
    try: rows = C.fleet(); fleet_ok = True
    except Exception: rows = []; fleet_ok = False
    out = {}
    for a in rows:
        kind = a.get('kind')
        if kind not in KINDS: continue
        ident = (a['name'], kind); channel = C.CHANNEL_VERSIONS.get(ident); need_v = MIN_AGENT[kind]
        lifecycle = kind == 'linux' and bool(LIFECYCLE_HOSTS.match(a['name']))
        v = version(channel) or version(a.get('version'))
        capable = v is not None and v >= need_v and not lifecycle
        out[a['name']] = dict(name=a['name'], kind=kind, version=a.get('version'), online=a.get('online') is True, channel=bool(a.get('channel')), capable=capable, lifecycle=lifecycle,
                              needs='.'.join(map(str, need_v)),
                              ready=capable and a.get('online') is True and bool(a.get('channel')) and version(channel) is not None and version(channel) >= need_v)
    return out, fleet_ok


def host_busy(c, cc, host):
    if c.execute('SELECT 1 FROM pcjobs WHERE host=?', (host,)).fetchone(): return True
    return cc.execute("SELECT 1 FROM jobs WHERE host=? AND state IN ('queued','dispatched','running')", (host,)).fetchone() is not None


def queue_job(c, host, wire, purpose, run=None, actor='schedule'):
    """Queue one signed Command job for a ready Windows agent. Returns the job id, or None if not possible now."""
    with C.LOCK, C.db() as cc:
        now = time.time(); C.clean(cc, now)
        kind = C.registered().get(host)
        if not C.available() or kind not in KINDS or kind == 'linux' and LIFECYCLE_HOSTS.match(host) or host_busy(c, cc, host): return None
        if cc.execute('SELECT count(*) FROM jobs').fetchone()[0] >= 4900: raise Error('Command archive nearly full; archive old jobs before patching')
        if purpose in ('install', 'reboot'):
            with WLOCK: WIRES.add((host, wire))
        j = secrets.token_hex(16)
        cc.execute('INSERT INTO jobs VALUES(?,?,?,?,?,?,?,?,?,?,?)', (j, host, kind, wire, now, now + 300, f'{ACTOR} · {actor}', 'queued', None, None, None))
        c.execute('INSERT INTO pcjobs VALUES(?,?,?,?,?)', (j, host, purpose, run, now))
        C.WAKE.notify_all()
        return j


def allowed(host, kind, action):
    """Command mutation hook: an install or restart ticket is delivered only while its run is waiting to send it."""
    if kind not in KINDS or not (INSTALL.fullmatch(action) or REBOOT.fullmatch(action)): return False
    with WLOCK: return (host, action) in WIRES


# ---------------------------------------------------------------------------------------------- inventory
def _text(v, n):
    need(isinstance(v, str) and len(v) <= n and all(32 <= ord(ch) < 127 for ch in v), 'Invalid inventory text'); return v


def _num(v, lo, hi):
    need(type(v) in (int, float) and lo <= v <= hi, 'Invalid inventory number'); return v


def normalize_inventory(d):
    need(isinstance(d, dict) and d.get('available') is True, 'No detailed scan on the endpoint yet')
    ups = d.get('updates') or []
    need(isinstance(ups, list) and len(ups) <= MAX_ROWS, 'Invalid update list')
    rows = []
    for u in ups:
        need(isinstance(u, dict), 'Invalid update row'); i = u.get('i'); need(isinstance(i, str) and HEX.fullmatch(i), 'Invalid update id')
        k = u.get('k') or ''; need(isinstance(k, str) and KB.fullmatch(k), 'Invalid KB')
        src = u.get('src') or ''; need(src == '' or src in APP_SOURCES, 'Invalid update source')
        # Agents with HX APP CATALOG 1.0 name the package (winget ID, Flatpak application ID, Snap name) and the target version,
        # so the App catalog can tell which application an update belongs to. Older agents leave them out.
        # A value that does not look like a package ID or a version is left out, not refused: the update still lists.
        app = u.get('app') if src and isinstance(u.get('app'), str) and AC.ID[src].fullmatch(u['app']) else ''
        ver = u.get('v') if app and isinstance(u.get('v'), str) and APP_VERSION.fullmatch(u['v']) else ''
        rows.append(dict(id=i, kb=k, title=_text(u.get('t') or '(untitled update)', 120), source=src,
                         classification='Applications' if src else _text(u.get('c') or 'Other', 40), severity=_text(u.get('s') or '', 16),
                         app=app, version=ver,
                         size=float(_num(u.get('m') or 0, 0, 1e6)), reboot=int(_num(u.get('r') or 0, 0, 2)), downloaded=bool(u.get('d')), published=int(_num(u.get('p') or 0, 0, 2**40))))
    boot = d.get('boot_epoch'); apps = d.get('apps') if isinstance(d.get('apps'), dict) else {}
    srcs = apps.get('sources') if isinstance(apps.get('sources'), dict) else {}
    apps = dict(scanned=int(_num(apps.get('scanned') or 0, 0, 2**40)), error=_text(apps.get('error') or '', 300), sources={k: srcs[k] is True for k in APP_SOURCES if k in srcs})
    return dict(apps=apps, ok=d.get('ok') is True, scanned=int(_num(d.get('scanned') or 0, 0, 2**40)), total=int(_num(d.get('total') or 0, 0, 100000)), truncated=d.get('truncated') is True,
                error=_text(d.get('error') or '', 300), reboot_pending=d.get('reboot_pending') is True, boot_epoch=int(boot) if type(boot) is int else None,
                disabled=d.get('disabled') is True, updates=rows)


def store_inventory(c, host, inv, now):
    auto = set(setting(c, 'auto_approve', [])) - set(MANUAL); new = []
    for u in inv['updates']:
        known = c.execute('SELECT 1 FROM catalog WHERE id=?', (u['id'],)).fetchone()
        c.execute('INSERT INTO catalog(id,kb,title,classification,severity,size,reboot,published,first_seen,last_seen,source,app,version) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET kb=excluded.kb,title=excluded.title,classification=excluded.classification,severity=excluded.severity,size=excluded.size,reboot=excluded.reboot,published=excluded.published,last_seen=excluded.last_seen,source=excluded.source,'
                  "app=CASE WHEN excluded.app<>'' THEN excluded.app ELSE catalog.app END,version=CASE WHEN excluded.version<>'' THEN excluded.version ELSE catalog.version END",
                  (u['id'], u['kb'], u['title'], u['classification'], u['severity'], u['size'], u['reboot'], u['published'], now, now, u['source'], u.get('app', ''), u.get('version', '')))
        if u['classification'] in auto and not u['source'] and not c.execute('SELECT 1 FROM approvals WHERE id=?', (u['id'],)).fetchone():
            c.execute('INSERT INTO approvals VALUES(?,?,?,?)', (u['id'], 'approved', now, 'auto-approval rule'))
        elif not known and not c.execute('SELECT 1 FROM approvals WHERE id=?', (u['id'],)).fetchone():
            new.append(u)
    c.execute('INSERT OR REPLACE INTO inventory VALUES(?,?,?)', (host, now, json.dumps(dict(inv, updates=[u['id'] for u in inv['updates']]))))
    apps = [u for u in inv['updates'] if u['source']]
    if apps:
        app_rules(c, now, [u['id'] for u in apps])
        ruled = AC.decided_by_rule(c, apps); new = [u for u in new if u['id'] not in ruled]  # the App catalog decides these: nobody is asked
    if new: announce_new(host, new)


def app_rules(c, now, ids=None):
    """App catalog: approve (update automatically, after the wait) or decline (keep the installed version) the
    application updates nobody decided yet, and say so in the log."""
    for e, state, rows in AC.apply(c, now, ids):
        names = [(r['app'] or r['title'][:40]) + (' ' + r['version'] if r['version'] else '') for r in rows]
        event(c, AC.actor_for(e), None, ('Approved: ' if state == 'approved' else 'Declined (keep the installed version): ') + ', '.join(names[:8]) + (f' (+{len(names) - 8} more)' if len(names) > 8 else ''))


def announce_new(host, new):
    """HX RMM PUSH 1.0.0: updates seen for the first time and not auto-approved wait for an administrator: tell their
    phones (browser push), outside the database lock. Approvals page: /#approvals."""
    n = len(new); first = new[0]['kb'] or new[0]['title']
    title = f'{n} update' + ('s' if n != 1 else '') + ' waiting for approval'
    body = f'{host}: {first}' + (f' and {n - 1} more' if n > 1 else '')

    def go():
        try:
            import hxwebpush
            if not hxwebpush.devices(): return  # nobody turned push on
            log(hxwebpush.notify_approval(title, body, '/#approvals', 'patch-approvals'))
        except Exception as e:
            log('Browser push failed: ' + type(e).__name__)
    threading.Thread(target=go, daemon=True, name='patch-push').start()


def inventory(c, host):
    r = c.execute('SELECT * FROM inventory WHERE host=?', (host,)).fetchone()
    return (json.loads(r['data']), r['fetched']) if r else (None, None)


def legacy_report(host):
    """Summary scan from agents before 1.7.0 (sentinel inbox), shown read-only."""
    try:
        sys.path.insert(0, '/opt/hxrmm/ops/sentinel') if '/opt/hxrmm/ops/sentinel' not in sys.path else None
        import protocol
        r = protocol.report(host, 'patch')
        if isinstance(r, dict): return dict(ok=r.get('ok'), pending=r.get('pending'), reboot=r.get('reboot'), sampled=r.get('sampled'), items=(r.get('items') or [])[:50])
    except Exception: pass
    return None


def eligible(c, host, ring, now, ignore_delay=False):
    inv, _ = inventory(c, host)
    if not inv or not inv.get('ok', True) and not inv.get('updates'): return []
    out = []
    for uid in inv.get('updates', []):
        a = c.execute('SELECT * FROM approvals WHERE id=?', (uid,)).fetchone()
        if not a or a['state'] != 'approved': continue
        if not ignore_delay and ring and a['at'] + 86400 * ring['delay_days'] > now: continue
        out.append(uid)
    return out[:limit(host)]


def limit(host):
    """Updates per install ticket: Windows agents take 40, Linux agents 100 packages."""
    return MAX_LINUX if C.registered().get(host) == 'linux' else MAX_UPDATES


# ---------------------------------------------------------------------------------------------- runs
def new_run(c, kind, host, ring, actor, trigger, reboot, updates, expires, window=None):
    rid = secrets.token_hex(16); now = time.time()
    c.execute('INSERT INTO runs(id,kind,host,ring,created,actor,trigger,state,changed,expires,reboot,updates,window) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',
              (rid, kind, host, ring, now, actor, trigger, 'queued', now, expires, reboot, json.dumps(updates), window))
    what = f'{len(updates)} update(s), restart {"if required" if reboot == "if_required" else "never"}' if kind == 'install' else 'restart'
    event(c, actor, host, f'{trigger.capitalize()} {kind} queued: {what} (run {rid[:8]})')
    webhook('patch_run.queued', c, rid, what)
    kick(); return rid


def webhook(name, c, rid, message):
    """Outbound webhooks (hxwebhooks): patch_run.queued and patch_run.finished. Never raises."""
    try:
        import api_access
        r = c.execute('SELECT * FROM runs WHERE id=?', (rid,)).fetchone()
        if r: api_access.run_event(name, r, message)
    except Exception: pass


def set_run(c, rid, **kw):
    if 'state' in kw: kw['changed'] = time.time(); kick()
    if kw.get('state') in FINAL: kw['finished'] = kw['changed']
    c.execute('UPDATE runs SET ' + ','.join(f'{k}=?' for k in kw) + ' WHERE id=?', (*kw.values(), rid))
    if kw.get('state') in FINAL + ('installing', 'rebooting'):
        r = c.execute('SELECT host,wire FROM runs WHERE id=?', (rid,)).fetchone()
        if r and r['wire']:
            with WLOCK: WIRES.discard((r['host'], r['wire']))


def finish(c, run, state, message, **kw):
    """Final state of a run. A patching action's after-restart steps run first when something may need starting again."""
    if action_finish(c, run, state, message, kw): return
    _finish(c, run, state, message, **kw)


def _finish(c, run, state, message, **kw):
    # Read before the final update: a failed pre-patch hook stores its message in snapshot together with this update.
    r = c.execute('SELECT snapshot,error FROM runs WHERE id=?', (run['id'],)).fetchone()
    snapshot_taken = bool(r and r['snapshot'] and not (r['error'] or '').startswith('Snapshot failed'))
    set_run(c, run['id'], state=state, **kw)
    event(c, ACTOR, run['host'], f'{run["kind"].capitalize()} run {run["id"][:8]} {state.replace("_", " ")}: {message}')
    webhook('patch_run.finished', c, run['id'], message)
    if run['kind'] == 'install':
        c.execute('INSERT INTO hoststate(host,fetch_due) VALUES(?,?) ON CONFLICT(host) DO UPDATE SET fetch_due=excluded.fetch_due', (run['host'], time.time() + 900))
    if snapshot_taken and hook_ok(POST_HOOK): threading.Thread(target=run_post_hook, args=(run['host'], state), daemon=True).start()


def hook_ok(path=None):
    path = path or HOOK
    try:
        s = path.stat()
        return stat.S_ISREG(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o022 and os.access(path, os.X_OK)
    except OSError: return False


def run_post_hook(host, state):
    """Tell the snapshot owner (Ops Proxmox) how the run ended. It only schedules the cleanup; its exit code is ignored."""
    try:
        p = subprocess.run([str(POST_HOOK), host, state], capture_output=True, timeout=POST_HOOK_TIMEOUT, stdin=subprocess.DEVNULL, env=HOOK_ENV)
        msg = (p.stdout.decode('utf-8', 'replace').strip().splitlines() or [''])[0][:200] or f'exit code {p.returncode}'
    except subprocess.TimeoutExpired: msg = 'post-patch snapshot hook timed out after 60 seconds'
    except OSError as e: msg = 'post-patch snapshot hook could not run: ' + type(e).__name__
    try:
        with PLOCK, db() as c: event(c, ACTOR, host, 'Post-patch snapshot: ' + msg)
    except Exception as e: log(f'post-patch snapshot event not recorded: {type(e).__name__}')


def run_hook(rid, host):
    try:
        p = subprocess.run([str(HOOK), host], capture_output=True, timeout=HOOK_TIMEOUT, stdin=subprocess.DEVNULL, env=HOOK_ENV)
        msg = (p.stdout.decode('utf-8', 'replace').strip().splitlines() or [''])[0][:200]; ok = p.returncode == 0
        if not ok and not msg: msg = f'exit code {p.returncode}'
    except subprocess.TimeoutExpired: ok, msg = False, 'Snapshot hook timed out after 15 minutes'
    except OSError as e: ok, msg = False, 'Snapshot hook could not run: ' + type(e).__name__
    with PLOCK, db() as c:
        run = c.execute('SELECT * FROM runs WHERE id=?', (rid,)).fetchone()
        if not run or run['state'] != 'snapshot': return
        if ok: set_run(c, rid, state='sending', snapshot=msg or 'Snapshot taken'); event(c, ACTOR, host, 'Pre-patch snapshot: ' + (msg or 'ok'))
        else: finish(c, run, 'failed', 'pre-patch snapshot failed: ' + msg, snapshot=msg, error='Snapshot failed: ' + msg)


def wire_for(c, run):
    ar = arun(c, run['id'])
    if run['kind'] == 'reboot' or ar and ar['phase'] == 'ready': return f'patch_reboot:{run["id"]}'
    # A host with a patching action never restarts on its own after an install: the
    # restart is the action's own step, between its before and after steps.
    ids = json.loads(run['updates']); r = 1 if run['reboot'] == 'if_required' and action_of(c, run['host']) is None else 0
    return f'patch_install:{run["id"]}:r{r}:{",".join(ids)}'


# ---------------------------------------------------------------------------------------------- custom patching actions
# See patching_actions.py. A run of a host that has an action keeps Patch Center's states: stopping_services runs the
# Before restart steps, starting_services the After restart steps. The action run (table action_runs, same id as the
# patch run) holds each step's state, the values carried between steps and the outcome waiting for the after steps.
# Phases: waiting -> before -> ready (restart may go) | blocked (not restarted) -> after -> done.
def action_of(c, host):
    """The action attached to a host, with its step lists, or None."""
    if not isinstance(host, str): return None
    r = c.execute('SELECT a.* FROM action_hosts h JOIN actions a ON a.id=h.action WHERE h.host=?', (host,)).fetchone()
    return dict(r, before=json.loads(r['before']), after=json.loads(r['after'])) if r else None


def arun(c, rid):
    r = c.execute('SELECT * FROM action_runs WHERE id=?', (rid,)).fetchone()
    if not r: return None
    return dict(r, steps=json.loads(r['steps'] or '[]'), vars=json.loads(r['vars'] or '{}'), meta=json.loads(r['meta'] or '{}'))


def save_arun(c, rid, **kw):
    for k in ('steps', 'vars', 'meta'):
        if k in kw: kw[k] = json.dumps(kw[k])
    c.execute('UPDATE action_runs SET ' + ','.join(f'{k}=?' for k in kw) + ' WHERE id=?', (*kw.values(), rid))


def start_action(c, run, action, install=None):
    """Attach an action run to a patch run that is about to restart its host; the run waits in stopping_services."""
    meta = {'install': install} if install else {}
    c.execute('INSERT OR REPLACE INTO action_runs(id,action,name,host,trigger,created,phase,steps,vars,meta) VALUES(?,?,?,?,?,?,?,?,?,?)',
              (run['id'], action['id'], action['name'], run['host'], run['trigger'], time.time(), 'waiting', json.dumps(PA.plan(action, run['host'])), '{}', json.dumps(meta)))
    set_run(c, run['id'], state='stopping_services')


def action_blocked(c, run):
    """Why the Before restart steps cannot start now, or None."""
    why = lifecycle_busy()
    if why: return 'Waiting: ' + why
    for r in c.execute('SELECT id,phase,attention FROM action_runs WHERE host=? AND id<>?', (run['host'], run['id'])):
        if r['attention']: return f'Waiting: the after-restart steps of run {r["id"][:8]} failed; run them again or mark them resolved on the Patching actions tab'
        if r['phase'] in ('before', 'after'): return f'Waiting: run {r["id"][:8]} is still running its patching action'
    return None


def action_context(host):
    def ready(h): return bool((hosts()[0].get(h) or {}).get('ready'))
    return PA.Context(host, C.registered(), ready, broker_call=broker_call, stop=STOP, portainer=INT.Portainer.configured)


def broker_call(req, timeout): return PA.broker(req, timeout, ACTION_SOCKET)


def log_event(actor, msg):
    with PLOCK, db() as c: event(c, actor, None, msg)


def in_use(kind, host):
    """Names of actions with Portainer steps (kind 'portainer') or Docker steps on host (kind 'docker')."""
    out = []
    with PLOCK, db() as c:
        for a in c.execute('SELECT * FROM actions'):
            devs = [r['host'] for r in c.execute('SELECT host FROM action_hosts WHERE action=?', (a['id'],))]
            for s in json.loads(a['before']) + json.loads(a['after']):
                targets = [s['device']] if s.get('device') else devs
                if kind == 'portainer' and s['type'].startswith('portainer_') or kind == 'docker' and s['type'].startswith('docker_') and host in targets:
                    out.append(a['name']); break
    return out


def integration_inputs():
    """What the action editor's Portainer and Docker steps are checked against."""
    p = INT.portainer_settings()
    return (p.get('inventory') or {}) if p else None, INT.docker_settings().get('hosts', {})


def action_phase(rid, phase):
    """Thread: run one phase of an action run, then move the patch run on."""
    with PLOCK, db() as c: ar = arun(c, rid)
    if not ar: return
    steps, vars_ = ar['steps'], ar['vars']
    def save(st, v):
        with PLOCK, db() as c: save_arun(c, rid, steps=st, vars=v)
    try: ok, _ = PA.run_phase(steps, phase, action_context(ar['host']), vars_, ar['name'], save)
    except Exception as e:
        ok = False; log(f'action {rid[:8]} {phase}: {type(e).__name__}: {e}')
        for s in steps:
            if s['state'] == 'running': s.update(state='failed', message='Internal error: ' + type(e).__name__, finished=time.time())
        save(steps, vars_)
    with PLOCK, db() as c:
        run = c.execute('SELECT * FROM runs WHERE id=?', (rid,)).fetchone(); ar = arun(c, rid)
        if not run or not ar: return
        if phase == 'before': before_done(c, run, ar, ok)
        else: after_done(c, run, ar)
    kick()


def failed_steps(ar, phase):
    return [s for s in ar['steps'] if s['phase'] == phase and s['state'] == 'failed']


def before_done(c, run, ar, ok):
    if ok:
        save_arun(c, run['id'], phase='ready')
        if run['state'] == 'stopping_services':
            set_run(c, run['id'], state='sending', attempts=0, wire=None, error=None, expires=max(run['expires'], time.time() + AFTER_STOP))
            event(c, ACTOR, run['host'], f'Patching action "{ar["name"]}": before-restart steps passed; restarting')
        return
    bad = failed_steps(ar, 'before'); why = bad[0]['label'] + ': ' + bad[0]['message'] if bad else 'a step failed'
    undo = any(s['phase'] == 'before' and s['state'] == 'passed' for s in ar['steps'])
    save_arun(c, run['id'], phase='blocked', error=why[:300], meta=dict(ar['meta'], undo=undo))
    if run['state'] == 'stopping_services': action_not_restarted(c, run, ar, 'patching action step failed: ' + why)


def action_not_restarted(c, run, ar, why):
    inst = ar['meta'].get('install')
    if inst: finish(c, run, inst['state'], inst['summary'] + '; not restarted: ' + why, error='Restart not done: ' + why[:200], reboot_needed=1)
    else: finish(c, run, 'failed', 'Not restarted: ' + why, error='Restart not done: ' + why[:200], reboot_needed=1)


def after_done(c, run, ar):
    bad = failed_steps(ar, 'after'); before_bad = failed_steps(ar, 'before')
    o = (ar['meta'].get('outcome') or {}) if run['state'] == 'starting_services' else {}
    # The restart itself failing (refused, no report after it) fails the action run too.
    err = str((o.get('kw') or {}).get('error') or '')
    restart_bad = not before_bad and (o.get('state') == 'timed_out' or err.startswith(('No report after restart', 'Agent refused', 'Unexpected agent reply')))
    result = 'failed' if bad or before_bad or restart_bad or ar['phase'] == 'blocked' else 'passed'
    save_arun(c, run['id'], phase='done', result=result, finished=time.time(), attention=1 if bad else 0,
              error=(bad[0]['label'] + ': ' + bad[0]['message'])[:300] if bad else ('Restart: ' + o.get('message', ''))[:300] if restart_bad else ar['error'])
    note = (f'; after-restart steps failed: {bad[0]["label"]}: {bad[0]["message"]}' if bad else f'; patching action "{ar["name"]}" after-restart steps passed')
    if run['state'] == 'starting_services':
        kw = dict(o.get('kw') or {}); state = o.get('state', 'succeeded')
        if bad: state = 'failed'; kw['error'] = ('After-restart step failed: ' + bad[0]['message'])[:300]
        _finish(c, run, state, o.get('message', 'done') + note, **kw)
    else:
        event(c, ACTOR, run['host'], f'Run {run["id"][:8]}: patching action "{ar["name"]}" after-restart steps ' + ('failed again: ' + bad[0]['message'] if bad else 'passed'))
    if result == 'failed': notify_action(run['id'])


def action_finish(c, run, state, message, kw):
    """finish() for a run with an action: run the After restart steps first when something may need starting again."""
    ar = arun(c, run['id'])
    if not ar or ar['phase'] in ('after', 'done'): return False
    if ar['phase'] == 'ready' or ar['phase'] == 'blocked' and ar['meta'].get('undo'):
        save_arun(c, run['id'], meta=dict(ar['meta'], outcome=dict(state=state, message=message, kw=kw)))
        set_run(c, run['id'], state='starting_services')
        event(c, ACTOR, run['host'], f'{run["kind"].capitalize()} run {run["id"][:8]}: {message}; running the after-restart steps of "{ar["name"]}"'); return True
    # Nothing was changed on the devices: no after-restart steps to run.
    result = 'canceled' if state == 'canceled' else 'failed' if ar['phase'] == 'blocked' else 'not_run'
    save_arun(c, run['id'], phase='done', result=result, finished=time.time())
    if result == 'failed': notify_action(run['id'])
    return False


def notify_action(rid):
    """A failed action run sends the e-mail and Teams notification (when configured), once, in the background."""
    def body():
        try:
            with PLOCK, db() as c:
                ar = arun(c, rid); run = c.execute('SELECT kind,state,error FROM runs WHERE id=?', (rid,)).fetchone()
                if not ar or ar['notified']: return
                save_arun(c, rid, notified='sending')
            lines = [f'Patching action "{ar["name"]}" failed on {ar["host"]} (run {rid[:8]}, {ar["trigger"]}).']
            if run: lines.append(f'Patch run: {run["kind"]} {run["state"]}' + (f' ({run["error"]})' if run['error'] else ''))
            lines += [f'{s["phase"].capitalize()} restart · {s["label"]}: {s["state"]}' + (f' ({s["message"]})' if s['message'] else '') for s in ar['steps']]
            lines.append(HXS.OPS_URL + '/updates/command/patches/#view=actions')
            out = hxnotify.send(f'HX RMM: patching action failed on {ar["host"]}', '\n'.join(lines), severity='warning') if hxnotify.configured() else 'No notification channels configured'
        except Exception as e: out = 'Notification error: ' + type(e).__name__
        with PLOCK, db() as c:
            save_arun(c, rid, notified=out[:200]); event(c, ACTOR, None, f'Patching action failure notice for run {rid[:8]}: {out[:200]}')
    threading.Thread(target=body, daemon=True, name='patch-notify').start()


def advance_action(c, run, ar, hs, now):
    """stopping_services and starting_services for a run with an action."""
    rid, host = run['id'], run['host']; ready = (hs.get(host) or {}).get('ready')
    if run['state'] == 'stopping_services':
        if ar['phase'] == 'before':
            if rid in DEPS_BUSY: return
            # hxcommand restarted during the before steps: the host is not restarted; what was stopped is started again.
            for s in ar['steps']:
                if s['state'] == 'running': s.update(state='failed', message='Interrupted by a restart of HX Command', finished=now)
            save_arun(c, rid, steps=ar['steps']); before_done(c, run, arun(c, rid), False); return
        if ar['phase'] != 'waiting': return
        if now - run['changed'] > DEP_WAIT_MAX:
            save_arun(c, rid, phase='blocked'); action_not_restarted(c, run, arun(c, rid), 'the patching action could not start within 2 hours' + (f' ({run["error"]})' if run['error'] else '')); return
        why = action_blocked(c, run)
        if why:
            if run['error'] != why: c.execute('UPDATE runs SET error=? WHERE id=?', (why, rid))
            return
        if not ready or setting(c, 'paused', False): return
        save_arun(c, rid, phase='before'); c.execute('UPDATE runs SET error=NULL WHERE id=?', (rid,))
        event(c, ACTOR, host, f'Patching action "{ar["name"]}": running the before-restart steps')
        spawn(action_phase, rid, 'before'); return
    if run['state'] == 'starting_services' and rid not in DEPS_BUSY:
        if ar['phase'] != 'after': save_arun(c, rid, phase='after')
        spawn(action_phase, rid, 'after')


# ---------------------------------------------------------------------------------------------- dependency sequence
def deps_of(run):
    """The old file-server sequence's record on runs from before 1.6.0 (shown in Activity only)."""
    try: return json.loads(run['deps']) if run['deps'] else None
    except (IndexError, KeyError, ValueError): return None


def lifecycle_busy():
    if INHIBIT.exists(): return 'an Update Center install is running'
    return None


def spawn(target, rid, *args):
    with DLOCK:
        if rid in DEPS_BUSY: return False
        DEPS_BUSY.add(rid)
    def body():
        try: target(rid, *args)
        except Exception as e: log(f'{target.__name__} {rid[:8]} {type(e).__name__}: {e}'); traceback.print_exc()
        finally:
            with DLOCK: DEPS_BUSY.discard(rid)
    threading.Thread(target=body, daemon=True, name='patch-deps').start(); return True


def advance(c, run, hs, now):
    """One step of a run's state machine. Agent replies arrive through handle_job()."""
    rid, host, state = run['id'], run['host'], run['state']
    if state == 'queued':
        if now > run['expires']: finish(c, run, 'expired', 'the host was not ready before the window closed'); return
        h = hs.get(host)
        if not h or not h['ready'] or setting(c, 'paused', False): return
        if run['kind'] == 'install' and hook_ok():
            set_run(c, rid, state='snapshot'); threading.Thread(target=run_hook, args=(rid, host), daemon=True).start()
        elif run['kind'] == 'reboot' and action_of(c, host):
            start_action(c, run, action_of(c, host)); event(c, ACTOR, host, f'Restart run {rid[:8]}: patching action "{action_of(c, host)["name"]}" runs around the restart')
        else: set_run(c, rid, state='sending')
        return
    ready = (hs.get(host) or {}).get('ready')
    if state in ('stopping_services', 'starting_services'):
        ar = arun(c, rid)
        if ar: advance_action(c, run, ar, hs, now); return
    if state in ('stopping_services', 'starting_services'):
        # Left over from the old file-server sequence (before 1.6.0): it no longer exists, so end the run plainly.
        _finish(c, run, 'interrupted', 'the old file-server sequence was replaced by a File server patching action; restart again if needed', reboot_needed=1); return
    if state == 'sending':
        if c.execute('SELECT 1 FROM pcjobs WHERE run=?', (rid,)).fetchone(): return
        if run['attempts'] >= 3: finish(c, run, 'failed', 'the agent did not take the request after 3 attempts'); return
        if now > run['expires']: finish(c, run, 'expired', 'the host was not ready before the window closed'); return
        if not ready: return
        wire = wire_for(c, run)
        if run['wire'] != wire: set_run(c, rid, wire=wire)
        if queue_job(c, host, wire, 'reboot' if wire.startswith('patch_reboot:') else 'install', rid, run['actor']): set_run(c, rid, attempts=run['attempts'] + 1)
        return
    if state in ('installing', 'rebooting'):
        if now - run['created'] > RUN_TIMEOUT: finish(c, run, 'timed_out', 'no final result within 6 hours'); return
        if state == 'rebooting' and now - run['changed'] > REBOOT_TIMEOUT:
            finish(c, run, 'failed', 'the host did not report back within 45 minutes of the restart', error='No report after restart', reboot_needed=1); return
        if ready and now - run['last_poll'] >= (REBOOT_STATUS_EVERY if state == 'rebooting' else STATUS_EVERY) and not c.execute('SELECT 1 FROM pcjobs WHERE run=?', (rid,)).fetchone():
            if queue_job(c, host, 'patch_status', 'status', rid, run['actor']): set_run(c, rid, last_poll=now)


def handle_job(c, job, row, now):
    """A Patch Center Command job reached a final Command state."""
    host, purpose = job['host'], job['purpose']; state = row['state'] if row else 'missing'
    data = json.loads(row['result']) if row and row['result'] else {}
    run = c.execute('SELECT * FROM runs WHERE id=?', (job['run'],)).fetchone() if job['run'] else None
    err = (data.get('error') or state) if isinstance(data, dict) else state
    if purpose == 'scan':
        if state != 'completed': c.execute('UPDATE hoststate SET error=?,scan_requested=? WHERE host=?', (f'Scan request {state}: {err}', now - SCAN_EVERY + 1800, host))
        else: c.execute('UPDATE hoststate SET error=NULL,fetch_due=? WHERE host=?', (now + FETCH_AFTER_SCAN, host))
    elif purpose == 'inventory':
        if state != 'completed':
            c.execute('UPDATE hoststate SET error=?,fetched=? WHERE host=?', (f'Inventory request {state}: {err}', now - FETCH_EVERY + 1800, host)); return
        try:
            inv = normalize_inventory(data); store_inventory(c, host, inv, now)
            hsr = c.execute('SELECT scan_requested FROM hoststate WHERE host=?', (host,)).fetchone()
            again = now + FETCH_AFTER_SCAN if hsr and inv['scanned'] < hsr['scan_requested'] and now - hsr['scan_requested'] < 3600 else 0
            c.execute('UPDATE hoststate SET error=?,fetched=?,fetch_due=? WHERE host=?', (('Last Windows Update scan failed: ' + inv['error']) if not inv['ok'] else None, now, again, host))
        except Error as e:
            c.execute('UPDATE hoststate SET error=?,fetched=?,fetch_due=0 WHERE host=?', (str(e), now, host))
    elif run is None or run['state'] in FINAL:
        return
    elif purpose in ('install', 'reboot'):
        if state == 'completed':
            if purpose == 'install' and data.get('install') == 'started' and data.get('deployment') == run['id']:
                set_run(c, run['id'], state='installing', last_poll=now); event(c, ACTOR, host, f'Install run {run["id"][:8]} started on the endpoint')
            elif purpose == 'reboot' and data.get('reboot') in ('scheduled', 'already_scheduled'):
                delay = data.get('delay_seconds') if type(data.get('delay_seconds')) is int else 300
                # First status check about REBOOT_STATUS_EVERY seconds after the restart begins, not while it is pending.
                set_run(c, run['id'], state='rebooting', boot_before=data.get('boot_epoch') if type(data.get('boot_epoch')) is int else None, last_poll=now + max(0, min(delay, 600)))
                event(c, ACTOR, host, f'Restart requested by run {run["id"][:8]} ({host} restarts in ' + (f'{delay} seconds' if delay < 120 else f'{delay // 60} minutes') + ')')
            else: finish(c, run, 'failed', 'unexpected agent reply', error='Unexpected agent reply')
        elif state == 'failed':
            finish(c, run, 'failed', f'agent refused ({data.get("stage", "?")}: {err})', error=f'Agent refused: {err}')
        elif state in ('unknown', 'acknowledged'):
            # The ticket may have reached the agent: follow its status instead of guessing.
            set_run(c, run['id'], state='installing' if purpose == 'install' else 'rebooting', last_poll=0, error='Delivery uncertain; following agent status')
        else:  # expired or canceled before delivery: try again
            set_run(c, run['id'], state='sending')
    elif purpose == 'status':
        if state != 'completed' or not isinstance(data, dict): return
        last = data.get('last') if isinstance(data.get('last'), dict) else None
        mine = last is not None and last.get('deployment') == run['id']
        boot = data.get('boot_epoch') if type(data.get('boot_epoch')) is int else None
        status = dict(agent=dict(running=data.get('running') is True, reboot_pending=data.get('reboot_pending') is True, boot_epoch=boot, disabled=data.get('disabled') is True), last=clean_last(last) if mine else None)
        set_run(c, run['id'], status=json.dumps(status))
        if run['state'] == 'installing':
            if not mine:
                if now - run['changed'] > START_TIMEOUT: finish(c, run, 'failed', 'the agent did not start the installation', error='Installation not started')
                return
            st = last.get('state')
            if st in ('starting', 'running'): return
            if st not in ('succeeded', 'partial', 'failed', 'interrupted'): finish(c, run, 'failed', 'unknown agent state', error='Unknown agent state'); return
            summary = summarize(last)
            if last.get('reboot') == 'scheduled':
                # Agents 1.7.1+ restart 10 seconds after the install ends, often before this status check: the boot time
                # reported now may already be the new one. The install's end time (the agent's own clock) is the reference.
                ended = last.get('ended') if type(last.get('ended')) is int else None
                set_run(c, run['id'], state='rebooting', boot_before=ended or boot, last_poll=now, error=last.get('error'))
                event(c, ACTOR, host, f'Install run {run["id"][:8]} {st}: {summary}; restarting')
                run = c.execute('SELECT * FROM runs WHERE id=?', (run['id'],)).fetchone()
                if restarted(run, boot, last if mine else None): finish_restarted(c, run, data, last, mine)
            elif action_of(c, host) and run['reboot'] == 'if_required' and last.get('reboot_required'):
                a = action_of(c, host); set_run(c, run['id'], error=last.get('error'))
                start_action(c, run, a, install=dict(state=st, summary=summary))
                event(c, ACTOR, host, f'Install run {run["id"][:8]} {st}: {summary}; restart needed: patching action "{a["name"]}" runs around it')
            else:
                finish(c, run, st, summary + ('; restart required' if last.get('reboot_required') else ''), error=last.get('error'), reboot_needed=1 if last.get('reboot_required') else 0)
        elif run['state'] == 'rebooting':
            if restarted(run, boot, last if mine else None): finish_restarted(c, run, data, last, mine)


def restarted(run, boot, last):
    """The host booted after the restart was requested. For an install that restarted on its own, a boot after the
    install ended also counts (runs left waiting by 1.4.1 and earlier, which took the new boot time as the old one)."""
    if not boot: return False
    before = run['boot_before']
    if before and boot > before or not before and boot > run['changed'] - 60: return True
    ended = last.get('ended') if last and last.get('reboot') == 'scheduled' else None
    return type(ended) is int and boot > ended


def finish_restarted(c, run, data, last, mine):
    if run['kind'] == 'reboot': finish(c, run, 'succeeded', 'host restarted and reported back', reboot_needed=1 if data.get('reboot_pending') else 0); return
    st = (last or {}).get('state') if mine else 'succeeded'
    finish(c, run, st if st in ('succeeded', 'partial', 'failed', 'interrupted') else 'succeeded', (summarize(last) if mine else 'installed') + '; host restarted and reported back',
           reboot_needed=1 if data.get('reboot_pending') else 0)


def repair_missed_restarts(c, now):
    """Install runs that 1.4.1 and earlier failed with "did not report back" although their last status already showed
    the host booted after the install ended (the restart came before the status check). Corrected once, with an event."""
    for run in c.execute("SELECT * FROM runs WHERE kind='install' AND state='failed' AND error='No report after restart' AND finished>?", (now - 14 * 86400,)).fetchall():
        try: st = json.loads(run['status'] or '{}'); last = st.get('last') or {}; agent = st.get('agent') or {}
        except (ValueError, AttributeError): continue
        if not (isinstance(last, dict) and isinstance(agent, dict) and last.get('deployment') == run['id']): continue
        if not restarted(dict(boot_before=None, changed=float('inf')), agent.get('boot_epoch') if type(agent.get('boot_epoch')) is int else None, last): continue
        final = last.get('state') if last.get('state') in ('succeeded', 'partial', 'failed', 'interrupted') else 'succeeded'
        c.execute('UPDATE runs SET state=?,error=?,reboot_needed=? WHERE id=?', (final, None if final == 'succeeded' else last.get('error'), 1 if agent.get('reboot_pending') else 0, run['id']))
        event(c, ACTOR, run['host'], f'Install run {run["id"][:8]} corrected to {final}: the host had restarted and reported back (missed before 1.4.2)')


def clean_last(last):
    keep = ('deployment', 'state', 'phase', 'started', 'ended', 'reboot_policy', 'requested', 'reboot_required', 'reboot', 'error', 'hresult')
    out = {k: last.get(k) for k in keep if k in last}
    out['results'] = [{k: r.get(k) for k in ('id', 'kb', 'title', 'result', 'hresult', 'reboot')} for r in (last.get('results') or []) if isinstance(r, dict)][:MAX_LINUX]
    return out


def summarize(last):
    res = [r.get('result') for r in (last.get('results') or []) if isinstance(r, dict)]
    ok = sum(1 for r in res if r in ('succeeded', 'succeeded_with_errors')); na = res.count('not_applicable'); bad = len(res) - ok - na
    parts = [f'{ok} installed'] + ([f'{bad} failed'] if bad else []) + ([f'{na} no longer needed'] if na else [])
    return ', '.join(parts) + (f' ({last.get("error")})' if last.get('error') else '')


# ---------------------------------------------------------------------------------------------- rings from policies
POLICY_RINGS = {'at': 0, 'rings': {}, 'error': None}; POLICY_EVERY = 60


def policy_rings(now=None):
    """HX POLICIES 1.0: {host: ring} chosen by device policies (hxpolicies), read at most once a minute."""
    now = time.time() if now is None else now
    if now - POLICY_RINGS['at'] >= POLICY_EVERY or now < POLICY_RINGS['at']:
        try:
            import hxpolicies
            POLICY_RINGS.update(rings=hxpolicies.Resolver().rings(), error=None)
        except Exception as e:
            POLICY_RINGS.update(rings={}, error=type(e).__name__)
        POLICY_RINGS['at'] = now
    return POLICY_RINGS['rings']


def ring_members(c, now=None):
    """{host: (ring, source)}: a ring chosen here on Patch Center ('manual') wins over the ring of the device's policies
    ('policy'). A policy that names a ring Patch Center does not have is ignored."""
    names = {r['name'] for r in c.execute('SELECT name FROM rings')}
    out = {h: (r, 'policy') for h, r in policy_rings(now).items() if r in names}
    out.update({r['host']: (r['ring'], 'manual') for r in c.execute('SELECT host, ring FROM members')})
    return out


# ---------------------------------------------------------------------------------------------- schedule
def window_of(ring, now):
    """The maintenance window containing `now` (local time on the RMM server) as (key, end), else None."""
    m = HHMM.fullmatch(ring['start'])
    if not m or not ring['schedule']: return None
    lt = time.localtime(now)
    for back in (0, 1):
        day = time.localtime(time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday - back, 12, 0, 0, 0, 0, -1)))
        if day.tm_wday not in ring['days']: continue
        start = time.mktime((day.tm_year, day.tm_mon, day.tm_mday, int(m[1]), int(m[2]), 0, 0, 0, -1)); end = start + ring['hours'] * 3600
        if start <= now < end: return (f'{ring["name"]}@{time.strftime("%Y-%m-%d", day)}', end)
    return None


def next_window(ring, now):
    m = HHMM.fullmatch(ring['start'])
    if not m or not ring['schedule'] or not ring['days']: return None
    lt = time.localtime(now)
    for ahead in range(0, 8):
        day = time.localtime(time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday + ahead, 12, 0, 0, 0, 0, -1)))
        if day.tm_wday not in ring['days']: continue
        start = time.mktime((day.tm_year, day.tm_mon, day.tm_mday, int(m[1]), int(m[2]), 0, 0, 0, -1))
        if start + ring['hours'] * 3600 > now: return start
    return None


def schedule(c, hs, now):
    if setting(c, 'paused', False): return
    members = ring_members(c, now)
    for ring in rings(c):
        w = window_of(ring, now)
        if not w or w[1] - now < WINDOW_TAIL: continue
        key, end = w
        active = c.execute(f"SELECT count(*) FROM runs WHERE ring=? AND state IN ({','.join('?' * len(ACTIVE))})", (ring['name'], *ACTIVE)).fetchone()[0]
        for host in sorted(h for h, (r, _) in members.items() if r == ring['name']):
            if active >= ring['parallel']: break
            h = hs.get(host)
            if not h or not h['ready']: continue
            if c.execute('SELECT 1 FROM runs WHERE host=? AND (window=? OR state IN (%s))' % ','.join('?' * len(ACTIVE)), (host, key, *ACTIVE)).fetchone(): continue
            ups = eligible(c, host, ring, now)
            inv, _ = inventory(c, host)
            if ups: new_run(c, 'install', host, ring['name'], 'schedule', 'scheduled', ring['reboot'], ups, end, key); active += 1
            elif inv and inv.get('reboot_pending') and ring['reboot'] == 'if_required':
                new_run(c, 'reboot', host, ring['name'], 'schedule', 'scheduled', 'if_required', [], end, key); active += 1


def refresh(c, hs, now):
    for host, h in hs.items():
        if not h['ready']: continue
        c.execute('INSERT OR IGNORE INTO hoststate(host) VALUES(?)', (host,))
        s = c.execute('SELECT * FROM hoststate WHERE host=?', (host,)).fetchone()
        if c.execute(f"SELECT 1 FROM runs WHERE host=? AND state IN ({','.join('?' * len(ACTIVE))})", (host, *ACTIVE)).fetchone(): continue
        if now - s['scan_requested'] >= SCAN_EVERY:
            if queue_job(c, host, 'patch_scan', 'scan'): c.execute('UPDATE hoststate SET scan_requested=?,fetch_due=? WHERE host=?', (now, now + FETCH_AFTER_SCAN, host))
        elif (s['fetch_due'] and now >= s['fetch_due']) or now - s['fetched'] >= FETCH_EVERY:
            if queue_job(c, host, 'patch_inventory', 'inventory'): c.execute('UPDATE hoststate SET fetch_due=0,fetched=? WHERE host=?', (now, host))


def prune(c, now):
    with C.LOCK, C.db() as cc:
        cc.execute("DELETE FROM jobs WHERE actor LIKE ? AND state IN ('completed','failed','expired','canceled','acknowledged') AND created<?", (ACTOR + ' · %', now - 3 * 86400))
    c.execute("DELETE FROM runs WHERE id IN (SELECT id FROM runs WHERE state IN (%s) ORDER BY created DESC LIMIT -1 OFFSET 2000)" % ','.join('?' * len(FINAL)), FINAL)
    c.execute('DELETE FROM events WHERE id IN (SELECT id FROM events ORDER BY id DESC LIMIT -1 OFFSET 5000)')
    c.execute("DELETE FROM action_runs WHERE phase='done' AND attention=0 AND id NOT IN (SELECT id FROM action_runs ORDER BY created DESC LIMIT 500)")


def tick(now=None):
    now = time.time() if now is None else now
    with PLOCK, db() as c:
        for job in c.execute('SELECT * FROM pcjobs').fetchall():
            with C.LOCK, C.db() as cc:
                C.clean(cc, now); row = cc.execute('SELECT state,result,issued FROM jobs WHERE id=?', (job['job'],)).fetchone()
                if row and job['purpose'] == 'status' and row['state'] in ('dispatched', 'running') and (row['issued'] or now) < now - STATUS_LOST:
                    # A status check handed to an agent that was shutting down is never answered; Command would call it
                    # unknown only after 2 minutes. It only reads, so give up on it now and ask again once the agent is back.
                    cc.execute("UPDATE jobs SET state='unknown',finished=? WHERE id=? AND state IN ('dispatched','running')", (now, job['job']))
                    row = cc.execute('SELECT state,result,issued FROM jobs WHERE id=?', (job['job'],)).fetchone()
            if row and row['state'] in ('queued', 'dispatched', 'running'): continue
            c.execute('DELETE FROM pcjobs WHERE job=?', (job['job'],))
            handle_job(c, job, row, now)
        app_rules(c, now)  # an update that waited its days is approved before the schedule looks at it
        hs, fleet_ok = hosts()
        for run in c.execute(f"SELECT * FROM runs WHERE state IN ({','.join('?' * len(ACTIVE))}) ORDER BY created", ACTIVE).fetchall():
            advance(c, run, hs, now)
        if fleet_ok:
            schedule(c, hs, now)
            for run in c.execute("SELECT * FROM runs WHERE state='queued' ORDER BY created").fetchall(): advance(c, run, hs, now)
            refresh(c, hs, now)
        if int(now) // 3600 != int(LAST_TICK['at']) // 3600: prune(c, now)
    LAST_TICK.update(at=now, error=None)


KICK = threading.Event()


def kick():
    """Run the scheduler now instead of at the next 15-second tick (a run changed state or an agent answered)."""
    KICK.set()


def loop():
    while not STOP.is_set():
        KICK.wait(TICK); KICK.clear()
        if STOP.is_set(): break
        try: tick()
        except Exception as e:
            LAST_TICK['error'] = type(e).__name__; log('scheduler error ' + type(e).__name__ + ': ' + str(e)[:200]); traceback.print_exc()
        STOP.wait(1)


def migrate_legacy(c, now, path=None):
    """HyperX Ops' patch-dependencies.json becomes a "File server" patching action (and the Portainer connection, when
    none is set up yet). Done once: a settings row marks it, and the file is renamed to *.migrated when /etc allows it."""
    path = path or LEGACY
    if not path.exists() or c.execute("SELECT 1 FROM settings WHERE key='legacy_migrated'").fetchone(): return None
    try: d = INT.read_legacy(path)
    except Exception as e:
        event(c, ACTOR, None, f'{path.name} not migrated ({str(e)[:160] or type(e).__name__}); fix or delete it'); return None
    if not INT.portainer_settings():
        INT._write(INT.PORTAINER, dict(url=d['portainer_url'], token=d['token'], pin=None, added=now, added_by='migration from ' + path.name, inventory={}))
        try: INT.portainer_refresh()
        except Exception as e: log('Portainer inventory after migration: ' + str(e)[:200])
    inv = (INT.portainer_settings() or {}).get('inventory') or {}
    env = next((e['id'] for e in inv.get('environments') or [] if e['name'].split('.')[0].lower() == d['docker_host'].split('.')[0].lower()), None)
    kinds = C.registered(); dock = d['docker_host'].split('.')[0].upper()
    before = [dict(type='portainer_stop', device='', timeout=5, environment=env, env_name=d['docker_host'], stacks=list(d['stacks']))]
    after = [dict(type='wait_device', device='', timeout=5), dict(type='tcp_port', device='', timeout=5, address=d['smb'].lower(), port=445)]
    if kinds.get(dock) == 'linux':
        after += [dict(type='mount', device=dock, timeout=5, path=x['mount'].rstrip('/'), server=d['share_server'].lower()) for x in d['stacks'].values()]
    after.append(dict(type='portainer_start', device='', timeout=10, environment=env, env_name=d['docker_host'], stacks=list(d['stacks']), only_if_was_running=True))
    name = 'File server'
    while c.execute('SELECT 1 FROM actions WHERE name=? COLLATE NOCASE', (name,)).fetchone(): name = name + ' (migrated)' if not name.endswith(')') else name[:-1] + ' 2)'
    aid = secrets.token_hex(16)
    c.execute('INSERT INTO actions(id,name,before,after,created,updated,updated_by) VALUES(?,?,?,?,?,?,?)', (aid, name, json.dumps(before), json.dumps(after), now, now, 'migration'))
    taken = c.execute('SELECT a.name FROM action_hosts h JOIN actions a ON a.id=h.action WHERE h.host=?', (d['host'],)).fetchone()
    if not taken: c.execute('INSERT INTO action_hosts VALUES(?,?)', (d['host'], aid))
    c.execute("INSERT OR REPLACE INTO settings VALUES('legacy_migrated',?)", (json.dumps(dict(at=now, action=aid, file=str(path))),))
    try: path.rename(path.with_name(path.name + '.migrated'))
    except OSError: pass  # read-only /etc under the service sandbox; the settings row keeps it from running twice
    event(c, ACTOR, d['host'], f'{path.name} migrated to the patching action "{name}"' + (f' (not attached: {d["host"]} is already in "{taken["name"]}")' if taken else '') +
          ('' if kinds.get(dock) == 'linux' else f'; enroll {dock} as a Linux agent and add "Check a mount" steps to check its shares again') +
          ('' if env is not None else '; Portainer environment is looked up by name at run time'))
    return aid


def start(cmd, thread=True, path=None):
    global C
    C = cmd; setup(path)
    with PLOCK, db() as c:
        repair_missed_restarts(c, time.time())
        try: migrate_legacy(c, time.time())
        except Exception as e: log('patch-dependencies.json migration failed: ' + type(e).__name__ + ': ' + str(e)[:200])
    if thread: threading.Thread(target=loop, daemon=True, name='patch-center').start()
    log(f'{VERSION} started')


# ---------------------------------------------------------------------------------------------- web
def state_view(c, now, scripts=None):
    hs, fleet_ok = hosts(); sources = ring_members(c, now); members = {h: r for h, (r, _) in sources.items()}
    approvals = {r['id']: dict(r) for r in c.execute('SELECT * FROM approvals')}
    rl = rings(c); rmap = {r['name']: r for r in rl}
    for r in rl:
        w = window_of(r, now); r['window_open'] = bool(w); r['next_window'] = next_window(r, now)
        r['hosts'] = sorted(h for h, g in members.items() if g == r['name'])
    needed = {}; host_rows = []
    names = sorted(set(hs) | set(members) | {r['host'] for r in c.execute('SELECT host FROM inventory')})
    for name in names:
        h = hs.get(name) or dict(name=name, kind=C.registered().get(name), version=None, online=False, channel=False, capable=False, ready=False, lifecycle=False)
        inv, fetched = inventory(c, name); s = c.execute('SELECT * FROM hoststate WHERE host=?', (name,)).fetchone()
        ring = rmap.get(members.get(name))
        pend = inv.get('updates', []) if inv else []
        for uid in pend: needed.setdefault(uid, []).append(name)
        cat = {r['id']: r for r in c.execute('SELECT id,classification FROM catalog WHERE id IN (%s)' % ','.join('?' * len(pend)), pend)} if pend else {}
        active = c.execute(f"SELECT id,kind,state,created FROM runs WHERE host=? AND state IN ({','.join('?' * len(ACTIVE))}) ORDER BY created DESC LIMIT 1", (name, *ACTIVE)).fetchone()
        last = c.execute(f"SELECT id,kind,state,finished,reboot_needed,error FROM runs WHERE host=? AND state IN ({','.join('?' * len(FINAL))}) ORDER BY finished DESC LIMIT 1", (name, *FINAL)).fetchone()
        host_rows.append(dict(h, ring=members.get(name), ring_source=sources.get(name, (None, None))[1], inventory=dict({k: inv.get(k) for k in ('ok', 'scanned', 'total', 'truncated', 'error', 'reboot_pending', 'boot_epoch', 'disabled', 'apps')}, fetched=fetched, updates=pend,
                              security=sum(1 for u in pend if cat.get(u) and cat[u]['classification'] in ('Security Updates', 'Critical Updates')),
                              approved=sum(1 for u in pend if approvals.get(u, {}).get('state') == 'approved'),
                              ready_now=len(eligible(c, name, ring, now)) if ring else 0) if inv else None,
                              legacy=None if inv or h['capable'] else legacy_report(name), error=s['error'] if s else None, scan_requested=s['scan_requested'] if s else 0,
                              active=dict(active) if active else None, last=dict(last) if last else None))
    ups = []
    if needed:
        for r in c.execute('SELECT * FROM catalog WHERE id IN (%s)' % ','.join('?' * len(needed)), list(needed)):
            a = approvals.get(r['id']); ups.append(dict(r, hosts=sorted(needed[r['id']]), approval=a['state'] if a else 'unreviewed', approved_at=a['at'] if a else None, approved_by=a['actor'] if a else None))
    apps = AC.view(c, needed, members, rmap, approvals, now); keys = {u['id']: a['key'] for a in apps['apps'] for u in a['updates']}
    for u in ups: u['app_key'] = keys.get(u['id'])
    ups.sort(key=lambda u: (CLASSES.index(u['classification']) if u['classification'] in CLASSES else 99, -u['published'], u['title']))
    runs = [dict(r, updates=json.loads(r['updates'] or '[]'), status=json.loads(r['status']) if r['status'] else None, deps=deps_of(r)) for r in c.execute('SELECT * FROM runs ORDER BY created DESC LIMIT 150')]
    titles = {}
    ids = {u for r in runs for u in r['updates']}
    if ids: titles = {r['id']: dict(kb=r['kb'], title=r['title']) for r in c.execute('SELECT id,kb,title FROM catalog WHERE id IN (%s)' % ','.join('?' * len(ids)), list(ids))}
    with C.LOCK: available = C.available()
    return dict(version=VERSION, now=now, tz=time.strftime('%Z', time.localtime(now)), utc_offset=-time.altzone if time.localtime(now).tm_isdst > 0 else -time.timezone,
                available=available, fleet_ok=fleet_ok, paused=setting(c, 'paused', False), auto_approve=[x for x in setting(c, 'auto_approve', []) if x not in MANUAL], classes=CLASSES, manual=MANUAL,
                snapshot_hook=hook_ok(), scheduler=dict(LAST_TICK), policy_rings_error=POLICY_RINGS['error'], rings=rl, hosts=host_rows, updates=ups, runs=runs, catalog=titles, patching=actions_view(c, now, scripts), app_catalog=apps,
                events=[dict(r) for r in c.execute('SELECT * FROM events ORDER BY id DESC LIMIT 60')])


def valid_ring(d, existing=None):
    need(isinstance(d, dict), 'Invalid ring')
    name = d.get('name'); need(isinstance(name, str) and RING.fullmatch(name), 'Ring name: 1–32 letters, digits, spaces, . _ -')
    days = d.get('days'); need(isinstance(days, list) and all(type(x) is int and 0 <= x <= 6 for x in days) and len(set(days)) == len(days), 'Invalid days')
    for k, lo, hi in (('delay_days', 0, 60), ('hours', 1, 12), ('parallel', 1, 50), ('position', 1, 99)):
        need(type(d.get(k)) is int and lo <= d[k] <= hi, f'{k.replace("_", " ").capitalize()} must be {lo}–{hi}')
    need(isinstance(d.get('start'), str) and HHMM.fullmatch(d['start']), 'Start time must be HH:MM (24-hour)')
    need(d.get('reboot') in ('if_required', 'never'), 'Invalid restart policy'); need(type(d.get('schedule')) is bool, 'Invalid schedule switch')
    need(not d['schedule'] or days, 'Pick at least one day for a scheduled ring')
    return {k: d[k] for k in ('name', 'position', 'delay_days', 'schedule', 'days', 'start', 'hours', 'reboot', 'parallel')}


def host_list(v, limit=MAX_HOSTS):
    need(isinstance(v, list) and 1 <= len(v) <= limit and all(isinstance(h, str) and C.NAME.fullmatch(h) for h in v) and len(set(v)) == len(v), 'Invalid host selection'); return v


def api(path, d, actor, now):
    with PLOCK, db() as c:
        if path == 'approve':
            ids = d.get('ids'); st = d.get('state')
            need(isinstance(ids, list) and 1 <= len(ids) <= 200 and all(isinstance(i, str) and HEX.fullmatch(i) for i in ids), 'Select updates'); need(st in ('approved', 'declined', 'unreviewed'), 'Invalid approval')
            for i in ids:
                need(c.execute('SELECT 1 FROM catalog WHERE id=?', (i,)).fetchone(), 'Unknown update')
                if st == 'unreviewed': c.execute('DELETE FROM approvals WHERE id=?', (i,))
                else: c.execute('INSERT OR REPLACE INTO approvals VALUES(?,?,?,?)', (i, st, now, actor))
            kbs = [r['kb'] or r['title'][:40] for r in c.execute('SELECT kb,title FROM catalog WHERE id IN (%s)' % ','.join('?' * len(ids)), ids)]
            event(c, actor, None, f'{st.capitalize()}: {", ".join(kbs[:12])}' + (f' (+{len(kbs) - 12} more)' if len(kbs) > 12 else ''))
        elif path == 'settings':
            if 'auto_approve' in d:
                a = d['auto_approve']; need(isinstance(a, list) and all(x in CLASSES and x not in MANUAL for x in a), 'Invalid auto-approval classes')
                c.execute("INSERT OR REPLACE INTO settings VALUES('auto_approve',?)", (json.dumps(sorted(set(a))),)); event(c, actor, None, 'Auto-approval: ' + (', '.join(sorted(set(a))) or 'off'))
            if 'paused' in d:
                need(type(d['paused']) is bool, 'Invalid pause'); c.execute("INSERT OR REPLACE INTO settings VALUES('paused',?)", (json.dumps(d['paused']),))
                event(c, actor, None, 'Patch Center ' + ('paused: no new installs or restarts start' if d['paused'] else 'resumed'))
        elif path == 'ring':
            r = valid_ring(d.get('ring')); old = d.get('old_name')
            if old is not None:
                need(isinstance(old, str) and c.execute('SELECT 1 FROM rings WHERE name=?', (old,)).fetchone(), 'Unknown ring')
                if old != r['name']:
                    need(not c.execute('SELECT 1 FROM rings WHERE name=?', (r['name'],)).fetchone(), 'A ring with that name exists')
                    c.execute('DELETE FROM rings WHERE name=?', (old,)); c.execute('UPDATE members SET ring=? WHERE ring=?', (r['name'], old))
            else:
                need(not c.execute('SELECT 1 FROM rings WHERE name=?', (r['name'],)).fetchone(), 'A ring with that name exists')
                need(c.execute('SELECT count(*) FROM rings').fetchone()[0] < MAX_RINGS, f'At most {MAX_RINGS} rings')
            save_ring(c, r)
            event(c, actor, None, f'Ring {r["name"]} saved: ' + (f'{",".join("Mon Tue Wed Thu Fri Sat Sun".split()[x] for x in sorted(r["days"]))} {r["start"]} for {r["hours"]} h' if r['schedule'] else 'schedule off') +
                  f', delay {r["delay_days"]} d, restart {"if required" if r["reboot"] == "if_required" else "never"}, {r["parallel"]} at a time')
        elif path == 'ring_delete':
            name = d.get('name'); need(isinstance(name, str) and c.execute('SELECT 1 FROM rings WHERE name=?', (name,)).fetchone(), 'Unknown ring')
            need(not c.execute('SELECT 1 FROM members WHERE ring=?', (name,)).fetchone(), 'Move the hosts out of this ring first')
            c.execute('DELETE FROM rings WHERE name=?', (name,)); event(c, actor, None, f'Ring {name} deleted')
        elif path == 'assign':
            hl = host_list(d.get('hosts')); ring = d.get('ring')
            need(ring == '' or (isinstance(ring, str) and c.execute('SELECT 1 FROM rings WHERE name=?', (ring,)).fetchone()), 'Unknown ring')
            enrolled = C.registered()
            for h in hl:
                need(enrolled.get(h) in KINDS, 'Not an enrolled agent: ' + h)
                need(not (enrolled.get(h) == 'linux' and LIFECYCLE_HOSTS.match(h)), h + ' is a Proxmox VE node; Patch Center does not patch it')
                if ring: c.execute('INSERT OR REPLACE INTO members VALUES(?,?)', (h, ring))
                else: c.execute('DELETE FROM members WHERE host=?', (h,))
            event(c, actor, None, f'{", ".join(hl)} → ' + (ring or 'not managed'))
        elif path == 'scan':
            hl = host_list(d.get('hosts'))
            for h in hl:
                c.execute('INSERT INTO hoststate(host,scan_requested) VALUES(?,0) ON CONFLICT(host) DO UPDATE SET scan_requested=0', (h,))
            event(c, actor, None, f'Scan requested: {", ".join(hl)}')
        elif path == 'install':
            hl = host_list(d.get('hosts'), 50); need(d.get('confirm') is True, 'Confirm the installation')
            reboot = d.get('reboot'); need(reboot in ('ring', 'if_required', 'never'), 'Invalid restart policy')
            only = d.get('updates')
            need(only is None or (isinstance(only, list) and 1 <= len(only) <= MAX_LINUX and all(isinstance(i, str) and HEX.fullmatch(i) for i in only)), 'Invalid update selection')
            hs, _ = hosts(); made = []; skipped = []
            for h in hl:
                hh = hs.get(h) or {}
                if hh.get('lifecycle'): skipped.append(f'{h} (Proxmox VE node)'); continue
                if not hh.get('capable'): skipped.append(f'{h} (needs agent {hh.get("needs", "1.7.0")})'); continue
                if c.execute(f"SELECT 1 FROM runs WHERE host=? AND state IN ({','.join('?' * len(ACTIVE))})", (h, *ACTIVE)).fetchone(): skipped.append(f'{h} (run in progress)'); continue
                rname = ring_members(c, now).get(h)
                ring = next((r for r in rings(c) if rname and r['name'] == rname[0]), None)
                ups = eligible(c, h, ring, now, ignore_delay=True)
                if only is not None: ups = [u for u in ups if u in only]
                if not ups: skipped.append(f'{h} (no approved pending updates)'); continue
                pol = (ring['reboot'] if ring else 'never') if reboot == 'ring' else reboot
                made.append(new_run(c, 'install', h, ring['name'] if ring else None, actor, 'manual', pol, ups, now + 2 * 3600))
            need(made, 'Nothing to install: ' + '; '.join(skipped))
            return dict(ok=True, runs=made, skipped=skipped)
        elif path == 'reboot':
            h = d.get('host'); need(isinstance(h, str) and C.NAME.fullmatch(h), 'Invalid host'); need(d.get('confirm') is True, 'Confirm the restart')
            hs, _ = hosts(); need(not (hs.get(h) or {}).get('lifecycle'), h + ' is a Proxmox VE node; Patch Center does not restart it')
            need((hs.get(h) or {}).get('capable'), 'Restart needs agent ' + (hs.get(h) or {}).get('needs', '1.0.0'))
            need(not c.execute(f"SELECT 1 FROM runs WHERE host=? AND state IN ({','.join('?' * len(ACTIVE))})", (h, *ACTIVE)).fetchone(), 'A run is in progress on this host')
            return dict(ok=True, runs=[new_run(c, 'reboot', h, None, actor, 'manual', 'if_required', [], now + 2 * 3600)])
        elif path == 'cancel':
            rid = d.get('run'); need(isinstance(rid, str) and HEX.fullmatch(rid), 'Invalid run')
            run = c.execute('SELECT * FROM runs WHERE id=?', (rid,)).fetchone(); need(run, 'Unknown run')
            ar = arun(c, rid)
            waiting = run['state'] == 'stopping_services' and (ar or {}).get('phase') == 'waiting'
            need((run['state'] in ('queued', 'sending') or waiting) and not c.execute('SELECT 1 FROM pcjobs WHERE run=?', (rid,)).fetchone(), 'Only a run that has not reached the host can be canceled')
            finish(c, run, 'canceled', 'canceled by ' + actor)  # stacks stopped for this run are started again first
        elif path in ('action', 'action_delete', 'action_test', 'action_retry', 'action_resolve'):
            return action_api(c, path, d, actor, now)
        elif path in ('app_rule', 'app_rules', 'app_custom', 'app_custom_delete'):
            try: out = AC.api(c, path, d, actor, now, event)
            except AC.Invalid as e: raise Error(str(e))
            app_rules(c, now); kick(); return out
        else:
            raise Error('Unknown route')
        return dict(ok=True)


def action_api(c, path, d, actor, now):
    if path == 'action':
        aid = d.get('id'); need(aid is None or isinstance(aid, str) and HEX.fullmatch(aid), 'Invalid action')
        old = c.execute('SELECT * FROM actions WHERE id=?', (aid,)).fetchone() if aid else None
        need(aid is None or old, 'Unknown action')
        pin, dk = integration_inputs()
        try: a = PA.clean_action(d.get('action'), C.registered(), PA.library_scripts(ACTION_SOCKET) if any(s.get('type') == 'script' for ph in PA.PHASES for s in ((d.get('action') or {}).get(ph) or []) if isinstance(s, dict)) else {}, pin, dk)
        except PA.Invalid as e: raise Error(str(e))
        clash = c.execute('SELECT id FROM actions WHERE name=? COLLATE NOCASE', (a['name'],)).fetchone()
        need(not clash or clash['id'] == aid, 'An action with that name exists')
        if not old: need(c.execute('SELECT count(*) FROM actions').fetchone()[0] < PA.MAX_ACTIONS, f'At most {PA.MAX_ACTIONS} actions')
        taken = {r['host']: r['name'] for r in c.execute('SELECT h.host,a.name FROM action_hosts h JOIN actions a ON a.id=h.action WHERE h.action<>?', (aid or '',))}
        dup = [f'{h} ({taken[h]})' for h in a['devices'] if h in taken]
        need(not dup, 'One action per device. Already in another action: ' + ', '.join(dup[:5]))
        busy = [r['host'] for r in c.execute("SELECT host FROM action_runs WHERE action=? AND phase IN ('before','after')", (aid or '',))]
        need(not busy, 'This action is running on ' + ', '.join(busy[:5]) + '; save when it is done')
        aid = aid or secrets.token_hex(16)
        c.execute('INSERT INTO actions(id,name,before,after,created,updated,updated_by) VALUES(?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET name=excluded.name,before=excluded.before,after=excluded.after,updated=excluded.updated,updated_by=excluded.updated_by',
                  (aid, a['name'], json.dumps(a['before']), json.dumps(a['after']), now, now, actor))
        c.execute('DELETE FROM action_hosts WHERE action=?', (aid,))
        c.executemany('INSERT INTO action_hosts VALUES(?,?)', [(h, aid) for h in a['devices']])
        event(c, actor, None, f'Patching action "{a["name"]}" saved: {len(a["before"])} step(s) before and {len(a["after"])} after the restart, devices {", ".join(a["devices"][:10])}' + (' …' if len(a['devices']) > 10 else ''))
        return dict(ok=True, id=aid)
    aid = d.get('id') if path in ('action_delete', 'action_test') else None
    if path == 'action_delete':
        need(isinstance(aid, str) and HEX.fullmatch(aid), 'Invalid action'); a = c.execute('SELECT name FROM actions WHERE id=?', (aid,)).fetchone(); need(a, 'Unknown action')
        need(not c.execute("SELECT 1 FROM action_runs WHERE action=? AND phase NOT IN ('done')", (aid,)).fetchone(), 'This action has a run in progress; delete it when the run is done')
        c.execute('DELETE FROM action_hosts WHERE action=?', (aid,)); c.execute('DELETE FROM actions WHERE id=?', (aid,))
        event(c, actor, None, f'Patching action "{a["name"]}" deleted (its run history is kept)'); return dict(ok=True)
    if path == 'action_test':
        need(isinstance(aid, str) and HEX.fullmatch(aid), 'Invalid action'); need(d.get('confirm') is True, 'Confirm the test run')
        h = d.get('host'); need(isinstance(h, str) and C.NAME.fullmatch(h), 'Choose a device')
        a = action_of(c, h); need(a and a['id'] == aid, h + ' is not in this action')
        hs, _ = hosts(); need((hs.get(h) or {}).get('capable'), 'Test run needs agent ' + (hs.get(h) or {}).get('needs', '1.0.0') + ' or later on ' + h)
        need(not c.execute(f"SELECT 1 FROM runs WHERE host=? AND state IN ({','.join('?' * len(ACTIVE))})", (h, *ACTIVE)).fetchone(), 'A run is in progress on this host')
        return dict(ok=True, runs=[new_run(c, 'reboot', h, None, actor, 'test', 'if_required', [], now + 2 * 3600)])
    rid = d.get('run'); need(isinstance(rid, str) and HEX.fullmatch(rid), 'Invalid run')
    ar = arun(c, rid); need(ar and ar['attention'], 'This run has no failed after-restart steps waiting')
    run = c.execute('SELECT * FROM runs WHERE id=?', (rid,)).fetchone(); need(not run or run['state'] in FINAL, 'The run is still in progress')
    if path == 'action_resolve':
        save_arun(c, rid, attention=0); event(c, actor, ar['host'], f'Run {rid[:8]}: failed after-restart steps of "{ar["name"]}" marked resolved'); return dict(ok=True)
    need(rid not in DEPS_BUSY, 'Already running'); why = lifecycle_busy(); need(not why, 'Not now: ' + (why or ''))
    for s in ar['steps']:
        if s['phase'] == 'after' and s['state'] == 'failed': s.update(state='pending', message='', output='', started=None, finished=None)
    save_arun(c, rid, phase='after', steps=ar['steps'], attention=0, notified=None)
    event(c, actor, ar['host'], f'Running the failed after-restart steps of "{ar["name"]}" (run {rid[:8]}) again'); spawn(action_phase, rid, 'after')
    return dict(ok=True)


def actions_view(c, now, scripts=None):
    acts = []
    for a in c.execute('SELECT * FROM actions ORDER BY name COLLATE NOCASE'):
        devs = [r['host'] for r in c.execute('SELECT host FROM action_hosts WHERE action=? ORDER BY host', (a['id'],))]
        last = c.execute('SELECT id,host,created,finished,phase,result FROM action_runs WHERE action=? ORDER BY created DESC LIMIT 1', (a['id'],)).fetchone()
        acts.append(dict(id=a['id'], name=a['name'], devices=devs, before=json.loads(a['before']), after=json.loads(a['after']), updated=a['updated'], updated_by=a['updated_by'], last=dict(last) if last else None))
    runs = []
    for r in c.execute('SELECT * FROM action_runs ORDER BY created DESC LIMIT 100'):
        steps = [{k: s.get(k) for k in ('phase', 'type', 'label', 'state', 'started', 'finished', 'message')} for s in json.loads(r['steps'] or '[]')]
        runs.append(dict(id=r['id'], action=r['action'], name=r['name'], host=r['host'], trigger=r['trigger'], created=r['created'], finished=r['finished'], phase=r['phase'],
                         result=r['result'], error=r['error'], attention=bool(r['attention']), notified=r['notified'], steps=steps, running=r['id'] in DEPS_BUSY))
    return dict(version=PA.VERSION, actions=acts, runs=runs, types={k: dict(label=v[0], timeout=v[1], max=v[2], only=v[3]) for k, v in PA.TYPES.items()},
                scripts=[dict(id=k, **v) for k, v in sorted((scripts or {}).items(), key=lambda x: x[1]['name'].lower())], library=scripts is not None,
                notify=hxnotify.configured(), max_steps=PA.MAX_STEPS, portainer=INT.portainer_public().get('inventory') if INT.portainer_settings() else None,
                docker={h: dict(version=x.get('version'), containers=x.get('containers', [])) for h, x in INT.docker_settings().get('hosts', {}).items()})


def action_run_detail(rid):
    need(isinstance(rid, str) and HEX.fullmatch(rid), 'Invalid run')
    with PLOCK, db() as c: ar = arun(c, rid)
    need(ar, 'Unknown run')
    ar.pop('meta', None); return ar


def web(h, post, path, actor):
    """Called by hxcommand's route() after the private-network, workstation and Ops sign-in checks."""
    prefix = C.PREFIX + 'patches/'; sub = path[len(prefix):]
    files = {'': ('patches.html', 'text/html; charset=utf-8'), 'patches.js': ('patches.js', 'application/javascript'), 'patches.css': ('patches.css', 'text/css')}
    if not post and sub in files:
        f, mime = files[sub]; h.reply(200, (C.APP / f).read_bytes(), mime); return
    need(h.headers.get('X-HX-Patch') == '1', 'Request guard missing')
    now = time.time(); who = actor['user'] + ' @ ' + h.headers.get('X-HX-Client', '?')
    if not post and sub == 'api/state':
        scripts = PA.library_scripts(ACTION_SOCKET)  # outside the lock: the Remote service may be slow or down
        with PLOCK, db() as c: h.reply(200, state_view(c, now, scripts)); return
    if not post and sub == 'api/action_run':
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(h.path).query); h.reply(200, action_run_detail((q.get('id') or [''])[0])); return
    need(post and sub.startswith('api/'), 'Unknown route')
    need(h.headers.get('Origin') == 'https://' + C.HOST, 'Invalid origin')
    h.reply(200, api(sub[4:], h.data(65536), who, now))  # an action with many stacks or containers is larger than 8 KiB
