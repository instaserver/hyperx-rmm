"""HX SOFTWARE 1.0: Remote Management › Software, served by hxcommand under /updates/command/software/.

* Applications: every application the agents' software inventory reports (hxvuln's inventory.db), across the fleet,
  with versions and devices, and a history of what was installed, removed or updated between two inventories.
* Package library: applications an administrator may deploy (winget or Chocolatey on Windows, APT on Linux).
* Deployments: install or remove one library package on chosen devices. Each device gets one signed Command ticket
  (sw_install / sw_remove, see hxsoftware.WIRE) through hxcommand's job table; the agent runs exactly that operation in
  the background and answers later sw_status tickets with the result. A device that is offline gets its ticket when it
  is back, until the deployment expires (7 days).
* App policies: applications that are not allowed and packages that are required, for every device, some clients or
  some device groups. Violations are listed; "Fix" queues the removal or install. Policies with automatic enforcement
  (saved by an Administrator only) queue those fixes on their own, at most once a day per device and application.

Third-party application updates stay in Patch Center (classification "Applications"): a package deployed from here
gets its winget, Flatpak or Snap updates there, with the usual approvals and rings.

Permissions (hxrbac): Deploy software (device permission, four-eyes capable) for deployments, fixes and cancels; Edit
software library and policies (server-wide) for the library and report-only policies; Administrator for policies
with automatic enforcement. Every change goes to the audit log through hxcommand; automatic fixes are recorded here.
"""
import json, os, pathlib, secrets, sqlite3, threading, time, traceback, urllib.parse
from contextlib import contextmanager

import hxsoftware as SW
import hxaudit, hxrbac

VERSION = '1.0'
C = None; DB = None; LOCK = threading.RLock(); STOP = threading.Event(); KICK = threading.Event()
INVENTORY = pathlib.Path(os.environ.get('HX_INVENTORY_DB', '/var/lib/hyperx-rmm/ops/inventory.db'))
ACTOR = 'Software'
TICK = 15; STATUS_EVERY = 30; EXPIRE = 7 * 86400; RUN_TIMEOUT = 3 * 3600; MAX_ATTEMPTS = 5; MAX_MISSES = 3
EVAL_EVERY = 300; AUTO_AGAIN = 86400; CHANGES_KEEP = 90 * 86400; MAX_CHANGES = 20000
OPEN = ('waiting', 'sent', 'running')
STATE = {'violations': [], 'evaluated': 0, 'inventory': 0, 'error': None}


class Error(ValueError):
    pass


def need(ok, msg):
    if not ok:
        raise Error(msg)


def log(msg):
    print('Software: ' + msg, flush=True)


# ---------------------------------------------------------------------------------------------- storage
@contextmanager
def db():
    c = sqlite3.connect(DB, timeout=10, isolation_level=None); c.row_factory = sqlite3.Row
    try: yield c
    finally: c.close()


def setup(path=None):
    global DB
    DB = path or (C.ROOT / 'software.sqlite3')
    with db() as c:
        c.execute('PRAGMA journal_mode=WAL')
        c.executescript('''
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY,value TEXT);
CREATE TABLE IF NOT EXISTS packages(id TEXT PRIMARY KEY,data TEXT,updated REAL,updated_by TEXT);
CREATE TABLE IF NOT EXISTS policies(id TEXT PRIMARY KEY,data TEXT,updated REAL,updated_by TEXT);
CREATE TABLE IF NOT EXISTS deployments(id TEXT PRIMARY KEY,op TEXT,package TEXT,name TEXT,created REAL,actor TEXT,trigger TEXT,expires REAL,canceled REAL);
CREATE TABLE IF NOT EXISTS targets(deployment TEXT,host TEXT,kind TEXT,wire TEXT,state TEXT,job TEXT,changed REAL,polled REAL DEFAULT 0,
  attempts INTEGER DEFAULT 0,misses INTEGER DEFAULT 0,message TEXT,result TEXT,PRIMARY KEY(deployment,host));
CREATE INDEX IF NOT EXISTS targets_state ON targets(state);
CREATE TABLE IF NOT EXISTS autofix(policy TEXT,host TEXT,op TEXT,package TEXT,at REAL,PRIMARY KEY(policy,host,op,package));
CREATE TABLE IF NOT EXISTS snaps(host TEXT PRIMARY KEY,received REAL,apps TEXT);
CREATE TABLE IF NOT EXISTS changes(id INTEGER PRIMARY KEY AUTOINCREMENT,at REAL,host TEXT,change TEXT,name TEXT,old TEXT,new TEXT);
CREATE INDEX IF NOT EXISTS changes_at ON changes(at);''')


def meta(c, key, default=None):
    r = c.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone()
    return json.loads(r['value']) if r else default


def set_meta(c, key, value):
    c.execute('INSERT OR REPLACE INTO meta VALUES(?,?)', (key, json.dumps(value)))


def packages(c):
    return {r['id']: dict(json.loads(r['data']), id=r['id'], updated=r['updated'], updated_by=r['updated_by'])
            for r in c.execute('SELECT * FROM packages')}


def policies(c):
    return sorted((dict(json.loads(r['data']), id=r['id'], updated=r['updated'], updated_by=r['updated_by'])
                   for r in c.execute('SELECT * FROM policies')), key=lambda p: p['name'].lower())


def new_id(c, table, prefix):
    while True:
        i = prefix + secrets.token_hex(4)
        if not c.execute('SELECT 1 FROM %s WHERE id=?' % table, (i,)).fetchone():
            return i


# ---------------------------------------------------------------------------------------------- devices
def agents():
    """{HOST: {'name', 'kind', 'online', 'ready', 'capable', 'version'}} from Command's fleet view."""
    try:
        rows = C.fleet()
    except Exception:
        return {}
    out = {}
    for a in rows:
        if a.get('kind') not in SW.SOURCES:
            continue
        # Agents that take sw_* tickets say so on their command channel (software_capable); older agents never get one.
        out[a['name'].upper()] = dict(name=a['name'], kind=a['kind'], online=a.get('online') is True, ready=a.get('ready') is True,
                                      capable=getattr(C, 'SOFTWARE_CAPS', {}).get((a['name'], a['kind'])) is True, version=a.get('version'))
    return out


def busy(cc, host):
    return cc.execute("SELECT 1 FROM jobs WHERE host=? AND state IN ('queued','dispatched','running')", (host,)).fetchone() is not None


def queue(cc, host, kind, wire, actor, now):
    """One signed Command job; None when the agent is busy or the archive is full."""
    if busy(cc, host) or cc.execute('SELECT count(*) FROM jobs').fetchone()[0] >= 4900:
        return None
    j = secrets.token_hex(16)
    cc.execute('INSERT INTO jobs VALUES(?,?,?,?,?,?,?,?,?,?,?)', (j, host, kind, wire, now, now + 300, f'{ACTOR} · {actor}', 'queued', None, None, None))
    C.WAKE.notify_all()
    return j


def allowed(host, kind, action):
    """Command's mutation hook: a valid software ticket for this platform, never on a protected host."""
    if not SW.wire_ok(action):
        return False
    if action.startswith('sw_status:'):
        return kind in SW.SOURCES
    import hxsettings as HXS
    return SW.wire_kind(action) == kind and not HXS.protected(host)


# ---------------------------------------------------------------------------------------------- deployments
def create(c, op, pid, hosts, actor, trigger='manual', now=None, fleet=None):
    """A deployment of library package pid to hosts. Devices without a package for their platform are skipped."""
    now = now or time.time()
    need(op in SW.OPS, 'Choose install or remove')
    pkgs = packages(c); p = pkgs.get(pid); need(p, 'Unknown library package')
    need(isinstance(hosts, list) and 1 <= len(hosts) <= SW.MAX_TARGETS and all(isinstance(h, str) for h in hosts) and len(set(hosts)) == len(hosts),
         'Choose 1 to %d devices' % SW.MAX_TARGETS)
    fleet = agents() if fleet is None else fleet
    dep = secrets.token_hex(16); rows = []
    import hxsettings as HXS
    for h in hosts:
        a = fleet.get(h.upper()); need(a, 'Not an enrolled Windows or Linux device: ' + h[:64])
        plat = p.get(a['kind'])
        if not plat:
            rows.append((dep, a['name'], a['kind'], '', 'skipped', 'The library entry has no %s package' % a['kind'].capitalize(), None)); continue
        if HXS.protected(a['name']):
            rows.append((dep, a['name'], a['kind'], '', 'refused', 'Marked as infrastructure in Settings: software is not changed here', None)); continue
        try:
            w = SW.wire(op, dep, plat)
        except SW.Invalid as e:
            rows.append((dep, a['name'], a['kind'], '', 'refused', str(e), None)); continue
        rows.append((dep, a['name'], a['kind'], w, 'waiting', 'Waiting for the device', None))
    need(any(r[4] == 'waiting' for r in rows), rows[0][5] if len(rows) == 1 else 'None of these devices can take this package')
    c.execute('INSERT INTO deployments VALUES(?,?,?,?,?,?,?,?,?)', (dep, op, pid, p['name'], now, actor, trigger, now + EXPIRE, None))
    c.executemany('INSERT INTO targets(deployment,host,kind,wire,state,message,job,changed) VALUES(?,?,?,?,?,?,?,?)', [r + (now,) for r in rows])
    KICK.set()
    return dep


def cancel(c, dep, now=None):
    """Stop a deployment: devices that did not get their ticket yet are canceled. A running install finishes."""
    need(isinstance(dep, str) and SW.RUN.fullmatch(dep), 'Invalid deployment')
    need(c.execute('SELECT 1 FROM deployments WHERE id=?', (dep,)).fetchone(), 'Unknown deployment')
    now = now or time.time()
    c.execute('UPDATE deployments SET canceled=? WHERE id=? AND canceled IS NULL', (now, dep))
    with C.LOCK, C.db() as cc:
        for t in c.execute("SELECT host,job FROM targets WHERE deployment=? AND state IN ('waiting','sent')", (dep,)).fetchall():
            if t['job']:
                cc.execute("UPDATE jobs SET state='canceled',finished=? WHERE id=? AND state='queued'", (now, t['job']))
                if cc.execute('SELECT state FROM jobs WHERE id=?', (t['job'],)).fetchone()['state'] != 'canceled':
                    continue   # already delivered: let it finish and report
            c.execute("UPDATE targets SET state='canceled',message='Canceled before the device got it',changed=?,job=NULL WHERE deployment=? AND host=?",
                      (now, dep, t['host']))


def finish(c, t, data, now):
    state = data.get('state') if isinstance(data, dict) else None
    state = state if state in ('succeeded', 'failed', 'not_applicable', 'refused') else 'failed'
    msg = str(data.get('message') or '')[:300] if isinstance(data, dict) else ''
    keep = {k: data.get(k) for k in ('version', 'reboot_required', 'exit', 'source', 'package', 'operation') if isinstance(data, dict) and k in data}
    c.execute('UPDATE targets SET state=?,message=?,result=?,changed=?,job=NULL WHERE deployment=? AND host=?',
              (state, msg or {'succeeded': 'Done', 'not_applicable': 'Nothing to do'}.get(state, ''), json.dumps(keep), now, t['deployment'], t['host']))
    return state


def advance(c, cc, t, dep, fleet, now):
    """Move one device of a deployment along: waiting -> sent -> running -> a final state."""
    host, a = t['host'], fleet.get(t['host'].upper())
    set_ = lambda **kw: c.execute('UPDATE targets SET %s WHERE deployment=? AND host=?' % ','.join(k + '=?' for k in kw), (*kw.values(), t['deployment'], host))
    ready = a is not None and a['ready'] and a['kind'] == t['kind'] and C.available()
    job = cc.execute('SELECT state,result FROM jobs WHERE id=?', (t['job'],)).fetchone() if t['job'] else None
    data = json.loads(job['result']) if job and job['result'] else {}
    if t['state'] == 'waiting':
        if dep['canceled']:
            return set_(state='canceled', message='Canceled before the device got it', changed=now)
        if now > dep['expires']:
            return set_(state='expired', message='The device did not come online within 7 days', changed=now)
        if not ready:
            msg = 'Waiting for the device to come online' if not a or not a['online'] else 'Waiting for the agent\'s command channel'
            return set_(message=msg) if msg != t['message'] else None
        if not a['capable']:
            msg = 'Waiting for the agent to update to one that installs software (it updates itself after the server update)'
            return set_(message=msg) if msg != t['message'] else None
        j = queue(cc, host, t['kind'], t['wire'], dep['actor'], now)
        if j:
            set_(state='sent', job=j, attempts=t['attempts'] + 1, changed=now, message='Ticket sent to the agent')
        elif t['message'] != 'Waiting: the agent is busy with another job':
            set_(message='Waiting: the agent is busy with another job')
        return
    if t['state'] == 'sent':
        if job is None or job['state'] in ('expired', 'canceled'):
            if t['attempts'] >= MAX_ATTEMPTS:
                return set_(state='failed', job=None, changed=now, message='The agent did not pick up the ticket after %d tries' % MAX_ATTEMPTS)
            return set_(state='waiting', job=None, message='Ticket not delivered; trying again')
        if job['state'] == 'completed':
            if data.get('started') is True:
                return set_(state='running', job=None, polled=now, changed=now, message='Running on the device')
            finish(c, t, data, now); return
        if job['state'] == 'failed':
            return set_(state='failed', job=None, changed=now, message='The agent refused the ticket (%s at %s)' % (str(data.get('error', '?'))[:60], str(data.get('stage', '?'))[:30]))
        if job['state'] in ('unknown', 'acknowledged'):
            return set_(state='running', job=None, polled=now, message='Delivery uncertain; asking the agent')
        return
    if t['state'] == 'running':
        if job is not None:
            if job['state'] in ('queued', 'dispatched', 'running'):
                return
            st = data.get('state') if job['state'] == 'completed' else None
            if st in ('succeeded', 'failed', 'not_applicable', 'refused'):
                if finish(c, t, data, now) == 'succeeded':
                    queue(cc, host, t['kind'], 'patch_scan', 'inventory refresh', now)   # the inventory shows the change sooner
                return
            if st == 'running':
                return set_(job=None, misses=0, message=str(data.get('message') or 'Running on the device')[:300])
            misses = t['misses'] + 1
            if misses >= MAX_MISSES:
                return set_(state='failed', job=None, changed=now, misses=misses, message='The agent has no result for this deployment')
            return set_(job=None, misses=misses)
        if now - t['changed'] > RUN_TIMEOUT:
            return set_(state='timed_out', changed=now, message='No result after 3 hours')
        if now - t['polled'] >= STATUS_EVERY and ready and a['capable']:
            j = queue(cc, host, t['kind'], 'sw_status:' + t['deployment'], 'status', now)
            if j:
                set_(job=j, polled=now)


def dispatch(now=None):
    now = now or time.time()
    fleet = agents()
    with LOCK, db() as c, C.LOCK, C.db() as cc:
        C.clean(cc, now)
        deps = {}
        for t in c.execute("SELECT * FROM targets WHERE state IN ('waiting','sent','running') ORDER BY changed").fetchall():
            t = dict(t)
            dep = deps.get(t['deployment']) or deps.setdefault(t['deployment'], dict(c.execute('SELECT * FROM deployments WHERE id=?', (t['deployment'],)).fetchone()))
            try:
                advance(c, cc, t, dep, fleet, now)
            except Exception as e:
                log('deployment %s on %s: %s' % (t['deployment'][:8], t['host'], type(e).__name__))


# ---------------------------------------------------------------------------------------------- inventory and policies
def inventory():
    try:
        return SW.read_inventory(INVENTORY)
    except Exception:
        return {}


def record_changes(c, inv, now):
    """Compare each device's inventory with the one seen before and keep what was installed, removed or updated."""
    for host, h in inv.items():
        r = c.execute('SELECT received,apps FROM snaps WHERE host=?', (host,)).fetchone()
        if r and r['received'] == h['received']:
            continue
        apps = sorted(set(map(tuple, h['apps'])))
        if r:
            rows = SW.diff(json.loads(r['apps']), apps)
            c.executemany('INSERT INTO changes(at,host,change,name,old,new) VALUES(?,?,?,?,?,?)', [(h['received'] or now, host, *x) for x in rows])
        c.execute('INSERT OR REPLACE INTO snaps VALUES(?,?,?)', (host, h['received'], json.dumps(apps)))
    c.execute('DELETE FROM changes WHERE at<?', (now - CHANGES_KEEP,))
    c.execute('DELETE FROM changes WHERE id <= (SELECT id FROM changes ORDER BY id DESC LIMIT 1 OFFSET ?)', (MAX_CHANGES,))


def coverage(pols, hosts):
    import hxgroups, hxclients
    devs = None
    try:
        devs = hxgroups.devices()
    except Exception:
        devs = []
    return {p['id']: SW.scope_hosts(p['scope'], hosts, lambda g: hxgroups.resolve(g, devs), lambda cl: hxclients.hosts_of(cl, devs)) for p in pols}


def evaluate(now=None, inv=None):
    """Inventory changes, policy violations and, for policies with automatic enforcement, the fixes."""
    now = now or time.time()
    inv = inventory() if inv is None else inv
    with LOCK, db() as c:
        record_changes(c, inv, now)
        pols = policies(c); pkgs = packages(c)
        rows = SW.violations(pols, pkgs, inv, coverage(pols, inv.keys()))
        fleet = agents() if any(r['enforce'] == 'auto' and r['fix'] for r in rows) else {}
        pending = {(r['host'].upper(), r['package'], r['op']) for r in c.execute(
            "SELECT t.host,d.package,d.op FROM targets t JOIN deployments d ON d.id=t.deployment WHERE t.state IN ('waiting','sent','running')")}
        for r in rows:
            r['pending'] = (r['host'], r['package'], r['fix']) in pending
            if r['enforce'] != 'auto' or not r['fix'] or r['pending'] or r['host'] not in fleet:
                continue
            done = c.execute('SELECT at FROM autofix WHERE policy=? AND host=? AND op=? AND package=?', (r['policy'], r['host'], r['fix'], r['package'])).fetchone()
            if done and now - done['at'] < AUTO_AGAIN:
                continue
            who = 'Software policy ' + r['policy_name']
            try:
                dep = create(c, r['fix'], r['package'], [fleet[r['host']]['name']], who, 'policy:' + r['policy'], now, fleet)
            except Error as e:
                log('policy %s could not %s %s on %s: %s' % (r['policy_name'], r['fix'], r['package'], r['host'], e)); continue
            c.execute('INSERT OR REPLACE INTO autofix VALUES(?,?,?,?,?)', (r['policy'], r['host'], r['fix'], r['package'], now))
            r['pending'] = True; pending.add((r['host'], r['package'], r['fix']))
            hxaudit.record('command', 'software.policy_' + r['fix'], who, 'server', fleet[r['host']]['name'], 'ok',
                           {'policy': r['policy_name'], 'application': r['app'], 'package': pkgs[r['package']]['name'], 'deployment': dep})
        STATE.update(violations=rows, evaluated=now, error=None)
        try:
            STATE['inventory'] = INVENTORY.stat().st_mtime
        except OSError:
            STATE['inventory'] = 0
    return rows


def fix(c, pid, hosts, actor, now=None):
    """Queue the fixes of one policy's violations on hosts (the Fix button)."""
    pols = {p['id']: p for p in policies(c)}
    need(pid in pols, 'Unknown policy')
    need(isinstance(hosts, list) and 1 <= len(hosts) <= SW.MAX_TARGETS, 'Choose the devices to fix')
    want = {h.upper() for h in hosts if isinstance(h, str)}
    todo = {}
    for r in STATE['violations']:
        if r['policy'] == pid and r['host'] in want and r['fix'] and not r.get('pending'):
            todo.setdefault((r['fix'], r['package']), set()).add(r['host'])
    need(todo, 'Nothing to fix on these devices (or a fix is already running)')
    fleet = agents(); out = []
    for (op, pkg), hs in sorted(todo.items()):
        names = [fleet[h]['name'] for h in sorted(hs) if h in fleet]
        if names:
            out.append(create(c, op, pkg, names, actor, 'policy:' + pid, now, fleet))
    for r in STATE['violations']:
        if r['policy'] == pid and r['host'] in want and r['fix']:
            r['pending'] = True
    return out


def maybe_evaluate(now):
    try:
        mtime = INVENTORY.stat().st_mtime
    except OSError:
        mtime = 0
    if now - STATE['evaluated'] >= EVAL_EVERY or mtime != STATE['inventory']:
        evaluate(now)


def tick(now=None):
    now = now or time.time()
    dispatch(now)
    maybe_evaluate(now)


def loop():
    while not STOP.is_set():
        KICK.wait(TICK); KICK.clear()
        if STOP.is_set():
            break
        try:
            tick()
        except Exception as e:
            STATE['error'] = type(e).__name__; log('scheduler error ' + type(e).__name__ + ': ' + str(e)[:200]); traceback.print_exc()
        STOP.wait(1)


def start(cmd, thread=True, path=None):
    global C
    C = cmd; setup(path)
    if thread:
        threading.Thread(target=loop, daemon=True, name='software').start()
    log(VERSION + ' started')


# ---------------------------------------------------------------------------------------------- web
def deployments_view(c, limit=60):
    out = []
    for d in c.execute('SELECT * FROM deployments ORDER BY created DESC LIMIT ?', (limit,)).fetchall():
        d = dict(d)
        d['devices'] = [dict(t, result=json.loads(t['result']) if t['result'] else None)
                        for t in (dict(x) for x in c.execute('SELECT host,kind,state,message,changed,result,attempts FROM targets WHERE deployment=? ORDER BY host', (d['id'],)))]
        d['open'] = sum(t['state'] in OPEN for t in d['devices'])
        out.append(d)
    return out


def view(actor, visible=None, query='', platform='any'):
    """Everything the page shows. visible: upper-case device names the person may see (None: all)."""
    import hxgroups, hxclients
    inv = inventory()
    sees = (lambda h: True) if visible is None else (lambda h: h.upper() in visible)
    total, apps = SW.applications(inv, visible, query, platform if platform in SW.PLATFORMS else 'any')
    fleet = agents()
    try:
        devs = hxgroups.devices(); gsnap = hxgroups.snapshot(devs)
        groups = [{'id': g['id'], 'name': g['name'], 'members': g['members']} for g in gsnap['groups']]
    except Exception:
        groups = []
    try:
        csnap = hxclients.snapshot()
        clients = [{'id': cl['id'], 'name': cl['name']} for cl in csnap['clients']]
        client_of = {h.upper(): v['client'] for h, v in csnap['devices'].items()}
    except Exception:
        clients, client_of = [], {}
    with LOCK, db() as c:
        pkgs = packages(c); pols = policies(c)
        changes = [dict(r) for r in c.execute('SELECT at,host,change,name,old,new FROM changes ORDER BY id DESC LIMIT 400')]
        deps = deployments_view(c)
    if visible is not None:
        cov = coverage(pols, inv.keys() | set(fleet))
        pols = [p for p in pols if p['scope'].get('all') or cov.get(p['id'], set()) & visible]
        clients = [cl for cl in clients if any(client_of.get(h) == cl['id'] for h in visible)]
        groups = [g for g in groups if any(m.upper() in visible for m in g['members'])]
    devices = [dict(name=a['name'], kind=a['kind'], online=a['online'], ready=a['ready'], capable=a['capable'], version=a['version'],
                    client=client_of.get(h, 1), inventory=h in inv) for h, a in sorted(fleet.items()) if sees(h)]
    role = hxrbac.role_of(actor)
    return dict(version=VERSION, sources=SW.SOURCES, source_labels=SW.SOURCE_LABELS,
                packages=sorted((SW.public_package(k, v) for k, v in pkgs.items()), key=lambda p: p['name'].lower()),
                policies=pols, violations=[v for v in STATE['violations'] if sees(v['host'])], evaluated=STATE['evaluated'],
                applications=apps, applications_total=total, query=query, platform=platform,
                inventory_hosts=sum(1 for h in inv if sees(h)), inventory_sampled=STATE['inventory'] or None,
                changes=[x for x in changes if sees(x['host'])][:200], deployments=deps, devices=devices,
                groups=[{'id': g['id'], 'name': g['name'], 'hosts': g['members']} for g in groups], clients=clients,
                command_available=C.available(), error=STATE['error'],
                can={'edit': 'software.edit' in role['permissions'], 'deploy': 'software.deploy' in role['permissions'],
                     'auto': hxrbac.is_admin(actor)})


def request(op, d, actor, who, now=None):
    now = now or time.time()
    with LOCK, db() as c:
        if op == 'package':
            pkgs = packages(c); pid = d.get('id')
            need(pid is None or pid in pkgs, 'Unknown library package')
            need(pid or len(pkgs) < SW.MAX_PACKAGES, 'The library is full (%d packages)' % SW.MAX_PACKAGES)
            p = SW.clean_package(d.get('package'), list(pkgs.values()), pid)
            pid = pid or new_id(c, 'packages', 'p')
            c.execute('INSERT OR REPLACE INTO packages VALUES(?,?,?,?)', (pid, SW.dumps(p), now, who))
            return {'id': pid}
        if op == 'package_delete':
            pid = d.get('id'); need(pid in packages(c), 'Unknown library package')
            used = [p['name'] for p in policies(c) if pid in p['required'] or any(b['package'] == pid for b in p['blocked'])]
            need(not used, 'Used by the policies ' + ', '.join(used) + '; change them first')
            c.execute('DELETE FROM packages WHERE id=?', (pid,))
            return {'ok': True}
        if op == 'policy':
            pols = policies(c); yid = d.get('id')
            need(yid is None or any(p['id'] == yid for p in pols), 'Unknown policy')
            need(yid or len(pols) < SW.MAX_POLICIES, 'At most %d policies' % SW.MAX_POLICIES)
            import hxgroups, hxclients
            try:
                gids = {g['id'] for g in hxgroups.snapshot()['groups']}
            except Exception:
                gids = None
            try:
                cids = {cl['id'] for cl in hxclients.snapshot()['clients']}
            except Exception:
                cids = None
            p = SW.clean_policy(d.get('policy'), packages(c), pols, yid, gids, cids)
            yid = yid or new_id(c, 'policies', 'y')
            c.execute('INSERT OR REPLACE INTO policies VALUES(?,?,?,?)', (yid, SW.dumps(p), now, who))
            STATE['evaluated'] = 0; KICK.set()
            return {'id': yid}
        if op == 'policy_delete':
            yid = d.get('id'); need(any(p['id'] == yid for p in policies(c)), 'Unknown policy')
            c.execute('DELETE FROM policies WHERE id=?', (yid,)); c.execute('DELETE FROM autofix WHERE policy=?', (yid,))
            STATE['violations'] = [v for v in STATE['violations'] if v['policy'] != yid]
            return {'ok': True}
        if op == 'deploy':
            need(d.get('confirm') is True, 'Confirm the deployment')
            return {'id': create(c, d.get('op'), d.get('package'), d.get('hosts'), who, 'manual', now)}
        if op == 'fix':
            need(d.get('confirm') is True, 'Confirm the fix')
            return {'ids': fix(c, d.get('policy'), d.get('hosts'), who, now)}
        if op == 'cancel':
            cancel(c, d.get('id'), now); return {'ok': True}
    raise Error('Unknown route')


def web(h, post, path, actor):
    """Called by hxcommand's route() after the private-network, workstation, sign-in and role checks."""
    sub = path[len(C.PREFIX + 'software/'):]
    files = {'': ('software.html', 'text/html; charset=utf-8'), 'software.js': ('software.js', 'application/javascript'),
             'software.css': ('software.css', 'text/css')}
    if not post and sub in files:
        f, mime = files[sub]; h.reply(200, (C.APP / f).read_bytes(), mime); return
    try:
        need(h.headers.get('X-HX-Software') == '1', 'Request guard missing')
        who = actor['user'] + ' @ ' + h.headers.get('X-HX-Client', '?')
        view_ = getattr(h, 'hx_view', None)
        visible = None if view_ is None or view_.all else set(view_.allowed)
        if not post and sub == 'api/state':
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(h.path).query)
            h.reply(200, view(actor, visible, q.get('q', [''])[0][:80], q.get('platform', ['any'])[0])); return
        need(post and sub.startswith('api/'), 'Unknown route')
        need(h.headers.get('Origin') == 'https://' + C.HOST, 'Invalid origin')
        d = h.data(65536)
        if visible is not None and isinstance(d.get('hosts'), list):
            need(all(isinstance(x, str) and x.upper() in visible for x in d['hosts']), 'Not one of your clients\' devices')
        h.reply(200, request(sub[4:], d, actor, who))
    except (Error, SW.Invalid) as e:
        h.reply(400, {'error': str(e)[:300]})
