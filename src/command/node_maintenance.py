"""HyperX RMM node maintenance 1.0.0: rolling Proxmox VE node updates (port of HyperX Ops Lifecycle, generalized).

Patches the nodes of a Proxmox VE cluster of two or more nodes one at a time, so the guests keep running:

  read-only readiness checks -> for each node: update plan -> move its guests away (HA maintenance mode for HA guests,
  live migration for the others, a clean shutdown for guests listed as "shut down during maintenance") -> install
  updates -> restart -> wait until the node is healthy and back in the cluster -> end maintenance, move the guests
  back, start the guests that were shut down -> check replication -> next node.

A node's agent can be part of a Custom Patching Action (Patch Center › Patching actions): its Before restart steps
run before the node's guests move (for example stop Portainer stacks that use a file server's shares), its After
restart steps once the node and its guests are back (check SMB, start the stacks). A failed before step leaves the
node untouched; a failed after step stops the run before the next node.

Two channels, both already part of HyperX RMM:
  * the Proxmox connector (hxproxmox, the one Proxmox VE token from the setup wizard) for every cluster read and for
    migrations (VM.Migrate);
  * the HyperX Linux agent (1.10.0+) on each node for what the Proxmox API cannot do with that token: node health
    (services, ZFS, dpkg, quorum), the APT plan and upgrade, HA node maintenance mode on and off, the restart and a
    guest shutdown or start. Each is a signed Command ticket that this module issues only while its run is waiting to
    send it (allowed()); the agent accepts these only on Proxmox VE hosts.

Nothing is rolled back automatically. A failed check stops the run before the next change; a failure after a node was
changed stops the run and asks for inspection (acknowledge) before another run can start. Abort is cooperative: the
node in progress is finished and restored first. Served by hxcommand under /updates/command/maintenance/.
"""
import json, os, pathlib, re, secrets, socket, threading, time, traceback, urllib.parse
from datetime import datetime, timezone

VERSION = '1.0.0'; ACTOR = 'Node maintenance'
BASE = pathlib.Path(os.getenv('HXNM_STATE', '/var/lib/hyperx-rmm/command/maintenance'))
STATE = BASE / 'state.json'; AUDIT = BASE / 'audit.jsonl'; SETTINGS = BASE / 'settings.json'
COMPLIANCE = pathlib.Path(os.getenv('HXNM_COMPLIANCE', '/var/lib/hyperx-rmm/ops/compliance.json'))
PX_SOCK = os.getenv('HXNM_PX_SOCK', '/run/hyperx-proxmox/control.sock')
MIN_AGENT = (1, 0, 0)
SERVICES = ('pve-cluster', 'corosync', 'pvedaemon', 'pveproxy', 'pvestatd', 'pve-ha-lrm', 'pve-ha-crm')
CONFLICTS = {'vzdump', 'qmigrate', 'vzmigrate', 'qmrestore', 'vzrestore', 'qmclone', 'vzclone', 'qmdelsnapshot', 'vzdelsnapshot',
             'qmsnapshot', 'vzsnapshot', 'aptupdate', 'aptupgrade', 'hamigrate', 'harelocate'}
MAX_REP = 45 * 60; MAX_TEMPLATE_REP = 48 * 3600; PREFLIGHT_VALID = 15 * 60
GIB = 1024 ** 3
TIMEOUTS = dict(plan=900, upgrade=5700, evacuate=1800, shutdown=300, boot=900, health=600, restore=1800, replication=900, agent=180)
POLL = 10
CONFIRM = 'START MAINTENANCE'
DEFAULT_SETTINGS = {'shutdown_guests': [], 'require_backups': True, 'force_reboot': False, 'copy_local_disks': False,
                    'schedule': {'enabled': False, 'weekday': 6, 'time': '02:00', 'launch_minutes': 30, 'nodes': []}, 'notify': True}
HOST_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9.-]{0,62}\Z')
LOCK = threading.RLock(); WIRES = set(); WLOCK = threading.Lock(); C = None
_local = threading.local()


class Error(ValueError): pass  # hxcommand answers ValueError with HTTP 400 and the message


def need(ok, msg):
    if not ok: raise Error(msg)


def now_iso(): return datetime.now(timezone.utc).isoformat(timespec='seconds')


def clock(): return time.time()      # replaced by the tests


def sleep(s): time.sleep(s)          # replaced by the tests


# ---------------------------------------------------------------------------------------------- state
def atomic(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + '.tmp')
    with open(tmp, 'w') as f:
        json.dump(obj, f); f.flush(); os.fsync(f.fileno())
    os.chmod(tmp, 0o600); os.replace(tmp, path)


def read():
    try: return json.loads(STATE.read_text())
    except (OSError, ValueError): return {'status': 'idle', 'events': []}


def event(msg, **kw):
    with LOCK:
        s = read(); s.update(kw); entry = {'time': now_iso(), 'message': str(msg)[:4000]}
        s['events'] = (s.get('events', []) + [entry])[-300:]; atomic(STATE, s)
        BASE.mkdir(parents=True, exist_ok=True)
        with AUDIT.open('a') as f:
            f.write(json.dumps({'job': s.get('id'), **entry, **{k: v for k, v in kw.items() if k in ('status', 'phase', 'node')}}) + '\n')
    print('Node maintenance: ' + str(msg)[:300], flush=True)


def settings():
    try: s = json.loads(SETTINGS.read_text())
    except (OSError, ValueError): s = {}
    out = json.loads(json.dumps(DEFAULT_SETTINGS))
    for k, v in s.items():
        if k in out: out[k] = v
    return out


def save_settings(d):
    need(isinstance(d, dict), 'Invalid settings')
    s = settings()
    if 'shutdown_guests' in d:
        g = d['shutdown_guests']
        need(isinstance(g, list) and len(g) <= 200 and all(type(x) is int and 100 <= x <= 999999999 for x in g), 'Guests to shut down must be VM IDs')
        s['shutdown_guests'] = sorted(set(g))
    for k in ('require_backups', 'force_reboot', 'notify', 'copy_local_disks'):
        if k in d:
            need(type(d[k]) is bool, k + ' must be true or false'); s[k] = d[k]
    if 'schedule' in d:
        sc = d['schedule']; need(isinstance(sc, dict), 'Invalid schedule')
        need(type(sc.get('enabled')) is bool, 'Invalid schedule switch')
        need(type(sc.get('weekday')) is int and 0 <= sc['weekday'] <= 6, 'Weekday must be 0 (Monday) to 6 (Sunday)')
        need(isinstance(sc.get('time'), str) and re.fullmatch(r'(?:[01]\d|2[0-3]):[0-5]\d', sc['time']), 'Time must be HH:MM')
        need(type(sc.get('launch_minutes')) is int and 5 <= sc['launch_minutes'] <= 120, 'Start window must be 5 to 120 minutes')
        nodes = sc.get('nodes') or []
        need(isinstance(nodes, list) and len(nodes) <= 32 and all(isinstance(n, str) and HOST_RE.fullmatch(n) for n in nodes), 'Invalid node list')
        s['schedule'] = dict(enabled=sc['enabled'], weekday=sc['weekday'], time=sc['time'], launch_minutes=sc['launch_minutes'], nodes=nodes)
    atomic(SETTINGS, s)
    return s


# ---------------------------------------------------------------------------------------------- channels
def px_request(d, timeout=60):
    """One request to the Proxmox connector (hxcommand runs as root, so read and migrate are allowed)."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(timeout)
    try:
        s.connect(PX_SOCK); s.sendall(json.dumps(d).encode() + b'\n')
        buf = b''
        while not buf.endswith(b'\n') and len(buf) < 32 * 1024 * 1024:
            chunk = s.recv(65536)
            if not chunk: break
            buf += chunk
    finally:
        s.close()
    return json.loads(buf)


PX = px_request


def pve(path):
    r = PX({'action': 'read', 'target': 'pve', 'path': path, 'actor': ACTOR})
    if not isinstance(r, dict) or 'data' not in r: raise RuntimeError('Proxmox: ' + str((r or {}).get('error') or 'no answer')[:300])
    return r['data']


def agent_call(host, wire, timeout=None):
    """Queue one signed Command job for a node's agent and wait for its result."""
    timeout = timeout or TIMEOUTS['agent']
    with C.LOCK, C.db() as cc:
        t = time.time(); C.clean(cc, t)
        need(C.available(), 'Command execution is turned off; turn it on in Command Center')
        kind = C.registered().get(host); need(kind == 'linux', 'No enrolled Linux agent named ' + host)
        need(not cc.execute("SELECT 1 FROM jobs WHERE host=? AND state IN ('queued','dispatched','running')", (host,)).fetchone(), host + ' has another job in progress')
        with WLOCK: WIRES.add((host, wire))
        j = secrets.token_hex(16)
        cc.execute('INSERT INTO jobs VALUES(?,?,?,?,?,?,?,?,?,?,?)', (j, host, kind, wire, t, t + 300, ACTOR, 'queued', None, None, None))
        C.WAKE.notify_all()
    end = time.monotonic() + timeout
    try:
        while time.monotonic() < end:
            with C.LOCK, C.db() as cc:
                row = cc.execute('SELECT state,result FROM jobs WHERE id=?', (j,)).fetchone()
            if row and row['state'] in ('completed', 'failed'):
                data = json.loads(row['result'] or '{}')
                if row['state'] == 'failed': raise RuntimeError('%s: %s' % (host, str(data.get('error') or data)[:400]))
                return data
            if row and row['state'] in ('expired', 'canceled', 'unknown'): raise RuntimeError('%s: job %s' % (host, row['state']))
            time.sleep(1)
        with C.LOCK, C.db() as cc:
            cc.execute("UPDATE jobs SET state='canceled',finished=? WHERE id=? AND state='queued'", (time.time(), j))
        raise RuntimeError(host + ': no answer from the agent')
    finally:
        with WLOCK: WIRES.discard((host, wire))


AGENT = agent_call


def action_of(host):
    """The Custom Patching Action (Patch Center › Patching actions) attached to a node's agent, or None."""
    PC = C.patch_center
    with PC.PLOCK, PC.db() as c: return PC.action_of(c, host)


def run_phase(host, action, steps, vars_, phase, save):
    """Run one phase of that action with Patch Center's own step runner (same steps, scripts and audit)."""
    PC = C.patch_center
    ok, ran = PC.PA.run_phase(steps, phase, PC.action_context(host), vars_, action['name'], save)
    return ok, ran


ACTION_OF = action_of; RUN_PHASE = run_phase
PLAN = lambda action, host: C.patch_center.PA.plan(action, host)


def allowed(host, kind, action):
    """Command mutation hook: a node maintenance ticket is delivered only while a run waits to send it."""
    with WLOCK: return kind == 'linux' and (host, action) in WIRES


# ---------------------------------------------------------------------------------------------- abort and logging helpers
def abort_pending():
    with LOCK: return bool(read().get('abort_requested'))


def checkpoint():
    if abort_pending() and not getattr(_local, 'recovering', False): raise RuntimeError('Stopped by an administrator (safe abort)')


def poll(desc, fn, seconds):
    start = clock(); event('WAIT: %s (up to %d min)' % (desc, max(1, seconds // 60)))
    last = None
    while True:
        try:
            ok, detail = fn()
        except Exception as e:
            ok, detail = False, str(e)
        if ok:
            event('PASS: %s after %ds' % (desc, clock() - start)); return
        if detail and detail != last: event('WAIT: %s: %s' % (desc, detail)); last = detail
        need(clock() - start < seconds, 'Timed out: %s (%s)' % (desc, detail or 'no detail'))
        sleep(POLL)


# ---------------------------------------------------------------------------------------------- cluster reads
def cluster():
    rows = pve('/cluster/status')
    nodes = {x['name']: dict(online=bool(int(x.get('online') or 0)), ip=x.get('ip')) for x in rows if x.get('type') == 'node'}
    c = next((x for x in rows if x.get('type') == 'cluster'), None)
    quorate = bool(int(c.get('quorate') or 0)) if c else len(nodes) == 1
    return nodes, quorate


def guests():
    out = {}
    for g in pve('/cluster/resources?type=vm'):
        if g.get('type') in ('qemu', 'lxc') and not int(g.get('template') or 0):
            out[int(g['vmid'])] = dict(vmid=int(g['vmid']), type=g['type'], node=g.get('node'), status=g.get('status'), name=g.get('name') or str(g['vmid']),
                                       maxmem=int(g.get('maxmem') or 0), mem=int(g.get('mem') or 0), hastate=g.get('hastate'))
    return out


def ha():
    """HA state from the structured manager status. Returns None when HA has no resources (not in use)."""
    resources = pve('/cluster/ha/resources')
    if not resources: return None
    m = pve('/cluster/ha/status/manager_status') or {}
    ms = m.get('manager_status') or {}
    services = {}
    for sid, v in (ms.get('service_status') or {}).items():
        mt = re.fullmatch(r'(vm|ct):(\d+)', sid)
        if mt: services[int(mt[2])] = dict(node=v.get('node'), state=v.get('state'), running=str(v.get('running', 0)) == '1')
    return dict(resources={int(re.sub(r'\D', '', r['sid'])) for r in resources if re.fullmatch(r'(vm|ct):\d+', r.get('sid', ''))},
                quorate=str((m.get('quorum') or {}).get('quorate', 0)) == '1', crm_ts=float(ms.get('timestamp') or 0),
                node_status=ms.get('node_status') or {}, requests=ms.get('node_request') or {}, lrm=m.get('lrm_status') or {}, services=services)


def ha_check(h, nodes, maintenance=None):
    """Settled HA (fresh, quorate, every LRM active or idle). maintenance: the one node expected in maintenance mode."""
    problems = []
    if not h['quorate']: problems.append('HA has no quorum')
    t = clock()
    if not -120 <= t - h['crm_ts'] <= 120: problems.append('HA manager status is stale (%ds)' % (t - h['crm_ts']))
    for n in nodes:
        l = h['lrm'].get(n) or {}
        if not -60 <= h['crm_ts'] - float(l.get('timestamp') or 0) <= 60: problems.append(n + ': HA agent (LRM) not reporting')
        mode = l.get('mode'); state = l.get('state')
        if n == maintenance:
            if mode != 'maintenance' or h['node_status'].get(n) != 'maintenance': problems.append('%s: not in HA maintenance yet (mode %s)' % (n, mode))
        elif mode not in ('active', None) or state not in ('active', 'wait_for_agent_lock', 'idle') or h['node_status'].get(n) not in ('online', None):
            problems.append('%s: HA agent %s/%s, node %s' % (n, mode, state, h['node_status'].get(n)))
    for i, v in h['services'].items():
        if v['state'] not in ('started', 'stopped', 'disabled', 'ignored'): problems.append('HA guest %d is %s' % (i, v['state']))
    return problems


def node_health(host):
    st = AGENT(host, 'pve_node_status')
    problems = []
    if not st.get('is_pve'): problems.append(host + ': not a Proxmox VE host')
    bad = [n for n, v in (st.get('services') or {}).items() if v != 'active']
    if bad or not st.get('services'): problems.append(host + ': services not active: ' + ', '.join(bad or ['unknown']))
    if st.get('zfs') not in ('none', 'all pools are healthy'): problems.append(host + ': ZFS ' + str(st.get('zfs'))[:200])
    if st.get('dpkg_audit') != '': problems.append(host + ': dpkg audit not clean')
    if not st.get('quorate'): problems.append(host + ': cluster not quorate from this node')
    return st, problems


def active_conflicts():
    rows = pve('/cluster/tasks')
    return ['%s on %s (%s)' % (t.get('type'), t.get('node'), t.get('id') or '-') for t in rows if not t.get('endtime') and t.get('type') in CONFLICTS]


def replication(gs, wait=False, deadline=None):
    jobs = pve('/cluster/replication')
    if not jobs: return []
    problems = []; syncing = []
    nodes, _ = cluster(); t = clock(); seen = set()
    for n, v in nodes.items():
        if not v['online']: continue
        for r in pve('/nodes/%s/replication' % urllib.parse.quote(n)):
            ident = str(r.get('id', '')); seen.add(ident)
            vm = int(ident.split('-')[0]) if re.fullmatch(r'\d+-\d+', ident) else None
            if vm is None: problems.append('Unknown replication job ' + ident); continue
            if r.get('pid'): syncing.append(ident)
            if int(r.get('disable') or 0): continue
            if int(r.get('fail_count') or 0) or r.get('error'): problems.append('Replication %s failing: %s' % (ident, str(r.get('error') or 'fail count %s' % r.get('fail_count'))[:200]))
            limit = MAX_REP if vm in gs else MAX_TEMPLATE_REP
            last = float(r.get('last_sync') or 0)
            if not (last > 0 and t - last <= limit): problems.append('Replication %s last synchronized %s' % (ident, '%.1fh ago' % ((t - last) / 3600) if last else 'never'))
    missing = {str(j.get('id')) for j in jobs if not int(j.get('disable') or 0)} - seen
    if missing: problems.append('Replication status missing for ' + ', '.join(sorted(missing)))
    if syncing and not problems: problems.append('Replication running: ' + ', '.join(sorted(syncing)))
    return problems


def backups(gs, hosts_nodes):
    """Every running guest on the selected nodes needs a good recent backup (from the compliance collector)."""
    try:
        comp = json.loads(COMPLIANCE.read_text()); b = comp.get('backups') or {}
    except (OSError, ValueError):
        b = {}
    if not b.get('available') or not b.get('rows'):
        return ['No backup data. Connect Proxmox Backup Server (Integrations › Proxmox VE & Backup Server), or turn off "Require a recent backup" in maintenance settings']
    level = {int(r['vmid']): r.get('level') for r in b['rows'] if str(r.get('vmid', '')).isdigit()}
    bad = [('%s (%d)' % (g['name'], i)) for i, g in sorted(gs.items()) if g['node'] in hosts_nodes and g['status'] == 'running' and level.get(i) not in ('healthy', 'disabled')]
    return ['No good backup in the last 26 hours: ' + ', '.join(bad[:20])] if bad else []


def memory(n):
    st = pve('/nodes/%s/status' % urllib.parse.quote(n))['memory']
    return int(st['total']), int(st['used'])


def reserve(total): return max(2 * GIB, total // 20)


def plan_moves(node, gs, nodes, h, cfg, mem=None):
    """Where each running guest of node goes. HA guests: HA picks the node (capacity checked in total)."""
    shut = set(cfg['shutdown_guests'])
    others = [n for n, v in sorted(nodes.items()) if n != node and v['online']]
    need(others, node + ': no other online node to move guests to')
    mem = mem or {n: memory(n) for n in others}
    free = {n: mem[n][0] - mem[n][1] - reserve(mem[n][0]) for n in others}
    hares = h['resources'] if h else set()
    moves, shutdown, ha_moves, problems = [], [], [], []
    rep_targets = {}
    for j in pve('/cluster/replication') or []:
        if not int(j.get('disable') or 0) and str(j.get('guest', '')).isdigit():
            rep_targets.setdefault(int(j['guest']), set()).add(j.get('target'))
    running = sorted((g for g in gs.values() if g['node'] == node and g['status'] == 'running'), key=lambda g: -g['maxmem'])
    for g in running:
        if g['vmid'] in shut and g['vmid'] not in hares:
            shutdown.append(g['vmid']); continue
        if g['vmid'] in hares:
            ha_moves.append(g['vmid']); continue
        info = {}
        if g['type'] == 'qemu':
            info = pve('/nodes/%s/qemu/%d/migrate' % (urllib.parse.quote(node), g['vmid'])) or {}
            local = info.get('local_resources') or []
            allowed_nodes = set(info.get('allowed_nodes') or others)
            if local:
                problems.append('%s (%d) cannot move: it uses local devices (%s). Add it to "Shut down during maintenance"' % (g['name'], g['vmid'], ', '.join(map(str, local))[:120])); continue
        else:
            allowed_nodes = set(others)
        cand = [n for n in others if n in allowed_nodes]
        disks = info.get('local_disks') or []
        if disks:
            # Local disks: only to a node that holds a replica (fast), or by copying them when the settings allow it.
            replicas = rep_targets.get(g['vmid'], set())
            size = sum(int(d.get('size') or 0) for d in disks if isinstance(d, dict)) / GIB
            if replicas:
                cand = [n for n in cand if n in replicas]
            elif not cfg.get('copy_local_disks'):
                problems.append('%s (%d) has local disks that are not replicated to another node%s. Add it to "Shut down during maintenance", '
                                'set up replication, or allow copying local disks in the settings' % (g['name'], g['vmid'], ' (%.0f GiB)' % size if size else '')); continue
        if not cand:
            problems.append('%s (%d) cannot move to any other node. Add it to "Shut down during maintenance"' % (g['name'], g['vmid'])); continue
        target = max(cand, key=lambda n: free[n])
        need_mem = g['maxmem'] or g['mem']
        if free[target] < need_mem:
            problems.append('%s (%d) needs %.1f GiB; most free on another node is %.1f GiB above its reserve' % (g['name'], g['vmid'], need_mem / GIB, free[target] / GIB)); continue
        free[target] -= need_mem
        moves.append(dict(vmid=g['vmid'], type=g['type'], target=target, local_disks=bool(info.get('local_disks')), name=g['name']))
    ha_need = sum((gs[i]['maxmem'] or gs[i]['mem']) for i in ha_moves)
    if ha_moves and ha_need > sum(max(0, v) for v in free.values()):
        problems.append('HA guests need %.1f GiB; the other nodes have %.1f GiB free above their reserves' % (ha_need / GIB, sum(max(0, v) for v in free.values()) / GIB))
    if ha_moves and max((gs[i]['maxmem'] or gs[i]['mem']) for i in ha_moves) > max(free.values()):
        problems.append('The largest HA guest does not fit on any single other node')
    return dict(moves=moves, shutdown=shutdown, ha=ha_moves, free={n: round(v / GIB, 1) for n, v in free.items()}), problems


# ---------------------------------------------------------------------------------------------- readiness
def agents_for(nodes):
    """Node name -> agent host name (agents report the short host name in upper case)."""
    fleet = {a['name']: a for a in C.fleet()}
    out, problems = {}, []
    for n in nodes:
        a = fleet.get(n.upper())
        if not a: problems.append('%s: no HyperX agent. Install the Linux agent on this node (Add an agent)' % n); continue
        v = tuple(int(x) for x in (a.get('version') or '0.0.0').split('.')[:3] if x.isdigit())
        if not a.get('online') or v < MIN_AGENT: problems.append('%s: agent %s, needs %s or later and online' % (n, a.get('version') or 'unknown', '.'.join(map(str, MIN_AGENT)))); continue
        out[n] = a['name']
    return out, problems


def readiness(scope, cfg):
    """Read-only checks. Returns the context for a run; raises if any check failed."""
    report = []

    def record(label, problems, detail=''):
        status = 'fail' if problems else 'pass'
        report.append(dict(check=label, status=status, detail=('; '.join(problems) if problems else detail)[:3000]))
        event('[%s] %s%s' % (status.upper(), label, (': ' + report[-1]['detail']) if report[-1]['detail'] else ''), checks=list(report))
        return not problems

    def run(label, fn):
        checkpoint()
        try:
            problems, detail = fn()
        except Exception as e:
            problems, detail = [str(e)[:600]], ''
        return record(label, problems, detail)

    ctx = {}

    def cl():
        nodes, quorate = cluster(); ctx['nodes'] = nodes
        p = [] if quorate else ['Cluster not quorate']
        if len(nodes) < 2: p.append('Rolling maintenance needs a cluster of two or more nodes')
        p += ['%s is offline' % n for n, v in nodes.items() if not v['online']]
        p += ['%s is not a node of this cluster' % n for n in scope if n not in nodes]
        return p, '%d nodes online, quorate' % len(nodes)
    if not run('Cluster quorum and nodes', cl): raise Error('Readiness checks failed')

    def token():
        r = PX({'action': 'features', 'actor': ACTOR})
        need(isinstance(r, dict) and 'features' in r, 'Proxmox connector: ' + str((r or {}).get('error'))[:200])
        f = {x['key']: x for x in r['features']}
        p = ['The Proxmox VE token is missing %s (%s). Fix it under Integrations › Proxmox VE & Backup Server' % (', '.join(f[k]['missing']), f[k]['label'])
             for k in ('inventory', 'migrate') if k in f and not f[k]['ok']]
        return p, 'VM.Migrate granted'
    run('Proxmox VE token can migrate guests', token)
    scope = scope or sorted(ctx['nodes']); ctx['scope'] = scope

    def ag():
        m, p = agents_for(ctx['nodes']); ctx['agents'] = m; return p, ', '.join('%s → %s' % kv for kv in sorted(m.items()))
    run('HyperX agent on every node', ag)
    for n in sorted(ctx['nodes']):
        def hl(n=n):
            if n not in ctx.get('agents', {}): return ['no usable agent'], ''
            st, p = node_health(ctx['agents'][n]); return p, '%s, kernel %s' % (st.get('pveversion', '')[:60], st.get('kernel'))
        run(n + ': services, ZFS, packages, quorum', hl)

    def gi():
        ctx['guests'] = guests(); ctx['ha'] = ha()
        p = ha_check(ctx['ha'], ctx['nodes']) if ctx['ha'] else []
        return p, '%d guests, %s' % (len(ctx['guests']), '%d HA resources' % len(ctx['ha']['resources']) if ctx['ha'] else 'HA not in use')
    if not run('Guests and high availability', gi): ctx.setdefault('guests', {})
    run('No conflicting tasks (backup, migration, restore, snapshot)', lambda: (active_conflicts(), ''))
    run('Replication healthy', lambda: (replication(ctx['guests']), 'all replication jobs synchronized recently'))
    if cfg['require_backups']: run('Recent backup of every running guest', lambda: (backups(ctx['guests'], scope), ''))
    else: record('Recent backup of every running guest', [], 'not required (maintenance settings)')
    ctx['plans'] = {}
    for n in scope:
        def cap(n=n):
            if not ctx['guests']: return ['guest inventory unavailable'], ''
            plan, p = plan_moves(n, ctx['guests'], ctx['nodes'], ctx['ha'], cfg); ctx['plans'][n] = plan
            act = ACTION_OF(ctx['agents'][n]) if n in ctx.get('agents', {}) else None
            plan['action'] = dict(name=act['name'], before=len(act['before']), after=len(act['after'])) if act else None
            return p, '%d live migrations, %d HA guests, %d shut down; free above reserve: %s%s' % (
                len(plan['moves']), len(plan['ha']), len(plan['shutdown']), ', '.join('%s %.1f GiB' % kv for kv in sorted(plan['free'].items())),
                '; patching action "%s": %d steps before, %d after' % (act['name'], len(act['before']), len(act['after'])) if act else '')
        run(n + ': room on the other nodes for its guests', cap)
    counts = {k: sum(r['status'] == k for r in report) for k in ('pass', 'fail')}
    event('Readiness: %d passed, %d failed' % (counts['pass'], counts['fail']), checks=report, summary=counts, plans=ctx['plans'])
    need(counts['fail'] == 0, 'Readiness checks failed. Review every FAIL above')
    return ctx


# ---------------------------------------------------------------------------------------------- one node
def agent_op(host, wire, op, run_id, seconds):
    AGENT(host, wire)

    def done():
        st = AGENT(host, 'pve_node_status'); o = st.get('op') or {}
        if o.get('run') != run_id or o.get('op') != op: return False, 'waiting for the agent to start'
        if o.get('state') == 'failed': raise Error('%s: %s failed: %s' % (host, op, o.get('error')))
        return o.get('state') == 'done', o.get('state')
    result = {}

    def capture():
        ok, d = done()
        if ok: result.update((AGENT(host, 'pve_node_status').get('op') or {}))
        return ok, d
    poll('%s on %s' % ('update plan' if op == 'plan' else 'package upgrade', host), capture, seconds)
    return result


def node_results(node, result, **kw):
    with LOCK:
        r = dict(read().get('node_results') or {}); r[node] = dict(result=result, **kw)
        event('%s: %s' % (node, result), node_results=r)


def action_steps(node, host, action, steps, vars_, phase):
    """Run the Before or After restart steps of the node's patching action; log each step."""
    def save(st, v):
        with LOCK:
            r = dict(read().get('action_runs') or {}); r[node] = dict(name=action['name'], steps=st)
            atomic(STATE, dict(read(), action_runs=r))
    event('%s: patching action "%s", %s restart steps' % (node, action['name'], 'before' if phase == 'before' else 'after'), phase='action-' + phase)
    ok, ran = RUN_PHASE(host, action, steps, vars_, phase, save)
    for x in steps:
        if x['phase'] == phase and x['state'] != 'pending':
            event('  [%s] %s%s' % (x['state'].upper(), x.get('label') or x['type'], (': ' + str(x.get('message'))[:300]) if x.get('message') else ''))
    return ok, ran


def maintain(node, ctx, cfg, run_id, force):
    host = ctx['agents'][node]; others = [n for n in ctx['nodes'] if n != node]
    event('Starting ' + node, node=node, phase='plan')
    checkpoint()
    op = agent_op(host, 'pve_plan:' + run_id, 'plan', run_id, TIMEOUTS['plan'])
    plan = op.get('plan') or {}
    event('%s: %d upgrades, %d new packages, %d held back; restart required: %s' % (node, plan.get('upgraded', 0), plan.get('installed', 0), plan.get('held', 0), 'yes' if plan.get('reboot_required') else 'no'))
    if not (plan.get('changes') or plan.get('reboot_required') or force):
        node_results(node, 'skipped', plan=plan); return
    checkpoint()
    # Fresh look right before moving anything: placement may have changed since readiness.
    gs = guests(); h = ha()
    if h:
        p = ha_check(h, ctx['nodes']); need(not p, '; '.join(p))
    conflicts = active_conflicts(); need(not conflicts, 'Conflicting tasks: ' + ', '.join(conflicts))
    moves, p = plan_moves(node, gs, ctx['nodes'], h, cfg); need(not p, '; '.join(p))
    baseline = {i: dict(node=g['node'], status=g['status']) for i, g in gs.items()}
    action = ACTION_OF(host); steps, vars_ = ([], {})
    if action:
        steps = PLAN(action, host)
        checkpoint()
        ok, ran = action_steps(node, host, action, steps, vars_, 'before')
        if not ok:
            if ran: action_steps(node, host, action, steps, vars_, 'after')
            raise Error('%s: a before-restart step of "%s" failed; the node was not changed' % (node, action['name']))
    event('%s: %d HA guests move with maintenance mode, %d live migrations, %d shut down' % (node, len(moves['ha']), len(moves['moves']), len(moves['shutdown'])),
          phase='evacuate', moves=moves)
    checkpoint()
    changed = dict(maint=False, migrated=[], shutdown=[])
    _local.recovering = False
    try:
        if h:
            AGENT(host, 'pve_maint:%s:on' % run_id); changed['maint'] = True
            event('HA maintenance mode on for ' + node)
        for m in moves['moves']:
            checkpoint()
            r = PX({'action': 'migrate', 'node': node, 'target': m['target'], 'type': m['type'], 'vmid': m['vmid'], 'local_disks': m['local_disks'], 'actor': ACTOR})
            need(isinstance(r, dict) and r.get('upid'), 'Migration of %d failed: %s' % (m['vmid'], (r or {}).get('error')))
            changed['migrated'].append(m)
            wait_task(node, r['upid'], 'migration of %s (%d) to %s' % (m['name'], m['vmid'], m['target']))
        for vmid in moves['shutdown']:
            checkpoint()
            AGENT(host, 'pve_guest:%s:%d:shutdown' % (run_id, vmid)); changed['shutdown'].append(vmid)
            poll('clean shutdown of %s (%d)' % (gs[vmid]['name'], vmid), lambda v=vmid: (guests()[v]['status'] == 'stopped', guests()[v]['status']), TIMEOUTS['shutdown'])

        def evacuated():
            cur = guests(); hh = ha()
            left = ['%s (%d)' % (g['name'], i) for i, g in cur.items() if g['node'] == node and g['status'] == 'running']
            p = ha_check(hh, ctx['nodes'], maintenance=node) if hh else []
            return not left and not p, '; '.join((['still running here: ' + ', '.join(left)] if left else []) + p)
        poll(node + ' has no running guests', evacuated, TIMEOUTS['evacuate'])
        checkpoint()
        # Commit point: from here the node is finished and restored even if an abort is requested.
        _local.recovering = True
        event('Updating ' + node + '; an abort now waits until this node is back', phase='upgrade', abort_deferred=True)
        st, p = node_health(host); need(not p, '; '.join(p))
        applied = False
        if plan.get('changes'):
            op = agent_op(host, 'pve_upgrade:' + run_id, 'upgrade', run_id, TIMEOUTS['upgrade'])
            event('APT output (end):\n' + str(op.get('output') or '')[-3000:]); applied = True
        rebooted = False
        if plan.get('changes') or plan.get('reboot_required') or force:
            old = AGENT(host, 'pve_node_status').get('boot_id')
            event('Restarting ' + node, phase='reboot')
            AGENT(host, 'pve_reboot:' + run_id)

            def back():
                n2, quorate = cluster()
                others_ok = all(n2.get(o, {}).get('online') for o in others)
                if not others_ok or not quorate: return False, 'cluster quorum or another node missing'
                try: st = AGENT(host, 'pve_node_status', 60)
                except Exception as e: return False, 'node not answering yet (%s)' % str(e)[:80]
                return st.get('boot_id') not in (None, old), 'same boot'
            poll(node + ' restarted (new boot ID)', back, TIMEOUTS['boot'])

            def healthy():
                nodes, quorate = cluster()
                if not quorate or not all(v['online'] for v in nodes.values()): return False, 'cluster not complete'
                _, p = node_health(host)
                hh = ha()
                p += ha_check(hh, ctx['nodes'], maintenance=node) if hh else []
                return not p, '; '.join(p)
            poll(node + ' healthy and back in the cluster', healthy, TIMEOUTS['health'])
            st = AGENT(host, 'pve_node_status'); rebooted = True
            event('%s is back: %s, kernel %s' % (node, st.get('pveversion', '')[:80], st.get('kernel')))
        restore(node, host, run_id, changed, baseline, ctx)
        if action:
            ok, _ = action_steps(node, host, action, steps, vars_, 'after')
            need(ok, '%s: an after-restart step of "%s" failed; check it before the next node' % (node, action['name']))
        node_results(node, 'updated and restarted' if applied and rebooted else 'restarted' if rebooted else 'no changes needed', plan=plan)
    finally:
        _local.recovering = False


def wait_task(node, upid, desc):
    m = re.match(r'UPID:([^:]+):', upid); n = m[1] if m else node

    def done():
        t = pve('/nodes/%s/tasks/%s/status' % (urllib.parse.quote(n), upid))
        if t.get('status') == 'stopped':
            need(t.get('exitstatus') == 'OK', '%s failed: %s' % (desc, t.get('exitstatus')))
            return True, ''
        return False, 'running'
    poll(desc, done, TIMEOUTS['restore'])


def restore(node, host, run_id, changed, baseline, ctx):
    event('Restoring guests on ' + node, phase='restore')
    if changed['maint']:
        AGENT(host, 'pve_maint:%s:off' % run_id); changed['maint'] = False
        event('HA maintenance mode off for ' + node + '; HA moves its guests back')
    for m in reversed(changed['migrated']):
        cur = guests().get(m['vmid'])
        if not cur or cur['node'] == node: continue
        r = PX({'action': 'migrate', 'node': cur['node'], 'target': node, 'type': m['type'], 'vmid': m['vmid'], 'local_disks': m['local_disks'], 'actor': ACTOR})
        need(isinstance(r, dict) and r.get('upid'), 'Migration back of %d failed: %s' % (m['vmid'], (r or {}).get('error')))
        wait_task(cur['node'], r['upid'], 'migration of %s (%d) back to %s' % (m['name'], m['vmid'], node))
    for vmid in changed['shutdown']:
        AGENT(host, 'pve_guest:%s:%d:start' % (run_id, vmid))
    changed['migrated'] = []; changed['shutdown'] = []

    def placed():
        cur = guests(); hh = ha()
        wrong = ['%s (%d) %s/%s, was %s/%s' % (cur[i]['name'], i, cur[i]['node'], cur[i]['status'], b['node'], b['status'])
                 for i, b in baseline.items() if i in cur and (cur[i]['node'] != b['node'] or cur[i]['status'] != b['status'])]
        p = ha_check(hh, ctx['nodes']) if hh else []
        return not wrong and not p, '; '.join(wrong[:10] + p)
    poll('guests back where they were', placed, TIMEOUTS['restore'])
    poll('replication synchronized', lambda: (not replication(guests()), '; '.join(replication(guests()))), TIMEOUTS['replication'])
    event(node + ' done; cluster healthy', phase='node-done', abort_deferred=False)


# ---------------------------------------------------------------------------------------------- runs
def notify(subject, body, severity='info'):
    try:
        if not settings().get('notify'): return
        import hxnotify
        if hxnotify.configured(): hxnotify.send('HyperX RMM node maintenance: ' + subject, body, severity=severity)
    except Exception as e:
        print('Node maintenance: notice not sent: ' + type(e).__name__, flush=True)


def worker(mode, scope, force):
    cfg = settings(); run_id = read().get('id')
    try:
        event('Readiness checks (read only)', phase='readiness')
        ctx = readiness(scope, cfg)
        if mode == 'check':
            event('Readiness passed; nothing was changed', status='passed', phase='done', checked_epoch=clock(), scope=ctx['scope']); return
        notify('started', 'Rolling maintenance started for ' + ', '.join(ctx['scope']) + '.')
        scope = list(ctx['scope'])
        for i, n in enumerate(scope):
            checkpoint()
            if i:
                ctx.update(readiness(scope[i:], cfg))  # every node starts from a healthy cluster
            maintain(n, ctx, cfg, run_id, force)
            with LOCK:
                if abort_pending():
                    event('Stopped by an administrator after %s was restored; no further node was changed' % n, status='aborted', phase='aborted')
                    notify('stopped', 'Stopped by an administrator after ' + n + ' was restored.'); return
        event('Rolling maintenance completed', status='completed', phase='done')
        notify('completed', 'Rolling maintenance completed for ' + ', '.join(ctx['scope']) + '.\n\n' +
               '\n'.join('%s: %s' % (k, v.get('result')) for k, v in (read().get('node_results') or {}).items()))
    except Exception as e:
        msg = str(e) if isinstance(e, (Error, RuntimeError)) else '%s: %s' % (type(e).__name__, e)
        if mode == 'check':
            event('Readiness failed: ' + msg, status='failed', phase='done')
        else:
            event('STOPPED: %s. Inspect the cluster (HA maintenance mode, guest placement, packages), then acknowledge.' % msg, status='aborted', phase='aborted')
            notify('stopped', 'Rolling maintenance stopped: %s\n\nInspect the cluster in Proxmox, then acknowledge in HyperX RMM.' % msg, 'critical')
        if not isinstance(e, (Error, RuntimeError)): traceback.print_exc()


THREAD = None


def launch(mode, scope, force, actor, trigger='manual'):
    global THREAD
    with LOCK:
        s = read()
        need(s.get('status') != 'running', 'A maintenance run is already running')
        need(s.get('status') not in ('aborted', 'interrupted'), 'The last run stopped. Inspect the cluster and acknowledge it first')
        need(not (hasattr(C, 'HXS') and C.HXS.UPDATE_INHIBIT.exists()), 'Update Center is installing an update')
        job = dict(id=secrets.token_hex(16), status='running', mode=mode, scope=scope, force_reboot=force, trigger=trigger, actor=actor,
                   started_epoch=clock(), events=[], node_results={}, phase='queued', abort_requested=False)
        atomic(STATE, job)
        event('%s requested by %s (%s)%s' % ('Readiness check' if mode == 'check' else 'Rolling maintenance', actor, trigger,
                                            ' for ' + ', '.join(scope) if scope else ' for every node'))
        THREAD = threading.Thread(target=worker, args=(mode, scope, force), daemon=True, name='node-maintenance'); THREAD.start()
        return {'id': job['id']}


def request(d, actor):
    need(isinstance(d, dict), 'Invalid request')
    a = d.get('action')
    if a == 'check' or a == 'start':
        scope = d.get('nodes') or []
        need(isinstance(scope, list) and len(scope) <= 32 and all(isinstance(n, str) and HOST_RE.fullmatch(n) for n in scope) and len(set(scope)) == len(scope), 'Invalid node selection')
        force = d.get('force_reboot', settings()['force_reboot']); need(type(force) is bool, 'force_reboot must be true or false')
        if a == 'start':
            s = read()
            need(s.get('status') == 'passed' and s.get('mode') == 'check' and 0 <= clock() - float(s.get('checked_epoch') or 0) <= PREFLIGHT_VALID,
                 'Run the readiness checks first (they are valid for 15 minutes)')
            need(d.get('job') == s.get('id'), 'The readiness result changed; refresh the page')
            need(sorted(scope or s.get('scope') or []) == sorted(s.get('scope') or []), 'Run the readiness checks for this node selection first')
            need(d.get('confirm') == CONFIRM, 'Type %s to confirm' % CONFIRM)
            scope = s.get('scope')
        return launch(a, scope, force, actor)
    if a == 'abort':
        with LOCK:
            s = read(); need(s.get('status') == 'running', 'Nothing is running')
            need(d.get('job') == s.get('id'), 'The run changed; refresh the page')
            if not s.get('abort_requested'): event('Abort requested by %s: the node in progress is finished and restored first' % actor, abort_requested=True)
        return {'ok': True}
    if a == 'ack':
        with LOCK:
            s = read(); need(s.get('status') in ('aborted', 'interrupted', 'failed') and d.get('confirm') == 'INSPECTED', 'Type INSPECTED after checking the cluster')
            event('Acknowledged by ' + actor, status='acknowledged')
        return {'ok': True}
    if a == 'settings':
        return {'settings': save_settings(d.get('settings'))}
    raise Error('Unknown action')


def history():
    rows = []
    try:
        lines = AUDIT.read_text().splitlines()[-2000:]
    except OSError:
        return rows
    for line in lines:
        try: x = json.loads(line)
        except ValueError: continue
        if x.get('status') in ('passed', 'failed', 'completed', 'aborted', 'interrupted', 'acknowledged'): rows.append(x)
    return rows[-30:][::-1]


def view():
    s = read()
    try:
        nodes, quorate = cluster(); cl = dict(nodes=sorted(nodes), quorate=quorate, connected=True)
    except Exception as e:
        cl = dict(nodes=[], quorate=False, connected=False, error=str(e)[:200])
    return dict(version=VERSION, state=s, settings=settings(), cluster=cl, history=history(), confirm=CONFIRM, min_agent='.'.join(map(str, MIN_AGENT)))


# ---------------------------------------------------------------------------------------------- schedule
def window(sc, epoch):
    if not sc.get('enabled'): return None
    local = time.localtime(epoch); h, m = map(int, sc['time'].split(':'))
    delta = local.tm_hour * 60 + local.tm_min - h * 60 - m
    if local.tm_wday != sc['weekday'] or not 0 <= delta < sc['launch_minutes']: return None
    return time.strftime('%Y-%m-%d', local) + '@' + sc['time']


def scheduler():
    while True:
        try:
            cfg = settings(); slot = window(cfg['schedule'], clock()); s = read()
            if slot and s.get('slot') != slot and s.get('last_slot') != slot and s.get('status') not in ('running', 'aborted', 'interrupted'):
                scope = cfg['schedule'].get('nodes') or []
                event('Scheduled maintenance window ' + slot, last_slot=slot)
                launch('check', scope, cfg['force_reboot'], 'schedule', 'schedule')
                THREAD.join()
                s = read()
                if s.get('status') == 'passed':
                    with LOCK: atomic(STATE, dict(read(), last_slot=slot))
                    launch('start', s.get('scope'), cfg['force_reboot'], 'schedule', 'schedule')
                else:
                    notify('not started', 'The scheduled maintenance did not start: the readiness checks failed. Review them in HyperX RMM.', 'warning')
        except Exception as e:
            print('Node maintenance scheduler: ' + str(e)[:200], flush=True)
        time.sleep(30)


def start(command_module):
    global C
    C = command_module
    BASE.mkdir(parents=True, exist_ok=True)
    s = read()
    if s.get('status') == 'running':
        event('hxcommand restarted during a run; inspect the cluster, then acknowledge', status='interrupted', phase='aborted')
    threading.Thread(target=scheduler, daemon=True, name='node-maintenance-schedule').start()


def web(h, post, path, actor):
    """Called by hxcommand's route() after the private-network, workstation and Ops sign-in checks."""
    prefix = C.PREFIX + 'maintenance/'; sub = path[len(prefix):]
    files = {'': ('maintenance.html', 'text/html; charset=utf-8'), 'maintenance.js': ('maintenance.js', 'application/javascript'), 'maintenance.css': ('maintenance.css', 'text/css')}
    if not post and sub in files:
        f, mime = files[sub]; h.reply(200, (C.APP / f).read_bytes(), mime); return
    need(h.headers.get('X-HX-Maintenance') == '1', 'Request guard missing')
    who = actor['user'] + ' @ ' + h.headers.get('X-HX-Client', '?')
    if not post and sub == 'api/state':
        h.reply(200, view()); return
    need(post and sub == 'api/request', 'Unknown route')
    need(h.headers.get('Origin') == 'https://' + C.HOST, 'Invalid origin')
    h.reply(200, request(h.data(16384), who))
