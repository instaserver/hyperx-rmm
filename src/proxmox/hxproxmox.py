#!/usr/bin/env python3
"""HyperX RMM Proxmox connector 2.0.0 (port of HyperX Ops Proxmox 1.0.0-1.4.0, generalized).

Optional integration. Holds ONE Proxmox VE API token and ONE Proxmox Backup Server API token (each never shown
again after setup), each scoped by one role for every Proxmox feature HyperX RMM has. Matches agents to their VMs,
takes and deletes snapshots (also before and after patching), starts backups, lists recent backups, verifies the
newest backup on Proxmox Backup Server when it was never verified (Verify Backup Now), installs the agent in VMs through the QEMU guest agent (hxguest.py) and answers read-only cluster, HA, host and backup queries
for the dashboard collector.

Runs as its own system user (hxproxmox); the Ops web service, the collector and Command (patch hooks) talk to it
over /run/hyperx-proxmox/control.sock (group hxops-proxmox, 0660): one JSON request line, one JSON reply line.

Usage: hxproxmox.py serve | status | vms | vm HOST | snapshot HOST [--wait] [--note TEXT] | prepatch HOST
       | postpatch HOST STATE | cleanup | map HOST VMID|none|auto | read pve|pbs PATH
"""
import base64, hashlib, http.client, importlib.util, json, os, pathlib, re, socket, socketserver, ssl, sys, threading, time, urllib.parse, uuid

VERSION = '2.0.0'
STATE = pathlib.Path(os.getenv('HXPX_STATE', '/var/lib/hyperx-rmm/proxmox'))
SOCK = os.getenv('HXPX_SOCK', '/run/hyperx-proxmox/control.sock')
CONFIG = STATE / 'config.json'
PENDING = STATE / 'pending.json'  # pre-patch snapshots waiting for their automatic deletion
DEFAULT_KEEP = 1
DEFAULT_CLEANUP = 60  # minutes after the update finished
UNREPORTED_HOURS = 24  # Patch Center never reported the end of the update: delete after this long
PVE_SNAPNAME = re.compile(r'[A-Za-z][A-Za-z0-9_-]{1,39}\Z')
DEFAULT_ENDPOINTS = []   # HyperX RMM: no built-in hosts; the Proxmox wizard records the ones you add
TOKEN_ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}@[A-Za-z0-9][A-Za-z0-9._-]{0,31}![A-Za-z][A-Za-z0-9._-]{1,63}\Z')
SECRET = re.compile(r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z')
ENDPOINT = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(?::[0-9]{1,5})?\Z')
HOST = re.compile(r'[A-Z0-9][A-Z0-9-]{0,63}\Z')
FPR = re.compile(r'[0-9A-F]{2}(?::[0-9A-F]{2}){31}\Z')
SNAP_OURS = re.compile(r'(hx|hxpre)-[0-9]{8}-[0-9]{4,6}[a-z]?\Z')
# One role for every feature (see role_privs()). A token with any of these can do far more than HyperX RMM needs.
TOO_MUCH = ('Permissions.Modify', 'Sys.Modify', 'Sys.PowerMgmt', 'VM.Allocate', 'VM.Config.Disk', 'VM.PowerMgmt',
            'Datastore.Allocate', 'Realm.Allocate', 'User.Modify', 'VM.Console', 'Sys.Console')
BACKUP_NEEDED = ('VM.Backup', 'Datastore.AllocateSpace')  # optional: Backup now
RECENT_BACKUPS = 5  # newest backups of the VM listed in the device card
BACKUP_TIMEOUT = 12 * 3600
VERIFY_TIMEOUT = 12 * 3600
VERIFY_PRIV = 'Datastore.Verify'  # Verify Backup Now: on /datastore/STORE[/NAMESPACE] of the backup server
VERIFY_ROLE = 'DatastoreReader'   # the smallest built-in backup server role with Datastore.Verify (also Audit and Read)
STORAGE_ID = re.compile(r'[A-Za-z][A-Za-z0-9_.-]{0,63}\Z')
PERCENT = re.compile(r'INFO:\s+([0-9]{1,3})% \(([^)]*)\)')
CACHE_SECONDS = 10
SNAP_SECONDS = 10      # All Devices: snapshot count per linked VM is at most this old
SNAP_PARALLEL = 4      # at most this many snapshot lists fetched from Proxmox at once
TASK_TIMEOUT = 600
VERIFY_EVERY = 3       # seconds between verify task checks
LOCK = threading.RLock()
VM_LOCKS = {}
JOBS = {}
CACHE = {'at': 0, 'rows': None, 'error': None}
SNAPS = {}  # vmid -> dict(at, count, newest, newest_time, error)


class Error(Exception):
    pass


def need(ok, msg):
    if not ok:
        raise Error(msg)


def log(msg):
    print(msg, flush=True)


def clean(v, limit=200):
    return ''.join(c for c in str(v) if c.isprintable())[:limit]


# ---------------------------------------------------------------------------------------------- configuration
def load():
    try:
        c = json.loads(CONFIG.read_text())
        return c if isinstance(c, dict) else {}
    except (OSError, ValueError):
        return {}


def migrate():
    """1.1.0 defaults: keep 1 pre-patch snapshot and delete it 60 minutes after the update (once, on upgrade)."""
    c = load()
    if c and c.get('schema', 1) < 2:
        c.update(schema=2, keep=DEFAULT_KEEP, cleanup=DEFAULT_CLEANUP)
        save(c)
        log('Settings upgraded to 1.1.0 defaults: keep %d pre-patch snapshot, delete it %d minutes after the update' % (DEFAULT_KEEP, DEFAULT_CLEANUP))


def pending_load():
    try:
        p = json.loads(PENDING.read_text())
        return [x for x in p if isinstance(x, dict)] if isinstance(p, list) else []
    except (OSError, ValueError):
        return []


def pending_save(p):
    STATE.mkdir(mode=0o700, exist_ok=True)
    t = PENDING.with_name('pending.json.tmp')
    fd = os.open(t, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump(p[-500:], f, indent=1)
    os.replace(t, PENDING)


def save(c):
    STATE.mkdir(mode=0o700, exist_ok=True)
    t = CONFIG.with_name('config.json.tmp')
    fd = os.open(t, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump(c, f, indent=1)
        f.flush()
        os.fsync(f.fileno())
    os.replace(t, CONFIG)


def configured(c):
    return bool(c.get('token_id') and c.get('secret') and c.get('endpoints'))


# ---------------------------------------------------------------------------------------------- Proxmox API
def split(ep):
    h, _, p = ep.partition(':')
    return h, int(p or 8006)


def fingerprint(ep, timeout=5):
    """SHA-256 fingerprint of the certificate an endpoint presents (only used to show it for confirmation)."""
    h, p = split(ep)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((h, p), timeout=timeout) as s, ctx.wrap_socket(s, server_hostname=h) as t:
        der = t.getpeercert(binary_form=True)
    return ':'.join('%02X' % b for b in hashlib.sha256(der).digest())


def verified_by_ca(ep, timeout=5):
    h, p = split(ep)
    try:
        with socket.create_connection((h, p), timeout=timeout) as s, ssl.create_default_context().wrap_socket(s, server_hostname=h):
            return True
    except ssl.SSLError:
        return False


class PinnedHTTPS(http.client.HTTPSConnection):
    """HTTPS that trusts either the system CAs or exactly one pinned certificate (Proxmox self-signed)."""

    def __init__(self, host, port, pin, timeout):
        self.pin = pin
        ctx = ssl.create_default_context()
        if pin:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        super().__init__(host, port, timeout=timeout, context=ctx)

    def connect(self):
        super().connect()
        if self.pin:
            got = ':'.join('%02X' % b for b in hashlib.sha256(self.sock.getpeercert(binary_form=True)).digest())
            if got != self.pin:
                self.sock.close()
                raise ssl.SSLError('Proxmox certificate changed (fingerprint %s); confirm it again in Proxmox settings' % got)


class PVE:
    def __init__(self, c, timeout=8):
        self.c = c
        self.timeout = timeout

    def call(self, method, path, form=None):
        """Try each endpoint until one answers; an HTTP error from a reachable node is final."""
        auth = 'PVEAPIToken=%s=%s' % (self.c['token_id'], self.c['secret'])
        body = urllib.parse.urlencode(form).encode() if form is not None else None
        last = None
        for ep in self.c['endpoints']:
            h, p = split(ep)
            conn = PinnedHTTPS(h, p, (self.c.get('pins') or {}).get(ep), self.timeout)
            try:
                headers = {'Authorization': auth, 'Accept': 'application/json'}
                if body is not None:
                    headers['Content-Type'] = 'application/x-www-form-urlencoded'
                conn.request(method, '/api2/json' + path, body=body, headers=headers)
                r = conn.getresponse()
                raw = r.read(8 * 1024 * 1024)
                if r.status == 401:
                    raise Error('Proxmox refused the API token (401). Check the token ID and secret.')
                if r.status == 403:
                    raise Error('The Proxmox token lacks permission for this (403: %s). See the setup steps for the role.' % clean(r.reason, 120))
                if r.status >= 400:
                    try:
                        msg = json.loads(raw).get('message') or r.reason
                    except ValueError:
                        msg = r.reason
                    raise Error('Proxmox: %s' % clean(msg, 200).strip())
                return json.loads(raw).get('data')
            except Error:
                raise
            except (OSError, ssl.SSLError, http.client.HTTPException, ValueError) as e:
                last = '%s: %s' % (ep, clean(e, 200))
            finally:
                conn.close()
        raise Error('No Proxmox node answered (%s)' % last)

    def wait(self, node, upid, done=None, timeout=TASK_TIMEOUT, every=1.5, progress=None):
        """Wait for a task. Reads task status when the token may; otherwise falls back to `done()`."""
        end = time.monotonic() + timeout
        with LOCK:
            CACHE['at'] = 0  # the VM is now locked in Proxmox; show it in the device list at the next refresh
        task_ok = True
        while time.monotonic() < end:
            time.sleep(every)
            if progress and task_ok:
                try:
                    progress(self.call('GET', '/nodes/%s/tasks/%s/log?start=0&limit=5000' % (q(node), q(upid))))
                except Error:
                    pass
            if task_ok:
                try:
                    st = self.call('GET', '/nodes/%s/tasks/%s/status' % (q(node), q(upid)))
                    if isinstance(st, dict) and st.get('status') == 'stopped':
                        ok = st.get('exitstatus') == 'OK'
                        if not ok:
                            raise Error('Proxmox task failed: %s' % clean(st.get('exitstatus'), 200))
                        return True
                    continue
                except Error as e:
                    if '403' not in str(e):
                        raise
                    task_ok = False
            if done and done():
                return True
        raise Error('Proxmox task did not finish within %d minutes' % (timeout // 60))


def q(v):
    return urllib.parse.quote(str(v), safe='')


# ---------------------------------------------------------------------------------------------- inventory
def norm(name):
    n = str(name or '').split('.')[0].upper()
    return n if HOST.fullmatch(n) else None


def inventory(force=False):
    c = load()
    if not configured(c):
        return None
    with LOCK:
        if not force and CACHE['rows'] is not None and time.time() - CACHE['at'] < CACHE_SECONDS:
            return CACHE['rows']
    rows = PVE(c).call('GET', '/cluster/resources?type=vm')
    need(isinstance(rows, list), 'Unexpected answer from Proxmox')
    out = []
    for r in rows:
        if not isinstance(r, dict) or r.get('type') not in ('qemu', 'lxc'):
            continue
        try:
            vmid = int(r.get('vmid'))
        except (TypeError, ValueError):
            continue
        num = lambda k: r.get(k) if isinstance(r.get(k), (int, float)) and not isinstance(r.get(k), bool) else None
        out.append(dict(vmid=vmid, type=r['type'], node=clean(r.get('node', ''), 64), name=clean(r.get('name', ''), 128),
                        status=clean(r.get('status', 'unknown'), 32), uptime=num('uptime'), cpu=num('cpu'), maxcpu=num('maxcpu'),
                        mem=num('mem'), maxmem=num('maxmem'), disk=num('disk'), maxdisk=num('maxdisk'),
                        template=r.get('template') in (1, '1', True), lock=clean(r.get('lock', ''), 32) or None,
                        hastate=clean(r.get('hastate', ''), 32) or None, tags=clean(r.get('tags', ''), 200) or None))
    with LOCK:
        CACHE.update(at=time.time(), rows=out, error=None)
    return out


def match(rows, overrides):
    """agent HOST -> (vm row | None, how). Manual links win; otherwise a unique VM whose name is the host name."""
    by_name = {}
    for r in rows:
        if r['template']:
            continue
        n = norm(r['name'])
        if n:
            by_name.setdefault(n, []).append(r)
    result = {}
    for n, rs in by_name.items():
        result[n] = (rs[0], 'name') if len(rs) == 1 else (None, 'ambiguous')
    by_id = {r['vmid']: r for r in rows}
    for host, vmid in (overrides or {}).items():
        if vmid == 0:
            result[host] = (None, 'not_a_vm')
        elif vmid in by_id:
            result[host] = (by_id[vmid], 'manual')
        else:
            result[host] = (None, 'missing')
    return result


def resolve(host):
    need(isinstance(host, str) and HOST.fullmatch(host.upper()), 'Invalid host name')
    host = host.upper()
    c = load()
    rows = inventory()
    need(rows is not None, 'Proxmox is not connected yet')
    vm, how = match(rows, c.get('overrides')).get(host, (None, 'none'))
    return host, vm, how


def public_row(r):
    return {k: r[k] for k in ('vmid', 'type', 'node', 'name', 'status', 'uptime', 'cpu', 'maxcpu', 'mem', 'maxmem', 'disk', 'maxdisk', 'template', 'lock', 'hastate', 'tags')}


def snapshots(c, vm):
    rows = PVE(c).call('GET', '/nodes/%s/%s/%d/snapshot' % (q(vm['node']), vm['type'], vm['vmid']))
    out = []
    for s in rows if isinstance(rows, list) else []:
        n = clean(s.get('name', ''), 40)
        if not n or n == 'current':
            continue
        t = s.get('snaptime') if isinstance(s.get('snaptime'), (int, float)) else None
        out.append(dict(name=n, time=t, description=clean(s.get('description', ''), 300).strip(), vmstate=bool(s.get('vmstate')),
                        parent=clean(s.get('parent', ''), 40) or None, ours=bool(SNAP_OURS.fullmatch(n))))
    out.sort(key=lambda s: s['time'] or 0, reverse=True)
    return out


def vm_config_lock(c, vm):
    cfg = PVE(c).call('GET', '/nodes/%s/%s/%d/config' % (q(vm['node']), vm['type'], vm['vmid']))
    return (cfg or {}).get('lock') if isinstance(cfg, dict) else None


# ---------------------------------------------------------------------------------------------- snapshots
def snapname(prefix):
    return '%s-%s' % (prefix, time.strftime('%Y%m%d-%H%M%S', time.localtime()))


def take(host, actor, note='', prefix='hx', job=None):
    """Create a disk-only snapshot of the VM linked to host and wait for Proxmox to finish it."""
    c = load()
    host, vm, how = resolve(host)
    need(vm is not None, {'ambiguous': 'More than one Proxmox VM is named %s; link the right one in HyperX RMM' % host,
                          'missing': 'The VM linked to %s no longer exists in Proxmox' % host}.get(how, '%s is not linked to a Proxmox VM' % host))
    with LOCK:
        busy = VM_LOCKS.get(vm['vmid'])
        need(not busy, 'A snapshot of VM %d is already running' % vm['vmid'])
        VM_LOCKS[vm['vmid']] = True
    try:
        lock = vm_config_lock(c, vm)
        need(not lock, 'VM %d is busy in Proxmox (lock: %s); try again when it finishes' % (vm['vmid'], clean(lock, 32)))
        base = name = snapname(prefix)
        existing = {s['name'] for s in snapshots(c, vm)}
        for suffix in 'abcdefghij':
            if name not in existing:
                break
            name = base + suffix
        desc = 'HyperX RMM: %s by %s' % ('before patching' if prefix == 'hxpre' else 'manual snapshot', clean(actor, 64))
        if note:
            desc += ' - ' + clean(note, 160)
        form = {'snapname': name, 'description': desc}
        if vm['type'] == 'qemu':
            form['vmstate'] = 0
        if job:
            job.update(vmid=vm['vmid'], node=vm['node'], snapshot=name)
        log('Snapshot start host=%s vm=%d node=%s name=%s actor=%s' % (host, vm['vmid'], vm['node'], name, clean(actor, 64)))
        pve = PVE(c)
        upid = pve.call('POST', '/nodes/%s/%s/%d/snapshot' % (q(vm['node']), vm['type'], vm['vmid']), form)

        def done():
            return not vm_config_lock(c, vm)
        pve.wait(vm['node'], upid, done)
        need(name in {s['name'] for s in snapshots(c, vm)}, 'Proxmox finished but snapshot %s is not listed; check the task log in Proxmox' % name)
        log('Snapshot done host=%s vm=%d name=%s' % (host, vm['vmid'], name))
        return dict(host=host, vmid=vm['vmid'], node=vm['node'], snapshot=name)
    finally:
        with LOCK:
            VM_LOCKS.pop(vm['vmid'], None)
            SNAPS.pop(vm['vmid'], None)


def _delete(c, host, vm, name, actor):
    """Delete one snapshot and wait for Proxmox. Caller holds the VM lock."""
    lock = vm_config_lock(c, vm)
    need(not lock, 'VM %d is busy in Proxmox (lock: %s); try again when it finishes' % (vm['vmid'], clean(lock, 32)))
    log('Snapshot delete host=%s vm=%d name=%s actor=%s' % (host, vm['vmid'], name, clean(actor, 64)))
    pve = PVE(c)
    upid = pve.call('DELETE', '/nodes/%s/%s/%d/snapshot/%s' % (q(vm['node']), vm['type'], vm['vmid'], q(name)))
    try:
        pve.wait(vm['node'], upid, lambda: name not in {s['name'] for s in snapshots(c, vm)} and not vm_config_lock(c, vm))
    finally:
        with LOCK:
            SNAPS.pop(vm['vmid'], None)
    forget_pending(vm['vmid'], name)


def vm_lock(vm):
    with LOCK:
        need(not VM_LOCKS.get(vm['vmid']), 'Another snapshot task for VM %d is running' % vm['vmid'])
        VM_LOCKS[vm['vmid']] = True


def vm_unlock(vm):
    with LOCK:
        VM_LOCKS.pop(vm['vmid'], None)


def remove(host, name, actor, job=None):
    c = load()
    need(isinstance(name, str) and SNAP_OURS.fullmatch(name), 'Only snapshots made by HyperX RMM (hx-… or hxpre-…) can be deleted one by one here')
    host, vm, how = resolve(host)
    need(vm is not None, '%s is not linked to a Proxmox VM' % host)
    need(name in {s['name'] for s in snapshots(c, vm)}, 'Snapshot %s not found' % name)
    vm_lock(vm)
    try:
        if job:
            job.update(vmid=vm['vmid'], node=vm['node'], snapshot=name)
        _delete(c, host, vm, name, actor)
        return dict(host=host, vmid=vm['vmid'], deleted=name)
    finally:
        vm_unlock(vm)


def remove_all(host, scope, expect, actor, job=None):
    """Delete every snapshot of the VM (scope 'all') or only the HyperX RMM-made ones (scope 'ops'), newest first.
    `expect` is the list the person confirmed; a snapshot created after the popup opened is left alone."""
    c = load()
    host, vm, how = resolve(host)
    need(vm is not None, '%s is not linked to a Proxmox VM' % host)
    vm_lock(vm)
    done = []
    try:
        names = [s['name'] for s in snapshots(c, vm) if (scope == 'all' or s['ours']) and s['name'] in expect]
        if job:
            job.update(vmid=vm['vmid'], node=vm['node'], snapshot='%d snapshots' % len(names), total=len(names), done=0)
        for n in names:
            if job:
                job.update(snapshot='%s (%d of %d)' % (n, len(done) + 1, len(names)))
            _delete(c, host, vm, n, actor)
            done.append(n)
            if job:
                job['done'] = len(done)
        return dict(host=host, vmid=vm['vmid'], deleted=done)
    except Error as e:
        raise Error('%s (deleted %d of %d before this)' % (e, len(done), len(expect)))
    finally:
        vm_unlock(vm)


# ---------------------------------------------------------------------------------------------- automatic cleanup
PLOCK = threading.Lock()


def forget_pending(vmid, name):
    with PLOCK:
        p = pending_load()
        q2 = [x for x in p if not (x.get('vmid') == vmid and x.get('name') == name)]
        if len(q2) != len(p):
            pending_save(q2)


def postpatch(host, state, actor='Patch Center'):
    """The update for HOST finished (Patch Center calls this). Schedule its pre-patch snapshot for deletion."""
    need(isinstance(host, str) and HOST.fullmatch(host.upper()), 'Invalid host name')
    host = host.upper()
    state = clean(state or 'unknown', 32).lower()
    c = load()
    minutes = c.get('cleanup', DEFAULT_CLEANUP)
    now = time.time()
    with PLOCK:
        p = pending_load()
        mine = [x for x in p if x.get('host') == host and not x.get('reported')]
        if not mine:
            return 0, 'No pre-patch snapshot of %s waiting; nothing to clean up' % host
        for x in mine:
            x.update(reported=now, update_state=state)
            if state in ('failed', 'interrupted', 'timed_out'):
                x.update(delete_at=None, reason='kept because the update %s' % state)
            elif not minutes:
                x.update(delete_at=None, reason='kept (automatic deletion is off)')
            else:
                x.update(delete_at=now + minutes * 60, reason='update %s' % state)
        pending_save(p)
    names = ', '.join(x['name'] for x in mine)
    log('Post-patch host=%s state=%s snapshots=%s actor=%s' % (host, state, names, clean(actor, 64)))
    if mine[0].get('delete_at'):
        return 0, 'Snapshot %s will be deleted in %d minutes' % (names, minutes)
    return 0, 'Snapshot %s %s' % (names, mine[0]['reason'])


def cleanup_once(now=None):
    """Delete pre-patch snapshots whose time has come. Failures retry every 10 minutes."""
    now = now or time.time()
    c = load()
    if not configured(c):
        return []
    with PLOCK:
        due = [dict(x) for x in pending_load() if x.get('delete_at') and x['delete_at'] <= now and x.get('retry_at', 0) <= now]
    out = []
    for x in due:
        try:
            rows = inventory(True) or []
            vm = next((r for r in rows if r['vmid'] == x['vmid']), None)
            if vm is None or x['name'] not in {s['name'] for s in snapshots(c, vm)}:
                forget_pending(x['vmid'], x['name'])
                out.append((x['name'], 'gone'))
                continue
            vm_lock(vm)
            try:
                _delete(c, x['host'], vm, x['name'], 'automatic cleanup')
            finally:
                vm_unlock(vm)
            out.append((x['name'], 'deleted'))
        except Error as e:
            log('Automatic delete of %s failed, retrying in 10 minutes: %s' % (x['name'], e))
            with PLOCK:
                p = pending_load()
                for y in p:
                    if y.get('vmid') == x['vmid'] and y.get('name') == x['name']:
                        y.update(retry_at=now + 600, error=clean(e, 200))
                pending_save(p)
            out.append((x['name'], 'failed'))
    return out


def cleaner():
    while True:
        time.sleep(60)
        try:
            cleanup_once()
        except Exception as e:  # keep the thread alive
            log('Cleanup error: %r' % e)


def prepatch(host, actor='patch'):
    """Contract for the patch hook. Returns (exit code, one-line message)."""
    c = load()
    if not configured(c):
        return 0, 'Proxmox not connected in HyperX RMM; no snapshot taken'
    if c.get('prepatch') is False:
        return 0, 'Snapshot before patching is turned off in HyperX RMM; no snapshot taken'
    try:
        host, vm, how = resolve(host)
    except Error as e:
        return 1, 'Snapshot failed: %s' % e
    if vm is None:
        if how in ('ambiguous', 'missing'):
            return 1, 'Snapshot failed: ' + ('more than one VM is named %s; link the right one in HyperX RMM' % host if how == 'ambiguous' else 'the linked VM no longer exists')
        return 0, '%s is not a Proxmox VM; no snapshot needed' % host
    try:
        r = take(host, actor, prefix='hxpre')
    except Error as e:
        return 1, 'Snapshot failed: %s' % e
    now = time.time()
    with PLOCK:
        p = pending_load()
        p.append(dict(host=host, vmid=r['vmid'], name=r['snapshot'], taken=now, reported=None,
                      delete_at=now + UNREPORTED_HOURS * 3600, reason='no end-of-update report yet'))
        pending_save(p)
    msg = 'Snapshot %s of VM %d taken' % (r['snapshot'], r['vmid'])
    keep = c.get('keep', DEFAULT_KEEP)
    try:
        ours = [s for s in snapshots(c, vm) if s['name'].startswith('hxpre-') and SNAP_OURS.fullmatch(s['name'])]
        for s in ours[keep:]:
            remove(host, s['name'], 'retention')
            msg += '; removed old %s' % s['name']
    except Error as e:
        msg += '; could not remove old pre-patch snapshots (%s)' % e
    return 0, msg[:200]


# ---------------------------------------------------------------------------------------------- backup now
PERMS = {'at': 0, 'data': None}
BACKUPS = {}  # vmid -> (at, info)


def my_permissions(c, force=False):
    with LOCK:
        if not force and PERMS['data'] is not None and time.time() - PERMS['at'] < 300:
            return PERMS['data']
    p = PVE(c).call('GET', '/access/permissions')
    p = p if isinstance(p, dict) else {}
    with LOCK:
        PERMS.update(at=time.time(), data=p)
    return p


def has(perms, path, priv):
    """Privilege on path, or inherited from a parent path where it is set to propagate. /access/permissions maps
    path -> {privilege: propagate flag}: present at the exact path means granted, at a parent only if it propagates."""
    parts = path.strip('/').split('/') if path.strip('/') else []
    for i in range(len(parts), -1, -1):
        x = perms.get('/' + '/'.join(parts[:i]))
        if isinstance(x, dict) and priv in x and (i == len(parts) or x[priv] in (1, True, '1')):
            return True
    return False


def has_any(perms, prefix, priv):
    """Granted on prefix (or above it) or on any path below it, e.g. Datastore.AllocateSpace on /storage/PBS1."""
    return has(perms, prefix, priv) or any(k.startswith(prefix + '/') and isinstance(v, dict) and priv in v for k, v in perms.items())


def backup_storages(c, vm):
    rows = PVE(c).call('GET', '/nodes/%s/storage?content=backup&enabled=1' % q(vm['node']))
    out = []
    for r in rows if isinstance(rows, list) else []:
        sid = str(r.get('storage', ''))
        if STORAGE_ID.fullmatch(sid) and r.get('active', 1) in (1, '1', True):
            out.append(dict(storage=sid, type=clean(r.get('type', ''), 16)))
    return out


def pick_storage(c, storages):
    want = c.get('backup_storage')
    if want:
        return want if any(x['storage'] == want for x in storages) else None
    pbs = [x['storage'] for x in storages if x['type'] == 'pbs']
    return pbs[0] if len(pbs) == 1 else None


def backup_info(c, vm, force=False):
    """Can this VM be backed up now, to which storage, and when was its last backup there."""
    with LOCK:
        hit = BACKUPS.get(vm['vmid'])
        if hit and not force and time.time() - hit[0] < 60:
            return hit[1]
    info = dict(storage=None, storages=[], allowed=False, missing=[], last=None, recent=[], count=0, error=None, verify=None)
    try:
        perms = my_permissions(c)
        if not has(perms, '/vms/%d' % vm['vmid'], 'VM.Backup'):
            info['missing'].append('VM.Backup on /vms')
        sts = backup_storages(c, vm)
        info['storages'] = [x['storage'] for x in sts]
        info['storage'] = pick_storage(c, sts)
        if not sts:
            info['missing'].append('Datastore.AllocateSpace on the PBS storage')
        elif not info['storage']:
            info['error'] = 'Choose the backup storage in Settings' if len(sts) > 1 else None
        if info['storage'] and not has(perms, '/storage/' + info['storage'], 'Datastore.AllocateSpace'):
            info['missing'].append('Datastore.AllocateSpace on /storage/' + info['storage'])
        info['allowed'] = bool(info['storage']) and not info['missing']
        if info['storage']:
            rows = PVE(c).call('GET', '/nodes/%s/storage/%s/content?content=backup&vmid=%d' % (q(vm['node']), q(info['storage']), vm['vmid']))
            found = []
            for r in rows if isinstance(rows, list) else []:
                if not isinstance(r, dict) or not isinstance(r.get('ctime'), (int, float)) or isinstance(r.get('ctime'), bool):
                    continue
                if r.get('vmid') is not None and str(r.get('vmid')) != str(vm['vmid']):
                    continue
                ver = r.get('verification') if isinstance(r.get('verification'), dict) else {}
                size = r.get('size') if isinstance(r.get('size'), (int, float)) and not isinstance(r.get('size'), bool) else None
                found.append(dict(time=r['ctime'], size=size, notes=clean(r.get('notes', ''), 200).strip() or None,
                                  protected=r.get('protected') in (1, '1', True), verified=clean(ver.get('state', ''), 16) or None))
            found.sort(key=lambda x: x['time'], reverse=True)
            info['last'] = found[0]['time'] if found else None
            info['count'] = len(found)
            info['recent'] = found[:RECENT_BACKUPS]
            if found and not found[0]['verified']:
                info['verify'] = verify_info(c, vm, info['storage'], found[0]['time'])
    except Error as e:
        info['error'] = str(e)
    with LOCK:
        BACKUPS[vm['vmid']] = (time.time(), info)
    return info


def backup_now(host, actor, note='', job=None):
    """vzdump of the VM to the PBS storage (snapshot mode: the VM keeps running)."""
    c = load()
    host, vm, how = resolve(host)
    need(vm is not None, '%s is not linked to a Proxmox VM' % host)
    need(not vm['template'], 'Templates are not backed up from here')
    info = backup_info(c, vm, force=True)
    need(not info['missing'], 'The Proxmox token needs %s. See Settings for the commands.' % ' and '.join(info['missing']))
    need(info['storage'], info['error'] or 'No backup storage found for this token. See Settings for the Proxmox commands.')
    vm_lock(vm)
    try:
        lock = vm_config_lock(c, vm)
        need(not lock, 'VM %d is busy in Proxmox (lock: %s); try again when it finishes' % (vm['vmid'], clean(lock, 32)))
        if job:
            job.update(vmid=vm['vmid'], node=vm['node'], snapshot=info['storage'], percent=None, detail='Starting')
        notes = 'HyperX RMM backup now by %s' % clean(actor, 64) + (' - ' + clean(note, 120) if note else '')
        log('Backup start host=%s vm=%d node=%s storage=%s actor=%s' % (host, vm['vmid'], vm['node'], info['storage'], clean(actor, 64)))
        started = time.time()
        pve = PVE(c)
        upid = pve.call('POST', '/nodes/%s/vzdump' % q(vm['node']), {'vmid': vm['vmid'], 'storage': info['storage'], 'mode': 'snapshot', 'notes-template': notes})

        def progress(lines):
            if job and isinstance(lines, list):
                for ln in reversed(lines):
                    m = PERCENT.search(str((ln or {}).get('t', '')))
                    if m:
                        job.update(percent=min(100, int(m[1])), detail=clean(m[2], 80))
                        break

        def done():
            if vm_config_lock(c, vm):
                return False
            new = backup_info(c, vm, force=True)
            need(new['last'] and new['last'] >= started - 60, 'Proxmox finished but no new backup is listed on %s; check the task log in Proxmox' % info['storage'])
            return True
        pve.wait(vm['node'], upid, done, timeout=BACKUP_TIMEOUT, every=5, progress=progress)
        with LOCK:
            BACKUPS.pop(vm['vmid'], None)
        log('Backup done host=%s vm=%d storage=%s seconds=%d' % (host, vm['vmid'], info['storage'], time.time() - started))
        if job:
            job.update(percent=100, detail='Finished in %s' % dur_text(time.time() - started))
        return dict(host=host, vmid=vm['vmid'], storage=info['storage'])
    finally:
        vm_unlock(vm)


def dur_text(sec):
    m = int(sec // 60)
    return '%d min' % m if m else '%d s' % sec


# ---------------------------------------------------------------------------------------------- verify backup now
# The newest backup of a VM that Proxmox Backup Server never verified can be verified from the device card. Proxmox VE
# cannot start a verification: the backup server token does it, and needs Datastore.Verify on the datastore (or its
# namespace). The connector checks that first and names the privilege and the command that adds it.
PBS_PERMS = {}     # ACL path -> (at, permissions)
PBS_MAP = {'at': 0, 'key': None, 'rows': None}
VERIFYING = set()  # vmids with a verification running
VERIFY_CHECK = re.compile(r'^\s*check (\S+)')
VERIFY_BAD = re.compile(r'fail|error|corrupt|missing', re.I)


def audit_record(action, actor, target, result, detail):
    """The result of Verify Backup Now in the HyperX RMM audit log (the start is recorded by the dashboard)."""
    try:
        import hxaudit
        hxaudit.record('proxmox', action, actor, '', target, result, detail)
    except Exception:
        pass


def pbs_storage(c, p, storage):
    """The Proxmox VE backup storage as the backup server sees it: datastore, namespace, and whether it is this server."""
    key = (p['endpoint'], storage)
    with LOCK:
        if PBS_MAP['key'] == key[0] and PBS_MAP['rows'] is not None and time.time() - PBS_MAP['at'] < 300:
            rows = PBS_MAP['rows']
        else:
            rows = None
    if rows is None:
        rows = pbs_storages(c, p)
        with LOCK:
            PBS_MAP.update(at=time.time(), key=key[0], rows=rows)
    return next((s for s in rows if s['storage'] == storage), None)


def pbs_acl_path(store, namespace):
    return '/datastore/' + store + ('/' + namespace.strip('/') if namespace and namespace.strip('/') else '')


def pbs_permissions(p, path, force=False):
    with LOCK:
        hit = PBS_PERMS.get(path)
        if hit and not force and time.time() - hit[0] < 300:
            return hit[1]
    perms = PBS(p).call('GET', '/access/permissions?' + urllib.parse.urlencode({'path': path}))
    perms = perms if isinstance(perms, dict) else {}
    with LOCK:
        PBS_PERMS[path] = (time.time(), perms)
    return perms


def verify_commands(token_id, path):
    user = token_id.partition('!')[0]
    return '\n'.join(['proxmox-backup-manager acl update %s %s --auth-id %s' % (path, VERIFY_ROLE, user),
                      "proxmox-backup-manager acl update %s %s --auth-id '%s'" % (path, VERIFY_ROLE, token_id)])


def verify_info(c, vm, storage, when, force=False):
    """Can the newest backup (never verified) be verified from here? Names a missing privilege and its command."""
    v = dict(time=when, allowed=False, missing=[], command=None, error=None, datastore=None)
    p = pbs_conf(c)
    if not p:
        v['error'] = 'Connect Proxmox Backup Server (Integrations › Proxmox) to verify backups from here'
        return v
    try:
        st = pbs_storage(c, p, storage)
        if not st or not st['ours'] or not st['datastore']:
            v['error'] = 'The backup storage %s is on another backup server than the connected one (%s)' % (storage, p['endpoint'])
            return v
        path = pbs_acl_path(st['datastore'], st['namespace'])
        v['datastore'] = st['datastore']
        if not has(pbs_permissions(p, path, force), path, VERIFY_PRIV):
            v['missing'] = ['%s on %s' % (VERIFY_PRIV, path)]
            v['command'] = verify_commands(p['token_id'], path)
        v['allowed'] = not v['missing']
    except Error as e:
        v['error'] = str(e)
    return v


def verify_now(host, when, actor, job=None):
    """Verify the newest backup of the VM on Proxmox Backup Server, when it was never verified."""
    c = load()
    host, vm, how = resolve(host)
    need(vm is not None, '%s is not linked to a Proxmox VM' % host)
    if job:
        job.update(vmid=vm['vmid'], node=vm['node'], backup=when, percent=None, detail='Checking')
    info = backup_info(c, vm, force=True)
    need(info['storage'] and info['recent'], info['error'] or 'No backup of this VM to verify')
    need(info['recent'][0]['time'] == when, 'A newer backup of this VM is listed now; reload the page and try again')
    need(not info['recent'][0]['verified'], 'This backup was already verified (%s)' % info['recent'][0]['verified'])
    p = pbs_conf(c)
    v = verify_info(c, vm, info['storage'], when, force=True)
    need(not v['missing'], 'The Proxmox Backup Server token needs %s (the %s role). Run on the backup server: %s'
         % (' and '.join(v['missing']), VERIFY_ROLE, v['command'].replace('\n', ' ; ') if v['command'] else ''))
    need(v['allowed'], v['error'] or 'This backup cannot be verified from here')
    st = pbs_storage(c, p, info['storage'])
    btype = 'ct' if vm['type'] == 'lxc' else 'vm'
    label = time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime(when))
    target = '%s (VM %d, backup %s)' % (host, vm['vmid'], label)
    with LOCK:
        need(vm['vmid'] not in VERIFYING, 'A verification of this VM\'s backup is already running')
        VERIFYING.add(vm['vmid'])
    started = time.time()
    try:
        if job:
            job.update(snapshot=info['storage'], detail='Starting')
        pbs = PBS(p)
        files = 0
        try:
            q_ns = ('&ns=' + q(st['namespace'])) if st['namespace'] else ''
            snaps = pbs.call('GET', '/admin/datastore/%s/snapshots?backup-type=%s&backup-id=%d%s' % (q(st['datastore']), btype, vm['vmid'], q_ns))
            row = next((x for x in snaps or [] if isinstance(x, dict) and x.get('backup-time') == when), None)
            names = [f.get('filename') if isinstance(f, dict) else f for f in (row or {}).get('files') or []]
            files = sum(1 for n in names if isinstance(n, str) and n not in ('index.json.blob', 'client.log.blob'))
        except Error:
            pass  # progress then shows the file being checked without a total
        form = {'backup-type': btype, 'backup-id': str(vm['vmid']), 'backup-time': str(int(when)), 'ignore-verified': 'false'}
        if st['namespace']:
            form['ns'] = st['namespace']
        log('Verify start host=%s vm=%d store=%s backup=%d actor=%s' % (host, vm['vmid'], st['datastore'], when, clean(actor, 64)))
        upid = str(pbs.call('POST', '/admin/datastore/%s/verify' % q(st['datastore']), form))
        need(upid.startswith('UPID:'), 'Proxmox Backup Server did not start the verification')
        end = time.monotonic() + VERIFY_TIMEOUT
        status = None
        lines = []
        while time.monotonic() < end:
            time.sleep(VERIFY_EVERY)
            try:
                lines = [str((x or {}).get('t', '')) for x in pbs.call('GET', '/nodes/localhost/tasks/%s/log?start=0&limit=1000' % q(upid)) or []]
            except Error:
                pass
            checked = [m[1] for m in (VERIFY_CHECK.match(x) for x in lines) if m]
            if job and checked:
                n = len(checked)
                job.update(percent=min(99, int(100 * (n - 1) / files)) if files >= n else None,
                           detail=clean('Checking %s' % checked[-1] + (' (%d of %d)' % (n, files) if files >= n else ''), 80))
            st_ = pbs.call('GET', '/nodes/localhost/tasks/%s/status' % q(upid))
            if isinstance(st_, dict) and st_.get('status') == 'stopped':
                status = str(st_.get('exitstatus') or '')
                break
        need(status is not None, 'The verification did not finish within %d hours; check the task in Proxmox Backup Server' % (VERIFY_TIMEOUT // 3600))
        with LOCK:
            BACKUPS.pop(vm['vmid'], None)
        took = dur_text(time.time() - started)
        if status != 'OK' and not status.startswith('WARNINGS'):
            why = next((clean(x, 160).strip() for x in reversed(lines) if VERIFY_BAD.search(x) and 'please check the log' not in x), '')
            log('Verify failed host=%s vm=%d status=%s' % (host, vm['vmid'], clean(status, 120)))
            audit_record('backup.verify', clean(actor, 64), target, 'failed', {'datastore': st['datastore'], 'status': clean(status, 160), 'seconds': int(time.time() - started)})
            raise Error('The backup of %s failed verification: %s%s. See the verify task in Proxmox Backup Server.' % (label, clean(status, 160), ' (' + why + ')' if why else ''))
        log('Verify done host=%s vm=%d seconds=%d' % (host, vm['vmid'], time.time() - started))
        audit_record('backup.verify', clean(actor, 64), target, 'ok', {'datastore': st['datastore'], 'status': clean(status, 160), 'seconds': int(time.time() - started)})
        if job:
            job.update(percent=100, detail='Verified OK in %s' % took + (' (%s)' % clean(status, 60) if status != 'OK' else ''))
        return dict(host=host, vmid=vm['vmid'], verified='ok')
    except Error as e:
        if 'failed verification' not in str(e):
            audit_record('backup.verify', clean(actor, 64), target, 'error', {'error': clean(e, 200)})
        raise
    finally:
        with LOCK:
            VERIFYING.discard(vm['vmid'])


# ---------------------------------------------------------------------------------------------- one token, every feature
# HyperX RMM asks once for one Proxmox VE token and once for one Proxmox Backup Server token. Each gets ONE role that
# covers every Proxmox feature, so adding a feature never means a second token. The wizard shows these commands.
ROLE = 'HyperXRMM'
PVE_USER = 'hyperx-rmm@pve'
PVE_TOKEN = PVE_USER + '!rmm'
PBS_USER = 'hyperx-rmm@pbs'
PBS_TOKEN = PBS_USER + '!rmm'
PBS_PORT = 8007


def guest_privs(major):
    return ('VM.Monitor',) if major < 9 else ('VM.GuestAgent.Audit', 'VM.GuestAgent.Unrestricted')


def features(major):
    """(key, what it does, [(privilege, ACL path it is checked on)])."""
    return [
        ('inventory', 'VM status, VM badges, cluster, HA, replication and host graphs', [('Sys.Audit', '/'), ('VM.Audit', '/vms')]),
        ('snapshots', 'Snapshots: take, delete, delete all, before patching', [('VM.Snapshot', '/vms')]),
        ('backup', 'Backup now, recent backups and backup compliance', [('VM.Backup', '/vms'), ('Datastore.Audit', '/storage'), ('Datastore.AllocateSpace', '/storage')]),
        ('install', 'Install Agent through the QEMU guest agent', [(p, '/vms') for p in guest_privs(major)]),
        ('migrate', 'Rolling node maintenance (moves VMs between nodes)', [('VM.Migrate', '/vms')]),
        ('networks', 'SDN zones and VNets on Networks & VLANs (bridges and guest NICs need only the inventory)', [('SDN.Audit', '/sdn')]),
    ]


def role_privs(major):
    out = []
    for _, _, privs in features(major):
        out += [p for p, _ in privs if p not in out]
    return out


def pve_commands(major, token_id=None):
    """Proxmox VE shell commands: create everything (first time) and bring an existing role up to date."""
    privs = ','.join(role_privs(major))
    t = token_id or PVE_TOKEN
    user, _, name = t.partition('!')
    return dict(
        create='\n'.join(['pveum role add %s -privs "%s"' % (ROLE, privs),
                          'pveum user add %s --comment "HyperX RMM"' % user,
                          'pveum acl modify / -user %s -role %s' % (user, ROLE),
                          'pveum user token add %s %s --privsep 0 --comment "HyperX RMM"' % (user, name)]),
        update='\n'.join(['pveum role modify %s -privs "%s"' % (ROLE, privs),
                          'pveum acl modify / -user %s -role %s' % (user, ROLE),
                          "pveum acl modify / -token '%s' -role %s" % (t, ROLE)]),
        role=ROLE, privileges=privs, path='/', user=user, token=t)


def pbs_commands(token_id=None):
    t = token_id or PBS_TOKEN
    user, _, name = t.partition('!')
    return dict(
        create='\n'.join(['proxmox-backup-manager user create %s --comment "HyperX RMM"' % user,
                          'proxmox-backup-manager acl update / Audit --auth-id %s' % user,
                          'proxmox-backup-manager user generate-token %s %s' % (user, name),
                          "proxmox-backup-manager acl update / Audit --auth-id '%s'" % t]),
        update='\n'.join(['proxmox-backup-manager acl update / Audit --auth-id %s' % user,
                          "proxmox-backup-manager acl update / Audit --auth-id '%s'" % t]),
        role='Audit', privileges='Datastore.Audit,Sys.Audit', path='/', user=user, token=t,
        verify=verify_commands(t, '/datastore/DATASTORE'), verify_role=VERIFY_ROLE, verify_privilege=VERIFY_PRIV)


def feature_report(perms, major):
    out = []
    for key, label, privs in features(major):
        missing = [p for p, path in privs if not (has_any(perms, path, p) if path == '/storage' else has(perms, path, p))]
        out.append(dict(key=key, label=label, ok=not missing, missing=missing))
    return out


def granted(perms):
    g = set()
    for privs in perms.values():
        if isinstance(privs, dict):
            g |= set(privs)
    return g


def major_of(version):
    try:
        return int(str(version).split('.')[0])
    except ValueError:
        return 9


def parse_endpoints(raw, port):
    eps = raw if isinstance(raw, list) else [x for x in re.split(r'[\s,]+', str(raw or '')) if x]
    eps = [re.sub(r'^https://', '', str(x)).rstrip('/') for x in eps]
    return [x if ':' in x else '%s:%d' % (x, port) for x in eps]


def trust_endpoints(eps, trust, old_pins, known):
    """Pin certificates that are not publicly trusted, once the administrator confirmed their fingerprint.
    Returns (pins, unknown, offline)."""
    pins, unknown, offline = {}, [], []
    for ep in eps:
        try:
            if verified_by_ca(ep):
                continue
            fp = fingerprint(ep)
        except OSError as e:
            offline.append('%s (%s)' % (ep, clean(e, 100)))
            continue
        if trust.get(ep) == fp or (old_pins.get(ep) == fp and known):
            pins[ep] = fp
        else:
            unknown.append(dict(endpoint=ep, fingerprint=fp))
    return pins, unknown, offline


# ---------------------------------------------------------------------------------------------- Proxmox VE setup
def permissions(pve):
    p = pve.call('GET', '/access/permissions')
    return p if isinstance(p, dict) else {}


def cluster_nodes(pve):
    """The cluster's nodes as HyperX RMM records them: name, address, online (also for a single node)."""
    rows = pve.call('GET', '/cluster/status')
    out = []
    for r in rows if isinstance(rows, list) else []:
        if isinstance(r, dict) and r.get('type') == 'node' and isinstance(r.get('name'), str):
            out.append(dict(name=clean(r['name'], 63), ip=clean(r.get('ip', ''), 45) or None, online=r.get('online') in (1, '1', True)))
    name = next((clean(r.get('name', ''), 63) for r in rows if isinstance(r, dict) and r.get('type') == 'cluster'), None) if isinstance(rows, list) else None
    return sorted(out, key=lambda x: x['name']), name


def setup(d, actor):
    c = load()
    token_id = str(d.get('token_id', '')).strip()
    secret = str(d.get('secret', '')).strip()
    if not secret and c.get('token_id') == token_id:
        secret = c.get('secret', '')  # re-confirming certificates without retyping the secret
    need(TOKEN_ID.fullmatch(token_id), 'Token ID must look like %s (user@realm!token)' % PVE_TOKEN)
    need(SECRET.fullmatch(secret), 'Secret must be the token value Proxmox showed (8-4-4-4-12 hex characters)')
    eps = parse_endpoints(d.get('endpoints') or c.get('endpoints') or DEFAULT_ENDPOINTS, 8006)
    need(1 <= len(eps) <= 8 and all(ENDPOINT.fullmatch(x) for x in eps), 'Enter 1-8 Proxmox VE node addresses like pve1.example.com or 192.0.2.10')
    trust = d.get('trust') if isinstance(d.get('trust'), dict) else {}
    pins, unknown, offline = trust_endpoints(eps, trust, c.get('pins') or {}, bool(c.get('token_id')))
    need(len(offline) < len(eps), 'Cannot reach any Proxmox VE node from the HyperX RMM server: ' + '; '.join(offline))
    if unknown:
        return dict(ok=False, confirm=unknown)
    trial = dict(token_id=token_id, secret=secret, endpoints=eps, pins=pins)
    pve = PVE(trial)
    version = clean((pve.call('GET', '/version') or {}).get('version', ''), 32)
    major = major_of(version)
    perms = permissions(pve)
    report = feature_report(perms, major)
    core = report[0]
    need(core['ok'], 'The token is missing %s, which everything else needs. Run the commands in step 2 (as they are, '
                     'or "Fix the role" if the role exists), then test again.' % ', '.join(core['missing']))
    rows = pve.call('GET', '/cluster/resources?type=vm')
    need(isinstance(rows, list), 'Unexpected answer from Proxmox')
    nodes, cluster = cluster_nodes(pve)
    extra = sorted(p for p in TOO_MUCH if p in granted(perms))
    if d.get('save') is False:  # test only: the wizard shows the result before saving
        return dict(ok=True, tested=True, version=version, features=report, nodes=nodes, cluster=cluster, offline=offline or None,
                    vms=sum(isinstance(r, dict) and r.get('type') in ('qemu', 'lxc') for r in rows), too_much=extra,
                    commands=pve_commands(major, token_id))
    with LOCK:
        PERMS.update(at=0, data=None)
        BACKUPS.clear()
    c.update(trial, configured_by=clean(actor, 64), configured_at=time.time(), pve_version=version, nodes=nodes, cluster=cluster)
    c.setdefault('overrides', {})
    c.setdefault('keep', DEFAULT_KEEP)
    c.setdefault('cleanup', DEFAULT_CLEANUP)
    c.setdefault('schema', 2)
    c.setdefault('prepatch', True)
    save(c)
    with LOCK:
        CACHE.update(at=0, rows=None)
        SNAPS.clear()
    log('Proxmox VE connected token=%s endpoints=%s actor=%s' % (token_id, ','.join(eps), clean(actor, 64)))
    return dict(ok=True, version=version, vms=sum(isinstance(r, dict) and r.get('type') in ('qemu', 'lxc') for r in rows), too_much=extra,
                features=report, nodes=nodes, cluster=cluster, offline=offline or None, commands=pve_commands(major, token_id),
                warning=('This token can do more than HyperX RMM needs (%s). Use a dedicated user and token with only the %s role.' % (', '.join(extra), ROLE)) if extra else None)


# ---------------------------------------------------------------------------------------------- Proxmox Backup Server
def pbs_conf(c):
    p = c.get('pbs')
    return p if isinstance(p, dict) and p.get('token_id') and p.get('secret') and p.get('endpoint') else None


class PBS:
    def __init__(self, p, timeout=20):
        self.p = p
        self.timeout = timeout

    def call(self, method, path, form=None):
        h, port = split(self.p['endpoint'])
        conn = PinnedHTTPS(h, port, self.p.get('pin'), self.timeout)
        try:
            headers = {'Authorization': 'PBSAPIToken=%s:%s' % (self.p['token_id'], self.p['secret']), 'Accept': 'application/json'}
            body = None
            if form is not None:
                body = urllib.parse.urlencode(form).encode()
                headers['Content-Type'] = 'application/x-www-form-urlencoded'
            conn.request(method, '/api2/json' + path, body=body, headers=headers)
            r = conn.getresponse()
            raw = r.read(24 * 1024 * 1024 + 1)
            need(len(raw) <= 24 * 1024 * 1024, 'Proxmox Backup Server answer too large')
            if r.status == 401:
                raise Error('Proxmox Backup Server refused the API token (401). Check the token ID and secret.')
            if r.status == 403:
                if method != 'GET':
                    raise Error('The Proxmox Backup Server token lacks permission for this (403: %s).' % clean(r.reason, 120))
                raise Error('The Proxmox Backup Server token lacks permission for this (403). Give it the Audit role on /.')
            if r.status >= 400:
                try:
                    msg = json.loads(raw).get('message') or r.reason
                except ValueError:
                    msg = r.reason
                raise Error('Proxmox Backup Server: %s' % clean(msg, 200).strip())
            return json.loads(raw).get('data')
        except (OSError, ssl.SSLError, http.client.HTTPException, ValueError) as e:
            raise Error('Proxmox Backup Server %s did not answer (%s)' % (self.p['endpoint'], clean(e, 160)))
        finally:
            conn.close()


def addresses(host):
    try:
        return {r[4][0] for r in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)}
    except OSError:
        return set()


def pbs_storages(c, p):
    """Proxmox VE storages of type pbs that point at this Proxmox Backup Server (by name or address)."""
    if not configured(c):
        return []
    rows = PVE(c).call('GET', '/storage')
    host = split(p['endpoint'])[0].lower()
    mine = addresses(host) | {host}
    out = []
    for s in rows if isinstance(rows, list) else []:
        if not isinstance(s, dict) or s.get('type') != 'pbs' or s.get('disable') in (1, '1', True):
            continue
        server = str(s.get('server', '')).lower()
        same = server == host or bool(addresses(server) & mine)
        out.append(dict(storage=clean(s.get('storage', ''), 64), server=clean(server, 253), datastore=clean(s.get('datastore', ''), 64),
                        namespace=clean(s.get('namespace', ''), 200) or '', ours=same))
    return out


def pbs_setup(d, actor):
    c = load()
    old = c.get('pbs') if isinstance(c.get('pbs'), dict) else {}
    token_id = str(d.get('token_id', '')).strip()
    secret = str(d.get('secret', '')).strip()
    if not secret and old.get('token_id') == token_id:
        secret = old.get('secret', '')
    need(TOKEN_ID.fullmatch(token_id), 'Token ID must look like %s (user@realm!token)' % PBS_TOKEN)
    need(SECRET.fullmatch(secret), 'Secret must be the token value Proxmox Backup Server showed (8-4-4-4-12 hex characters)')
    eps = parse_endpoints(d.get('endpoint') or old.get('endpoint') or '', PBS_PORT)
    need(len(eps) == 1 and ENDPOINT.fullmatch(eps[0]), 'Enter the Proxmox Backup Server address, like pbs.example.com or 192.0.2.20')
    ep = eps[0]
    trust = d.get('trust') if isinstance(d.get('trust'), dict) else {}
    pins, unknown, offline = trust_endpoints([ep], trust, {old.get('endpoint'): old.get('pin')} if old.get('pin') else {}, bool(old.get('token_id')))
    need(not offline, 'Cannot reach the Proxmox Backup Server from the HyperX RMM server: ' + '; '.join(offline))
    if unknown:
        return dict(ok=False, confirm=unknown)
    trial = dict(endpoint=ep, token_id=token_id, secret=secret, pin=pins.get(ep))
    pbs = PBS(trial)
    version = clean((pbs.call('GET', '/version') or {}).get('version', ''), 32)
    perms = pbs.call('GET', '/access/permissions?' + urllib.parse.urlencode({'path': '/'}))
    perms = perms if isinstance(perms, dict) else {}
    missing = [x for x in ('Datastore.Audit', 'Sys.Audit') if not has(perms, '/', x)]
    need(not missing, 'The Proxmox Backup Server token is missing %s on /. Run the commands in this step (the Audit role '
                      'for both the user and the token), then test again.' % ' and '.join(missing))
    stores = pbs.call('GET', '/admin/datastore')
    stores = sorted(clean(x.get('store', ''), 64) for x in stores if isinstance(x, dict) and x.get('store')) if isinstance(stores, list) else []
    extra = sorted(x for x in ('Datastore.Modify', 'Datastore.Prune', 'Permissions.Modify', 'Sys.Modify', 'Sys.PowerManagement') if any(isinstance(v, dict) and x in v for v in perms.values()))
    try:
        mapped = pbs_storages(c, trial)
    except Error:
        mapped = []
    result = dict(ok=True, version=version, datastores=stores, storages=mapped, too_much=extra,
                  warning=('This token can do more than HyperX RMM needs (%s). Give it only the Audit role.' % ', '.join(extra)) if extra else None)
    if d.get('save') is False:
        return dict(result, tested=True)
    c['pbs'] = dict(trial, version=version, datastores=stores, configured_by=clean(actor, 64), configured_at=time.time())
    ours = [s['storage'] for s in mapped if s['ours']]
    if not c.get('backup_storage') and len(ours) == 1:
        c['backup_storage'] = ours[0]  # Backup now goes to the storage that points at this server
    save(c)
    with LOCK:
        BACKUPS.clear()
        PBS_PERMS.clear()
        PBS_MAP.update(at=0, rows=None)
    log('Proxmox Backup Server connected token=%s endpoint=%s actor=%s' % (token_id, ep, clean(actor, 64)))
    return result


def pbs_forget(actor):
    c = load()
    c.pop('pbs', None)
    save(c)
    with LOCK:
        BACKUPS.clear()
        PBS_PERMS.clear()
        PBS_MAP.update(at=0, rows=None)
    log('Proxmox Backup Server token removed from HyperX RMM actor=%s' % clean(actor, 64))
    return dict(ok=True)


# ---------------------------------------------------------------------------------------------- read-only relay
# The dashboard collector (root) reads cluster, HA, replication, host, storage and backup data through these
# paths only. Nothing here can change anything or read inside a VM; the tokens never leave this service.
_N = r'[A-Za-z0-9][A-Za-z0-9.-]{0,62}'
READ = {
    'pve': [re.compile(x + r'\Z') for x in (
        r'/version', r'/cluster/status', r'/cluster/resources(\?type=vm)?', r'/cluster/replication', r'/cluster/ha/status/(manager_status|current)',
        r'/cluster/ha/(resources|groups)', r'/storage', r'/nodes/%s/(status|replication|disks/zfs|apt/update)' % _N,
        r'/nodes/%s/rrddata\?timeframe=(hour|day)&cf=AVERAGE' % _N, r'/nodes/%s/tasks\?[A-Za-z0-9=&_%%.-]{1,300}' % _N,
        # Node maintenance: active tasks, migration preconditions, guest state and task results.
        r'/cluster/tasks', r'/nodes/%s/qemu/[1-9][0-9]{0,8}/migrate(\?target=%s)?' % (_N, _N), r'/nodes/%s/(qemu|lxc)/[1-9][0-9]{0,8}/status/current' % _N,
        r'/nodes/%s/tasks/UPID:[A-Za-z0-9:._@!-]{1,250}/status' % _N)],
    'pbs': [re.compile(x + r'\Z') for x in (
        r'/version', r'/status/datastore-usage', r'/admin/datastore', r'/admin/datastore/[A-Za-z0-9_.-]{1,64}/snapshots(\?ns=[A-Za-z0-9_%.-]{1,200})?',
        r'/access/permissions\?path=[A-Za-z0-9_%.-]{1,200}')],
}


def read(d, uid):
    need(uid == 0, 'Read queries are for the dashboard collector only')
    target, path = d.get('target'), d.get('path')
    need(target in READ and isinstance(path, str) and any(r.fullmatch(path) for r in READ[target]), 'Path not allowed')
    c = load()
    if target == 'pve':
        need(configured(c), 'Proxmox VE is not connected')
        return dict(data=PVE(c, timeout=10).call('GET', path))
    p = pbs_conf(c)
    need(p, 'Proxmox Backup Server is not connected')
    return dict(data=PBS(p).call('GET', path))


def migrate_guest(d, uid, actor):
    """Node maintenance (root hxcommand only): move one guest to another online node of the cluster. VM.Migrate."""
    need(uid == 0, 'Migrations are started by node maintenance only')
    c = load()
    need(configured(c), 'Proxmox VE is not connected')
    node, target, typ, vmid = d.get('node'), d.get('target'), d.get('type'), d.get('vmid')
    need(isinstance(node, str) and isinstance(target, str) and re.fullmatch(_N, node) and re.fullmatch(_N, target) and node != target, 'Invalid nodes')
    need(typ in ('qemu', 'lxc') and type(vmid) is int and 100 <= vmid <= 999999999, 'Invalid guest')
    pve = PVE(c, timeout=30)
    online = {x.get('name') for x in pve.call('GET', '/cluster/status') if x.get('type') == 'node' and int(x.get('online') or 0)}
    need(node in online and target in online, 'Both nodes must be online')
    guest = next((x for x in pve.call('GET', '/cluster/resources?type=vm') if int(x.get('vmid') or 0) == vmid), None)
    need(guest and guest.get('node') == node and guest.get('type') == typ and not int(guest.get('template') or 0), 'Guest is not on that node')
    form = {'target': target}
    if guest.get('status') == 'running':
        form['online' if typ == 'qemu' else 'restart'] = 1
    if typ == 'qemu' and d.get('local_disks') is True:
        form['with-local-disks'] = 1
    upid = pve.call('POST', '/nodes/%s/%s/%d/migrate' % (q(node), typ, vmid), form)
    log('Migrate %s %d %s -> %s (%s) by %s' % (typ, vmid, node, target, 'online' if form.get('online') else 'restart' if form.get('restart') else 'offline', actor))
    return dict(upid=str(upid))


def status():
    c = load()
    p = pbs_conf(c)
    major = major_of(c.get('pve_version', '9'))
    out = dict(version=VERSION, configured=configured(c), endpoints=c.get('endpoints', DEFAULT_ENDPOINTS), token_id=c.get('token_id'),
               pinned=sorted((c.get('pins') or {}).keys()), keep=c.get('keep', DEFAULT_KEEP), prepatch=c.get('prepatch', True), cleanup=c.get('cleanup', DEFAULT_CLEANUP), backup_storage=c.get('backup_storage'),
               overrides=c.get('overrides', {}), configured_at=c.get('configured_at'), configured_by=c.get('configured_by'),
               pve_version=c.get('pve_version'), nodes=c.get('nodes') or [], cluster=c.get('cluster'), backup_exclude=c.get('backup_exclude') or [],
               commands=pve_commands(major, c.get('token_id')), pbs_commands=pbs_commands(p['token_id'] if p else None),
               pbs=dict(configured=bool(p), endpoint=(p or {}).get('endpoint') or (c.get('pbs') or {}).get('endpoint'), token_id=(p or {}).get('token_id'),
                        pinned=bool((p or {}).get('pin')), version=(p or {}).get('version'), datastores=(p or {}).get('datastores') or [],
                        configured_at=(p or {}).get('configured_at'), configured_by=(p or {}).get('configured_by')))
    return out


def features_now():
    """The wizard's summary: what the saved Proxmox VE token can do right now."""
    c = load()
    need(configured(c), 'Connect Proxmox VE first')
    major = major_of(c.get('pve_version', '9'))
    return dict(features=feature_report(my_permissions(c, True), major), commands=pve_commands(major, c.get('token_id')))


def settings(d, actor):
    c = load()
    need(configured(c), 'Connect Proxmox first')
    if 'keep' in d:
        k = d['keep']
        need(isinstance(k, int) and not isinstance(k, bool) and 1 <= k <= 10, 'Keep between 1 and 10 pre-patch snapshots')
        c['keep'] = k
    if 'prepatch' in d:
        need(isinstance(d['prepatch'], bool), 'Invalid value')
        c['prepatch'] = d['prepatch']
    if 'backup_storage' in d:
        b = d['backup_storage']
        need(b in (None, '') or (isinstance(b, str) and STORAGE_ID.fullmatch(b)), 'Invalid storage name')
        c['backup_storage'] = b or None
        with LOCK:
            BACKUPS.clear()
    if 'backup_exclude' in d:
        x = d['backup_exclude']
        need(isinstance(x, list) and len(x) <= 500 and all(isinstance(v, int) and not isinstance(v, bool) and 0 < v < 1000000000 for v in x),
             'Excluded VMs must be a list of VM IDs')
        c['backup_exclude'] = sorted(set(x))
    if 'cleanup' in d:
        m = d['cleanup']
        need(isinstance(m, int) and not isinstance(m, bool) and 0 <= m <= 10080, 'Delete after 0 (never) to 10080 minutes')
        c['cleanup'] = m
    save(c)
    log('Proxmox settings keep=%s prepatch=%s cleanup=%s actor=%s' % (c.get('keep'), c.get('prepatch'), c.get('cleanup'), clean(actor, 64)))
    return status()


def link(d, actor):
    c = load()
    need(configured(c), 'Connect Proxmox first')
    host = str(d.get('host', '')).upper()
    need(HOST.fullmatch(host), 'Invalid host name')
    v = d.get('vmid')
    o = c.setdefault('overrides', {})
    if v in (None, 'auto'):
        o.pop(host, None)
    else:
        need(isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 999999999, 'Invalid VM ID')
        if v:
            need(any(r['vmid'] == v for r in inventory(True) or []), 'VM %d not found in Proxmox' % v)
        o[host] = v
    save(c)
    log('Proxmox link host=%s vmid=%s actor=%s' % (host, v, clean(actor, 64)))
    return dict(ok=True)


def forget(actor):
    c = load()
    for k in ('token_id', 'secret', 'pins'):
        c.pop(k, None)
    save(c)
    with LOCK:
        CACHE.update(at=0, rows=None)
        SNAPS.clear()
    log('Proxmox token removed from HyperX RMM actor=%s' % clean(actor, 64))
    return dict(ok=True)


# ---------------------------------------------------------------------------------------------- jobs
def start_job(kind, fn, *args):
    j = dict(id=uuid.uuid4().hex, kind=kind, state='running', started=time.time(), ended=None, error=None)
    with LOCK:
        for k in sorted(JOBS, key=lambda k: JOBS[k]['started'])[:-49]:
            JOBS.pop(k)
        JOBS[j['id']] = j

    def run():
        try:
            fn(*args, job=j)
            j['state'] = 'done'
        except Error as e:
            j.update(state='failed', error=str(e))
        except Exception as e:  # never leave a job running forever
            j.update(state='failed', error='Unexpected error: %s' % clean(e, 160))
        j['ended'] = time.time()
        with LOCK:
            CACHE['at'] = 0
    threading.Thread(target=run, daemon=True).start()
    return dict(j)


FLEET = pathlib.Path(os.getenv('HXPX_FLEET', '/var/lib/hyperx-rmm/ops/agent-fleet.json'))


def known_agents():
    """Host names HyperX RMM knows (to hide VMs that already belong to another agent from the link list)."""
    try:
        return {str(a.get('name', '')).upper() for a in json.loads(FLEET.read_text()).get('agents', []) if isinstance(a, dict)}
    except (OSError, ValueError, AttributeError):
        return set()


def vm_detail(host):
    c = load()
    if not configured(c):
        return dict(configured=False)
    host, vm, how = resolve(host)
    rows = inventory() or []
    out = dict(configured=True, host=host, match=how, vm=public_row(vm) if vm else None, prepatch=c.get('prepatch', True), keep=c.get('keep', DEFAULT_KEEP))
    with LOCK:
        out['jobs'] = [dict(j) for j in JOBS.values() if vm and j.get('vmid') == vm['vmid'] and (j['state'] == 'running' or time.time() - (j['ended'] or 0) < 300)]
    out['cleanup'] = c.get('cleanup', DEFAULT_CLEANUP)
    if vm:
        out['backup'] = backup_info(c, vm)
        out['snapshots'] = snapshots(c, vm)
        pend = {x['name']: x for x in pending_load() if x.get('vmid') == vm['vmid']}
        for sn in out['snapshots']:
            x = pend.get(sn['name'])
            if x:
                sn['auto_delete'] = x.get('delete_at')
                sn['auto_reason'] = x.get('reason')
                sn['auto_error'] = x.get('error')
    else:
        agents = known_agents()
        linked = {r['vmid'] for h, (r, _) in match(rows, c.get('overrides')).items() if r and (h in agents or h in (c.get('overrides') or {}))}
        out['candidates'] = [dict(vmid=r['vmid'], name=r['name'], node=r['node'], type=r['type']) for r in sorted(rows, key=lambda r: r['vmid']) if not r['template'] and r['vmid'] not in linked][:300]
    return out


def snap_counts(c, vmlist):
    """Snapshot count per VM for the All Devices list. Proxmox has no cluster-wide snapshot list, so each linked VM's
    list is fetched at most every SNAP_SECONDS, SNAP_PARALLEL at a time, and only while someone has the list open."""
    now = time.time()
    with LOCK:
        todo = [vm for vm in vmlist if now - SNAPS.get(vm['vmid'], {}).get('at', 0) >= SNAP_SECONDS]
    def one(vm):
        try:
            sn = snapshots(c, vm)
            rec = dict(count=len(sn), newest=sn[0]['name'] if sn else None, newest_time=sn[0]['time'] if sn else None, error=None)
        except Exception as e:
            with LOCK:
                rec = dict(SNAPS.get(vm['vmid']) or dict(count=None, newest=None, newest_time=None))
            rec['error'] = clean(str(e), 120)
        rec['at'] = time.time()
        with LOCK:
            SNAPS[vm['vmid']] = rec
    for i in range(0, len(todo), SNAP_PARALLEL):
        ts = [threading.Thread(target=one, args=(vm,), daemon=True) for vm in todo[i:i + SNAP_PARALLEL]]
        for t in ts:
            t.start()
        for t in ts:
            t.join(30)
    with LOCK:
        return {vm['vmid']: dict(SNAPS.get(vm['vmid']) or {}) for vm in vmlist}


def vms():
    c = load()
    if not configured(c):
        return dict(configured=False, hosts={})
    rows = inventory()
    matched = match(rows, c.get('overrides'))
    agents = known_agents()
    linked = {vm['vmid']: vm for h, (vm, how) in matched.items() if vm and (h in agents or how == 'manual')}
    counts = snap_counts(c, list(linked.values()))
    hosts = {}
    for h, (vm, how) in matched.items():
        hosts[h] = dict(match=how, vmid=vm['vmid'] if vm else None, node=vm['node'] if vm else None, status=vm['status'] if vm else None,
                        type=vm['type'] if vm else None, lock=vm['lock'] if vm else None)
        sc = counts.get(vm['vmid']) if vm else None
        if sc:
            hosts[h].update(snapshots=sc.get('count'), snapshot_newest=sc.get('newest'), snapshot_time=sc.get('newest_time'),
                            snapshot_error=sc.get('error'), snapshot_checked=sc.get('at'))
    out = dict(configured=True, sampled=CACHE['at'], hosts=hosts, total=len(rows), refresh=SNAP_SECONDS)
    out['unmanaged'] = GUEST.summary(c, rows, matched, agents)  # 1.4.0: VMs without the agent (Install Agent)
    return out


def handle(d, peer_uid):
    need(isinstance(d, dict), 'Invalid request')
    a = d.get('action')
    actor = clean(d.get('actor') or ('uid %d' % peer_uid), 64)
    if a == 'status':
        return status()
    if a == 'vms':
        return vms()
    if a == 'vm':
        return vm_detail(d.get('host'))
    if a == 'read':
        return read(d, peer_uid)
    if a == 'migrate':
        return migrate_guest(d, peer_uid, actor)
    if a == 'features':
        return features_now()
    if a == 'health':
        return HEALTH.report(d.get('force') is True)
    if a == 'networks':
        return NET.report(d.get('force') is True)
    if a == 'unifi_facts':
        return NET.unifi_save(d, peer_uid)
    if a == 'net_label':
        return NET.set_label(d, actor)
    if a == 'manage':
        return MANAGE.status()
    if a == 'zfs_candidates':
        return MANAGE.candidates()
    if a == 'cluster_plan':
        return MANAGE.plan(d)
    if a in MANAGE.ACTIONS:
        return MANAGE.handle(a, d, actor)
    if a == 'pbs_setup':
        return pbs_setup(d, actor)
    if a == 'pbs_forget':
        return pbs_forget(actor)
    if a == 'job':
        with LOCK:
            j = JOBS.get(str(d.get('id')))
        need(j is not None, 'Unknown job')
        return dict(j)
    # 1.4.0 Install Agent travels as {'action': 'snapshot', 'guest': ...} for the same reason as Backup now below.
    if a == 'guest' or (a == 'snapshot' and isinstance(d.get('guest'), str)):
        return GUEST.handle(d, actor)
    # Backup now travels as {'action': 'snapshot', 'backup': true}: the Ops relay passes it unchanged.
    if a == 'backup' or (a == 'snapshot' and d.get('backup') is True):
        note = clean(d.get('note', ''), 120)
        resolve(d.get('host'))
        return start_job('backup', lambda h, a2, n, job: backup_now(h, a2, n, job=job), d.get('host'), actor, note)
    if a == 'verify':
        when = d.get('time')
        need(type(when) is int and 0 < when < 2 ** 40, 'Name the backup to verify')
        resolve(d.get('host'))
        return start_job('verify', lambda h, w, a2, job: verify_now(h, w, a2, job=job), d.get('host'), when, actor)
    if a == 'snapshot':
        note = clean(d.get('note', ''), 160)
        if d.get('wait'):
            return take(d.get('host'), actor, note)
        resolve(d.get('host'))
        return start_job('snapshot', lambda h, a2, n, job: take(h, a2, n, job=job), d.get('host'), actor, note)
    if a == 'delete' and d.get('all') is True:
        expect = d.get('names')
        need(isinstance(expect, list) and 1 <= len(expect) <= 200 and all(isinstance(n, str) and PVE_SNAPNAME.fullmatch(n) for n in expect), 'Nothing to delete')
        resolve(d.get('host'))
        return start_job('delete', lambda h, e, a2, job: remove_all(h, 'all', e, a2, job=job), d.get('host'), expect, actor)
    if a == 'delete':
        need(isinstance(d.get('name'), str) and SNAP_OURS.fullmatch(d['name']), 'Only snapshots made by HyperX RMM (hx-… or hxpre-…) can be deleted here')
        resolve(d.get('host'))
        return start_job('delete', lambda h, n, a2, job: remove(h, n, a2, job=job), d.get('host'), d.get('name'), actor)
    if a == 'prepatch':
        rc, msg = prepatch(d.get('host'), actor)
        return dict(code=rc, message=msg)
    if a == 'postpatch':
        rc, msg = postpatch(d.get('host'), d.get('state'), actor)
        return dict(code=rc, message=msg)
    if a == 'cleanup':
        return dict(results=cleanup_once())
    if a == 'setup':
        return setup(d, actor)
    if a == 'settings':
        return settings(d, actor)
    if a == 'link':
        return link(d, actor)
    if a == 'forget':
        return forget(actor)
    raise Error('Unknown action')


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


class Handler(socketserver.StreamRequestHandler):
    timeout = 900

    def handle(self):
        try:
            cred = self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
            uid = int.from_bytes(cred[4:8], sys.byteorder)
        except OSError:
            uid = -1
        try:
            line = self.rfile.readline(64 * 1024)
            r = handle(json.loads(line), uid)
        except Error as e:
            r = dict(error=str(e))
        except ValueError:
            r = dict(error='Invalid request')
        except Exception as e:
            log('Internal error: %r' % e)
            r = dict(error='Internal error in the Proxmox connector; see journalctl -u hxproxmox')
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
        os.chown(SOCK, -1, grp.getgrnam(os.getenv('HXPX_GROUP', 'hxops-proxmox')).gr_gid)
    except (KeyError, PermissionError):
        pass
    os.chmod(SOCK, 0o660)
    migrate()
    threading.Thread(target=cleaner, daemon=True).start()
    log('HyperX RMM Proxmox connector %s listening on %s' % (VERSION, SOCK))
    srv.serve_forever()


# ---------------------------------------------------------------------------------------------- client
def request(d, timeout=900):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect(SOCK)
        s.sendall(json.dumps(d).encode() + b'\n')
        with s.makefile('rb') as f:
            return json.loads(f.readline(8 * 1024 * 1024))


def cli(argv):
    if not argv or argv[0] in ('-h', '--help'):
        print(__doc__.strip())
        return 0
    a = argv[0]
    if a == 'serve':
        serve()
        return 0
    try:
        if a in ('status', 'vms'):
            r = request({'action': a})
        elif a == 'vm' and len(argv) == 2:
            r = request({'action': 'vm', 'host': argv[1]})
        elif a == 'snapshot' and len(argv) >= 2:
            note = argv[argv.index('--note') + 1] if '--note' in argv else ''
            r = request({'action': 'snapshot', 'host': argv[1], 'wait': True, 'note': note, 'actor': 'root (command line)'})
        elif a == 'prepatch' and len(argv) == 2:
            r = request({'action': 'prepatch', 'host': argv[1], 'actor': 'root (command line)'})
            print(r.get('message', r.get('error', '')))
            return r.get('code', 1)
        elif a == 'postpatch' and len(argv) == 3:
            r = request({'action': 'postpatch', 'host': argv[1], 'state': argv[2], 'actor': 'root (command line)'}, 60)
            print(r.get('message', r.get('error', '')))
            return 0 if 'message' in r else 1
        elif a == 'read' and len(argv) == 3:
            r = request({'action': 'read', 'target': argv[1], 'path': argv[2]}, 60)
        elif a == 'cleanup':
            r = request({'action': 'cleanup'})
        elif a == 'map' and len(argv) == 3:
            v = {'auto': 'auto', 'none': 0}.get(argv[2])
            r = request({'action': 'link', 'host': argv[1], 'vmid': v if v is not None else int(argv[2]), 'actor': 'root (command line)'})
        else:
            print(__doc__.strip())
            return 2
    except (OSError, ValueError) as e:
        print('Proxmox connector not reachable: %s' % e)
        return 3
    print(json.dumps(r, indent=1))
    return 1 if r.get('error') else 0


def _load_guest(name='hxguest'):
    spec = importlib.util.spec_from_file_location(name, pathlib.Path(__file__).resolve().with_name(name + '.py'))
    m = importlib.util.module_from_spec(spec)
    saved, sys.dont_write_bytecode = sys.dont_write_bytecode, True  # no __pycache__ in /opt/hyperx-rmm/proxmox
    try:
        spec.loader.exec_module(m)
    finally:
        sys.dont_write_bytecode = saved
    m.init(_Self())
    return m


class _Self:
    """This module as hxguest sees it (also when loaded under another name, as the tests do)."""

    def __getattr__(self, k):
        return globals()[k]


GUEST = _load_guest()
HEALTH = _load_guest('hxpvehealth')  # health checks, ZFS and cluster analysis (read-only)
NET = _load_guest('hxpvenet')        # networks, VLANs, guest NICs, UniFi cross-check
MANAGE = _load_guest('hxpvemanage')  # ZFS, VLAN (SDN) changes with the management token; cluster wizards


if __name__ == '__main__':
    sys.exit(cli(sys.argv[1:]))
