"""HX FILE BACKUP 1.0 and HX IMAGE BACKUP 1.0: endpoint file backup and full-machine images, served by hxcommand
under /updates/command/file-backup/.

The device page's Backup tab (src/ops/web/filebackup.js) reads and changes everything here:
  GET  api/state?host=NAME     the device's plan, recovery points, runs, storage targets, what the person may do
  GET  api/state               storage targets and every plan the role may see, with its last run (Backups › Device backups)
  POST api/target, api/target_delete, api/plan, api/plan_delete       server-wide settings (permission Settings)
  POST api/run, api/test, api/restore                                 on one device (permission File backup)
  POST api/restore with "to"                                          files of one device onto another (File backup on both)
  POST api/cancel                                                     stop a run (permission File backup)
  POST api/image_plan, api/image_plan_delete                          image plans (permission Settings)
  POST api/image_run, api/image_test, api/image_kit                   on one device (permission File backup)

Runs go to the Remote broker's action socket (root only), exactly like Patch Center's patching actions; the scheduler
here starts the plans that are due every 30 seconds. See src/common/hxfilebackup.py for the whole picture.
"""
import json, socket, threading, time, traceback, urllib.parse

import hxfilebackup as HX
import hximagebackup as IM

C = None                     # the hxcommand module
ACTOR = 'File backup'
TICK = 30
LOCK = threading.Lock()
SOCKS = {}                   # run id -> broker socket (closing it stops the script on the device)
CANCELLED = set()
STOP = threading.Event()
LAST = {'tick': None, 'error': None}


class BrokerError(RuntimeError):
    pass


def log(msg):
    print('File backup: ' + msg, flush=True)


# ---------------------------------------------------------------------------------------------- broker
def broker_run(req, timeout, rid, path=None):
    """One script run through the Remote broker's action socket; its answer. BrokerError when it did not run."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    with LOCK:
        SOCKS[rid] = s
    try:
        s.settimeout(timeout); s.connect(path or C.patch_center.ACTION_SOCKET)
        s.sendall(json.dumps(req).encode() + b'\n'); buf = b''
        while not buf.endswith(b'\n'):
            b = s.recv(65536)
            if not b:
                raise BrokerError('The Remote service closed the connection')
            buf += b
            if len(buf) > 1024 * 1024:
                raise BrokerError('Invalid answer from the Remote service')
        d = json.loads(buf)
        if not isinstance(d, dict):
            raise BrokerError('Invalid answer from the Remote service')
        if 'error' in d:
            raise BrokerError(str(d['error'])[:300])
        return d
    except socket.timeout:
        raise BrokerError('No answer from the Remote service in time') from None
    except (FileNotFoundError, ConnectionRefusedError):
        raise BrokerError('The Remote service (hxremote-native) is not running') from None
    except (OSError, ValueError) as e:
        if isinstance(e, BrokerError):
            raise
        raise BrokerError('Remote service unavailable: ' + type(e).__name__) from None
    finally:
        with LOCK:
            SOCKS.pop(rid, None)
        s.close()


def notify(subject, body):
    try:
        import hxnotify
        if hxnotify.configured():
            hxnotify.send(subject, body, severity='warning')
    except Exception as e:
        log('notification not sent: ' + type(e).__name__)


def audit(action, actor, host, result, detail):
    try:
        import hxaudit
        hxaudit.record('command', action, actor, '', host, result, detail)
    except Exception:
        pass


def launch(rid, host, platform, t, job, hours, actor, slot=None, broker=None, clock=None):
    """Start a recorded run in its own thread. Returns at once."""
    image = job['op'].startswith('image')
    shell, name, body = (IM if image else HX).script(platform, job, t)
    req = {'op': 'run', 'host': host, 'name': name, 'shell': shell, 'body': body, 'timeout': hours * 3600, 'actor': actor, 'target': host}
    th = threading.Thread(target=execute, args=(rid, host, req, hours, job['op'], slot, broker, clock), daemon=True, name='file-backup-' + rid)
    th.start()
    return th


def what(op):
    return 'image backup' if op.startswith('image') else 'file %s' % ('restore' if op == 'restore' else 'backup')


def execute(rid, host, req, hours, op, slot=None, broker=None, clock=None):
    broker = broker or broker_run; clock = clock or time.time
    table = 'image_plans' if op == 'image' else 'plans'
    HX.mark(rid, state='running', started=time.time())
    try:
        answer = broker(req, hours * 3600 + 900, rid)
    except BrokerError as e:
        now = clock()
        if rid in CANCELLED:
            CANCELLED.discard(rid)
            HX.mark(rid, state='cancelled', finished=now, message='Stopped by an administrator')
            if slot:
                HX.slot_done(host, slot, table)
            return
        msg = 'Did not start: ' + str(e)
        if slot and now - slot < HX.GRACE:
            # Offline, busy or not reachable yet: the same slot is tried again later.
            HX.mark(rid, state='failed', finished=now, message=msg + ' (tried again in %d minutes)' % (HX.RETRY // 60))
            HX.retry_later(host, now + HX.RETRY, table)
        else:
            HX.mark(rid, state='failed', finished=now, message=msg)
            if slot:
                HX.slot_done(host, slot, table)
                notify('HyperX RMM: %s missed on %s' % (what(op), host), msg)
        audit('filebackup.' + op, req['actor'], host, 'error', {'run': rid, 'error': str(e)[:200]})
        return
    except Exception as e:     # never leave a run "running"
        HX.mark(rid, state='failed', finished=time.time(), message='Unexpected error: ' + type(e).__name__)
        traceback.print_exc(); return
    CANCELLED.discard(rid)
    state = HX.finish(rid, answer)
    if slot:
        HX.slot_done(host, slot, table)
    run = next((r for r in HX.runs(host, 5) if r['id'] == rid), {})
    audit('filebackup.' + op, req['actor'], host, 'ok' if state in ('success', 'warning') else 'error',
          {'run': rid, 'state': state, 'message': run.get('message', '')[:200], 'script_run': answer.get('run')})
    if state == 'failed':
        notify('HyperX RMM: %s failed on %s' % (what(op), host), run.get('message') or 'See the device page, Backup tab.')


# ---------------------------------------------------------------------------------------------- scheduler
def tick(now=None, broker=None):
    now = now or time.time()
    with HX.db() as c:
        running = c.execute("SELECT count(*) FROM runs WHERE state IN ('queued','running')").fetchone()[0]
    started = []
    # File backups first, then images (HX IMAGE BACKUP 1.0); one run per device, so an image whose device is
    # already backing up its files this tick waits for a later tick (its slot stays open).
    for mod, op in ((HX, 'backup'), (IM, 'image')):
        for p, s in mod.due(now):
            if p['host'] in started:
                continue
            if now - s >= HX.GRACE:
                mod.give_up(p['host'], s, 'Not started within %d hours of %s' % (HX.GRACE // 3600, time.strftime('%Y-%m-%d %H:%M', time.localtime(s))), now)
                notify('HyperX RMM: %s missed on %s' % (what(op), p['host']), 'The scheduled backup could not start (device offline or busy).')
                continue
            if running >= HX.MAX_RUNNING:
                break
            try:
                t = HX.target(p['target'])
                job = mod.job_for(op, p['host'], p, t, now)
                rid = HX.new_run(p['host'], op, 'schedule', ACTOR + ' (schedule)', t['id'], job, now=now)
                launch(rid, p['host'], p['platform'], t, job, p['hours'], ACTOR + ' (schedule)', slot=s, broker=broker, clock=lambda: now)
                running += 1; started.append(p['host'])
            except HX.Error as e:
                mod.give_up(p['host'], s, str(e), now)
    LAST['tick'] = now
    return started


def loop():
    while not STOP.wait(TICK):
        try:
            tick(); LAST['error'] = None
        except Exception as e:
            LAST['error'] = type(e).__name__; log('scheduler error %s: %s' % (type(e).__name__, str(e)[:200])); traceback.print_exc()


def start(cmd, thread=True):
    global C
    C = cmd
    HX.setup()
    if thread:
        threading.Thread(target=loop, daemon=True, name='file-backup').start()
    log('1.0 started (with image backup 1.0)')


# ---------------------------------------------------------------------------------------------- web
def device_info(host):
    """(platform, online) of an enrolled device, from hxcommand's fleet snapshot."""
    try:
        a = next((a for a in C.fleet() if a['name'] == host), None)
    except Exception:
        a = None
    return (a['kind'], a['online']) if a else (None, False)


def can(actor, perm, host=None):
    try:
        import hxrbac
        return hxrbac.can(actor, perm, [host] if host else None)
    except Exception:
        return False


def state(actor, host=None, view=None):
    vault = HX.vault_names()
    targets = [HX.public_target(t, vault) for t in HX.load_targets()]
    out = {'targets': targets, 'vault_readable': vault is not None, 'can_settings': can(actor, 'settings'), 'hours': list(HX.HOURS),
           'read_only': C.ops_read_only(actor) if C else True, 'scheduler': LAST}
    out['image_hours'] = list(IM.HOURS)
    if not host:
        # Backups › Device backups lists only the devices this person's role may see.
        sees = (lambda n: True) if view is None else view.sees
        out['plans'] = [p for p in HX.overview() if sees(p['host'])]; out['image_plans'] = [p for p in IM.overview() if sees(p['host'])]
        return out
    platform, online = device_info(host)
    p = HX.plan(host)
    now = time.time()
    ip = IM.plan(host)
    out['image_next'] = HX.next_slot(ip, now) if ip and ip['enabled'] else None
    out.update(host=host, platform=platform or (p or ip or {}).get('platform'), online=online, plan=p,
               next=HX.next_slot(p, now) if p and p['enabled'] else None,
               points=HX.points(host), runs=HX.runs(host, 30), can_run=can(actor, 'backup', host),
               image_plan=ip, image_points=IM.points(host),
               default_folder=HX.default_restore_folder(platform or 'linux', now) if (platform or p) else None,
               server_time=time.strftime('%H:%M %Z'))
    if out['can_run'] and not out['read_only']:
        out['restore_to'] = restore_targets(actor, host, view)
    return out


def restore_targets(actor, host, view=None):
    """Other enrolled agents this person may restore files onto (same permission, devices their role sees)."""
    try:
        fleet = C.fleet()
    except Exception:
        return []
    return [{'name': a['name'], 'platform': a['kind'], 'online': bool(a['online'])} for a in sorted(fleet, key=lambda a: a['name'])
            if a['name'] != host and a.get('kind') in ('linux', 'windows') and (view is None or view.sees(a['name'])) and can(actor, 'backup', a['name'])]


def request(op, d, actor, who, h):
    now = time.time()
    if op == 'target':
        t = HX.save_target(d, who); log('storage target %s saved by %s' % (t['name'], who)); return {'target': HX.public_target(t, HX.vault_names())}
    if op == 'target_delete':
        HX.delete_target(d.get('id')); return {'ok': True}
    host = HX.host_of(d.get('host'))
    HX.need(h.hx_view is None or h.hx_view.sees(host), 'Not available to your role')
    if op == 'plan_delete':
        HX.delete_plan(host); return {'ok': True}
    if op == 'image_plan_delete':
        IM.delete_plan(host); return {'ok': True}
    platform, online = device_info(host)
    if op == 'plan':
        p = HX.plan(host)
        platform = platform or (p or {}).get('platform')
        HX.need(platform, host + ' is not an enrolled agent')
        return {'plan': HX.save_plan(host, platform, d.get('plan'), who, now)}
    if op == 'image_plan':
        p = IM.plan(host)
        platform = platform or (p or {}).get('platform')
        HX.need(platform, host + ' is not an enrolled agent')
        return {'plan': IM.save_plan(host, platform, d.get('plan'), who, now)}
    if op == 'image_kit':     # a download: the device does not have to be online (it may be the computer that died)
        pt = IM.point(d.get('point'), host)
        name, text = IM.kit(host, pt, HX.target(pt['target']))
        audit('imagebackup.kit', who, host, 'ok', {'point': pt['id'], 'location': pt['location'][:200]})
        return {'name': name, 'text': text}
    if op == 'cancel':
        rid = d.get('run'); HX.need(isinstance(rid, str) and HX.RUN_ID.fullmatch(rid), 'Invalid run')
        with LOCK:
            s = SOCKS.get(rid)
            HX.need(s, 'This run is not in progress')
            CANCELLED.add(rid)
        try:
            s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        return {'ok': True}
    if op == 'restore':
        return restore(d, actor, who, h, host, platform, online, now)
    HX.need(platform, host + ' is not an enrolled agent')
    HX.need(online, host + ' is offline')
    actor_label = '%s · %s' % (ACTOR, who)
    if op == 'test':
        t = HX.target(d.get('target') if isinstance(d.get('target'), str) else '')
        HX.need(platform in HX.public_target(t)['platforms'], 'Proxmox Backup Server has no Windows client')
        job = HX.job_for('test', host, None, t, now)
        rid = HX.new_run(host, 'test', 'manual', actor_label, t['id'], job, now=now)
        launch(rid, host, platform, t, job, 1, actor_label)
        return {'run': rid}
    if op == 'run':
        p = HX.plan(host); HX.need(p, 'Save a backup plan for this device first')
        HX.need(p['platform'] == platform, 'The plan was made for a %s device; save it again' % p['platform'].capitalize())
        t = HX.target(p['target'])
        job = HX.job_for('backup', host, p, t, now)
        rid = HX.new_run(host, 'backup', 'manual', actor_label, t['id'], job, now=now)
        launch(rid, host, platform, t, job, p['hours'], actor_label)
        return {'run': rid}
    if op == 'image_test':
        t = HX.target(d.get('target') if isinstance(d.get('target'), str) else '')
        HX.need(t['kind'] == 's3', 'Images are kept in S3 storage')
        p = IM.plan(host)
        job = IM.job_for('image_test', host, p, t, now, platform)
        rid = HX.new_run(host, 'image_test', 'manual', actor_label, t['id'], job, now=now)
        launch(rid, host, platform, t, job, 1, actor_label)
        return {'run': rid}
    if op == 'image_run':
        p = IM.plan(host); HX.need(p, 'Save an image plan for this device first')
        HX.need(p['platform'] == platform, 'The plan was made for a %s device; save it again' % p['platform'].capitalize())
        t = HX.target(p['target'])
        job = IM.job_for('image', host, p, t, now)
        rid = HX.new_run(host, 'image', 'manual', actor_label, t['id'], job, now=now)
        launch(rid, host, platform, t, job, p['hours'], actor_label)
        return {'run': rid}
    raise HX.Error('Unknown action')


def restore(d, actor, who, h, host, platform, online, now):
    """Files from a backup of host, restored onto host itself or onto another enrolled agent ("to") with the same
    operating system. The source may be offline (or gone): the archive is read straight from the storage target. The
    run is recorded on, and the one-run-at-a-time rule applies to, the device the files are written to."""
    pt = HX.point(d.get('point'), host)
    to = HX.host_of(d.get('to') or host)
    if to != host:
        HX.need(h.hx_view is None or h.hx_view.sees(to), 'Not available to your role')
        HX.need(can(actor, 'backup', to), 'Your role may not restore files to ' + to)
        platform, online = device_info(to)
    HX.need(platform, to + ' is not an enrolled agent')
    HX.need(online, to + ' is offline')
    HX.need(pt['platform'] == platform, 'This backup was made on a %s device; %s runs %s' % (pt['platform'].capitalize(), to, platform.capitalize())
            if to != host else 'This backup was made on a %s device' % pt['platform'].capitalize())
    t = HX.target(pt['target'])
    r = HX.clean_restore(d, pt, platform, now)
    job = HX.job_for('restore', to, None, t, now, point=pt, restore=r)
    if to != host:
        job['source'] = host
    actor_label = '%s · %s' % (ACTOR, who)
    rid = HX.new_run(to, 'restore', 'manual', actor_label, t['id'], job, point=pt['id'], now=now)
    if to != host:
        audit('filebackup.restore_to', actor_label, host, 'started', {'run': rid, 'to': to, 'point': pt['id'], 'dest': r['dest'] or 'original locations'})
    p = HX.plan(host)
    launch(rid, to, platform, t, job, max(4, p['hours'] if p else 4), actor_label)
    return {'run': rid, 'to': to, 'dest': r['dest'] or 'original locations'}


def web(h, post, path, actor, command):
    """Called by hxcommand's route() after the private-network, workstation, sign-in and role checks."""
    global C
    C = command
    sub = path[len(C.PREFIX + 'file-backup/'):]
    try:
        HX.need(h.headers.get('X-HX-FileBackup') == '1', 'Request guard missing')
        who = actor['user'] + ' @ ' + h.headers.get('X-HX-Client', '?')
        if not post and sub == 'api/state':
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(h.path).query)
            host = q.get('host', [''])[0]
            if host:
                HX.host_of(host)
                HX.need(h.hx_view is None or h.hx_view.sees(host), 'Not available to your role')
            h.reply(200, state(actor, host or None, h.hx_view)); return
        HX.need(post and sub.startswith('api/'), 'Unknown route')
        HX.need(h.headers.get('Origin') == 'https://' + C.HOST, 'Invalid origin')
        d = h.data(32768)
        h.reply(200, request(sub[4:], d, actor, who, h))
    except HX.Error as e:
        h.reply(400, {'error': str(e)[:300]})
