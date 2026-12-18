"""HX ANTIVIRUS 1.0: Security > HyperX Anti-Virus, served by hxcommand under /updates/command/av/.

The page (src/ops/web/av.js) reads the store kept by hxav.py (detections, device protection, policy, signatures) and
sends two kinds of changes here:

* Server-side changes (detection state, policy, custom hashes and rules, allow list, hash feeds) go straight to hxav.
* Response actions on a device become signed HyperX Command tickets for that device's agent, queued in hxcommand's job
  table like every other device action:

      av_scan:<ticket>:quick|full                 start a scan
      av_file:<ticket>:<op>:<detection>           quarantine, restore, delete a file, or end a process, of one detection
      av_isolate:<ticket>:on|off                  isolate the device from the network, or release it
      av_status, av_update                        live state from the device; fetch policy and signatures now

  The browser names a device and a detection, never a path or a process: the agent looks the detection up in its own
  records. The agent checks every ticket again (signature, form, protected hosts for isolation).

Permissions (hxrbac): HyperX Anti-Virus (see the page and ask a device for its live state), Anti-Virus response (scan,
quarantine, restore, delete, end a process, isolate and release, work detections; four-eyes approvable) and Manage
HyperX Anti-Virus (policy, custom hashes and rules, allow list). Hash feeds can carry an API key: Administrators only.
Every change goes to the audit log through hxcommand.
"""
import json, re, secrets, threading, time, urllib.parse

import hxav

C = None   # the hxcommand module, set by start() / web()
ACTOR = 'HyperX Anti-Virus'
TICKET = r'[0-9a-f]{32}'
WIRES = (re.compile(r'av_scan:' + TICKET + r':(quick|full)\Z'), re.compile(r'av_file:' + TICKET + r':(quarantine|restore|delete|kill):[0-9a-f]{32}\Z'),
         re.compile(r'av_isolate:' + TICKET + r':(on|off)\Z'))
FIXED = ('av_status', 'av_update')
OPS = ('quarantine', 'restore', 'delete', 'kill')
OP_LABEL = {'quarantine': 'Quarantine the file', 'restore': 'Restore the file from quarantine', 'delete': 'Delete the file',
            'kill': 'End the process'}
SERVER_ACTIONS = ('resolve', 'reopen', 'false_positive', 'take', 'note')
SETTINGS_ACTIONS = ('policy', 'hash_add', 'hash_delete', 'allow_add', 'allow_delete', 'rule_save', 'rule_delete', 'rule_switch', 'feeds')
MIN_AGENT = (1, 8, 0)   # the real check is the agent's av_capable flag: agents without the engine never send it
_feeds_running = threading.Event()


class Error(Exception):
    pass


def need(ok, msg):
    if not ok:
        raise Error(msg)


def wire_ok(action):
    return action in FIXED or any(w.fullmatch(action) for w in WIRES)


def allowed(host, kind, action):
    """hxcommand's mutation hook: only HyperX Anti-Virus tickets of the fixed forms, for Windows and Linux agents.
    Isolation is never sent to a protected infrastructure host."""
    if kind not in ('windows', 'linux') or not wire_ok(action):
        return False
    if action.startswith('av_isolate:'):
        try:
            import hxsettings
            return not hxsettings.protected(host)
        except Exception:
            return False
    return True


def version_ok(v):
    try:
        return tuple(int(x) for x in str(v).split('.')) >= MIN_AGENT
    except ValueError:
        return False


def agent(host):
    """The fleet row of an agent that can take HyperX Anti-Virus tickets now."""
    need(isinstance(host, str) and C.NAME.fullmatch(host), 'Invalid device')
    try:
        a = next((x for x in C.fleet() if x['name'] == host), None)
    except Exception:
        raise Error('The device list is not available right now (the fleet snapshot is stale); try again in a minute')
    need(a, 'Not an enrolled device')
    need(a['kind'] in ('windows', 'linux'), 'HyperX Anti-Virus runs on Windows and Linux devices')
    need(a['ready'], host + ' is not ready: it must be online with its command channel connected')
    need(version_ok(C.CHANNEL_VERSIONS.get((host, a['kind']))) and C.AV_CAPS.get((host, a['kind'])) is True,
         'The agent on ' + host + ' does not have HyperX Anti-Virus yet; it updates by itself within minutes of a new release')
    return a


def queue(host, wire, actor, what):
    with C.LOCK, C.db() as c:
        need(C.available(), 'Command execution is turned off or an update is running (Command Center)')
        a = agent(host)
        need(allowed(host, a['kind'], wire), 'Not allowed on this device' + (' (protected infrastructure hosts are never isolated)' if wire.startswith('av_isolate:') else ''))
        now = time.time(); C.clean(c, now)
        need(not c.execute("SELECT 1 FROM jobs WHERE host=? AND state IN ('queued','dispatched','running','unknown')", (host,)).fetchone(),
             host + ' is busy with another job; try again when it has finished')
        need(c.execute('SELECT count(*) FROM jobs').fetchone()[0] < 4900, 'Command archive nearly full')
        j = secrets.token_hex(16)
        c.execute('INSERT INTO jobs VALUES(?,?,?,?,?,?,?,?,?,?,?)', (j, host, a['kind'], wire, now, now + 300, '%s · %s' % (ACTOR, actor), 'queued', None, None, None))
        C.WAKE.notify_all()
    return {'job': j, 'host': host, 'what': what}


def finished(row, state, data):
    """hxcommand calls this when the result of an av_* ticket arrives: keep a line in the detection's or device's history."""
    action, host = row['action'], row['host']
    who = row['actor'].split(' · ', 1)[-1] if ' · ' in (row['actor'] or '') else (row['actor'] or '')
    err = '' if state == 'completed' else ' failed: ' + str((data or {}).get('error') or (data or {}).get('stage') or 'unknown error')[:200]
    m = re.fullmatch(r'av_file:' + TICKET + r':(\w+):([0-9a-f]{32})', action)
    if m:
        op, det = m[1], m[2]
        hxav.note(host, det, who, OP_LABEL.get(op, op) + (' — done' if not err else err))
        if state == 'completed':
            if op == 'quarantine':
                hxav.set_quarantined(host, det, True)
            elif op in ('restore', 'delete'):
                hxav.set_quarantined(host, det, False)
        return
    m = re.fullmatch(r'av_isolate:' + TICKET + r':(on|off)', action)
    if m:
        hxav.note(host, '', who, ('Isolated from the network' if m[1] == 'on' else 'Released from isolation') + ('' if not err else err))
        return
    m = re.fullmatch(r'av_scan:' + TICKET + r':(quick|full)', action)
    if m:
        hxav.note(host, '', who, ('Quick' if m[1] == 'quick' else 'Full') + ' scan requested' + ('' if not err else err))


def visible(actor):
    """The devices this person may see on the page: None means every device."""
    import hxrbac
    role = hxrbac.role_of(actor)
    if role['groups'] is None and role.get('clients') is None:
        return None
    return {h for h in hxav._enrolled() if hxrbac.in_scope(role, [h])}


def perms(actor):
    import hxrbac
    ro = C.ops_read_only(actor)
    return {'respond': not ro and hxrbac.can(actor, 'av.respond', hxrbac.STOP), 'manage': not ro and hxrbac.can(actor, 'av.manage'),
            'admin': not ro and hxrbac.role_of(actor)['id'] == 'admin'}


def overview(actor):
    hosts = visible(actor)
    out = hxav.snapshot(hosts)
    ready = {}
    try:
        for a in C.fleet():
            ready[a['name']] = bool(a['ready'] and version_ok(C.CHANNEL_VERSIONS.get((a['name'], a['kind']))) and C.AV_CAPS.get((a['name'], a['kind'])) is True)
    except Exception:
        pass
    for d in out['devices']:
        d['ready'] = ready.get(d['host'], False)
        d['protected_host'] = protected(d['host'])
    out['can'] = perms(actor)
    out['command_available'] = C.available()
    out['groups'] = group_names() if out['can']['manage'] else []
    if not out['can']['admin']:
        for f in out['feeds']:
            f.pop('url', None)
    return out


def group_names():
    """[{id, name}] of the device groups, for the policy editor."""
    try:
        import hxgroups
        with hxgroups.db() as c:
            return [{'id': r['id'], 'name': r['name']} for r in c.execute('SELECT id, name FROM groups ORDER BY name COLLATE NOCASE')]
    except Exception:
        return []


def protected(host):
    try:
        import hxsettings
        return bool(hxsettings.protected(host))
    except Exception:
        return False


def job(jid, actor):
    need(isinstance(jid, str) and C.ID.fullmatch(jid), 'Unknown job')
    with C.LOCK, C.db() as c:
        C.clean(c, time.time())
        r = c.execute('SELECT * FROM jobs WHERE id=?', (jid,)).fetchone()
    need(r and r['action'].startswith('av_'), 'Unknown job')
    hosts = visible(actor)
    need(hosts is None or r['host'] in hosts, 'Unknown job')
    return {'id': r['id'], 'host': r['host'], 'action': r['action'].split(':', 1)[0] if ':' in r['action'] else r['action'], 'state': r['state'],
            'created': r['created'], 'finished': r['finished'], 'result': json.loads(r['result']) if r['result'] else None}


def request(d, actor, who):
    act = d.get('action')
    if act == 'scan':
        t = d.get('type')
        need(t in ('quick', 'full'), 'Choose a quick or a full scan')
        return queue(d.get('host'), 'av_scan:%s:%s' % (secrets.token_hex(16), t), who, ('Quick' if t == 'quick' else 'Full') + ' scan')
    if act == 'respond':
        op = d.get('op')
        need(op in OPS, 'Unknown response action')
        h = hxav.host(d.get('host'))
        det = d.get('id')
        need(isinstance(det, str) and hxav.ID.fullmatch(det), 'Unknown detection')
        r = hxav.lookup(h, det)
        need(r, 'Unknown detection')
        if op == 'kill':
            need(r['pid'], 'This detection has no process')
        if op == 'restore':
            need(r['quarantined'], 'This file is not in quarantine')
        if op in ('quarantine', 'delete'):
            need(r['path'] or r['quarantined'], 'This detection has no file')
        need(d.get('confirm') is True, 'Confirm the action')
        out = queue(h, 'av_file:%s:%s:%s' % (secrets.token_hex(16), op, det), who, OP_LABEL[op])
        hxav.note(h, det, who, OP_LABEL[op] + ' — sent to the device')
        return out
    if act == 'isolate':
        on = d.get('on')
        need(type(on) is bool, 'Invalid isolation request')
        need(d.get('confirm') is True, 'Confirm the action')
        return queue(d.get('host'), 'av_isolate:%s:%s' % (secrets.token_hex(16), 'on' if on else 'off'), who,
                     'Isolate from the network' if on else 'Release from isolation')
    if act in ('live', 'update'):
        return queue(d.get('host'), 'av_status' if act == 'live' else 'av_update', who, 'Live state' if act == 'live' else 'Fetch policy and signatures')
    if act in SERVER_ACTIONS:
        try:
            return hxav.apply(act, d, who)
        except hxav.Error as e:
            raise Error(str(e))
    if act in SETTINGS_ACTIONS:
        rule = d.get('rule') if isinstance(d.get('rule'), dict) else {}
        need(not (act == 'rule_save' and rule.get('kind') == 'behavior' and rule.get('kill') is not False) or _is_admin(actor),
             'Only an Administrator can save a behaviour rule that ends processes')
        try:
            out = hxav.apply(act, d, who)
        except hxav.Error as e:
            raise Error(str(e))
        threading.Thread(target=_publish, daemon=True).start()   # agents see the change at their next check
        return out
    if act == 'feeds_refresh':
        need(not _feeds_running.is_set(), 'The feeds are being refreshed')
        _feeds_running.set()
        threading.Thread(target=_refresh, daemon=True).start()
        return {'ok': True, 'started': True}
    raise Error('Unknown action')


def _is_admin(actor):
    import hxrbac
    try:
        return hxrbac.role_of(actor)['id'] == 'admin'
    except Exception:
        return False


def _publish():
    try:
        hxav.publish()
    except Exception as e:
        print('HyperX Anti-Virus publish:', type(e).__name__, str(e)[:200], flush=True)


def _refresh():
    try:
        print('HyperX Anti-Virus feeds:', hxav.refresh_feeds(force=True), flush=True)
        hxav.publish()
    except Exception as e:
        print('HyperX Anti-Virus feeds:', type(e).__name__, str(e)[:200], flush=True)
    finally:
        _feeds_running.clear()


def redact(d):
    """The request body for the audit log, without feed header values (API keys)."""
    if isinstance(d, dict) and d.get('action') == 'feeds' and isinstance(d.get('feeds'), list):
        return dict(d, feeds=[dict(f, header_value='(set)' if f.get('header_value') else '') if isinstance(f, dict) else f for f in d['feeds']])
    return d


def start(command):
    global C
    C = command


def web(h, post, path, actor, command):
    """Called by hxcommand's route() after the private-network, workstation, sign-in and role checks."""
    global C
    C = command
    sub = path[len(C.PREFIX + 'av/'):]
    try:
        need(h.headers.get('X-HX-AV') == '1', 'Request guard missing')
        who = actor['user'] + ' @ ' + h.headers.get('X-HX-Client', '?')
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(h.path).query)
        if not post and sub == 'api/overview':
            h.reply(200, overview(actor)); return
        if not post and sub == 'api/device':
            hv = q.get('host', [''])[0]
            hosts = visible(actor)
            need(hosts is None or hv in hosts, 'Not a device you can see')
            try:
                out = hxav.device(hv)
            except hxav.Error as e:
                raise Error(str(e))
            out['can'] = perms(actor)
            try:
                out['ready'] = bool(agent(hv))
            except Error as e:
                out['ready'] = False; out['not_ready'] = str(e)
            out['protected_host'] = protected(hv)
            h.reply(200, out); return
        if not post and sub == 'api/detection':
            hv = q.get('host', [''])[0]; det = q.get('id', [''])[0]
            hosts = visible(actor)
            need(hosts is None or hv in hosts, 'Unknown detection')
            try:
                h.reply(200, hxav.detection(hv, det)); return
            except hxav.Error as e:
                raise Error(str(e))
        if not post and sub == 'api/job':
            h.reply(200, job(q.get('id', [''])[0], actor)); return
        need(post and sub == 'api/request', 'Unknown route')
        need(h.headers.get('Origin') == 'https://' + C.HOST, 'Invalid origin')
        d = h.data(262144); h.hx_body = redact(d)
        h.reply(200, request(d, actor, who))
    except Error as e:
        h.reply(400, {'error': str(e)[:300]})
