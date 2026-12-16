"""HX HIGH AVAILABILITY 1.0: Administration -> High availability, served by hxcommand under /updates/command/ha/.

* Warm standby: read-only. Shows the paired standby servers, the backup each one last restored and how far behind it
  is (the standby reports on every hourly visit; see hxstandby.py). Pairing, promotion and repointing happen on the
  server consoles with hyperx-rmm-standby, never from the browser.
* Fallback server addresses: the ordered list agents try when the primary does not answer (hxha.py).
* Agent relays: an administrator picks an enrolled Linux agent at a remote site, the port it listens on, the site
  networks it accepts and the agents that should use it. Turning a relay on or off is a signed relay_on / relay_off job
  through hxcommand's job table, run by that agent like any other Command job. Nothing changes on a device otherwise.

Every request needs the Settings permission (hxrbac) and goes to the audit log through hxcommand.
"""
import time

import hxha

C = None   # the hxcommand module, set by web()
ACTOR = 'High availability'


class Error(Exception):
    pass


def need(ok, msg):
    if not ok:
        raise Error(msg)


def allowed(host, kind, action):
    """Command's mutation hook: relay jobs are fixed, validated actions for Linux agents with a relay record."""
    if kind != 'linux' or not hxha.wire_ok(action):
        return False
    r = hxha.relay(host)
    return r is not None and r['state'] in ('enabling', 'disabling')


def finished(row, state, data):
    """hxcommand calls this when a relay job's result arrives."""
    host = row['host']
    r = hxha.relay(host)
    if not r or r.get('job') != row['id']:
        return
    if state == 'completed':
        hxha.set_state(host, 'off' if row['action'] == 'relay_off' else 'on')
    else:
        hxha.set_state(host, 'failed', error=str((data or {}).get('error') or (data or {}).get('stage') or 'failed')[:200])


def _agents():
    try:
        return C.fleet(), None
    except Exception:
        return [], 'Agent list unavailable (the fleet snapshot is stale); try again in a minute'


def _queue(host, wire, who):
    with C.LOCK, C.db() as c:
        need(C.available(), 'Command execution is turned off or an update is running (Command Center)')
        agents = {a['name']: a for a in C.fleet() if a['kind'] == 'linux'}
        a = agents.get(host)
        need(a, 'Choose an enrolled Linux agent')
        need(a['ready'], host + ' is not ready: it must be online with its command channel connected')
        now = time.time(); C.clean(c, now)
        need(not c.execute("SELECT 1 FROM jobs WHERE host=? AND state IN ('queued','dispatched','running','unknown')", (host,)).fetchone(),
             host + ' is busy with another job; try again when it has finished')
        need(c.execute('SELECT count(*) FROM jobs').fetchone()[0] < 4900, 'Command archive nearly full')
        j = C.secrets.token_hex(16)
        c.execute('INSERT INTO jobs VALUES(?,?,?,?,?,?,?,?,?,?,?)', (j, host, 'linux', wire, now, now + 300, f'{ACTOR} · {who}', 'queued', None, None, None))
        C.WAKE.notify_all()
    return j


def _job_states(ids):
    if not ids:
        return {}
    with C.LOCK, C.db() as c:
        C.clean(c, time.time())
        q = 'SELECT id,state FROM jobs WHERE id IN (%s)' % ','.join('?' * len(ids))
        return {r['id']: r['state'] for r in c.execute(q, list(ids))}


def view(actor):
    import hxsettings
    now = time.time()
    cfg = hxha.load()
    rows = hxha.relays()
    # A relay job that never came back (expired, unknown, canceled) shows as failed.
    states = _job_states([r['job'] for r in rows if r['state'] in ('enabling', 'disabling') and r.get('job')])
    for r in rows:
        js = states.get(r.get('job'))
        if r['state'] in ('enabling', 'disabling') and js in ('expired', 'canceled', 'unknown', 'failed'):
            hxha.set_state(r['host'], 'failed', error='The job ended ' + js + '; try again')
            r['state'] = 'failed'; r['error'] = 'The job ended ' + js + '; try again'
        r['linked'] = hxha.link_ok(r, now)
    report = hxha.standby_report()
    names = hxha.paired()
    health = hxha.standby_health(report, cfg, now, names)
    agents, agent_error = _agents()
    a, p = hxha.primary(cfg)
    return dict(
        standby=dict(paired=names, report=report, lag=hxha.lag(report, now) if report else None,
                     health=dict(level=health[0], message=health[1]) if health else None),
        settings=dict(cfg, server_address=hxsettings.SERVER_ADDRESS, effective_primary=a, effective_port=p),
        relays=rows, agents=[dict(name=x['name'], kind=x['kind'], ready=x['ready'], online=x['online']) for x in agents],
        agent_error=agent_error, command_available=C.available(), can_edit=not C.ops_read_only(actor), now=now,
        default_port=hxha.RELAY_PORT_DEFAULT)


def save_settings(d):
    cfg = hxha.load()
    fb = d.get('fallback_servers')
    if fb is not None:
        need(isinstance(fb, list), 'Invalid fallback servers')
        cfg['fallback_servers'] = [{'address': x.get('address'), 'port': x.get('port', 22)} if isinstance(x, dict) else x for x in fb]
    if 'primary' in d:
        cfg['primary'] = d.get('primary') or ''
    if 'standby_max_age_hours' in d:
        cfg['standby_max_age_hours'] = d.get('standby_max_age_hours')
    return hxha.save(cfg)


def relay_on(d, who):
    agents = C.fleet()
    linux = {a['name'] for a in agents if a['kind'] == 'linux'}
    r = hxha.validate_relay(d.get('relay'), linux, {a['name'] for a in agents})
    old = hxha.relay(r['host'])
    if old and old['state'] == 'on' and old['port'] == r['port'] and old['networks'] == r['networks']:
        # Only the address or the agents changed: nothing to do on the relay itself.
        hxha.put_relay(r, 'on', old.get('job'), who)
        return {'ok': True, 'queued': False}
    # The record says "enabling" before the job is queued: Command delivers relay jobs only for such records.
    hxha.put_relay(r, 'enabling', None, who)
    try:
        j = _queue(r['host'], hxha.relay_wire(r['port'], r['networks']), who)
    except Exception:
        _restore(r['host'], old)
        raise
    hxha.set_state(r['host'], 'enabling', job=j)
    return {'ok': True, 'queued': True, 'id': j}


def _restore(host, old):
    if old:
        hxha.put_relay(old, old['state'], old.get('job'), old.get('changed_by'))
        if old.get('error'):
            hxha.set_state(host, old['state'], error=old['error'])
    else:
        hxha.delete_relay(host)


def relay_off(d, who):
    host = d.get('host')
    r = hxha.relay(host) if isinstance(host, str) else None
    need(r, 'Unknown relay')
    hxha.put_relay(dict(r, agents=[]), 'disabling', None, who)   # agents stop being sent to it at once
    try:
        j = _queue(host, 'relay_off', who)
    except Exception:
        _restore(host, r)
        raise
    hxha.set_state(host, 'disabling', job=j)
    return {'ok': True, 'id': j}


def relay_forget(d):
    host = d.get('host')
    r = hxha.relay(host) if isinstance(host, str) else None
    need(r, 'Unknown relay')
    need(r['state'] in ('off', 'failed'), 'Turn the relay off first (or wait until it has failed)')
    hxha.delete_relay(host)
    return {'ok': True}


def request(d, actor, who):
    act = d.get('action')
    if act == 'settings':
        return {'ok': True, 'settings': save_settings(d)}
    if act == 'relay_on':
        return relay_on(d, who)
    if act == 'relay_off':
        return relay_off(d, who)
    if act == 'relay_forget':
        return relay_forget(d)
    raise Error('Unknown action')


def web(h, post, path, actor, command):
    """Called by hxcommand's route() after the private-network, workstation, sign-in and role checks."""
    global C
    C = command
    sub = path[len(C.PREFIX + 'ha/'):]
    files = {'': ('ha.html', 'text/html; charset=utf-8'), 'ha.js': ('ha.js', 'application/javascript'), 'ha.css': ('ha.css', 'text/css')}
    if not post and sub in files:
        f, mime = files[sub]; h.reply(200, (C.APP / f).read_bytes(), mime); return
    try:
        need(h.headers.get('X-HX-HA') == '1', 'Request guard missing')
        who = actor['user'] + ' @ ' + h.headers.get('X-HX-Client', '?')
        if not post and sub == 'api/state':
            h.reply(200, view(actor)); return
        need(post and sub == 'api/request', 'Unknown route')
        need(h.headers.get('Origin') == 'https://' + C.HOST, 'Invalid origin')
        need(not C.ops_read_only(actor), 'Read-only access: ask a HyperX RMM administrator to make this change')
        h.reply(200, request(h.data(16384), actor, who))
    except (Error, hxha.Invalid) as e:
        h.reply(400, {'error': str(e)[:300]})
