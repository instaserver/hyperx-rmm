"""HX NETWORK DISCOVERY 1.0: Monitoring -> Network devices, served by hxcommand under /updates/command/network/.

* Network scans: an administrator picks an enrolled Linux agent and a private IPv4 network (at most /24). This module
  queues a signed net_scan ticket for that agent through hxcommand's job table; the agent pings, tries a few TCP ports,
  reads its ARP table and reverse DNS, and returns what answered (see net_scan in linux-agent.py). Read-only.
* Monitored devices: switches, printers, UPS and other agentless devices polled by Sentinel over SNMP v2c/v3 or ping
  (src/common/hxnetdev.py). Their settings, with the SNMP secrets, are saved here in
  /etc/hyperx-rmm/integrations/network-devices.json (root, 0600). The page never receives a secret back.

Every change goes to the audit log through hxcommand (secrets removed from the record).
"""
import json, pathlib, threading, time

import hxnetdev

C = None   # the hxcommand module, set by web()
STATE = pathlib.Path('/var/lib/hyperx-rmm/ops/network-devices.json')
ACTOR = 'Network discovery'
_tested = {}; _tlock = threading.Lock()


class Error(Exception):
    pass


def need(ok, msg):
    if not ok:
        raise Error(msg)


def allowed(host, kind, action):
    """Command's mutation hook: a scan ticket is a fixed, validated read-only action for Linux agents."""
    return kind == 'linux' and hxnetdev.wire_ok(action)


def redact(d):
    """A copy of a request body for the audit log, without SNMP secrets."""
    if isinstance(d, dict):
        return {k: ('(set)' if v else '') if k in hxnetdev.SECRETS else redact(v) for k, v in d.items()}
    if isinstance(d, list):
        return [redact(x) for x in d]
    return d


def linux_agents():
    try:
        return [a for a in C.fleet() if a['kind'] == 'linux'], None
    except Exception:
        return [], 'Agent list unavailable (the fleet snapshot is stale); try again in a minute'


def scan(d, actor):
    host = d.get('agent'); w = hxnetdev.wire(d.get('network'), d.get('ports') if d.get('ports') is not None else hxnetdev.load()['scan_ports'])
    with C.LOCK, C.db() as c:
        need(C.available(), 'Command execution is turned off or an update is running (Command Center)')
        agents = {a['name']: a for a in linux_agents()[0]}
        a = agents.get(host)
        need(a, 'Choose an enrolled Linux agent')
        need(a['ready'], host + ' is not ready: it must be online with its command channel connected')
        now = time.time(); C.clean(c, now)
        need(not c.execute("SELECT 1 FROM jobs WHERE host=? AND state IN ('queued','dispatched','running','unknown')", (host,)).fetchone(),
             host + ' is busy with another job; try again when it has finished')
        need(c.execute('SELECT count(*) FROM jobs').fetchone()[0] < 4900, 'Command archive nearly full')
        j = C.secrets.token_hex(16)
        job = dict(id=j, host=host, action=w, created=now, actor=f'{ACTOR} · {actor}')
        c.execute('INSERT INTO jobs VALUES(?,?,?,?,?,?,?,?,?,?,?)', (j, host, 'linux', w, now, now + 300, job['actor'], 'queued', None, None, None))
        C.WAKE.notify_all()
    hxnetdev.note_scan(job)
    return {'id': j, 'network': w.split(':')[2]}


def finished(row, state, data):
    """hxcommand calls this when a net_scan result arrives."""
    hxnetdev.record_scan(dict(row), state, data)


def _jobs(ids):
    if not ids:
        return {}
    with C.LOCK, C.db() as c:
        C.clean(c, time.time())
        q = 'SELECT id,state FROM jobs WHERE id IN (%s)' % ','.join('?' * len(ids))
        return {r['id']: r['state'] for r in c.execute(q, list(ids))}


def view(actor):
    cfg = hxnetdev.load(); disc = hxnetdev.load_discovery()
    try:
        polled = json.loads(STATE.read_text())
    except (OSError, ValueError):
        polled = {'devices': [], 'sampled': None}
    rows = {r['id']: r for r in polled.get('devices', []) if isinstance(r, dict)}
    devices = []
    for d in hxnetdev.public(cfg)['devices']:
        devices.append(dict(d, result=rows.get(d['id'])))
    # Scans that never came back: show the job's own state (expired, unknown, canceled).
    open_ids = [s['id'] for s in disc['scans'] if s.get('state') in ('queued', None)]
    states = _jobs(open_ids)
    for s in disc['scans']:
        if s['id'] in states and states[s['id']] not in ('completed', 'failed'):
            s['state'] = {'dispatched': 'running'}.get(states[s['id']], states[s['id']])
    monitored = {d['address'] for d in cfg['devices']}
    hosts = sorted(disc['hosts'].values(), key=lambda h: tuple(int(x) for x in h['address'].split('.')))
    for h in hosts:
        h['monitored'] = h['address'] in monitored or bool(h.get('name')) and h['name'] in monitored
        h['kind_guess'] = hxnetdev.guess_kind(h)
    agents, agent_error = linux_agents()
    return dict(devices=devices, sampled=polled.get('sampled'), error=cfg.get('error'), scan_ports=cfg['scan_ports'], scans=disc['scans'][:20],
                hosts=hosts, agents=[dict(name=a['name'], ready=a['ready'], online=a['online']) for a in agents], agent_error=agent_error,
                command_available=C.available(), can_edit=not C.ops_read_only(actor),
                options=dict(kinds=hxnetdev.KIND_LABELS, versions=list(hxnetdev.VERSIONS), auth=list(hxnetdev.AUTHS), priv=list(hxnetdev.PRIVS),
                             intervals=list(hxnetdev.INTERVALS)))


def test(d):
    """Poll one device now, from this server, as Sentinel would. Nothing is saved."""
    raw = d.get('device') if isinstance(d.get('device'), dict) else {}
    old = next((x for x in hxnetdev.load()['devices'] if x['id'] == raw.get('id')), None) if raw.get('id') else None
    dev = hxnetdev.normalize_device(dict(raw, id=old['id'] if old else None), old)
    with _tlock:
        need(time.monotonic() - _tested.get(dev['address'], -60) >= 3, 'Wait a few seconds before testing again')
        _tested[dev['address']] = time.monotonic()
    r = hxnetdev.poll(dev)
    return hxnetdev.summary(dev, r, hxnetdev.evaluate(dev, r))


def request(d, actor, who):
    act = d.get('action')
    if act == 'scan':
        return scan(d, who)
    if act in ('save', 'delete', 'ports'):
        cfg = hxnetdev.apply(d)
        print('Network devices: %s %s by %s' % (act, ((d.get('device') or {}).get('name') if isinstance(d.get('device'), dict) else d.get('id')) or '', who), flush=True)
        return {'ok': True, 'devices': hxnetdev.public(cfg)['devices']}
    if act == 'test':
        return {'result': test(d)}
    if act == 'forget':
        a = d.get('addresses')
        need(isinstance(a, list) and 1 <= len(a) <= 4096 and all(isinstance(x, str) and len(x) <= 15 for x in a), 'Choose hosts to forget')
        hxnetdev.forget(a); return {'ok': True}
    raise Error('Unknown action')


def web(h, post, path, actor, command):
    """Called by hxcommand's route() after the private-network, workstation and sign-in checks."""
    global C
    C = command
    sub = path[len(C.PREFIX + 'network/'):]
    files = {'': ('network.html', 'text/html; charset=utf-8'), 'network.js': ('network.js', 'application/javascript'),
             'network.css': ('network.css', 'text/css')}
    if not post and sub in files:
        f, mime = files[sub]; h.reply(200, (C.APP / f).read_bytes(), mime); return
    try:
        need(h.headers.get('X-HX-Network') == '1', 'Request guard missing')
        who = actor['user'] + ' @ ' + h.headers.get('X-HX-Client', '?')
        if not post and sub == 'api/state':
            h.reply(200, view(actor)); return
        need(post and sub == 'api/request', 'Unknown route')
        need(h.headers.get('Origin') == 'https://' + C.HOST, 'Invalid origin')
        d = h.data(16384); h.hx_body = redact(d)
        h.reply(200, request(d, actor, who))
    except (Error, hxnetdev.Invalid) as e:
        h.reply(400, {'error': str(e)[:300]})
