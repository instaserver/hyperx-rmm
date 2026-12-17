"""HyperX RMM Hyper-V integration 1.0.0: the VMs of every Hyper-V host that runs the HyperX Windows agent.

Nothing to set up and no credentials: the Windows agent on a Hyper-V host (any Windows Server or Windows client with
the Hyper-V PowerShell module) sends a read-only VM list with its heartbeat, at most every 15 minutes (mode 'hyperv',
validated in src/ops/sentinel/protocol.py). This module turns those reports into the shared VM model
(src/common/hxhypervisors.py), links each VM to the HyperX agent that runs in it, and lists the problems:

    Critical   replication health Critical
    Warning    a VM with a HyperX agent that is not running, a running VM without a guest heartbeat, replication
               health Warning, a Hyper-V host whose report is more than an hour old
    Note       checkpoints older than CHECKPOINT_DAYS days, running VMs without a HyperX agent

A monitor reads the reports every five minutes and sends a notification (Administration > Notifications) when a new
warning or critical problem appears, with the same rules as the appliance integrations. Settings (alerts on or off)
in /etc/hyperx-rmm/integrations/hyperv.json; last state in /var/lib/hyperx-rmm/command/hyperv.json. Read only: HyperX
RMM never starts, stops, checkpoints or changes a VM.
"""
import json, os, pathlib, sys, threading, time
import hxhypervisors

VERSION = '1.0.0'
SENTINEL = os.environ.get('HX_SENTINEL_DIR', '/opt/hyperx-rmm/ops/sentinel')
DIR = pathlib.Path(os.environ.get('HX_INTEGRATIONS_DIR', '/etc/hyperx-rmm/integrations'))
FILE = DIR / 'hyperv.json'
RESULT = pathlib.Path(os.environ.get('HX_HYPERV_STATE', '/var/lib/hyperx-rmm/command/hyperv.json'))
STALE = 3600          # a host's report older than this is a warning
CHECKPOINT_DAYS = 7
POLL = 300
STATE_MAP = {'running': 'running', 'off': 'stopped', 'saved': 'saved', 'paused': 'paused', 'starting': 'starting',
             'stopping': 'stopping', 'saving': 'stopping', 'pausing': 'paused', 'resuming': 'starting', 'reset': 'starting'}
HEARTBEAT = {'okapplicationshealthy': 'ok', 'okapplicationsunknown': 'ok', 'okapplicationscritical': 'ok',
             'lostcommunication': 'lost', 'nocontact': 'no_contact', 'error': 'error', 'paused': 'paused'}
REPLICATION = {'normal': 'normal', 'warning': 'warning', 'critical': 'critical', 'notapplicable': ''}
LOCK = threading.RLock()
CTX = {}


class Problem(ValueError):
    pass


# ---------------------------------------------------------------------------------------------- files
def _read(path):
    try:
        st = path.stat()
        if st.st_uid not in (0, os.getuid()): return None
        d = json.loads(path.read_text())
        return d if isinstance(d, dict) else None
    except (OSError, ValueError): return None


def _write(path, d):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_name('.' + path.name + '.tmp')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f: json.dump(d, f, indent=1)
    os.chmod(tmp, 0o600); os.replace(tmp, path)


def settings(): return _read(FILE) or {}


def report(host):
    """The last 'hyperv' report of HOST, as the Sentinel receiver stored it (None when it never sent one)."""
    if SENTINEL not in sys.path: sys.path.insert(0, SENTINEL)
    try:
        import protocol
        return protocol.report(host, 'hyperv')
    except Exception: return None


# ---------------------------------------------------------------------------------------------- model
def vms_of(host, rep):
    out = []
    for v in (rep or {}).get('vms') or []:
        if not isinstance(v, dict): continue
        out.append(hxhypervisors.vm('hyperv', v.get('id'), v.get('name'), STATE_MAP.get(str(v.get('state') or '').lower(), 'unknown'), host,
                                    v.get('cpus'), v.get('memory_mb'), v.get('guest_host'), '', v.get('ips') or [],
                                    '' if v.get('heartbeat') else 'not_running' if str(v.get('state') or '').lower() == 'running' else '',
                                    v.get('uptime'), v.get('checkpoints'), v.get('oldest_checkpoint'),
                                    HEARTBEAT.get(str(v.get('heartbeat') or '').lower(), ''), REPLICATION.get(str(v.get('replication') or '').lower(), '')))
    return out


def build(kinds, reports, now=None):
    """Pure: kinds = {agent: 'windows'|'linux'}, reports = {windows agent: its 'hyperv' report or None}."""
    now = time.time() if now is None else now
    hosts, inv, problems = [], [], []
    for host in sorted(h for h, r in reports.items() if r):
        rep = reports[host]; age = now - (rep.get('sampled') or 0)
        vms = vms_of(host, rep); inv += vms
        hosts.append(dict(name=host, sampled=rep.get('sampled'), vms=len(vms), running=sum(v['state'] == 'running' for v in vms), stale=age > STALE))
        if age > STALE: problems.append(dict(level='warning', text=f'Hyper-V host {host} has not reported its VMs for {int(age // 3600)} h'))
    agents = list(kinds)
    for lv, t in hxhypervisors.problems(inv, agents, stale_checkpoint_days=CHECKPOINT_DAYS, now=now): problems.append(dict(level=lv, text=t[:240]))
    s = hxhypervisors.summary(inv, agents)
    if s['without_agent']: problems.append(dict(level='info', text=f'{len(s["without_agent"])} running VM{"" if len(s["without_agent"]) == 1 else "s"} without a HyperX agent'))
    worst = max((hxhypervisors.LEVELS.index(p['level']) for p in problems), default=0)
    level = 'healthy' if worst <= 1 else hxhypervisors.LEVELS[worst]
    rows = hxhypervisors.rows(inv, agents)
    by_id = {v['id']: v for v in inv}
    linked = hxhypervisors.agent_of(inv, agents)
    devices = {a: dict(platform='hyperv', host=by_id[i]['host'], vm=by_id[i]['name'], state=by_id[i]['state']) for i, a in linked.items()}
    return dict(version=VERSION, checked=now, level=level if hosts else 'none', hosts=hosts, problems=problems[:60], summary=s,
                table=dict(head=hxhypervisors.ROW_HEAD + ['Heartbeat', 'Checkpoints'],
                           rows=[r + [hb, cp] for r, hb, cp in zip(rows, *_extra(inv))][:1000]), devices=devices)


def _extra(inv):
    order = sorted(inv, key=lambda v: (v['host'], v['name'].lower()))
    return [v.get('heartbeat') or '—' for v in order], [str(v['checkpoints']) if v.get('checkpoints') else '—' for v in order]


def current(kinds=None):
    kinds = kinds if kinds is not None else (CTX['registered']() if CTX.get('registered') else {})
    return build(kinds, {h: report(h) for h, k in kinds.items() if k == 'windows'})


# ---------------------------------------------------------------------------------------------- alerts
def notable(state): return sorted({p['text'] for p in state.get('problems') or [] if p['level'] in ('warning', 'critical')})


def new_problems(old, new):
    """Problems to announce: those in `new` that were not in `old`. Nothing on the first reading (old None)."""
    if old is None: return []
    return sorted(set(new) - set(old))


def check(kinds=None):
    state = current(kinds)
    prev = _read(RESULT)
    fresh = new_problems(prev.get('notable') if prev else None, notable(state))
    _write(RESULT, dict(state, notable=notable(state)))
    for t in fresh:
        _log('Hyper-V: ' + t)
        if settings().get('alerts', True) is not False: _notify('HyperX RMM: Hyper-V: ' + t[:100], t)
    return state


def _log(text):
    try: CTX['log']('Integrations', text[:300])
    except Exception: pass


def _notify(subject, body):
    def run():
        try:
            import hxnotify
            if hxnotify.configured(): hxnotify.send(subject, body)
        except Exception: pass
    threading.Thread(target=run, daemon=True, name='hyperv-notify').start()


def loop():
    while True:
        try:
            with LOCK: check()
        except Exception as e: _log('Hyper-V monitor error: ' + type(e).__name__)
        time.sleep(POLL)


def start(log, registered):
    CTX.update(log=log, registered=registered)
    threading.Thread(target=loop, daemon=True, name='hyperv-monitor').start()


# ---------------------------------------------------------------------------------------------- web
def public(kinds=None):
    out = current(kinds); out['alerts'] = settings().get('alerts', True) is not False
    return out


def handle(r, d, who, log, kinds):
    if r == 'check':
        with LOCK: check(kinds)
        return public(kinds)
    if r == 'alerts':
        on = d.get('on') is True; s = settings(); s.update(alerts=on, changed=time.time(), changed_by=who); _write(FILE, s)
        log(who, f'Hyper-V: alerts {"on" if on else "off"}'); return dict(ok=True)
    raise ValueError('Unknown route')


def web(h, r, d, who, log, kinds):
    try: h.reply(200, handle(r, d, who, log, kinds))
    except Problem as e: h.reply(400, dict(error=str(e)))
