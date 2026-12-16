"""HyperX RMM UPS integration 1.0.0: UPS status from Network UPS Tools (NUT), alerts and an approved shutdown plan.

Optional. Added on Integrations -> UPS (wizard) or with `hxups add` on the RMM server. HyperX RMM is a NUT *client*: it
connects to a NUT server (upsd, TCP 3493) that already talks to the UPS (a Linux host with the UPS on USB, a Synology
NAS with "Enable network UPS server", a firewall appliance, ...) and only reads variables (LIST UPS, LIST VAR). It
never logs in to upsd, never sends instant commands and never sets a variable, so no NUT password is needed or stored.

Settings: /etc/hyperx-rmm/integrations/ups.json (root only, 0600)
    {"systems": {"UPS01": {"host": "192.0.2.40", "port": 3493, "ups": "ups", "added": ..., "added_by": ...,
                           "info": {"model": ..., "mfr": ..., "serial": ..., "checked": ...}}},
     "plan": {"ups": "UPS01",
              "trigger": {"on_battery_seconds": 300, "charge_below": 40, "runtime_below": 600, "low_battery": true},
              "steps": [{"name": "Virtual machines", "devices": ["APP01", "FS01"], "wait": 180},
                        {"name": "Proxmox nodes", "devices": ["PVE01", "PVE02"], "wait": 0}],
              "updated": ..., "updated_by": ...,
              "armed": {"by": ..., "at": ..., "digest": "<sha256 of ups, trigger and steps>"} | null}}

The shutdown plan never runs by itself unless an administrator armed it. Arming approves exactly the plan that was
shown: it records a digest of the UPS, the trigger and the steps, and any later change to the plan disarms it. A plan
that is not armed only notifies when its conditions are met; an administrator can then run it from the page.

Live state: /var/lib/hyperx-rmm/command/ups-state.json, written by the UPS monitor inside hxcommand every few seconds
(no secrets): every UPS's status, the plan's run and the last UPS events. The Ops collector and `hxups status` read it.
"""
import hashlib, ipaddress, json, os, pathlib, re, shlex, socket, sys, time

VERSION = '1.0.0'
DIR = pathlib.Path(os.environ.get('HX_INTEGRATIONS_DIR', '/etc/hyperx-rmm/integrations'))
FILE = DIR / 'ups.json'
STATE = pathlib.Path(os.environ.get('HX_UPS_STATE', '/var/lib/hyperx-rmm/command/ups-state.json'))
NAME = re.compile(r'[A-Z0-9][A-Z0-9-]{0,62}\Z')
UPSNAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z')
HOSTNAME = re.compile(r'(?=.{1,253}\Z)[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*\.?\Z')
DEVICE = re.compile(r'[A-Z0-9][A-Z0-9-]{0,62}\Z')
PORT = 3493
MAX_SYSTEMS = 10; MAX_VARS = 400; MAX_LINE = 4096
MAX_STEPS = 10; MAX_DEVICES = 100; MAX_WAIT = 1800
STALE = 60  # a live reading older than this (seconds) is not shown as current
EXAMPLE = '192.0.2.40'


class Problem(ValueError):
    """An error a wizard or the command line shows as it is."""


def need(ok, msg):
    if not ok: raise Problem(msg)


# ---------------------------------------------------------------------------------------------- settings
def settings():
    try:
        st = FILE.stat()
        if st.st_uid not in (0, os.getuid()): return {'systems': {}}
        d = json.loads(FILE.read_text())
        if not isinstance(d, dict) or not isinstance(d.get('systems'), dict): return {'systems': {}}
        return d
    except (OSError, ValueError): return {'systems': {}}


def _write(d):
    DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = FILE.with_name('.' + FILE.name + '.tmp')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f: json.dump(d, f, indent=1)
    os.chmod(tmp, 0o600); os.replace(tmp, FILE)


def configured():
    return bool(settings()['systems'])


def clean_name(v):
    v = str(v or '').strip().upper()
    need(NAME.fullmatch(v), 'Give the UPS a short name: letters, digits and dashes, for example UPS01')
    return v


def clean_host(v):
    v = str(v or '').strip()
    need(0 < len(v) <= 253, 'Enter the NUT server\'s address, for example ' + EXAMPLE)
    if v.startswith('[') and v.endswith(']'): v = v[1:-1]
    try: return str(ipaddress.ip_address(v))
    except ValueError: pass
    need(HOSTNAME.fullmatch(v) and not v.replace('.', '').isdigit(), 'Enter a host name or IP address only (no http://, no port), for example ' + EXAMPLE)
    return v.lower().rstrip('.')


def clean_port(v):
    if v in (None, ''): return PORT
    try: p = int(v)
    except (TypeError, ValueError): raise Problem('The port is a number (NUT uses 3493)')
    need(1 <= p <= 65535, 'The port is a number from 1 to 65535 (NUT uses 3493)')
    return p


def clean_upsname(v, allow_empty=False):
    v = str(v or '').strip()
    if not v and allow_empty: return ''
    need(UPSNAME.fullmatch(v), 'The UPS name on the NUT server is letters, digits, dot, dash or underscore, for example ups')
    return v


# ---------------------------------------------------------------------------------------------- NUT client
def friendly(e):
    s = str(e)
    if isinstance(e, socket.gaierror) or 'Name or service not known' in s or 'Temporary failure in name resolution' in s: return 'name not found'
    if isinstance(e, ConnectionRefusedError): return 'connection refused (is upsd listening on this address? see LISTEN in upsd.conf)'
    if isinstance(e, (socket.timeout, TimeoutError)) or 'timed out' in s: return 'timed out'
    if isinstance(e, OSError) and e.errno == 113: return 'no route to host'
    if isinstance(e, ConnectionResetError): return 'the NUT server closed the connection (is the RMM server allowed in its firewall or upsd.conf?)'
    return type(e).__name__


NUT_ERRORS = {
    'ACCESS-DENIED': 'The NUT server refused this computer. Allow the RMM server\'s address on the NUT server (Synology: "Permitted DiskStation devices"; Linux: LISTEN in upsd.conf and the firewall).',
    'UNKNOWN-UPS': 'The NUT server has no UPS with this name. Leave the name empty to list the ones it has.',
    'DATA-STALE': 'The NUT server has no fresh data from the UPS (its driver lost the UPS). Check the USB or network cable between the UPS and the NUT server.',
    'DRIVER-NOT-CONNECTED': 'The NUT driver for this UPS is not running on the NUT server. On a Linux NUT server: systemctl status nut-driver@*',
    'FEATURE-NOT-CONFIGURED': 'The NUT server is not configured for this request.',
    'TLS-NOT-ENABLED': 'The NUT server does not offer TLS.',
}


class Nut:
    """A tiny read-only NUT network protocol client (RFC 9271): LIST UPS and LIST VAR, nothing else."""
    def __init__(self, host, port=PORT, timeout=5):
        self.host = host; self.port = port; self.timeout = timeout; self.sock = None; self.buf = b''

    def __enter__(self):
        try: self.sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        except OSError as e: raise Problem(f'Cannot reach the NUT server {self.host}:{self.port} ({friendly(e)})')
        return self

    def __exit__(self, *a):
        try:
            self.sock.sendall(b'LOGOUT\n')
        except OSError: pass
        try: self.sock.close()
        except OSError: pass

    def _line(self):
        while b'\n' not in self.buf:
            need(len(self.buf) <= MAX_LINE, 'The NUT server sent a line that is too long')
            try: chunk = self.sock.recv(4096)
            except OSError as e: raise Problem(f'The NUT server {self.host}:{self.port} stopped answering ({friendly(e)})')
            need(chunk, 'The NUT server closed the connection. Is the RMM server allowed on it?')
            self.buf += chunk
        line, _, self.buf = self.buf.partition(b'\n')
        return line.decode('utf-8', 'replace').rstrip('\r')

    def _list(self, query, prefix):
        try: self.sock.sendall(('LIST ' + query + '\n').encode())
        except OSError as e: raise Problem(f'Cannot talk to the NUT server ({friendly(e)})')
        first = self._line()
        if first.startswith('ERR '):
            code = first[4:].split()[0] if first[4:].split() else ''
            raise Problem(NUT_ERRORS.get(code, 'The NUT server answered: ' + first[:120]))
        need(first == 'BEGIN LIST ' + query, 'This address does not answer like a NUT server (upsd)')
        rows = []
        while True:
            line = self._line()
            if line == 'END LIST ' + query: return rows
            need(len(rows) < MAX_VARS, 'The NUT server sent too many lines')
            try: parts = shlex.split(line)
            except ValueError: continue
            if len(parts) >= len(prefix) + 1 and parts[:len(prefix)] == prefix: rows.append(parts[len(prefix):])

    def list_ups(self):
        return [(r[0], r[1] if len(r) > 1 else '') for r in self._list('UPS', ['UPS']) if UPSNAME.fullmatch(r[0])]

    def list_vars(self, ups):
        return {r[0]: r[1] for r in self._list('VAR ' + ups, ['VAR', ups]) if len(r) >= 2}


def _num(v, lo=None, hi=None):
    try:
        x = float(v)
        if x != x or x in (float('inf'), float('-inf')): return None
        if lo is not None and x < lo or hi is not None and x > hi: return None
        return round(x, 1)
    except (TypeError, ValueError): return None


FLAG_TEXT = {'OL': 'On line power', 'OB': 'On battery', 'LB': 'Low battery', 'HB': 'High battery', 'RB': 'Replace battery',
             'CHRG': 'Charging', 'DISCHRG': 'Discharging', 'BYPASS': 'On bypass', 'CAL': 'Calibrating', 'OFF': 'Output off',
             'OVER': 'Overloaded', 'TRIM': 'Trimming voltage', 'BOOST': 'Boosting voltage', 'FSD': 'Forced shutdown'}


def parse_status(v, now=None):
    """The fields HyperX RMM shows and alerts on, from a LIST VAR answer. Pure: no network."""
    flags = [f for f in str(v.get('ups.status', '')).upper().split() if f in FLAG_TEXT or re.fullmatch(r'[A-Z]{2,8}', f)][:12]
    fs = set(flags)
    on_battery = 'OB' in fs or 'FSD' in fs
    if 'FSD' in fs: label, lev = 'Forced shutdown', 'critical'
    elif on_battery and 'LB' in fs: label, lev = 'On battery, low battery', 'critical'
    elif on_battery: label, lev = 'On battery', 'critical'
    elif 'OFF' in fs: label, lev = 'Output off', 'critical'
    elif 'OVER' in fs: label, lev = 'On line power, overloaded', 'warning'
    elif 'RB' in fs: label, lev = 'On line power, replace battery', 'warning'
    elif 'BYPASS' in fs: label, lev = 'On bypass', 'warning'
    elif 'OL' in fs: label, lev = 'On line power' + (', charging' if 'CHRG' in fs else ''), 'healthy'
    else: label, lev = 'Status unknown', 'unknown'
    text = lambda k: str(v[k])[:80] if v.get(k) not in (None, '') else None
    return dict(flags=flags, on_battery=on_battery, low_battery='LB' in fs, replace_battery='RB' in fs, forced='FSD' in fs,
                online='OL' in fs and not on_battery, label=label, level=lev,
                charge=_num(v.get('battery.charge'), 0, 100), runtime=_num(v.get('battery.runtime'), 0, 10 ** 7),
                load=_num(v.get('ups.load'), 0, 1000), input_voltage=_num(v.get('input.voltage'), 0, 1000),
                output_voltage=_num(v.get('output.voltage'), 0, 1000), temperature=_num(v.get('ups.temperature'), -50, 150),
                charge_low=_num(v.get('battery.charge.low'), 0, 100), runtime_low=_num(v.get('battery.runtime.low'), 0, 10 ** 6),
                model=text('device.model') or text('ups.model'), mfr=text('device.mfr') or text('ups.mfr'),
                serial=text('device.serial') or text('ups.serial'), battery_date=text('battery.date') or text('battery.mfr.date'),
                driver=text('driver.name'), checked=now or time.time())


def read_ups(host, port, ups, timeout=5):
    """One UPS's status (parse_status) from a NUT server."""
    with Nut(host, port, timeout) as n: return parse_status(n.list_vars(ups))


def check(d):
    """Wizard and `hxups add`: reach the NUT server, list its UPS, read the chosen one (or the only one)."""
    host = clean_host(d.get('host')); port = clean_port(d.get('port')); ups = clean_upsname(d.get('ups'), allow_empty=True)
    with Nut(host, port, 6) as n:
        names = n.list_ups()
        need(names, 'The NUT server answered but lists no UPS. Configure the UPS on the NUT server first (ups.conf).')
        if not ups:
            need(len(names) == 1, 'This NUT server has several UPS: ' + ', '.join(x for x, _ in names) + '. Enter the name of the one to add.')
            ups = names[0][0]
        need(ups in [x for x, _ in names], f'This NUT server has no UPS named {ups}. It has: ' + ', '.join(x for x, _ in names))
        st = parse_status(n.list_vars(ups))
    return dict(host=host, port=port, ups=ups, available=[dict(name=x, description=y[:80]) for x, y in names], status=st)


def save(name, d, actor):
    name = clean_name(name)
    out = check(d); s = settings(); sys_ = s['systems']
    need(name in sys_ or len(sys_) < MAX_SYSTEMS, f'At most {MAX_SYSTEMS} UPS')
    st = out['status']; old = sys_.get(name) or {}
    sys_[name] = dict(host=out['host'], port=out['port'], ups=out['ups'], added=old.get('added') or time.time(), added_by=old.get('added_by') or actor,
                      info=dict(model=st['model'], mfr=st['mfr'], serial=st['serial'], driver=st['driver'], checked=st['checked']))
    if s.get('plan') and s['plan'].get('ups') == name and (old.get('host'), old.get('port'), old.get('ups')) != (out['host'], out['port'], out['ups']):
        s['plan']['armed'] = None  # the plan now watches another UPS: it must be approved again
    _write(s); return dict(name=name, **out)


def remove(name):
    name = clean_name(name); s = settings()
    need(name in s['systems'], 'Not a UPS: ' + name)
    need(not (s.get('plan') or {}).get('ups') == name, f'The shutdown plan watches {name}. Delete the plan or choose another UPS for it first.')
    del s['systems'][name]; _write(s)


def public():
    s = settings()
    return dict(systems=[dict(name=k, host=v.get('host'), port=v.get('port'), ups=v.get('ups'), added=v.get('added'), added_by=v.get('added_by'),
                              info=v.get('info') or {}) for k, v in sorted(s['systems'].items())],
                plan=plan_public(s))


# ---------------------------------------------------------------------------------------------- shutdown plan
def digest(plan):
    core = dict(ups=plan.get('ups'), trigger=plan.get('trigger'), steps=plan.get('steps'))
    return hashlib.sha256(json.dumps(core, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def armed(plan):
    a = (plan or {}).get('armed')
    return bool(isinstance(a, dict) and a.get('digest') == digest(plan))


def _int(v, lo, hi, what):
    if v in (None, '', False): return None
    need(type(v) is int or isinstance(v, str) and v.strip().isdigit(), what + ' must be a whole number')
    v = int(v); need(lo <= v <= hi, f'{what} must be between {lo} and {hi}')
    return v


def clean_plan(d, systems, kinds):
    """Validate a plan from the editor. systems: configured UPS names; kinds: enrolled agents {name: 'windows'|'linux'}."""
    need(isinstance(d, dict), 'Invalid plan')
    ups = str(d.get('ups') or '').upper(); need(ups in systems, 'Choose the UPS whose battery decides when the plan runs')
    t = d.get('trigger') if isinstance(d.get('trigger'), dict) else {}
    trig = dict(on_battery_seconds=_int(t.get('on_battery_seconds'), 0, 7200, 'Time on battery (seconds)'),
                charge_below=_int(t.get('charge_below'), 5, 95, 'Battery charge (%)'),
                runtime_below=_int(t.get('runtime_below'), 60, 7200, 'Remaining runtime (seconds)'),
                low_battery=t.get('low_battery') is True)
    need(any(v not in (None, False) for v in trig.values()), 'Choose at least one condition that starts the plan')
    steps = d.get('steps'); need(isinstance(steps, list) and 1 <= len(steps) <= MAX_STEPS, f'A plan has 1 to {MAX_STEPS} steps')
    seen = set(); out = []
    for i, st in enumerate(steps, 1):
        need(isinstance(st, dict), 'Invalid step')
        name = str(st.get('name') or f'Step {i}').strip()[:60] or f'Step {i}'
        devs = st.get('devices'); need(isinstance(devs, list) and devs, f'Step {i} ({name}): choose at least one device')
        clean = []
        for h in devs:
            h = str(h).strip().upper(); need(DEVICE.fullmatch(h), f'Step {i}: invalid device name')
            need(h in kinds, f'Step {i}: {h} is not an enrolled agent')
            need(h not in seen, f'{h} is in more than one step'); seen.add(h); clean.append(h)
        wait = _int(st.get('wait', 0), 0, MAX_WAIT, f'Step {i}: wait')
        out.append(dict(name=name, devices=clean, wait=wait or 0))
    need(len(seen) <= MAX_DEVICES, f'At most {MAX_DEVICES} devices in a plan')
    return dict(ups=ups, trigger=trig, steps=out)


def save_plan(d, kinds, actor):
    s = settings(); plan = clean_plan(d, set(s['systems']), kinds)
    old = s.get('plan') or {}
    plan.update(updated=time.time(), updated_by=actor, armed=None)
    was_armed = armed(old)
    if was_armed and digest(old) == digest(plan): plan['armed'] = old['armed']; was_armed = False  # nothing changed
    s['plan'] = plan; _write(s)
    return plan, was_armed


def delete_plan():
    s = settings(); need(s.get('plan'), 'There is no shutdown plan'); s.pop('plan'); _write(s)


def arm(expected, actor):
    """Approve exactly the plan the administrator saw (its digest). Any later change to the plan disarms it."""
    s = settings(); plan = s.get('plan'); need(plan, 'There is no shutdown plan to arm')
    need(expected == digest(plan), 'The plan changed since you opened it. Reload the page, check it again, then arm it.')
    need(plan.get('ups') in s['systems'], 'The plan\'s UPS is no longer set up')
    plan['armed'] = dict(by=actor, at=time.time(), digest=digest(plan)); _write(s); return plan


def disarm():
    s = settings(); plan = s.get('plan'); need(plan, 'There is no shutdown plan')
    plan['armed'] = None; _write(s)


def plan_public(s=None):
    s = s or settings(); p = s.get('plan')
    if not p: return None
    return dict(ups=p.get('ups'), trigger=p.get('trigger'), steps=p.get('steps'), updated=p.get('updated'), updated_by=p.get('updated_by'),
                digest=digest(p), armed=armed(p), armed_by=(p.get('armed') or {}).get('by') if armed(p) else None,
                armed_at=(p.get('armed') or {}).get('at') if armed(p) else None)


def due(trigger, st, battery_since, now):
    """Why the plan's conditions are met now, or None. Only while the UPS runs on battery (or forces a shutdown)."""
    if not st or not st.get('on_battery'): return None
    if st.get('forced'): return 'the UPS ordered a forced shutdown (FSD)'
    if trigger.get('low_battery') and st.get('low_battery'): return 'the UPS reports a low battery'
    c = trigger.get('charge_below')
    if c is not None and st.get('charge') is not None and st['charge'] <= c: return f'battery charge {st["charge"]:g} % (at or below {c} %)'
    r = trigger.get('runtime_below')
    if r is not None and st.get('runtime') is not None and st['runtime'] <= r: return f'remaining runtime {duration(st["runtime"])} (at or below {duration(r)})'
    o = trigger.get('on_battery_seconds')
    if o is not None and battery_since is not None and now - battery_since >= o: return f'on battery for {duration(now - battery_since)}'
    return None


def describe_trigger(t):
    parts = []
    if t.get('on_battery_seconds') is not None: parts.append('on battery for ' + duration(t['on_battery_seconds']) if t['on_battery_seconds'] else 'as soon as the UPS is on battery')
    if t.get('charge_below') is not None: parts.append(f'battery charge at or below {t["charge_below"]} %')
    if t.get('runtime_below') is not None: parts.append(f'remaining runtime at or below {duration(t["runtime_below"])}')
    if t.get('low_battery'): parts.append('the UPS reports a low battery')
    return ', or '.join(parts) or 'never'


def duration(s):
    s = int(s or 0)
    if s < 60: return f'{s} s'
    if s < 3600: return f'{s // 60} min' + (f' {s % 60} s' if s % 60 else '')
    return f'{s // 3600} h {s % 3600 // 60} min'


# Shutdown commands. Linux: a transient systemd timer powers off 10 seconds later, so the audited SSH run that issues it
# ends cleanly first. On a Proxmox VE node, a normal power-off stops its guests first (pve-guests.service), so VMs
# without the HyperX agent are shut down cleanly too. Windows: shutdown.exe with the "power failure" reason code.
LINUX_SHUTDOWN = ("if command -v systemd-run >/dev/null 2>&1 && systemd-run --quiet --on-active=10 --timer-property=AccuracySec=1s "
                  "/bin/systemctl poweroff; then echo 'HXUPS-OK power-off in 10 seconds'; "
                  "elif /sbin/shutdown -h +1 'HyperX RMM: UPS shutdown plan'; then echo 'HXUPS-OK power-off in 1 minute'; "
                  "else echo 'HXUPS-ERR shutdown refused'; exit 1; fi\n")
WINDOWS_SHUTDOWN = ("& shutdown.exe /s /f /t 15 /d u:6:12 /c 'HyperX RMM: UPS shutdown plan'\n"
                    "if ($LASTEXITCODE -eq 0) { 'HXUPS-OK shutdown in 15 seconds' } else { \"HXUPS-ERR shutdown.exe exit $LASTEXITCODE\"; exit 1 }\n")


def shutdown_script(kind):
    return ('bash', LINUX_SHUTDOWN) if kind == 'linux' else ('powershell', WINDOWS_SHUTDOWN)


# ---------------------------------------------------------------------------------------------- live state
def live():
    """The monitor's last state (or {} when hxcommand has not written one)."""
    try:
        d = json.loads(STATE.read_text())
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError): return {}


def write_live(d):
    STATE.parent.mkdir(parents=True, exist_ok=True)
    tmp = STATE.with_name('.' + STATE.name + '.tmp')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    with os.fdopen(fd, 'w') as f: json.dump(d, f)
    os.chmod(tmp, 0o644); os.replace(tmp, STATE)


def dashboard(now=None):
    """Rows for the Ops overview: one per configured UPS, from the monitor's live state."""
    now = now or time.time(); s = settings()
    if not s['systems']: return None
    d = live(); fresh = isinstance(d.get('sampled'), (int, float)) and 0 <= now - d['sampled'] <= STALE
    rows = []
    for name in sorted(s['systems']):
        x = (d.get('systems') or {}).get(name) if fresh else None
        if not isinstance(x, dict): rows.append(dict(name=name, label='No recent reading (is hxcommand running?)', level='unknown')); continue
        if x.get('error'): rows.append(dict(name=name, label='Unreachable: ' + str(x['error'])[:160], level='critical' if x.get('failures', 0) >= 3 else 'unknown')); continue
        st = x.get('status') or {}
        rows.append(dict(name=name, label=st.get('label', 'Unknown'), level=st.get('level', 'unknown'), charge=st.get('charge'), runtime=st.get('runtime'), load=st.get('load')))
    run = d.get('run') if fresh else None
    plan = plan_public(s)
    return dict(rows=rows, plan=dict(armed=plan['armed'], ups=plan['ups']) if plan else None,
                run=dict(state=run.get('state'), started=run.get('started'), reason=run.get('reason')) if isinstance(run, dict) else None)


# ---------------------------------------------------------------------------------------------- command line
def _ask(prompt, default=''):
    v = input(f'{prompt}' + (f' [{default}]' if default else '') + ': ').strip()
    return v or default


def _print_status(name, st):
    print(f'{name}: {st["label"]}')
    for k, label, fmt in (('charge', 'Battery charge', '{:g} %'), ('runtime', 'Runtime', None), ('load', 'Load', '{:g} %'),
                          ('input_voltage', 'Input', '{:g} V'), ('output_voltage', 'Output', '{:g} V'), ('temperature', 'Temperature', '{:g} °C')):
        if st.get(k) is not None: print(f'  {label}: ' + (duration(st[k]) if fmt is None else fmt.format(st[k])))
    if st.get('model') or st.get('mfr'): print(f'  Model: {" ".join(x for x in (st.get("mfr"), st.get("model")) if x)}')
    if st.get('flags'): print('  NUT status: ' + ' '.join(st['flags']))


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(prog='hxups', description='HyperX RMM UPS integration (Network UPS Tools). Read only: HyperX RMM never sends commands to the UPS.')
    sub = ap.add_subparsers(dest='cmd', required=True)
    a = sub.add_parser('add', help='add a UPS (asks for the NUT server and checks it)'); a.add_argument('name', nargs='?'); a.add_argument('--host'); a.add_argument('--port', type=int); a.add_argument('--ups')
    sub.add_parser('list', help='list the UPS and the shutdown plan')
    st = sub.add_parser('status', help='live status from the UPS monitor'); st.add_argument('name', nargs='?')
    c = sub.add_parser('check', help='read a UPS now, directly from its NUT server'); c.add_argument('name')
    r = sub.add_parser('remove', help='remove a UPS'); r.add_argument('name')
    sub.add_parser('plan', help='show the shutdown plan')
    sub.add_parser('arm', help='arm the shutdown plan (shows it and asks you to confirm)')
    sub.add_parser('disarm', help='disarm the shutdown plan')
    o = ap.parse_args(argv)
    who = 'root (command line)'
    try:
        if o.cmd == 'add':
            name = clean_name(o.name or _ask('Name in HyperX RMM', 'UPS01'))
            host = o.host or _ask('NUT server (host name or IP address)')
            port = o.port or _ask('Port', str(PORT))
            ups = o.ups if o.ups is not None else _ask('UPS name on the NUT server (empty: the only one it has)')
            out = check(dict(host=host, port=port, ups=ups))
            _print_status(name, out['status'])
            if o.host is None and _ask('Save? yes/no', 'yes').lower() not in ('y', 'yes'): print('Not saved.'); return 1
            save(name, dict(host=host, port=port, ups=out['ups']), who)
            print(f'Saved {name} ({out["ups"]}@{out["host"]}:{out["port"]}). The UPS monitor in hxcommand reads it within a few seconds.'); return 0
        if o.cmd == 'list':
            p = public()
            if not p['systems']: print('No UPS. Add one with: sudo hxups add'); return 0
            for x in p['systems']: print(f'{x["name"]}: {x["ups"]}@{x["host"]}:{x["port"]}  {" ".join(v for v in (x["info"].get("mfr"), x["info"].get("model")) if v)}')
            pl = p['plan']; print(); print('Shutdown plan: ' + ('none' if not pl else ('ARMED by ' + str(pl['armed_by']) if pl['armed'] else 'not armed (notifies only)')))
            return 0
        if o.cmd == 'status':
            d = live(); now = time.time()
            if not d: print('No live state yet. Is hxcommand running? (systemctl status hxcommand)'); return 1
            if not 0 <= now - d.get('sampled', 0) <= STALE: print(f'Live state is {duration(now - d.get("sampled", 0))} old. Is hxcommand running?')
            for name, x in sorted((d.get('systems') or {}).items()):
                if o.name and name != o.name.upper(): continue
                if x.get('error'): print(f'{name}: unreachable: {x["error"]}'); continue
                _print_status(name, x.get('status') or {})
            run = d.get('run')
            if run: print(f'\nShutdown plan run: {run.get("state")} (started {time.ctime(run.get("started", 0))}, {run.get("reason")})')
            return 0
        if o.cmd == 'check':
            name = clean_name(o.name); v = settings()['systems'].get(name); need(v, 'Not a UPS: ' + name)
            _print_status(name, read_ups(v['host'], v.get('port', PORT), v['ups'])); return 0
        if o.cmd == 'remove':
            remove(o.name); print('Removed ' + o.name.upper()); return 0
        if o.cmd in ('plan', 'arm'):
            p = plan_public()
            if not p: print('No shutdown plan. Create one on Integrations › UPS.'); return 0 if o.cmd == 'plan' else 1
            print(f'UPS: {p["ups"]}\nStarts when: {describe_trigger(p["trigger"])} (only while on battery)')
            for i, s_ in enumerate(p['steps'], 1): print(f'{i}. {s_["name"]}: shut down {", ".join(s_["devices"])}' + (f', then wait up to {duration(s_["wait"])} for them to go offline' if s_['wait'] else ''))
            print('State: ' + ('ARMED by ' + str(p['armed_by']) if p['armed'] else 'not armed: notifies only'))
            if o.cmd == 'plan': return 0
            if p['armed']: print('Already armed.'); return 0
            if input('\nType ARM to let HyperX RMM run exactly this plan on its own when the conditions are met: ').strip() != 'ARM': print('Not armed.'); return 1
            arm(p['digest'], who); print('Armed. Any change to the plan disarms it.'); return 0
        if o.cmd == 'disarm':
            disarm(); print('Disarmed. The plan now only notifies.'); return 0
    except Problem as e:
        print('Error: ' + str(e), file=sys.stderr); return 2
    except (KeyboardInterrupt, EOFError):
        print(); return 130
    except PermissionError:
        print('Error: run this as root (sudo hxups ...)', file=sys.stderr); return 2


if __name__ == '__main__':
    sys.exit(main())
