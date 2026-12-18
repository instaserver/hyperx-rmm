"""HyperX RMM network devices: agentless devices (switches, printers, UPS, anything with an address) and network scans.

Two parts, both read-only towards the devices:

* Monitored devices. Sentinel (root, about every 30 s) polls each device that is due over SNMP v2c or v3 (hxsnmp),
  or only pings it, and turns the result into Sentinel incidents: a device that stops answering, a watched switch port
  that goes down, a printer supply that runs low or a printer fault, a UPS on battery, with a low battery or a high
  load. Which of those warn, and at what level, is set in Settings -> Warnings & thresholds (hxalerts, group "Network
  devices"); incidents go out through the notification channels like every other Sentinel incident.
* Network scans. An administrator picks an enrolled Linux agent and one of its private IPv4 networks (at most /24).
  hxcommand sends that agent a signed net_scan ticket; the agent pings every address, tries TCP connections to a few
  ports, reads its ARP table and reverse DNS, and sends back what answered. The hosts found are kept here so they can
  be added as monitored devices.

Settings: /etc/hyperx-rmm/integrations/network-devices.json (root, mode 0600: it holds SNMP communities and v3
passwords). Written by hxcommand, read by Sentinel.

{
  "schema": 1,
  "devices": [
    {"id": "4f9c2a7e", "name": "Core switch", "address": "192.0.2.2", "kind": "switch", "interval": 5, "enabled": true,
     "snmp": {"version": "2c", "community": "...", "port": 161}, "watch_ports": ["Gi1/0/1", "Gi1/0/48"]},
    {"id": "77d1e0b3", "name": "Office printer", "address": "printer01.example.com", "kind": "printer",
     "snmp": {"version": "3", "user": "hxmonitor", "auth": "sha256", "auth_key": "...", "priv": "aes", "priv_key": "...",
              "port": 161}},
    {"id": "0a6e5c21", "name": "Door controller", "address": "192.0.2.40", "kind": "other", "snmp": {"version": "none"}}
  ],
  "scan_ports": [22, 80, 443, 445, 3389, 9100],
  "traps": {"enabled": false, "bind": "0.0.0.0", "port": 162, "communities": ["..."], "any_source": false,
            "notify": "warning"}
}

traps     HX SNMP TRAPS 1.0: the optional trap receiver (src/common/hxsnmptrap.py, hyperx-rmm-snmptrap.service). Off
          until it is turned on; it then listens on UDP bind:port for SNMP v1 and v2c traps and informs that carry one of
          the communities, from monitored devices only unless any_source is true.

kind      switch (interfaces), router (interfaces; read for the network map like a switch), printer (Printer-MIB supplies and faults), ups (UPS-MIB, RFC 1628), other (system only)
version   2c, 3, or none (ping only: no SNMP)
interval  minutes between checks: 1, 5, 15 or 60. A failing device is checked on every Sentinel run.

Scan results: /var/lib/hyperx-rmm/command/network-discovery.json (hxcommand). Poll results:
/var/lib/hyperx-rmm/sentinel-state/network-devices.json (Sentinel's own state) and the dashboard copy without secrets
in /var/lib/hyperx-rmm/ops/network-devices.json.
"""
import ipaddress, json, os, pathlib, re, secrets, tempfile, threading, time

import hxsnmp

DIR = pathlib.Path(os.environ.get('HX_INTEGRATIONS_DIR', '/etc/hyperx-rmm/integrations'))
FILE = DIR / 'network-devices.json'
DISCOVERY = pathlib.Path(os.environ.get('HXRMM_DISCOVERY', '/var/lib/hyperx-rmm/command/network-discovery.json'))
KINDS = ('switch', 'router', 'printer', 'ups', 'other')
KIND_LABELS = {'switch': 'Switch', 'router': 'Router or firewall', 'printer': 'Printer', 'ups': 'UPS', 'other': 'Other device'}
VERSIONS = ('2c', '3', 'none')
AUTHS = ('none',) + tuple(hxsnmp.AUTH)
PRIVS = ('none', 'aes')
INTERVALS = (1, 5, 15, 60)
MAX_DEVICES = 200
MAX_WATCH = 64
MAX_HOSTS = 4096
MAX_SCANS = 50
DEFAULT_PORTS = [22, 80, 443, 445, 3389, 9100]
PRIVATE = tuple(ipaddress.IPv4Network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'))
SECRETS = ('community', 'auth_key', 'priv_key')
ID = re.compile(r'[0-9a-f]{8}\Z')
PORT_NAME = re.compile(r'[\x21-\x7e][\x20-\x7e]{0,63}\Z')
USER = re.compile(r'[\x21-\x7e]{1,32}\Z')
_lock = threading.Lock()


class Invalid(ValueError):
    pass


def _need(ok, msg):
    if not ok:
        raise Invalid(msg)


def _text(v, n, what, empty=False):
    _need(isinstance(v, str) and (empty or v.strip()) and len(v) <= n and all(ord(c) >= 32 and ord(c) != 127 for c in v),
          '%s must be %s text of up to %d characters' % (what, 'plain' if empty else 'non-empty', n))
    return v.strip()


def _int(v, lo, hi, what):
    _need(not isinstance(v, bool) and isinstance(v, (int, float)) and v == int(v) and lo <= v <= hi,
          '%s must be a whole number from %d to %d' % (what, lo, hi))
    return int(v)


def address(value):
    """A DNS name or an IP address (same rules as the uptime probes)."""
    import hxprobes
    try:
        return hxprobes.host(value)
    except hxprobes.Invalid as e:
        raise Invalid(str(e)) from None


# ---- settings ------------------------------------------------------------------------------------------------------

def normalize_snmp(raw, old=None, moved=False):
    """Validate SNMP settings. An empty or missing secret keeps the old one (the page never sees secrets), unless the
    device moved to another address (moved=True) or the v3 user changed: then the secret must be typed again, so a
    stored community or key is never sent to a new address (HX SECURITY REVIEW 1.2.0)."""
    raw = raw if isinstance(raw, dict) else {}
    old = old if isinstance(old, dict) else {}
    if moved or (raw.get('version') == '3' and raw.get('user', '') != old.get('user', '')):
        old = {}
    v = raw.get('version', '2c')
    _need(v in VERSIONS, 'SNMP version must be 2c, 3 or none (ping only)')
    out = {'version': v}
    if v == 'none':
        return out
    out['port'] = _int(raw.get('port') or 161, 1, 65535, 'SNMP port')

    def secret(k, what, lo=1):
        val = raw.get(k)
        if val in (None, '') and old.get('version') == v:
            val = old.get(k)
        _need(isinstance(val, str) and lo <= len(val) <= 128 and all(32 <= ord(c) < 127 for c in val),
              '%s: %d to 128 characters' % (what, lo))
        return val
    if v == '2c':
        out['community'] = secret('community', 'Community')
        return out
    out['user'] = raw.get('user', '')
    _need(isinstance(out['user'], str) and USER.fullmatch(out['user']), 'SNMP v3 user: 1 to 32 characters, no spaces')
    out['auth'] = raw.get('auth', 'sha256'); out['priv'] = raw.get('priv', 'aes')
    _need(out['auth'] in AUTHS, 'Authentication: ' + ', '.join(AUTHS))
    _need(out['priv'] in PRIVS, 'Privacy: none or aes')
    _need(out['priv'] == 'none' or out['auth'] != 'none', 'Privacy (AES) needs authentication too')
    if out['auth'] != 'none':
        out['auth_key'] = secret('auth_key', 'Authentication password', 8)
    if out['priv'] != 'none':
        out['priv_key'] = secret('priv_key', 'Privacy password', 8)
    return out


def normalize_device(raw, old=None):
    _need(isinstance(raw, dict), 'Expected a device')
    old = old or {}
    d = {'id': old.get('id') or raw.get('id') or secrets.token_hex(4)}
    _need(isinstance(d['id'], str) and ID.fullmatch(d['id']), 'Invalid device id')
    d['name'] = _text(raw.get('name'), 80, 'Name')
    d['address'] = address(raw.get('address'))
    d['kind'] = raw.get('kind', 'other')
    _need(d['kind'] in KINDS, 'Type must be switch, router, printer, ups or other')
    d['interval'] = raw.get('interval', 5)
    _need(type(d['interval']) is int and d['interval'] in INTERVALS, 'Check every 1, 5, 15 or 60 minutes')
    d['enabled'] = raw.get('enabled', True)
    _need(type(d['enabled']) is bool, 'Invalid on/off value')
    d['snmp'] = normalize_snmp(raw.get('snmp'), old.get('snmp'), moved=bool(old) and d['address'] != old.get('address'))
    watch = raw.get('watch_ports') or []
    if isinstance(watch, str):
        watch = [x.strip() for x in re.split(r'[,\n]', watch) if x.strip()]
    _need(isinstance(watch, list) and len(watch) <= MAX_WATCH, 'Up to %d watched ports' % MAX_WATCH)
    _need(all(isinstance(x, str) and PORT_NAME.fullmatch(x) for x in watch), 'Watched ports are interface names, such as Gi1/0/1')
    _need(not watch or d['kind'] == 'switch' and d['snmp']['version'] != 'none', 'Watched ports need a switch polled over SNMP')
    d['watch_ports'] = list(dict.fromkeys(watch))
    return d


TRAP_NOTIFY = ('info', 'warning', 'critical', 'never')
MAX_TRAP_COMMUNITIES = 8


def normalize_traps(raw, old=None):
    """The trap receiver settings. Communities are secrets: an empty list in a change keeps the stored ones."""
    raw = raw if isinstance(raw, dict) else {}
    old = old if isinstance(old, dict) else {}
    out = {'enabled': raw.get('enabled', False)}
    _need(type(out['enabled']) is bool, 'Invalid on/off value')
    bind = raw.get('bind') or '0.0.0.0'
    try:
        bind = str(ipaddress.ip_address(bind))
    except ValueError:
        raise Invalid('Listen address must be an IP address of this server, or 0.0.0.0 for every address') from None
    out['bind'] = bind
    out['port'] = _int(raw.get('port') or 162, 1, 65535, 'Trap port')
    com = raw.get('communities')
    if isinstance(com, str):
        com = [x.strip() for x in re.split(r'[,\n]', com) if x.strip()]
    if not com:
        com = old.get('communities') or []
    _need(isinstance(com, list) and len(com) <= MAX_TRAP_COMMUNITIES and all(isinstance(c, str) and 1 <= len(c) <= 128 and all(32 <= ord(x) < 127 for x in c) for c in com),
          'Up to %d communities of 1 to 128 characters' % MAX_TRAP_COMMUNITIES)
    out['communities'] = list(dict.fromkeys(com))
    _need(not out['enabled'] or out['communities'], 'Enter the community that the devices send traps with')
    out['any_source'] = raw.get('any_source', False) is True
    out['notify'] = raw.get('notify', 'warning')
    _need(out['notify'] in TRAP_NOTIFY, 'Notify for info, warning, critical or never')
    return out


def ports(value):
    if isinstance(value, str):
        value = [x for x in re.split(r'[\s,]+', value) if x]
    _need(isinstance(value, list) and len(value) <= 16, 'Up to 16 TCP ports')
    out = []
    for p in value:
        try:
            p = int(p)
        except (TypeError, ValueError):
            raise Invalid('Ports are numbers from 1 to 65535') from None
        _need(1 <= p <= 65535, 'Ports are numbers from 1 to 65535')
        if p not in out:
            out.append(p)
    return out


def normalize(raw):
    if raw in (None, {}):
        return {'schema': 1, 'devices': [], 'scan_ports': list(DEFAULT_PORTS), 'traps': normalize_traps(None)}
    _need(isinstance(raw, dict) and raw.get('schema', 1) == 1, 'Unknown network device settings format')
    devs = raw.get('devices') or []
    _need(isinstance(devs, list) and len(devs) <= MAX_DEVICES, 'Up to %d devices' % MAX_DEVICES)
    out = [normalize_device(x, {'id': x.get('id'), 'snmp': x.get('snmp')} if isinstance(x, dict) else None) for x in devs]
    _need(len({d['id'] for d in out}) == len(out), 'Duplicate device id')
    traps = raw.get('traps')
    return {'schema': 1, 'devices': out, 'scan_ports': ports(raw.get('scan_ports', DEFAULT_PORTS)),
            'traps': normalize_traps(traps, traps)}


def load(path=None):
    """The settings. Never raises: missing means none, damaged is reported in 'error'."""
    try:
        return normalize(json.loads(pathlib.Path(path or FILE).read_text()))
    except FileNotFoundError:
        return normalize(None)
    except (OSError, ValueError):
        return dict(normalize(None), error='The network device list could not be read')


def _write(path, obj, mode):
    path = pathlib.Path(path); path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix='.' + path.name + '.')
    try:
        with os.fdopen(fd, 'w') as f:
            os.fchmod(f.fileno(), mode); json.dump(obj, f, indent=1, sort_keys=True); f.write('\n'); f.flush(); os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def save(cfg, path=None):
    _write(path or FILE, cfg, 0o600)


def public_device(d):
    """A device without its secrets: {'community': true} says one is stored."""
    s = {k: v for k, v in d['snmp'].items() if k not in SECRETS}
    s.update({k + '_set': True for k in SECRETS if d['snmp'].get(k)})
    return dict(d, snmp=s)


def public(cfg=None):
    cfg = cfg or load()
    t = dict(cfg['traps']); t['communities_set'] = len(t.pop('communities'))
    return {'devices': [public_device(d) for d in cfg['devices']], 'scan_ports': cfg['scan_ports'], 'error': cfg.get('error'), 'traps': t}


def apply(change, path=None):
    """{"action": "save", "device": {...}}, {"action": "delete", "id": "..."} or {"action": "ports", "ports": [...]}."""
    _need(isinstance(change, dict), 'Expected an object')
    with _lock:
        cfg = load(path)
        _need('error' not in cfg, 'The network device list on the server is damaged; fix or remove ' + str(path or FILE))
        devs = cfg['devices']; act = change.get('action')
        if act == 'save':
            raw = change.get('device'); did = raw.get('id') if isinstance(raw, dict) else None
            if did:
                old = next((d for d in devs if d['id'] == did), None)
                _need(old, 'That device no longer exists')
                new = normalize_device(raw, old); devs = [new if d['id'] == did else d for d in devs]
            else:
                _need(len(devs) < MAX_DEVICES, 'Up to %d devices' % MAX_DEVICES)
                new = normalize_device(dict(raw or {}, id=None))
                while any(d['id'] == new['id'] for d in devs):
                    new['id'] = secrets.token_hex(4)
                devs = devs + [new]
            _need(not any(d['address'] == new['address'] and d['id'] != new['id'] for d in devs), 'Another device already has this address')
        elif act == 'delete':
            _need(any(d['id'] == change.get('id') for d in devs), 'That device no longer exists')
            devs = [d for d in devs if d['id'] != change.get('id')]
        elif act == 'ports':
            cfg['scan_ports'] = ports(change.get('ports'))
        elif act == 'traps':   # HX SNMP TRAPS 1.0
            cfg['traps'] = normalize_traps(change.get('traps'), cfg['traps'])
        else:
            raise Invalid('Unknown action')
        cfg = {'schema': 1, 'devices': devs, 'scan_ports': cfg['scan_ports'], 'traps': cfg['traps']}
        save(cfg, path)
        return cfg

# ---- polling -------------------------------------------------------------------------------------------------------


SYS = {'descr': '1.3.6.1.2.1.1.1.0', 'object': '1.3.6.1.2.1.1.2.0', 'uptime': '1.3.6.1.2.1.1.3.0', 'contact': '1.3.6.1.2.1.1.4.0',
       'name': '1.3.6.1.2.1.1.5.0', 'location': '1.3.6.1.2.1.1.6.0'}
IF = {'descr': '1.3.6.1.2.1.2.2.1.2', 'admin': '1.3.6.1.2.1.2.2.1.7', 'oper': '1.3.6.1.2.1.2.2.1.8', 'name': '1.3.6.1.2.1.31.1.1.1.1',
      'speed': '1.3.6.1.2.1.31.1.1.1.15', 'alias': '1.3.6.1.2.1.31.1.1.1.18'}
OPER = {1: 'up', 2: 'down', 3: 'testing', 4: 'unknown', 5: 'dormant', 6: 'not present', 7: 'lower layer down'}
PRT = {'status': '1.3.6.1.2.1.25.3.5.1.1', 'errors': '1.3.6.1.2.1.25.3.5.1.2', 'device': '1.3.6.1.2.1.25.3.2.1.5',
       'supply_descr': '1.3.6.1.2.1.43.11.1.1.6', 'supply_max': '1.3.6.1.2.1.43.11.1.1.8', 'supply_level': '1.3.6.1.2.1.43.11.1.1.9',
       'pages': '1.3.6.1.2.1.43.10.2.1.4'}
PRINTER_STATUS = {1: 'Other', 2: 'Unknown', 3: 'Idle', 4: 'Printing', 5: 'Warming up'}
DEVICE_STATUS = {1: 'unknown', 2: 'running', 3: 'warning', 4: 'testing', 5: 'down'}
# hrPrinterDetectedErrorState bits (RFC 3805): bit 0 is the most significant bit of the first byte.
PRINTER_BITS = ('Low paper', 'No paper', 'Low toner', 'No toner', 'Door open', 'Paper jam', 'Offline', 'Service requested',
                'Input tray missing', 'Output tray missing', 'Supply missing', 'Output nearly full', 'Output full',
                'Input tray empty', 'Maintenance overdue')
PRINTER_FAULTS = {'No paper', 'No toner', 'Door open', 'Paper jam', 'Offline', 'Service requested', 'Input tray missing',
                  'Output tray missing', 'Supply missing', 'Output full'}
UPS = {'manufacturer': '1.3.6.1.2.1.33.1.1.1.0', 'model': '1.3.6.1.2.1.33.1.1.2.0', 'battery': '1.3.6.1.2.1.33.1.2.1.0',
       'on_battery_s': '1.3.6.1.2.1.33.1.2.2.0', 'minutes': '1.3.6.1.2.1.33.1.2.3.0', 'charge': '1.3.6.1.2.1.33.1.2.4.0',
       'temperature': '1.3.6.1.2.1.33.1.2.7.0', 'input_v': '1.3.6.1.2.1.33.1.3.3.1.3.1', 'source': '1.3.6.1.2.1.33.1.4.1.0',
       'load': '1.3.6.1.2.1.33.1.4.4.1.5.1', 'alarms': '1.3.6.1.2.1.33.1.6.1.0'}
UPS_BATTERY = {1: 'Unknown', 2: 'Normal', 3: 'Low', 4: 'Depleted'}
UPS_SOURCE = {1: 'Other', 2: 'None', 3: 'Mains', 4: 'Bypass', 5: 'Battery', 6: 'Booster', 7: 'Reducer'}


TIMEOUT, RETRIES = 2.0, 1   # per request; a device that does not answer costs about 4 s of one Sentinel worker


def session(d, timeout=None, retries=None):
    s = d['snmp']; timeout = TIMEOUT if timeout is None else timeout; retries = RETRIES if retries is None else retries
    return hxsnmp.Session(d['address'], s.get('port', 161), s['version'], community=s.get('community', ''), user=s.get('user', ''),
                          auth=s.get('auth', 'none'), auth_key=s.get('auth_key', ''), priv=s.get('priv', 'none'),
                          priv_key=s.get('priv_key', ''), timeout=timeout, retries=retries)


def _num(v):
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def _index(oid, base):
    return oid[len(base) + 1:]


def _column(s, base, limit=512):
    return {_index(o, base): v for o, v in s.walk(base, limit, 40)}


def poll_interfaces(s, limit=512):
    descr = _column(s, IF['descr'], limit)
    names = _column(s, IF['name'], limit) if descr else {}
    admin = _column(s, IF['admin'], limit); oper = _column(s, IF['oper'], limit)
    speed = _column(s, IF['speed'], limit) if descr else {}
    alias = _column(s, IF['alias'], limit) if descr else {}
    rows = []
    for i in sorted(descr, key=lambda x: [int(p) for p in x.split('.') if p.isdigit()]):
        rows.append(dict(index=i, name=hxsnmp.text(names.get(i)) or hxsnmp.text(descr[i]), descr=hxsnmp.text(descr[i]),
                         alias=hxsnmp.text(alias.get(i), 80), admin=_num(admin.get(i)), oper=_num(oper.get(i)),
                         speed=_num(speed.get(i))))
    return rows


def poll_printer(s):
    status = _column(s, PRT['status'], 8); errors = _column(s, PRT['errors'], 8)
    dev = s.get([PRT['device'] + '.' + i for i in status]) if status else {}
    descr = _column(s, PRT['supply_descr'], 64); top = _column(s, PRT['supply_max'], 64); lvl = _column(s, PRT['supply_level'], 64)
    pages = _column(s, PRT['pages'], 8)
    flags = []
    for raw in errors.values():
        if isinstance(raw, (bytes, bytearray)):
            for n, label in enumerate(PRINTER_BITS):
                if n // 8 < len(raw) and raw[n // 8] & (0x80 >> (n % 8)) and label not in flags:
                    flags.append(label)
    supplies = []
    for i in sorted(descr, key=lambda x: [int(p) for p in x.split('.') if p.isdigit()]):
        mx, lv = _num(top.get(i)), _num(lvl.get(i))
        pct = round(100 * lv / mx) if mx and mx > 0 and lv is not None and 0 <= lv <= mx else None
        state = None if pct is not None else 'some left' if lv == -3 else 'unknown' if lv in (-2, None) else None
        supplies.append(dict(index=i, name=hxsnmp.text(descr[i], 80) or 'Supply ' + i, percent=pct, state=state))
    st = next(iter(status.values()), None); dv = next(iter(dev.values()), None)
    return dict(status=PRINTER_STATUS.get(st, 'Unknown') if st is not None else None, device=DEVICE_STATUS.get(_num(dv)) if dv is not None else None,
                errors=flags, supplies=supplies, pages=_num(next(iter(pages.values()), None)))


def poll_ups(s):
    v = s.get(list(UPS.values())); g = {k: v.get(o) for k, o in UPS.items()}
    if all(x is None for x in (g['battery'], g['charge'], g['source'])):
        raise hxsnmp.Error('The device does not answer the standard UPS-MIB (RFC 1628); enable it on the UPS network card')
    return dict(model=' '.join(x for x in (hxsnmp.text(g['manufacturer'], 40), hxsnmp.text(g['model'], 60)) if x),
                battery=UPS_BATTERY.get(_num(g['battery'])), source=UPS_SOURCE.get(_num(g['source'])),
                on_battery_s=_num(g['on_battery_s']), minutes=_num(g['minutes']), charge=_num(g['charge']),
                temperature=_num(g['temperature']), input_v=_num(g['input_v']), load=_num(g['load']), alarms=_num(g['alarms']))


def poll(d, now=None):
    """Read one device. Returns the raw facts: dict(up, ms, error, system, interfaces, printer, ups). Never raises."""
    now = time.time() if now is None else now
    out = dict(id=d['id'], checked=now, up=False, ms=None, error=None)
    if d['snmp']['version'] == 'none':
        import hxprobes
        r = hxprobes.run_ping({'id': d['id'], 'name': d['name'], 'kind': 'ping', 'target': d['address'], 'timeout': 6,
                               'severity': 'critical', 'slow_ms': None})
        out.update(up=r['up'] is True, ms=r['ms'], error=None if r['up'] else r['status'], loss=r.get('loss'))
        return out
    begin = time.monotonic()
    try:
        s = session(d)
        g = s.get(list(SYS.values()))
        out['ms'] = round((time.monotonic() - begin) * 1000, 1); out['up'] = True
        out['system'] = {k: (hxsnmp.text(g.get(o)) if k not in ('uptime', 'object') else g.get(o)) for k, o in SYS.items()}
        if d['kind'] in ('switch', 'router'):
            out['interfaces'] = poll_interfaces(s)
        elif d['kind'] == 'printer':
            out['printer'] = poll_printer(s)
        elif d['kind'] == 'ups':
            out['ups'] = poll_ups(s)
    except hxsnmp.Error as e:
        msg = str(e)
        if msg.startswith('No answer') and d['snmp']['version'] == '3' and d['snmp'].get('priv') != 'none':
            msg += '; a wrong privacy password also looks like this'
        elif msg.startswith('No answer') and d['snmp']['version'] == '2c':
            msg += '; check the address and the community'
        out['error'] = msg
    except OSError as e:
        out['error'] = 'Name not found' if 'Name or service' in str(e) or getattr(e, 'errno', None) in (-2, -3) else (e.strerror or type(e).__name__)
    except Exception as e:
        out['error'] = 'Could not read the device (%s)' % type(e).__name__
    return out

# ---- network map (HX NETWORK MAP 1.0) -----------------------------------------------------------------------------
# Switches and routers polled over SNMP are also read, at most every TOPOLOGY_MINUTES, for the network map: their LLDP
# neighbours (LLDP-MIB), the MAC addresses learned on each port (BRIDGE-MIB and Q-BRIDGE-MIB) and, on routers and
# layer-3 switches, the ARP table (IP-MIB ipNetToMediaTable). Read-only like everything else here. Kept by Sentinel in
# /var/lib/hyperx-rmm/sentinel-state/network-topology.json (root, 0600); hxnetmap turns it into the map.

TOPOLOGY = pathlib.Path(os.environ.get('HXRMM_NETWORK_TOPOLOGY', '/var/lib/hyperx-rmm/sentinel-state/network-topology.json'))
TOPOLOGY_MINUTES = 15
LLDP = {'loc_id': '1.0.8802.1.1.2.1.3.7.1.3', 'loc_desc': '1.0.8802.1.1.2.1.3.7.1.4',
        'chassis_type': '1.0.8802.1.1.2.1.4.1.1.4', 'chassis': '1.0.8802.1.1.2.1.4.1.1.5', 'port_type': '1.0.8802.1.1.2.1.4.1.1.6',
        'port_id': '1.0.8802.1.1.2.1.4.1.1.7', 'port_desc': '1.0.8802.1.1.2.1.4.1.1.8', 'sys_name': '1.0.8802.1.1.2.1.4.1.1.9'}
BRIDGE = {'base_port': '1.3.6.1.2.1.17.1.4.1.2', 'fdb': '1.3.6.1.2.1.17.4.3.1.2', 'qfdb': '1.3.6.1.2.1.17.7.1.2.2.1.2'}
ARP_TABLE = '1.3.6.1.2.1.4.22.1.2'
MAX_FDB, MAX_ARP, MAX_LLDP = 4096, 2048, 256


def mac_text(v):
    """Six bytes as aa:bb:cc:dd:ee:ff, anything else as ''."""
    if isinstance(v, (bytes, bytearray)) and len(v) == 6 and any(v) and v != b'\xff' * 6:
        return ':'.join('%02x' % b for b in v)
    if isinstance(v, str) and re.fullmatch(r'(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}', v.strip()):
        return v.strip().lower().replace('-', ':')
    return ''


def _mac_index(index):
    """The last six numbers of an OID index as a MAC address."""
    parts = index.split('.')[-6:]
    try:
        b = bytes(int(x) for x in parts)
    except ValueError:
        return ''
    return mac_text(b) if len(b) == 6 else ''


def poll_topology(d, interfaces=None, s=None):
    """LLDP neighbours, the MAC table per port and the ARP table of one switch or router. Never raises: a table the
    device does not offer is simply empty. Returns dict(checked, lldp, fdb, arp, error)."""
    out = dict(id=d['id'], checked=time.time(), lldp=[], fdb={}, arp={}, error=None)
    if d['snmp']['version'] == 'none' or d['kind'] not in ('switch', 'router'):
        return out
    try:
        s = s or session(d)
        if interfaces is None:
            interfaces = poll_interfaces(s)
        names = {r['index']: r['name'] for r in interfaces}

        def col(base, limit):
            try:
                return _column(s, base, limit)
            except hxsnmp.Error as e:
                if str(e).startswith('No answer'):
                    raise
                return {}   # a table the device does not offer
        loc = col(LLDP['loc_id'], MAX_LLDP); loc_desc = col(LLDP['loc_desc'], MAX_LLDP)
        rem = {k: col(o, MAX_LLDP) for k, o in LLDP.items() if not k.startswith('loc')}
        for idx in sorted(set(rem['chassis']) | set(rem['sys_name']), key=lambda x: [int(p) for p in x.split('.') if p.isdigit()]):
            parts = idx.split('.')
            if len(parts) < 3:
                continue
            lp = parts[1]
            port = hxsnmp.text(loc_desc.get(lp), 64) if lp in loc_desc else ''
            lid = loc.get(lp)
            port = names.get(lp) or (hxsnmp.text(lid, 64) if lid is not None and not mac_text(lid) else '') or port or 'port ' + lp
            ch = rem['chassis'].get(idx); pid = rem['port_id'].get(idx)
            out['lldp'].append(dict(port=port, name=hxsnmp.text(rem['sys_name'].get(idx), 120),
                                    mac=mac_text(ch) if _num(rem['chassis_type'].get(idx)) == 4 else '',
                                    remote_port=(mac_text(pid) if _num(rem['port_type'].get(idx)) == 3 else hxsnmp.text(pid, 64))
                                    or hxsnmp.text(rem['port_desc'].get(idx), 64)))
        base = col(BRIDGE['base_port'], 1024)
        fdb = col(BRIDGE['qfdb'], MAX_FDB) or col(BRIDGE['fdb'], MAX_FDB)
        for idx, bp in fdb.items():
            mac = _mac_index(idx); bp = _num(bp)
            if not mac or not bp:
                continue
            ifi = base.get(str(bp)); ifi = str(ifi) if _num(ifi) else str(bp)
            out['fdb'][mac] = names.get(ifi) or 'port %s' % bp
        for idx, v in col(ARP_TABLE, MAX_ARP).items():
            p = idx.split('.')[-4:]; mac = mac_text(v)
            if len(p) == 4 and mac:
                out['arp']['.'.join(p)] = mac
    except hxsnmp.Error as e:
        out['error'] = str(e)[:200]
    except OSError as e:
        out['error'] = e.strerror or type(e).__name__
    except Exception as e:
        out['error'] = 'Could not read the device (%s)' % type(e).__name__
    return out


def topology_due(d, last, now):
    if not d['enabled'] or d['kind'] not in ('switch', 'router') or d['snmp']['version'] == 'none':
        return False
    return not last or not 0 <= now - last.get('checked', 0) < TOPOLOGY_MINUTES * 60 - 5


def load_topology(path=None):
    try:
        t = json.loads(pathlib.Path(path or TOPOLOGY).read_text())
        return t if isinstance(t, dict) else {}
    except (OSError, ValueError):
        return {}

# ---- evaluation ----------------------------------------------------------------------------------------------------


def _alerts():
    try:
        import hxalerts
        return hxalerts, hxalerts.load()
    except Exception:
        return None, None


def _lvl(key, A, cfg, default):
    return A.level(key, cfg) if A else default


def _val(key, A, cfg, default):
    return A.value(key, cfg) if A else default


def _on(key, A, cfg):
    return A.on(key, cfg) if A else True


def evaluate(d, r):
    """Checks for Sentinel from a poll: [dict(key, subject, level, message)], first the device itself. A device that
    does not answer gives only its own check; the caller keeps the other checks open as unknown."""
    A, cfg = _alerts(); name = d['name']; base = 'netdev:' + d['id']
    checks = []
    if not r.get('up'):
        checks.append(dict(key=base, subject=name, level=_lvl('netdev.unreachable', A, cfg, 'critical'), message=r.get('error') or 'No answer'))
        return checks
    via = 'ping' if d['snmp']['version'] == 'none' else 'SNMP v' + d['snmp']['version']
    checks.append(dict(key=base, subject=name, level='healthy', message='Answers (%s%s)' % (via, ', %d ms' % r['ms'] if r.get('ms') is not None else '')))
    if d['kind'] == 'switch' and d['watch_ports']:
        rows = r.get('interfaces') or []
        for p in d['watch_ports']:
            row = next((x for x in rows if p in (x['name'], x['descr'])), None)
            key = base + ':port:' + p
            if not row:
                checks.append(dict(key=key, subject=name + ' ' + p, level='unknown', message='Port not found on the switch'))
            elif row['admin'] == 2:
                checks.append(dict(key=key, subject=name + ' ' + p, level='healthy', message='Turned off by an administrator'))
            elif row['oper'] in (1, 5):
                checks.append(dict(key=key, subject=name + ' ' + p, level='healthy', message='Port up'))
            else:
                checks.append(dict(key=key, subject=name + ' ' + p, level=_lvl('netdev.port_down', A, cfg, 'warning'),
                                   message='Port ' + OPER.get(row['oper'], 'state unknown')))
    if d['kind'] == 'printer' and r.get('printer'):
        pr = r['printer']; limit = _val('netdev.printer_supply', A, cfg, 10)
        faults = [x for x in pr['errors'] if x in PRINTER_FAULTS]
        bad = faults or pr.get('device') == 'down'
        checks.append(dict(key=base + ':printer', subject=name, level=_lvl('netdev.printer_error', A, cfg, 'warning') if bad else 'healthy',
                           message=', '.join(faults) if faults else 'Printer reports down' if bad else (pr.get('status') or 'Ready')))
        for s in pr['supplies']:
            if s['percent'] is None:
                continue
            low = _on('netdev.printer_supply', A, cfg) and s['percent'] <= limit
            checks.append(dict(key=base + ':supply:' + s['index'], subject=name + ' ' + s['name'],
                               level=_lvl('netdev.printer_supply', A, cfg, 'warning') if low else 'healthy',
                               message='%d%% left' % s['percent']))
    if d['kind'] == 'ups' and r.get('ups'):
        u = r['ups']
        battery = u['source'] == 'Battery' or bool(u['on_battery_s'])
        checks.append(dict(key=base + ':power', subject=name, level=_lvl('netdev.ups_on_battery', A, cfg, 'warning') if battery else 'healthy',
                           message='On battery' + (' for %d s' % u['on_battery_s'] if u['on_battery_s'] else '') if battery else 'On mains power'))
        low_at = _val('netdev.ups_battery_low', A, cfg, 30)
        low = u['battery'] in ('Low', 'Depleted') or u['charge'] is not None and _on('netdev.ups_battery_low', A, cfg) and u['charge'] <= low_at
        msg = 'Battery %s' % (u['battery'] or 'state unknown').lower() + (', %d%% charged' % u['charge'] if u['charge'] is not None else '') + (', %d min left' % u['minutes'] if u['minutes'] is not None else '')
        checks.append(dict(key=base + ':battery', subject=name, level=_lvl('netdev.ups_battery_low', A, cfg, 'critical') if low else 'healthy', message=msg))
        if u['load'] is not None:
            high = _on('netdev.ups_load', A, cfg) and u['load'] >= _val('netdev.ups_load', A, cfg, 90)
            checks.append(dict(key=base + ':load', subject=name, level=_lvl('netdev.ups_load', A, cfg, 'warning') if high else 'healthy',
                               message='Load %d%%' % u['load']))
    return checks


def summary(d, r, checks):
    """The row the page shows: worst level, a status line and the facts, without secrets."""
    order = {'critical': 3, 'warning': 2, 'unknown': 1, 'healthy': 0}
    # A check that cannot be read (a watched port the switch does not list) is shown on its own line; the device
    # counts as healthy when it answers and nothing warns.
    level = max((c['level'] for c in checks), key=lambda x: order.get(x, 0), default='unknown')
    if level == 'unknown' and checks and checks[0]['level'] == 'healthy':
        level = 'healthy'
    bad = [c for c in checks if c['level'] in ('critical', 'warning')]
    status = bad[0]['message'] if bad else checks[0]['message'] if checks else 'Waiting for the first check'
    row = dict(id=d['id'], name=d['name'], address=d['address'], kind=d['kind'], via=d['snmp']['version'], level=level, status=status,
               checked=r.get('checked'), up=r.get('up'), ms=r.get('ms'), system=r.get('system'), checks=checks)
    if r.get('interfaces') is not None:
        ifs = r['interfaces']
        row['interfaces'] = dict(total=len(ifs), up=sum(x['oper'] == 1 for x in ifs), down=sum(x['admin'] == 1 and x['oper'] not in (1, 5) for x in ifs),
                                 off=sum(x['admin'] == 2 for x in ifs), rows=ifs[:256])
    for k in ('printer', 'ups'):
        if r.get(k) is not None:
            row[k] = r[k]
    return row


def due(d, last, now, failing=False):
    if not d['enabled']:
        return False
    if not last or failing or not last.get('up'):
        return True
    return not 0 <= now - last.get('checked', 0) < d['interval'] * 60 - 5

# ---- network scans -------------------------------------------------------------------------------------------------


WIRE = re.compile(r'net_scan:([0-9a-f]{32}):((?:[0-9]{1,3}\.){3}[0-9]{1,3})/(2[4-9]|3[0-2]):((?:[1-9][0-9]{0,4})(?:,[1-9][0-9]{0,4}){0,15})?\Z')


def scan_network(value):
    """A private IPv4 network of at most 256 addresses. An address inside it is accepted (172.16.10.7/24)."""
    try:
        n = ipaddress.IPv4Network(str(value).strip(), strict=False)
    except ValueError:
        raise Invalid('Enter a network such as 172.16.10.0/24') from None
    _need(n.prefixlen >= 24, 'Scan at most 256 addresses at a time (/24 or smaller)')
    _need(any(n.subnet_of(p) for p in PRIVATE), 'Only private networks (10.x, 172.16-31.x, 192.168.x) can be scanned')
    return n


def wire(network, port_list):
    n = scan_network(network); p = ports(port_list)
    w = 'net_scan:%s:%s:%s' % (secrets.token_hex(16), n, ','.join(str(x) for x in p))
    assert WIRE.fullmatch(w)
    return w


def wire_ok(action):
    m = WIRE.fullmatch(action or '')
    if not m:
        return False
    try:
        scan_network(m[2] + '/' + m[3]); p = [int(x) for x in m[4].split(',')] if m[4] else []
        return str(ipaddress.IPv4Network(m[2] + '/' + m[3], strict=False).network_address) == m[2] and all(1 <= x <= 65535 for x in p) and len(set(p)) == len(p)
    except (Invalid, ValueError):
        return False


def load_discovery(path=None):
    try:
        d = json.loads(pathlib.Path(path or DISCOVERY).read_text())
        if isinstance(d, dict) and isinstance(d.get('scans'), list) and isinstance(d.get('hosts'), dict):
            return d
    except (OSError, ValueError):
        pass
    return {'schema': 1, 'scans': [], 'hosts': {}}


def save_discovery(d, path=None):
    _write(path or DISCOVERY, d, 0o600)


def _clean(v, n):
    return ''.join(c for c in str(v) if c.isprintable())[:n] if isinstance(v, str) else ''


def record_scan(job, state, data, now=None, path=None):
    """Store one finished scan (hxcommand calls it when the agent's result arrives). Agent data is checked again."""
    now = time.time() if now is None else now
    m = WIRE.fullmatch(job['action'] or '')
    if not m:
        return
    net = ipaddress.IPv4Network(m[2] + '/' + m[3])
    with _lock:
        disc = load_discovery(path)
        scan = next((s for s in disc['scans'] if s['id'] == job['id']), None)
        if scan is None:
            scan = dict(id=job['id'], agent=job['host'], network=str(net), ports=[int(x) for x in m[4].split(',')] if m[4] else [],
                        started=job.get('created') or now, actor=job.get('actor', ''))
            disc['scans'].insert(0, scan)
        scan.update(finished=now, state=state)
        if state != 'completed':
            scan['error'] = _clean((data or {}).get('error') or 'The agent could not run the scan', 120)
            if scan['error'] in ('ValueError', 'PermissionError'):
                scan['error'] += ' (the agent may need the next HyperX RMM release for network scans)'
        else:
            rows = (data or {}).get('hosts') if isinstance(data, dict) else None
            found = 0
            for r in rows if isinstance(rows, list) else []:
                if not (isinstance(r, list) and len(r) == 5):
                    continue
                try:
                    a = ipaddress.IPv4Address(r[0])
                except ValueError:
                    continue
                if a not in net:
                    continue
                mac = r[1].lower() if isinstance(r[1], str) and re.fullmatch(r'(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}', r[1]) else ''
                ms = r[3] if isinstance(r[3], (int, float)) and not isinstance(r[3], bool) and 0 <= r[3] < 100000 else None
                op = sorted({p for p in r[4] if type(p) is int and 1 <= p <= 65535})[:16] if isinstance(r[4], list) else []
                h = disc['hosts'].get(str(a)) or dict(address=str(a), first=now)
                h.update(mac=mac or h.get('mac', ''), name=_clean(r[2], 120) or h.get('name', ''), ms=ms, ports=op, last=now,
                         agent=job['host'], network=str(net), own=str(a) in ((data or {}).get('own') or []))
                disc['hosts'][str(a)] = h; found += 1
            gws = []   # HX NETWORK MAP 1.0: the agent's default gateways inside the network
            for g in (data.get('gateways') if isinstance(data.get('gateways'), list) else [])[:4]:
                try:
                    if isinstance(g, str) and ipaddress.IPv4Address(g) in net and g not in gws:
                        gws.append(g)
                except ValueError:
                    pass
            scan['gateways'] = gws
            scan.update(found=found, scanned=data.get('scanned') if isinstance(data.get('scanned'), int) else None,
                        seconds=data.get('seconds') if isinstance(data.get('seconds'), (int, float)) else None, truncated=data.get('truncated') is True)
            # Hosts of this network that did not answer this time are kept, marked as not seen in this scan.
            for h in disc['hosts'].values():
                if h.get('network') == str(net) and h.get('last') != now:
                    h['missing'] = True
                elif h.get('last') == now:
                    h.pop('missing', None)
        disc['scans'] = disc['scans'][:MAX_SCANS]
        if len(disc['hosts']) > MAX_HOSTS:
            keep = sorted(disc['hosts'].values(), key=lambda h: h.get('last', 0), reverse=True)[:MAX_HOSTS]
            disc['hosts'] = {h['address']: h for h in keep}
        save_discovery(disc, path)


def note_scan(job, path=None):
    """Record a scan as started (queued) so the page can show it before the agent answers."""
    with _lock:
        disc = load_discovery(path)
        m = WIRE.fullmatch(job['action'])
        disc['scans'].insert(0, dict(id=job['id'], agent=job['host'], network='%s/%s' % (m[2], m[3]), ports=[int(x) for x in m[4].split(',')] if m[4] else [],
                                     started=job['created'], actor=job.get('actor', ''), state='queued'))
        disc['scans'] = disc['scans'][:MAX_SCANS]
        save_discovery(disc, path)


def forget(addresses, path=None):
    with _lock:
        disc = load_discovery(path)
        for a in addresses:
            disc['hosts'].pop(a, None)
        save_discovery(disc, path)


def guess_kind(h):
    """A first guess for the add form, from the open ports."""
    p = set(h.get('ports') or [])
    if p & {9100, 515, 631}:
        return 'printer'
    return 'other'
