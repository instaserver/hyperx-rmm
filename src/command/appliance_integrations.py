"""HyperX RMM appliance integrations 1.1.0: Home Assistant, OPNsense and pfSense, UniFi Network, TrueNAS and VMware vCenter.

Optional and read only. Each system is added with a wizard on the Integrations page (api/appliances/*, served through
integrations.web after hxcommand's private-network, workstation, sign-in and role checks: changing them needs the
Settings permission, like every other integration). HyperX RMM only reads: it never calls an API that changes the
system, and every wizard asks for an account limited to reading where the product has one.

What is read, every POLL seconds and when someone clicks "Check now":
    Home Assistant   /api/config and /api/states (long-lived access token): version, entities, unavailable
                     entities, pending updates (update.* entities), low batteries
    OPNsense         API key and secret: firmware status (version, updates), gateway status, system information
    pfSense          REST API package v2 (X-API-Key): version, system status (disk, memory), gateway status
    UniFi Network    the official Network API (X-API-KEY, UniFi OS console or self-hosted application 9 and later):
                     sites, devices (state, firmware, updates), client counts
    TrueNAS          the JSON-RPC WebSocket API (TrueNAS 25.04 and later; the REST API is gone in 26): system
                     information, pools (status, capacity) and active alerts, with an API key of a Read-only
                     Administrator account
    VMware vCenter   the vSphere Automation REST API (vCenter Server 7.0 Update 2 and later), signed in as a user with
                     the built-in Read-only role: ESXi hosts (connection state), datastores (capacity), every VM (power
                     state, vCPU, memory, guest host name and IP from VMware Tools) and which HyperX agent runs in it
                     (hxhypervisors.match). The session is deleted after each reading.

Settings: /etc/hyperx-rmm/integrations/appliances.json (root only, 0600)
    {"systems": {"FW01": {"kind": "opnsense", "url": "https://fw01.example.com", "key": "...", "secret": "...",
                          "pin": "<sha256>"|null, "alerts": true, "added": ..., "added_by": ...}}}
    Secrets (token, key, secret) never leave this file. A saved secret is used again only while the address and the
    account it was saved for stay the same: change either and the wizard asks for it again (security review rule), so
    a stored credential can never be sent to another server.

Last readings: /var/lib/hyperx-rmm/command/appliances.json (no credentials, mode 0600)
    {"systems": {"FW01": {"level": "healthy"|"warning"|"critical"|"unknown", "info": {...}, "error": null,
                          "failures": 0, "checked": ..., "problems": [...]}}, "events": [...]}

A new warning or critical problem, an unreachable system and the return to normal go to the Activity log, the audit
trail of the page and (when notifications are set up) a notification.
"""
import base64, hashlib, json, os, pathlib, re, secrets, struct, threading, time
import hxhttp, hxhypervisors
from hxhttp import Problem, need

VERSION = '1.1.0'
DIR = pathlib.Path(os.environ.get('HX_INTEGRATIONS_DIR', '/etc/hyperx-rmm/integrations'))
FILE = DIR / 'appliances.json'
RESULT = pathlib.Path(os.environ.get('HX_APPLIANCES_STATE', '/var/lib/hyperx-rmm/command/appliances.json'))
NAME = re.compile(r'[A-Z0-9][A-Z0-9-]{0,62}\Z')
SECRET_VALUE = re.compile(r'[\x21-\x7e]{8,1024}\Z')
USER = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}\Z')
SSO_USER = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}(@[A-Za-z0-9][A-Za-z0-9.-]{0,252})?\Z')   # hx-rmm@vsphere.local
VM_ID = re.compile(r'vm-[0-9]{1,10}\Z')
HOST_ID = re.compile(r'host-[0-9]{1,10}\Z')
MAX_GUESTS = 400     # VMware: guest identity calls per reading (one per running VM)
FPR = re.compile(r'[0-9a-f]{64}\Z')
SITE_ID = re.compile(r'[A-Za-z0-9-]{1,64}\Z')
MAX_SYSTEMS = 40
POLL = 300            # seconds between readings
FAILS = 2             # readings in a row that must fail before "unreachable" is reported
EVENTS = 50
LEVELS = ('healthy', 'info', 'warning', 'critical')

# kind -> label, example address, secret fields (with their wizard names), the account field a secret is bound to
KINDS = {
    'homeassistant': dict(label='Home Assistant', example='https://ha.example.com:8123', secrets={'token': 'long-lived access token'}, account=None),
    'opnsense': dict(label='OPNsense', example='https://fw01.example.com', secrets={'key': 'API key', 'secret': 'API secret'}, account=None),
    'pfsense': dict(label='pfSense', example='https://fw01.example.com', secrets={'token': 'REST API key'}, account=None),
    'unifi': dict(label='UniFi Network', example='https://unifi.example.com', secrets={'token': 'UniFi API key'}, account=None),
    'truenas': dict(label='TrueNAS', example='https://nas02.example.com', secrets={'token': 'TrueNAS API key'}, account='username'),
    'vmware': dict(label='VMware vCenter', example='https://vcenter.example.com', secrets={'password': 'password'}, account='username',
                   user=SSO_USER, user_hint='Enter the vCenter user name with its domain, for example hx-rmm@vsphere.local'),
}
LOCK = threading.RLock()
MEM = {}              # name -> last reading (as in RESULT)
EVENT_LOG = []
CTX = {}              # set by start(): log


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


def settings():
    d = _read(FILE) or {}
    if not isinstance(d.get('systems'), dict): d['systems'] = {}
    return d


def configured(): return bool(settings()['systems'])


# ---------------------------------------------------------------------------------------------- wizard input
def clean_name(v):
    need(isinstance(v, str) and NAME.fullmatch(v.strip().upper()), 'Give the system a short name: letters, digits and dashes, for example FW01')
    return v.strip().upper()


def clean_kind(v):
    need(v in KINDS, 'Choose Home Assistant, OPNsense, pfSense, UniFi, TrueNAS or VMware vCenter')
    return v


def config(d, old=None):
    """The connection to test or save, from the wizard's fields over the saved system `old`.

    HX SECURITY REVIEW rule: a saved secret is reused only while the kind, the address and the account are unchanged.
    Change any of them and every secret must be typed again; the saved certificate pin is dropped too."""
    need(isinstance(d, dict), 'Invalid request')
    kind = clean_kind(d.get('kind')); k = KINDS[kind]; old = old or {}
    url = hxhttp.clean_url(d.get('url'), k['example'])
    cfg = dict(kind=kind, url=url)
    if k['account']:
        user = str(d.get(k['account']) or '').strip()
        need((k.get('user') or USER).fullmatch(user), k.get('user_hint') or 'Enter the TrueNAS user name the API key belongs to, for example hx-rmm')
        cfg[k['account']] = user
    same = old.get('kind') == kind and old.get('url') == url and (not k['account'] or old.get(k['account']) == cfg[k['account']])
    for f, label in k['secrets'].items():
        v = d.get(f)
        if isinstance(v, str) and v.strip(): v = v.strip()
        elif same and old.get(f): v = old[f]
        elif old.get(f): raise Problem(f'Enter the {label} again: the address or account changed, and a saved {label} is only used for the server it was saved for.')
        else: raise Problem(f'Paste the {label}')
        need(SECRET_VALUE.fullmatch(v), f'The {label} looks wrong: paste it whole, without spaces')
        cfg[f] = v
    pin = d.get('pin') or (old.get('pin') if same else None) or None
    need(pin is None or isinstance(pin, str) and FPR.fullmatch(pin), 'Invalid certificate fingerprint')
    cfg['pin'] = pin
    return cfg


# ---------------------------------------------------------------------------------------------- HTTP helpers
def _get(c, path, headers, label, auth_hint):
    """GET a JSON answer. Raises Problem with detail status= for HTTP errors (401/403/404 kept apart)."""
    status, raw = c.request(path, headers=headers)
    where = path.split('?')[0]
    if status in (301, 302, 303, 307, 308): raise Problem(f'{label} redirects {where} (HTTP {status}). Use the final address, with https:// and the port.', status=status)
    if status == 401: raise Problem(f'{label} refused the credentials (HTTP 401). {auth_hint}', status=401)
    if status == 403: raise Problem(f'{label} does not let this account read {where} (HTTP 403).', status=403)
    if status == 404: raise Problem(f'{label} has no {where} (HTTP 404).', status=404)
    need(200 <= status < 300, f'{label}: HTTP {status} for {where}', status=status)
    try: return json.loads(raw or b'null')
    except ValueError: raise Problem(f'{label} sent an answer that is not JSON for {where}. Check the address and port.', status=status)


def _optional(fn, denied, privilege):
    """Run one optional reading. None when the account may not read it (recorded in `denied`) or the system has no such
    endpoint; other errors (unreachable, refused credentials) are raised."""
    try: return fn()
    except Problem as e:
        st = e.detail.get('status')
        if st == 403: denied.append(privilege); return None
        if st == 404: return None
        raise


def text(v, n=120):
    return str(v)[:n] if isinstance(v, (str, int, float)) and not isinstance(v, bool) else ''


def number(v):
    try:
        if isinstance(v, bool) or v is None: return None
        x = float(str(v).strip().rstrip('%').strip()); return x if x == x and abs(x) < 1e19 else None
    except (TypeError, ValueError): return None


def problem(level, msg): return dict(level=level, text=str(msg)[:240])


def overall(problems):
    worst = max((LEVELS.index(p['level']) for p in problems), default=0)
    return 'healthy' if worst <= 1 else LEVELS[worst]


def result(product, version, host, facts, problems, head, rows):
    return dict(checked=time.time(), product=product, version=text(version, 60), host=text(host, 120),
                facts=[[a, text(b, 120)] for a, b in facts if b not in (None, '')], problems=problems[:60],
                table=dict(head=head, rows=[[text(x, 160) for x in r] for r in rows[:500]]), level=overall(problems))


# ---------------------------------------------------------------------------------------------- Home Assistant
def parse_homeassistant(conf, states):
    """Pure: /api/config and /api/states as read."""
    need(isinstance(conf, dict) and conf.get('version'), 'This address does not answer like Home Assistant (no version in /api/config)')
    states = [s for s in states if isinstance(s, dict) and isinstance(s.get('entity_id'), str)] if isinstance(states, list) else []
    problems, rows = [], []
    if conf.get('safe_mode') or conf.get('recovery_mode'):
        problems.append(problem('critical', 'Home Assistant runs in ' + ('recovery' if conf.get('recovery_mode') else 'safe') + ' mode: integrations are not loaded'))
    if conf.get('state') not in (None, 'RUNNING'): problems.append(problem('warning', f'Home Assistant state is {text(conf.get("state"), 30)}'))
    updates = [s for s in states if s['entity_id'].startswith('update.') and s.get('state') == 'on']
    unavailable = [s for s in states if s.get('state') == 'unavailable']
    low = []
    for s in states:
        a = s.get('attributes') if isinstance(s.get('attributes'), dict) else {}
        if s['entity_id'].startswith('sensor.') and a.get('device_class') == 'battery' and a.get('unit_of_measurement') == '%':
            v = number(s.get('state'))
            if v is not None and 0 <= v <= 20: low.append((a.get('friendly_name') or s['entity_id'], v))
    for s in updates:
        a = s.get('attributes') if isinstance(s.get('attributes'), dict) else {}
        rows.append(['Update', a.get('title') or a.get('friendly_name') or s['entity_id'], f'{text(a.get("installed_version"), 40) or "?"} → {text(a.get("latest_version"), 40) or "?"}'])
    for n, v in sorted(low, key=lambda x: x[1]):
        rows.append(['Low battery', n, f'{v:g} %'])
    if low: problems.append(problem('warning', f'{len(low)} low batter{"y" if len(low) == 1 else "ies"}: ' + ', '.join(f'{text(n, 40)} {v:g} %' for n, v in low[:5])))
    if updates: problems.append(problem('info', f'{len(updates)} update{"" if len(updates) == 1 else "s"} available'))
    if unavailable: problems.append(problem('info', f'{len(unavailable)} entit{"y" if len(unavailable) == 1 else "ies"} unavailable'))
    for s in unavailable[:200]:
        a = s.get('attributes') if isinstance(s.get('attributes'), dict) else {}
        rows.append(['Unavailable', a.get('friendly_name') or s['entity_id'], s['entity_id']])
    facts = [('Version', conf.get('version')), ('Location', conf.get('location_name')), ('Entities', len(states)),
             ('Updates', len(updates)), ('Unavailable', len(unavailable))]
    return result('Home Assistant', conf.get('version'), conf.get('location_name'), facts, problems, ['Kind', 'Entity', 'Detail'], rows)


def read_homeassistant(c, cfg):
    h = {'Authorization': 'Bearer ' + cfg['token']}
    hint = 'Create a new long-lived access token (profile → Security) and paste it again.'
    conf = _get(c, '/api/config', h, 'Home Assistant', hint)
    states = _get(c, '/api/states', h, 'Home Assistant', hint)
    return parse_homeassistant(conf, states)


# ---------------------------------------------------------------------------------------------- OPNsense
GW_OK = {'none', 'online', ''}
GW_BAD = {'down'}


def gateway_level(status):
    s = str(status or '').lower()
    if s in GW_OK: return 'healthy'
    if s in GW_BAD: return 'critical'
    if s == 'force_down': return 'info'
    return 'warning'


def parse_opnsense(parts, denied):
    """Pure: parts = {'info': system_information, 'firmware': firmware/status, 'gateways': gateway/status}."""
    info = parts.get('info') if isinstance(parts.get('info'), dict) else {}
    fw = parts.get('firmware') if isinstance(parts.get('firmware'), dict) else {}
    gws = parts.get('gateways') if isinstance(parts.get('gateways'), dict) else {}
    product = fw.get('product') if isinstance(fw.get('product'), dict) else {}
    versions = info.get('versions') if isinstance(info.get('versions'), list) else []
    version = product.get('product_version') or fw.get('product_version') or (text(versions[0]).replace('OPNsense ', '').split('-')[0] if versions else '')
    problems, rows = [], []
    status = str(fw.get('status') or '')
    if status in ('update', 'upgrade'):
        problems.append(problem('info', 'Updates available' + (': ' + text(fw.get('status_msg'), 160) if fw.get('status_msg') else '')))
    if fw.get('upgrade_major_version'): problems.append(problem('info', f'Major upgrade available: {text(fw.get("upgrade_major_version"), 30)}'))
    if fw.get('needs_reboot') in ('1', 1, True): problems.append(problem('warning', 'A restart is pending after an update'))
    items = [g for g in gws.get('items') or [] if isinstance(g, dict)] if isinstance(gws.get('items'), list) else []
    for g in items:
        lv = gateway_level(g.get('status'))
        label = g.get('status_translated') or g.get('status') or '?'
        rows.append([g.get('name') or '?', label, text(g.get('delay')) or '—', text(g.get('loss')) or '—', text(g.get('address')) or '—'])
        if lv in ('warning', 'critical'): problems.append(problem(lv, f'Gateway {text(g.get("name"), 60)}: {text(label, 40)}'))
    for p in denied: problems.append(problem('info', f'Not shown: the API user lacks the "{p}" privilege'))
    facts = [('Version', version), ('Host name', info.get('name')), ('Firmware', {'none': 'up to date', 'update': 'updates available', 'upgrade': 'upgrade available'}.get(status, status)),
             ('Gateways', f'{sum(gateway_level(g.get("status")) == "healthy" for g in items)} of {len(items)} online' if items else '')]
    return result('OPNsense', version, info.get('name'), facts, problems, ['Gateway', 'Status', 'Delay', 'Loss', 'Address'], rows)


def read_opnsense(c, cfg):
    h = {'Authorization': 'Basic ' + base64.b64encode(f'{cfg["key"]}:{cfg["secret"]}'.encode()).decode()}
    hint = 'Check the API key and secret (System → Access → Users → the user → API keys).'
    g = lambda p: (lambda: _get(c, p, h, 'OPNsense', hint))
    denied = []; parts = {}
    parts['info'] = _optional(g('/api/diagnostics/system/system_information'), denied, 'Lobby: Dashboard')
    if parts['info'] is None and 'Lobby: Dashboard' not in denied:
        parts['info'] = _optional(g('/api/diagnostics/system/systemInformation'), denied, 'Lobby: Dashboard')  # before 25.7
    parts['firmware'] = _optional(g('/api/core/firmware/status'), denied, 'System: Firmware')
    parts['gateways'] = _optional(g('/api/routes/gateway/status'), denied, 'System: Gateways')
    if not any(isinstance(v, dict) for v in parts.values()):
        if denied: raise Problem('OPNsense accepted the key, but the user may read none of the pages HyperX RMM reads. Give it the privileges in step 2.')
        raise Problem('This address does not answer like OPNsense (no /api/core/firmware/status)')
    return parse_opnsense(parts, denied)


# ---------------------------------------------------------------------------------------------- pfSense (REST API package v2)
def _data(d): return d.get('data') if isinstance(d, dict) else None


def parse_pfsense(parts, denied):
    ver = _data(parts.get('version')) or {}; sysd = _data(parts.get('system')) or {}; gws = _data(parts.get('gateways'))
    ver = ver if isinstance(ver, dict) else {}; sysd = sysd if isinstance(sysd, dict) else {}
    version = text(ver.get('version'), 40) + (f' (patch {text(ver.get("patch"), 10)})' if ver.get('patch') not in (None, '', '0', 0) else '')
    problems, rows = [], []
    disk, mem = number(sysd.get('disk_usage')), number(sysd.get('mem_usage'))
    if disk is not None and disk >= 80: problems.append(problem('critical' if disk >= 90 else 'warning', f'Disk {disk:.0f} % used'))
    if mem is not None and mem >= 90: problems.append(problem('warning', f'Memory {mem:.0f} % used'))
    items = [g for g in gws if isinstance(g, dict)] if isinstance(gws, list) else []
    for g in items:
        st = str(g.get('status') or '').lower(); lv = 'healthy' if st in ('online', 'none', '') else 'critical' if st == 'down' else 'warning'
        rows.append([g.get('name') or '?', st or '?', text(g.get('delay')) or '—', text(g.get('loss')) or '—', text(g.get('monitorip') or g.get('srcip')) or '—'])
        if lv != 'healthy': problems.append(problem(lv, f'Gateway {text(g.get("name"), 60)}: {st}'))
    for p in denied: problems.append(problem('info', f'Not shown: the API key may not read {p}'))
    up = number(sysd.get('uptime'))
    facts = [('Version', version), ('Platform', sysd.get('platform')), ('Uptime', duration(up) if up else text(sysd.get('uptime'))),
             ('CPU', f'{number(sysd.get("cpu_usage")):.0f} %' if number(sysd.get('cpu_usage')) is not None else ''),
             ('Memory', f'{mem:.0f} %' if mem is not None else ''), ('Disk', f'{disk:.0f} %' if disk is not None else ''),
             ('Gateways', f'{sum(str(g.get("status") or "").lower() in ("online", "none", "") for g in items)} of {len(items)} online' if items else '')]
    return result('pfSense', version, sysd.get('platform'), facts, problems, ['Gateway', 'Status', 'Delay', 'Loss', 'Monitor'], rows)


def read_pfsense(c, cfg):
    h = {'X-API-Key': cfg['token']}
    hint = 'Check the key (System → REST API → Keys) and that the REST API package accepts API key authentication.'
    g = lambda p: (lambda: _get(c, p, h, 'pfSense', hint))
    denied = []
    parts = dict(version=_optional(g('/api/v2/system/version'), denied, 'GET /api/v2/system/version'),
                 system=_optional(g('/api/v2/status/system'), denied, 'GET /api/v2/status/system'),
                 gateways=_optional(g('/api/v2/status/gateways'), denied, 'GET /api/v2/status/gateways'))
    if not any(isinstance(v, dict) for v in parts.values()):
        if denied: raise Problem('pfSense accepted the key, but it may read none of the endpoints HyperX RMM reads. Give it the read privileges in step 2.')
        raise Problem('This address does not answer like pfSense with the REST API package v2 (no /api/v2/system/version). Install the package first (step 2).')
    return parse_pfsense(parts, denied)


def duration(s):
    s = int(s or 0); d, s = divmod(s, 86400); h, s = divmod(s, 3600)
    return f'{d} d {h} h' if d else f'{h} h {s // 60} min'


# ---------------------------------------------------------------------------------------------- UniFi Network
UNIFI_OK = {'ONLINE'}
UNIFI_BUSY = {'UPDATING', 'GETTING_READY', 'ADOPTING', 'PROVISIONING'}
UNIFI_PENDING = {'PENDING_ADOPTION'}


def parse_unifi(info, sites):
    """Pure. info: v1/info. sites: [{'name', 'devices': [...], 'clients': n|None}]."""
    version = (info or {}).get('applicationVersion') if isinstance(info, dict) else None
    need(version or sites, 'This address does not answer like the UniFi Network API')
    problems, rows, down, updatable, pending, total = [], [], [], 0, 0, 0
    clients = 0; any_clients = False
    for s in sites:
        if isinstance(s.get('clients'), int): clients += s['clients']; any_clients = True
        for d in s.get('devices') or []:
            if not isinstance(d, dict): continue
            total += 1; st = str(d.get('state') or 'UNKNOWN').upper()
            fw = text(d.get('firmwareVersion'), 40)
            if d.get('firmwareUpdatable') is True: updatable += 1; fw = (fw or '?') + ' (update available)'
            if st in UNIFI_PENDING: pending += 1
            elif st not in UNIFI_OK | UNIFI_BUSY: down.append(f'{text(d.get("name"), 40) or text(d.get("macAddress"), 20)} ({st.lower().replace("_", " ")})')
            rows.append([s.get('name') or '?', d.get('name') or d.get('macAddress') or '?', d.get('model') or '', st.lower().replace('_', ' '), fw or '—', d.get('ipAddress') or '—'])
    if down: problems.append(problem('warning', f'{len(down)} device{"" if len(down) == 1 else "s"} not online: ' + ', '.join(down[:6])))
    if updatable: problems.append(problem('info', f'{updatable} device firmware update{"" if updatable == 1 else "s"} available'))
    if pending: problems.append(problem('info', f'{pending} device{"" if pending == 1 else "s"} waiting for adoption'))
    facts = [('Network application', version), ('Sites', len(sites)), ('Devices', f'{total - len(down) - pending} of {total} online' if total else '0'),
             ('Clients', clients if any_clients else '')]
    return result('UniFi Network', version, ', '.join(text(s.get('name'), 40) for s in sites[:3]), facts, problems, ['Site', 'Device', 'Model', 'State', 'Firmware', 'IP address'], rows)


def read_unifi(c, cfg):
    h = {'X-API-KEY': cfg['token']}
    hint = 'Create a new API key (UniFi Network → Settings → Control Plane → Integrations) and paste it again.'
    info = prefix = None
    for p in ('/proxy/network/integration', '/integration'):   # UniFi OS console; self-hosted Network application
        try: info = _get(c, p + '/v1/info', h, 'UniFi', hint); prefix = p; break
        except Problem as e:
            if e.detail.get('status') != 404: raise
    need(prefix, 'This address does not answer like UniFi Network (no /proxy/network/integration/v1/info). UniFi Network 9.0 or later is needed.')

    def paged(path, cap=2000):
        out, offset = [], 0
        for _ in range(50):
            d = _get(c, f'{prefix}/v1/{path}{"&" if "?" in path else "?"}offset={offset}&limit=200', h, 'UniFi', hint)
            items = d.get('data') if isinstance(d, dict) and isinstance(d.get('data'), list) else []
            out += [x for x in items if isinstance(x, dict)]; offset += len(items)
            if not items or offset >= int(d.get('totalCount') or 0) or len(out) >= cap: return out[:cap]
        return out[:cap]
    sites, net = [], []
    for s in paged('sites', 50):
        sid = str(s.get('id') or '')
        if not SITE_ID.fullmatch(sid): continue
        devices = paged(f'sites/{sid}/devices')
        try:
            cl = _get(c, f'{prefix}/v1/sites/{sid}/clients?offset=0&limit=1', h, 'UniFi', hint); clients = cl.get('totalCount') if isinstance(cl, dict) else None
        except Problem as e:
            if e.detail.get('status') not in (403, 404): raise
            clients = None
        name = text(s.get('name'), 60) or text(s.get('internalReference'), 60)
        sites.append(dict(name=name, devices=devices, clients=clients if isinstance(clients, int) else None))
        # HX PROXMOX NETWORKS 1.0: networks (VLANs) and connected clients, for the Proxmox VLAN cross-check. Facts only
        # (names, VLAN IDs, MAC and IP addresses), handed to the Proxmox connector; older Network versions skip it.
        nets = _optional(lambda: paged(f'sites/{sid}/networks', 500), [], 'networks') or []
        cls = _optional(lambda: paged(f'sites/{sid}/clients', UNIFI_CLIENTS), [], 'clients') if clients else []
        devs = {str(d.get('id')): text(d.get('name'), 60) or text(d.get('macAddress'), 20) for d in devices if isinstance(d, dict)}
        net.append(unifi_network_facts(name, nets, cls or [], devs))
    out = parse_unifi(info, sites)
    out['network_facts'] = net
    return out


UNIFI_CLIENTS = 5000
MAC = re.compile(r'[0-9a-f]{2}(:[0-9a-f]{2}){5}\Z')


def unifi_network_facts(site, networks, clients, devices):
    """Pure. The parts of a UniFi site that the Proxmox network cross-check uses."""
    nets = []
    for n in networks:
        if not isinstance(n, dict): continue
        v = n.get('vlanId')
        if not (isinstance(v, int) and not isinstance(v, bool) and 1 <= v <= 4094):
            v = 1 if v is None and n.get('default') is True else None   # the default network is untagged (VLAN 1)
        nets.append(dict(name=text(n.get('name'), 60), vlan=v, enabled=n.get('enabled') is not False))
    cl = []
    for x in clients:
        if not isinstance(x, dict): continue
        mac = str(x.get('macAddress') or '').lower()
        if not MAC.fullmatch(mac): continue
        cl.append(dict(mac=mac, ip=text(x.get('ipAddress'), 45) or None, name=text(x.get('name') or x.get('hostname'), 60) or None,
                       type=text(x.get('type'), 20) or None, uplink=devices.get(str(x.get('uplinkDeviceId'))) or None))
    return dict(site=site, networks=nets[:500], clients=cl[:UNIFI_CLIENTS])


# ---------------------------------------------------------------------------------------------- TrueNAS (JSON-RPC 2.0 over WebSocket)
WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
WS_MAX = 8 * 1024 * 1024
TRUENAS_AUTH = {'AUTH_ERR': 'TrueNAS refused the user name or API key. Check both; an API key belongs to one user.',
                'EXPIRED': 'The API key has expired or was revoked (TrueNAS revokes a key that was ever sent over plain HTTP). Create a new one.',
                'OTP_REQUIRED': 'TrueNAS asks this account for a two-factor code. API keys do not need one: use an API key of an account without two-factor sign-in, as in step 2.',
                'REDIRECT': 'TrueNAS asked to redirect the sign-in (high-availability standby). Use the address of the active controller.'}


class WebSocket:
    """A minimal RFC 6455 client over hxhttp's verified (or pinned) TLS socket: text frames, ping/pong, close."""
    def __init__(self, client, path, timeout=15):
        self.sock = client.socket(timeout); self.sock.settimeout(timeout); self.buf = b''
        try: self._handshake(client, path)
        except BaseException: self.sock.close(); raise

    def _handshake(self, client, path):
        key = base64.b64encode(secrets.token_bytes(16)).decode()
        host = client.host if client.port in (443, 80) else f'{client.host}:{client.port}'
        self.sock.sendall((f'GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
                           f'Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\nUser-Agent: HyperX-RMM\r\n\r\n').encode())
        head = self._until(b'\r\n\r\n', 16384).decode('latin-1')
        line = head.split('\r\n', 1)[0].split(' ')
        code = int(line[1]) if len(line) > 1 and line[1].isdigit() else 0
        if code == 404: raise Problem(f'TrueNAS has no {path} (HTTP 404). TrueNAS 25.04 or later is needed.', status=404)
        if code != 101: raise Problem(f'The server did not open a WebSocket on {path} (HTTP {code or "?"}). Check the address: it must be TrueNAS 25.04 or later.')
        want = base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()
        got = next((ln.split(':', 1)[1].strip() for ln in head.split('\r\n')[1:] if ln.lower().startswith('sec-websocket-accept:')), '')
        if got != want: raise Problem('The WebSocket handshake failed (wrong Sec-WebSocket-Accept)')

    def _recv(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk: raise Problem('TrueNAS closed the connection')
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]; return out

    def _until(self, marker, limit):
        while marker not in self.buf:
            need(len(self.buf) <= limit, 'Answer too large'); chunk = self.sock.recv(4096)
            if not chunk: raise Problem('The server closed the connection during the WebSocket handshake')
            self.buf += chunk
        i = self.buf.index(marker) + len(marker); out, self.buf = self.buf[:i], self.buf[i:]; return out

    def _frame(self, opcode, data):
        n = len(data); head = bytes([0x80 | opcode])
        head += bytes([0x80 | n]) if n < 126 else bytes([0x80 | 126]) + struct.pack('>H', n) if n < 65536 else bytes([0x80 | 127]) + struct.pack('>Q', n)
        mask = secrets.token_bytes(4)
        self.sock.sendall(head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def send(self, text): self._frame(0x1, text.encode())

    def recv(self):
        msg = b''
        while True:
            b1, b2 = self._recv(2); op = b1 & 0x0f; n = b2 & 0x7f
            if n == 126: n = struct.unpack('>H', self._recv(2))[0]
            elif n == 127: n = struct.unpack('>Q', self._recv(8))[0]
            need(len(msg) + n <= WS_MAX, 'TrueNAS sent an answer that is too large')
            mask = self._recv(4) if b2 & 0x80 else None
            data = self._recv(n) if n else b''
            if mask: data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
            if op == 0x9: self._frame(0xA, data); continue
            if op == 0xA: continue
            if op == 0x8: raise Problem('TrueNAS closed the connection' + (f' ({data[2:].decode("utf-8", "replace")[:120]})' if len(data) > 2 else ''))
            msg += data
            if b1 & 0x80: return msg.decode('utf-8', 'replace')

    def close(self):
        try: self._frame(0x8, struct.pack('>H', 1000))
        except Exception: pass
        try: self.sock.close()
        except Exception: pass


class RPC:
    def __init__(self, ws): self.ws = ws; self.n = 0

    def call(self, method, params=None):
        self.n += 1; mid = self.n
        self.ws.send(json.dumps(dict(jsonrpc='2.0', id=mid, method=method, params=params or [])))
        for _ in range(1000):   # skip notifications (no id) and anything that is not our answer
            try: d = json.loads(self.ws.recv())
            except ValueError: continue
            if not isinstance(d, dict) or d.get('id') != mid: continue
            if isinstance(d.get('error'), dict):
                e = d['error']; data = e.get('data') if isinstance(e.get('data'), dict) else {}
                why = text(data.get('reason') or e.get('message'), 200)
                if re.search(r'not authori[sz]ed|EACCES|permission', why, re.I):
                    raise Problem(f'TrueNAS does not let this account call {method}: give it the Read-only Administrator role (step 2).', status=403)
                if re.search(r'method .* not found|ENOMETHOD', why, re.I): raise Problem(f'This TrueNAS has no {method}.', status=404)
                raise Problem(f'TrueNAS {method}: {why or "error"}')
            return d.get('result')
        raise Problem(f'TrueNAS did not answer {method}')


POOL_BAD = {'FAULTED', 'UNAVAIL', 'OFFLINE', 'REMOVED', 'SUSPENDED'}
ALERT_LEVEL = {'INFO': 'info', 'NOTICE': 'info', 'WARNING': 'warning', 'ERROR': 'critical', 'CRITICAL': 'critical', 'ALERT': 'critical', 'EMERGENCY': 'critical'}


def parse_truenas(sysinfo, pools, alerts):
    need(isinstance(sysinfo, dict) and sysinfo.get('version'), 'TrueNAS did not report its version (system.info)')
    problems, rows = [], []
    for p in pools if isinstance(pools, list) else []:
        if not isinstance(p, dict): continue
        name = text(p.get('name'), 60) or '?'; st = str(p.get('status') or '?').upper()
        size, used = number(p.get('size')), number(p.get('allocated'))
        pct = 100 * used / size if size and used is not None else None
        rows.append([name, st.lower(), f'{pct:.0f} %' if pct is not None else '—', gb(number(p.get('free'))), 'yes' if p.get('healthy') is True else 'no'])
        if st in POOL_BAD: problems.append(problem('critical', f'Pool {name} is {st.lower()}'))
        elif st == 'DEGRADED' or p.get('healthy') is False: problems.append(problem('warning' if st != 'DEGRADED' else 'critical', f'Pool {name} is {st.lower()}' + ('' if st == 'DEGRADED' else ' (not healthy)')))
        if pct is not None and pct >= 80: problems.append(problem('critical' if pct >= 90 else 'warning', f'Pool {name} is {pct:.0f} % full'))
    active = [a for a in alerts if isinstance(a, dict) and not a.get('dismissed')] if isinstance(alerts, list) else []
    for a in active[:30]:
        lv = ALERT_LEVEL.get(str(a.get('level') or '').upper(), 'info')
        msg = re.sub(r'<[^>]+>', '', text(a.get('formatted') or a.get('text') or a.get('klass'), 400)).strip()
        problems.append(problem(lv, 'Alert: ' + msg[:200]))
    up = number(sysinfo.get('uptime_seconds'))
    facts = [('Version', sysinfo.get('version')), ('Host name', sysinfo.get('hostname')), ('Model', sysinfo.get('system_product') or sysinfo.get('model')),
             ('Uptime', duration(up) if up else ''), ('Pools', len(rows)), ('Active alerts', len(active))]
    return result('TrueNAS', sysinfo.get('version'), sysinfo.get('hostname'), facts, problems, ['Pool', 'Status', 'Used', 'Free', 'Healthy'], rows)


def gb(n): return '—' if n is None else f'{n / 1e12:.1f} TB' if n >= 1e12 else f'{n / 1e9:.1f} GB'


def read_truenas(c, cfg):
    try: ws = WebSocket(c, '/api/current', c.timeout)
    except OSError as e: raise Problem(f'TrueNAS did not answer ({hxhttp.friendly(e)})')
    try:
        rpc = RPC(ws)
        r = rpc.call('auth.login_ex', [dict(mechanism='API_KEY_PLAIN', username=cfg['username'], api_key=cfg['token'])])
        rt = r.get('response_type') if isinstance(r, dict) else None
        if rt != 'SUCCESS': raise Problem(TRUENAS_AUTH.get(rt, f'TrueNAS did not accept the sign-in ({text(rt, 30) or "no answer"})'), status=401)
        sysinfo = rpc.call('system.info')
        pools = rpc.call('pool.query')
        alerts = rpc.call('alert.list')
    except OSError as e:
        raise Problem(f'TrueNAS did not answer ({hxhttp.friendly(e)})')
    finally: ws.close()
    return parse_truenas(sysinfo, pools, alerts)


# ---------------------------------------------------------------------------------------------- VMware vCenter (vSphere Automation REST API)
VM_STATE = {'POWERED_ON': 'running', 'POWERED_OFF': 'stopped', 'SUSPENDED': 'suspended'}
HOST_BAD = {'DISCONNECTED': 'disconnected', 'NOT_RESPONDING': 'not responding'}


def agents():
    """Host names of the enrolled HyperX agents (set by start()); empty in tests and before the service started."""
    try: return list((CTX.get('registered') or dict)())
    except Exception: return []


def parse_vmware(version, hosts, vms_by_host, datastores, guests, agent_names=(), denied=()):
    """Pure. hosts: /api/vcenter/host. vms_by_host: {host id: /api/vcenter/vm?hosts=id}. datastores: /api/vcenter/datastore
    or None. guests: {vm id: guest/identity or None (VMware Tools not running)}."""
    need(isinstance(hosts, list), 'vCenter did not list its hosts')
    problems, inv, names = [], [], {}
    for hst in hosts:
        if not isinstance(hst, dict): continue
        hid = text(hst.get('host'), 40); name = text(hst.get('name'), 120) or hid; names[hid] = name
        cs = str(hst.get('connection_state') or '').upper()
        if cs in HOST_BAD: problems.append(problem('critical', f'ESXi host {name} is {HOST_BAD[cs]}'))
        elif str(hst.get('power_state') or '').upper() == 'STANDBY': problems.append(problem('info', f'ESXi host {name} is in standby'))
    for hid, lst in (vms_by_host or {}).items():
        for v in lst if isinstance(lst, list) else []:
            if not isinstance(v, dict) or not VM_ID.fullmatch(str(v.get('vm') or '')): continue
            g = guests.get(v['vm']) if isinstance(guests, dict) else None
            st = VM_STATE.get(str(v.get('power_state') or '').upper(), 'unknown')
            g = g if isinstance(g, dict) else None
            full = g.get('full_name') if g and isinstance(g.get('full_name'), dict) else {}
            tools = 'running' if g else ('not_running' if st == 'running' and v['vm'] in (guests or {}) else '')
            inv.append(hxhypervisors.vm('vmware', v['vm'], v.get('name'), st, names.get(hid, hid), v.get('cpu_count'), v.get('memory_size_MiB'),
                                        g.get('host_name') if g else '', (full.get('default_message') or g.get('name')) if g else '',
                                        [g['ip_address']] if g and g.get('ip_address') else [], tools))
    for lv, msg in hxhypervisors.problems(inv, agent_names): problems.append(problem(lv, msg))
    for ds in datastores if isinstance(datastores, list) else []:
        if not isinstance(ds, dict): continue
        cap, free = number(ds.get('capacity')), number(ds.get('free_space'))
        if cap and free is not None:
            pct = 100 * (cap - free) / cap
            if pct >= 80: problems.append(problem('critical' if pct >= 90 else 'warning', f'Datastore {text(ds.get("name"), 60)} is {pct:.0f} % full'))
    for p in denied: problems.append(problem('info', f'Not shown: the account may not read {p}'))
    s = hxhypervisors.summary(inv, agent_names)
    ver = version if isinstance(version, dict) else {}
    vtext = text(ver.get('version'), 30) + (f' (build {text(ver.get("build"), 20)})' if ver.get('build') else '')
    connected = sum(str(h.get('connection_state') or '').upper() == 'CONNECTED' for h in hosts if isinstance(h, dict))
    facts = [('vCenter', vtext), ('ESXi hosts', f'{connected} of {len(names)} connected'),
             ('VMs', f'{s["running"]} of {s["total"]} running'), ('With a HyperX agent', s['with_agent']),
             ('Datastores', len(datastores) if isinstance(datastores, list) else '')]
    if s['without_agent']: problems.append(problem('info', f'{len(s["without_agent"])} running VM{"" if len(s["without_agent"]) == 1 else "s"} without a HyperX agent'))
    out = result('VMware vCenter', vtext, ', '.join(sorted(names.values())[:3]), facts, problems, hxhypervisors.ROW_HEAD, hxhypervisors.rows(inv, agent_names))
    out['hypervisor'] = s
    # HX RMM LAYOUT 2.1: one row per ESXi host for Virtualization › Hosts (every platform's hosts in one list).
    per = {}
    for v in inv: c = per.setdefault(v['host'], [0, 0]); c[0] += 1; c[1] += v['state'] == 'running'
    out['hosts'] = [dict(name=names.get(text(h.get('host'), 40)) or text(h.get('name'), 120), state=str(h.get('connection_state') or '').lower()[:20],
                         power=str(h.get('power_state') or '').lower()[:20], vms=per.get(names.get(text(h.get('host'), 40)), [0, 0])[0],
                         running=per.get(names.get(text(h.get('host'), 40)), [0, 0])[1])
                    for h in hosts if isinstance(h, dict)][:500]
    return out


def read_vmware(c, cfg):
    basic = 'Basic ' + base64.b64encode(f'{cfg["username"]}:{cfg["password"]}'.encode()).decode()
    status, raw = c.request('/api/session', method='POST', headers={'Authorization': basic})
    if status == 404: raise Problem('This address does not answer like vCenter Server 7.0 Update 2 or later (no /api/session). A standalone ESXi host has no REST API: add the vCenter that manages it.', status=404)
    if status == 401: raise Problem('vCenter refused the user name or password (HTTP 401). Check both; the user name needs its domain, such as @vsphere.local.', status=401)
    if status == 503: raise Problem('vCenter is starting or its services are down (HTTP 503). Try again in a few minutes.', status=503)
    need(200 <= status < 300, f'VMware vCenter: HTTP {status} for /api/session', status=status)
    try: sid = json.loads(raw)
    except ValueError: sid = None
    need(isinstance(sid, str) and re.fullmatch(r'[A-Za-z0-9_.:-]{8,200}', sid), 'This address does not answer like vCenter Server (no session id)')
    h = {'vmware-api-session-id': sid}; hint = 'The session ended early. Test again.'
    g = lambda p: _get(c, p, h, 'VMware vCenter', hint)
    try:
        denied = []
        hosts = g('/api/vcenter/host')
        vms = {}
        for hst in hosts[:64] if isinstance(hosts, list) else []:
            hid = str(hst.get('host') or '') if isinstance(hst, dict) else ''
            if HOST_ID.fullmatch(hid): vms[hid] = g('/api/vcenter/vm?hosts=' + hid)
        ds = _optional(lambda: g('/api/vcenter/datastore'), denied, 'datastores')
        ver = _optional(lambda: g('/api/appliance/system/version'), [], 'the vCenter version')
        guests = {}
        on = [v['vm'] for lst in vms.values() if isinstance(lst, list) for v in lst
              if isinstance(v, dict) and str(v.get('power_state')).upper() == 'POWERED_ON' and VM_ID.fullmatch(str(v.get('vm') or ''))]
        for vid in on[:MAX_GUESTS]:
            try: guests[vid] = g(f'/api/vcenter/vm/{vid}/guest/identity')
            except Problem as e:
                if e.detail.get('status') == 401: raise
                guests[vid] = None   # 503: VMware Tools not running; 404/403: not readable
    finally:
        try: c.request('/api/session', method='DELETE', headers=h)
        except Problem: pass
    return parse_vmware(ver, hosts, vms, ds, guests, agents(), denied)


READERS = dict(homeassistant=read_homeassistant, opnsense=read_opnsense, pfsense=read_pfsense, unifi=read_unifi, truenas=read_truenas, vmware=read_vmware)


def read(cfg, timeout=20):
    """Read one system (read only). Raises Problem, with certificate= when the certificate must be trusted first."""
    c = hxhttp.Client(cfg['url'], cfg.get('pin'), KINDS[cfg['kind']]['label'], timeout)
    return READERS[cfg['kind']](c, cfg)


# ---------------------------------------------------------------------------------------------- settings
def public_one(name, v, live=None):
    k = KINDS.get(v.get('kind'), {})
    out = dict(name=name, kind=v.get('kind'), label=k.get('label', '?'), url=v.get('url'), username=v.get('username'),
               pinned=hxhttp.pretty(v['pin']) if v.get('pin') else None, alerts=v.get('alerts', True) is not False,
               added=v.get('added'), added_by=v.get('added_by'))
    live = live or {}
    out.update(level=live.get('level', 'unknown'), info=live.get('info') or {}, error=live.get('error'), failures=live.get('failures', 0), checked=live.get('checked'))
    return out


def readings():
    with LOCK:
        if MEM: return dict(MEM)
    d = _read(RESULT) or {}
    return d.get('systems') if isinstance(d.get('systems'), dict) else {}


def public():
    live = readings()
    with LOCK: events = list(EVENT_LOG)
    if not events: events = ((_read(RESULT) or {}).get('events') or [])
    return dict(version=VERSION, systems=[public_one(n, v, live.get(n)) for n, v in sorted(settings()['systems'].items())], events=events[:20])


def save(d, actor):
    name = clean_name(d.get('name') or ''); s = settings(); systems = s['systems']
    need(name in systems or len(systems) < MAX_SYSTEMS, f'At most {MAX_SYSTEMS} systems')
    old = systems.get(name) or {}
    need(not old or old.get('kind') == d.get('kind'), f'{name} is already a {KINDS.get(old.get("kind"), {}).get("label", "system")}. Choose another name.')
    cfg = config(d, old)
    info = read(cfg)
    need(not any(k != name and v.get('url') == cfg['url'] and v.get('kind') == cfg['kind'] for k, v in systems.items()), 'This system is already added under another name')
    systems[name] = dict(cfg, alerts=d.get('alerts', old.get('alerts', True)) is not False, added=old.get('added') or time.time(), added_by=old.get('added_by') or actor)
    _write(FILE, s)
    _remember(name, dict(level=info['level'], info=info, error=None, failures=0, checked=info['checked'], problems=_notable(info)))
    return public_one(name, systems[name], readings().get(name))


def remove(name):
    s = settings(); need(name in s['systems'], 'Not an added system'); del s['systems'][name]; _write(FILE, s)
    with LOCK: MEM.pop(name, None)
    _flush()


def set_alerts(name, on):
    s = settings(); need(name in s['systems'], 'Not an added system'); s['systems'][name]['alerts'] = on is True; _write(FILE, s)


# ---------------------------------------------------------------------------------------------- monitor
def _notable(info): return sorted({p['text'] for p in info.get('problems') or [] if p['level'] in ('warning', 'critical')})


def transitions(name, label, old, new):
    """Events (text, notify) for one reading after another. Pure: tested on its own.
    old/new: {'level', 'error', 'failures', 'problems'}; old may be None (first reading since the service started)."""
    out = []; who = f'{name} ({label})'
    if new.get('failures', 0) >= FAILS:
        if not old or old.get('failures', 0) < FAILS: out.append((f'{who} cannot be read: {new.get("error") or "no answer"}', True))
        return out
    if new.get('failures'): return out   # one failed reading: wait for the next before saying anything
    if old and old.get('failures', 0) >= FAILS: out.append((f'{who} can be read again', True))
    before = set(old.get('problems') or []) if old else None
    now = set(new.get('problems') or [])
    if before is None: return out   # first reading after a restart: no "new" problems, the page shows them
    for p in sorted(now - before): out.append((f'{who}: {p}', True))
    if before and not now and new.get('level') == 'healthy': out.append((f'{who} is healthy again', True))
    return out


def _event(text, notify, alerts=True):
    with LOCK:
        EVENT_LOG.insert(0, dict(at=time.time(), text=text[:300])); del EVENT_LOG[EVENTS:]
    try: CTX['log']('Integrations', text[:300])
    except Exception: pass
    if notify and alerts:
        def body():
            try:
                import hxnotify
                if hxnotify.configured(): hxnotify.send('HyperX RMM: ' + text[:120], text)
            except Exception: pass
        threading.Thread(target=body, daemon=True, name='appliance-notify').start()


def _remember(name, rec):
    with LOCK: MEM[name] = rec
    _flush()


def _flush():
    with LOCK: d = dict(version=VERSION, sampled=time.time(), systems=dict(MEM), events=EVENT_LOG[:EVENTS])
    try: _write(RESULT, d)
    except OSError: pass


def check_one(name, v, read_fn=read):
    """Read one saved system now, record it, and emit its events. Returns the new reading."""
    with LOCK: old = MEM.get(name)
    try:
        info = read_fn(v)
        facts = info.pop('network_facts', None)
        if facts is not None: share_network_facts(name, facts)
        new = dict(level=info['level'], info=info, error=None, failures=0, checked=info['checked'], problems=_notable(info))
    except Exception as e:
        msg = str(e) if isinstance(e, Problem) else type(e).__name__
        new = dict(level='unknown', info=(old or {}).get('info') or {}, error=msg[:240], failures=(old or {}).get('failures', 0) + 1,
                   checked=time.time(), problems=(old or {}).get('problems') or [])
    for text_, notify in transitions(name, KINDS.get(v.get('kind'), {}).get('label', '?'), old, new):
        _event(text_, notify, v.get('alerts', True) is not False)
    _remember(name, new)
    return new


PROXMOX_SOCK = os.environ.get('HXPX_SOCK', '/run/hyperx-proxmox/control.sock')


def share_network_facts(name, facts):
    """HX PROXMOX NETWORKS 1.0: hand UniFi networks and clients (no credentials) to the Proxmox connector, which compares
    them with the VLANs and NICs of the Proxmox guests. Best effort: without the Proxmox integration nothing happens."""
    import socket
    if not os.path.exists(PROXMOX_SOCK): return False
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(10); s.connect(PROXMOX_SOCK)
            s.sendall(json.dumps({'action': 'unifi_facts', 'system': name, 'sites': facts}).encode() + b'\n')
            s.makefile('rb').readline(65536)
        return True
    except (OSError, ValueError, TypeError): return False


def poll_once(read_fn=read):
    systems = settings()['systems']
    for name, v in sorted(systems.items()): check_one(name, v, read_fn)
    with LOCK:
        for gone in [n for n in MEM if n not in systems]: MEM.pop(gone, None)


def monitor():
    prev = _read(RESULT) or {}
    with LOCK:
        if isinstance(prev.get('events'), list): EVENT_LOG[:] = prev['events'][:EVENTS]
        if isinstance(prev.get('systems'), dict): MEM.update({k: v for k, v in prev['systems'].items() if isinstance(v, dict)})
    while True:
        started = time.monotonic()
        try:
            if configured(): poll_once()
        except Exception as e:
            try: CTX['log']('Integrations', 'Appliance monitor error: ' + type(e).__name__)
            except Exception: pass
        time.sleep(max(5.0, POLL - (time.monotonic() - started)))


def start(log, registered=None):
    CTX.update(log=log, registered=registered)
    threading.Thread(target=monitor, daemon=True, name='appliance-monitor').start()


# ---------------------------------------------------------------------------------------------- wizard routes
def handle(r, d, who, log):
    """r: the route after api/appliances/. Returns the JSON answer; raises Problem for the wizard."""
    if r == 'test':
        old = {}
        if d.get('name'):
            old = settings()['systems'].get(clean_name(d['name'])) or {}
        cfg = config(d, old)
        return dict(url=cfg['url'], pin=cfg['pin'], info=read(cfg))
    if r == 'save':
        out = save(d, who); log(who, f'{out["label"]} added: {out["name"]} ({out["url"]})'); return out
    name = clean_name(d.get('name') or '')
    v = settings()['systems'].get(name); need(v, 'Not an added system')
    if r == 'check':
        rec = check_one(name, v); return public_one(name, v, rec)
    if r == 'alerts':
        set_alerts(name, d.get('on') is True); log(who, f'{KINDS[v["kind"]]["label"]} {name}: alerts {"on" if d.get("on") is True else "off"}'); return dict(ok=True)
    if r == 'remove':
        remove(name); log(who, f'{KINDS[v["kind"]]["label"]} removed: {name}'); return dict(ok=True)
    raise ValueError('Unknown route')


def web(h, r, d, who, log):
    try: h.reply(200, handle(r, d, who, log))
    except Problem as e: h.reply(400, dict(error=str(e), **{k: v for k, v in e.detail.items() if k in ('certificate', 'changed')}))
