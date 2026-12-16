"""HyperX RMM Intune and Entra ID device sync 1.0.0: compare the devices HyperX RMM manages with Microsoft Intune and
Entra ID, and flag the ones that are not managed (no Intune enrolment), not compliant or stale there.

Read only, both ways: HyperX RMM reads the device lists through Microsoft Graph with an app registration that has only
read permissions (DeviceManagementManagedDevices.Read.All and Device.Read.All). It never writes to Intune or Entra ID
and never changes a device; the result is a report on the Integrations page (and a notification when a device newly
shows up as unmanaged, if the administrator asked for one).

Settings (/etc/hyperx-rmm/integrations/intune.json, root only, 0600). The client secret never goes back to the browser.
    {"tenant_id": "<GUID>", "client_id": "<GUID>", "client_secret": "...", "interval_hours": 6, "stale_days": 30,
     "notify": false, "changed": ..., "changed_by": ...}

Last result (/var/lib/hyperx-rmm/command/intune.json):
    {"synced": ..., "error": null, "intune": true, "counts": {...},
     "devices": [{"name": "WS01", "kind": "windows", "status": "managed"|"noncompliant"|"stale"|"entra_only"|"unmanaged",
                  "intune": {...} | null, "entra": {...} | null}],
     "not_in_rmm": [{"name": "LAPTOP07", "os": "Windows", "compliance": "compliant", "last_sync": ...}]}

Matching is by device name (short name, case-insensitive): the name an agent reports and the Intune or Entra device name.
"""
import json, os, pathlib, re, ssl, threading, time, urllib.error, urllib.parse, urllib.request

VERSION = '1.0.0'
DIR = pathlib.Path(os.environ.get('HX_INTEGRATIONS_DIR', '/etc/hyperx-rmm/integrations'))
FILE = DIR / 'intune.json'
RESULT = pathlib.Path(os.environ.get('HX_INTUNE_STATE', '/var/lib/hyperx-rmm/command/intune.json'))
LOGIN = 'https://login.microsoftonline.com'
GRAPH = 'https://graph.microsoft.com/v1.0'
GUID = re.compile(r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z')
DOMAIN = re.compile(r'[A-Za-z0-9][A-Za-z0-9-]{0,62}(\.[A-Za-z0-9][A-Za-z0-9-]{0,62})+\Z')
MANAGED_FIELDS = 'id,deviceName,operatingSystem,osVersion,complianceState,lastSyncDateTime,azureADDeviceId,managementAgent,userPrincipalName,serialNumber,model'
ENTRA_FIELDS = 'id,deviceId,displayName,operatingSystem,operatingSystemVersion,trustType,isManaged,isCompliant,approximateLastSignInDateTime,accountEnabled'
MAX_PAGES = 200            # 999 devices a page: 200 000 devices at most
TIMEOUT = 20
USER_AGENT = 'HyperX-RMM-IntuneSync/1.0'
LOCK = threading.RLock()
CTX = {}
WAKE = threading.Event()


class Problem(ValueError):
    def __init__(self, msg, **detail): super().__init__(msg); self.detail = detail


def need(ok, msg):
    if not ok: raise Problem(msg)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw): return None


OPENER = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=ssl.create_default_context()))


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


def settings(): return _read(FILE)


def result(): return _read(RESULT) or {}


def clean(body, old=None):
    need(isinstance(body, dict), 'Invalid request')
    old = old or {}
    tenant = str(body.get('tenant_id') or '').strip()
    need(GUID.fullmatch(tenant) or DOMAIN.fullmatch(tenant) and len(tenant) <= 253, 'Enter the Directory (tenant) ID, a GUID such as 00000000-0000-0000-0000-000000000000, or the tenant domain (example.onmicrosoft.com)')
    client = str(body.get('client_id') or '').strip(); need(GUID.fullmatch(client), 'Enter the Application (client) ID: a GUID from the app registration\'s Overview')
    secret = body.get('client_secret')
    if secret in (None, '') and old.get('tenant_id', '').lower() == tenant.lower() and old.get('client_id', '').lower() == client.lower(): secret = old.get('client_secret')
    need(isinstance(secret, str) and 8 <= len(secret.strip()) <= 512 and not re.search(r'\s', secret.strip()), 'Paste the client secret\'s Value (not its Secret ID)')
    hours = body.get('interval_hours', 6); need(type(hours) is int and 1 <= hours <= 24, 'Sync every 1 to 24 hours')
    stale = body.get('stale_days', 30); need(type(stale) is int and 7 <= stale <= 365, 'Stale after 7 to 365 days')
    return dict(tenant_id=tenant.lower(), client_id=client.lower(), client_secret=secret.strip(), interval_hours=hours, stale_days=stale, notify=body.get('notify') is True)


# ---------------------------------------------------------------------------------------------- Graph
def reason(e):
    import socket
    if isinstance(e, urllib.error.HTTPError):
        code = ''; msg = ''
        try:
            b = json.loads(e.read(65536) or b'{}')
            if isinstance(b.get('error'), dict): code = b['error'].get('code') or ''; msg = b['error'].get('message') or ''
            else: code = b.get('error') or ''; msg = (b.get('error_description') or '').split('\r\n')[0]
        except Exception: pass
        m = re.match(r'(AADSTS\d+)', msg or '')
        hints = {'AADSTS7000215': 'The client secret is wrong. Paste the secret\'s Value, not its Secret ID.',
                 'AADSTS7000222': 'The client secret has expired. Create a new one in the app registration.',
                 'AADSTS700016': 'No app with this Application (client) ID in that tenant. Check both IDs.',
                 'AADSTS90002': 'Tenant not found. Check the Directory (tenant) ID.',
                 'AADSTS900023': 'The Directory (tenant) ID is not valid.'}
        if m and m.group(1) in hints: return hints[m.group(1)]
        if e.code == 403: return 'Microsoft Graph refused (HTTP 403%s). Grant admin consent for the read permissions in step 2.' % (': ' + code if code else '')
        if e.code == 401: return 'Microsoft Graph refused the sign-in (HTTP 401). Check the IDs and the secret.'
        return f'HTTP {e.code}' + (f' {code}' if code else '') + (f': {msg[:160]}' if msg else '')
    if isinstance(e, urllib.error.URLError):
        r = e.reason
        if isinstance(r, socket.gaierror): return 'Cannot resolve the Microsoft address (DNS)'
        if isinstance(r, ssl.SSLCertVerificationError): return 'Certificate not trusted (is a proxy intercepting HTTPS?)'
        if isinstance(r, (TimeoutError, socket.timeout)): return 'Timed out reaching Microsoft'
        return 'Cannot reach Microsoft (outbound HTTPS to login.microsoftonline.com and graph.microsoft.com)'
    if isinstance(e, (TimeoutError, socket.timeout)): return 'Timed out reaching Microsoft'
    if isinstance(e, Problem): return str(e)
    return 'Failed (' + type(e).__name__ + ')'


class Graph:
    def __init__(self, cfg, opener=None):
        self.cfg = cfg; self.opener = opener or OPENER; self.token = None

    def _open(self, req):
        try:
            with self.opener.open(req, timeout=TIMEOUT) as r:
                need(200 <= r.status < 300, f'HTTP {r.status}')
                return json.loads(r.read(64 * 1024 * 1024) or b'{}')
        except Exception as e:
            raise Problem(reason(e), status=getattr(e, 'code', None))

    def login(self):
        body = urllib.parse.urlencode(dict(client_id=self.cfg['client_id'], client_secret=self.cfg['client_secret'], scope='https://graph.microsoft.com/.default',
                                           grant_type='client_credentials')).encode()
        req = urllib.request.Request(f'{LOGIN}/{urllib.parse.quote(self.cfg["tenant_id"])}/oauth2/v2.0/token', data=body, method='POST',
                                     headers={'Content-Type': 'application/x-www-form-urlencoded', 'User-Agent': USER_AGENT, 'Accept': 'application/json'})
        d = self._open(req); need(isinstance(d.get('access_token'), str), 'Microsoft did not return an access token')
        self.token = d['access_token']; return self

    def pages(self, path):
        url = GRAPH + path; out = []
        for _ in range(MAX_PAGES):
            need(url.startswith(GRAPH + '/'), 'Unexpected paging address from Microsoft Graph')
            d = self._open(urllib.request.Request(url, headers={'Authorization': 'Bearer ' + self.token, 'Accept': 'application/json', 'User-Agent': USER_AGENT, 'ConsistencyLevel': 'eventual'}))
            out += [x for x in d.get('value') or [] if isinstance(x, dict)]
            url = d.get('@odata.nextLink')
            if not url: return out
        raise Problem('Too many devices (more than %d pages)' % MAX_PAGES)

    def managed(self): return self.pages('/deviceManagement/managedDevices?$select=' + MANAGED_FIELDS + '&$top=999')

    def entra(self): return self.pages('/devices?$select=' + ENTRA_FIELDS + '&$top=999')


# ---------------------------------------------------------------------------------------------- comparing
def short(name): return str(name or '').strip().split('.')[0].upper()


def epoch(s):
    """Graph's ISO 8601 time (UTC) as epoch seconds; None for empty or the 0001-01-01 placeholder."""
    if not isinstance(s, str) or not s or s.startswith('0001-'): return None
    import datetime
    try: return datetime.datetime.strptime(s[:19], '%Y-%m-%dT%H:%M:%S').replace(tzinfo=datetime.timezone.utc).timestamp()
    except ValueError: return None


def compare(kinds, managed, entra, stale_days=30, now=None):
    """The report. kinds: {name: 'windows'|'linux'} of enrolled agents. managed/entra: Graph rows (managed may be None
    when the tenant has no Intune). Pure: tested on its own."""
    now = now or time.time(); stale = stale_days * 86400
    mi = {}
    for m in managed or []:
        n = short(m.get('deviceName'))
        if n: mi.setdefault(n, []).append(m)
    ei = {}
    for e in entra or []:
        n = short(e.get('displayName'))
        if n and e.get('accountEnabled') is not False: ei.setdefault(n, []).append(e)
    rows = []
    for name, kind in sorted(kinds.items()):
        n = short(name)
        ms = sorted(mi.get(n, []), key=lambda m: epoch(m.get('lastSyncDateTime')) or 0, reverse=True)
        es = sorted(ei.get(n, []), key=lambda e: epoch(e.get('approximateLastSignInDateTime')) or 0, reverse=True)
        m = ms[0] if ms else None; e = es[0] if es else None
        im = dict(id=m.get('id'), os=m.get('operatingSystem'), os_version=m.get('osVersion'), compliance=m.get('complianceState') or 'unknown',
                  last_sync=epoch(m.get('lastSyncDateTime')), user=m.get('userPrincipalName'), agent=m.get('managementAgent'), serial=m.get('serialNumber'),
                  model=m.get('model'), duplicates=len(ms) - 1) if m else None
        em = dict(id=e.get('id'), trust=e.get('trustType'), managed=e.get('isManaged'), compliant=e.get('isCompliant'),
                  last_sign_in=epoch(e.get('approximateLastSignInDateTime')), os=e.get('operatingSystem')) if e else None
        if im:
            if im['compliance'] in ('noncompliant', 'conflict', 'error', 'inGracePeriod'): status = 'noncompliant'
            elif im['last_sync'] and now - im['last_sync'] > stale: status = 'stale'
            else: status = 'managed'
        elif em and em.get('managed'): status = 'managed_other'  # managed by another MDM that reports to Entra ID
        elif em: status = 'entra_only'
        else: status = 'unmanaged'
        rows.append(dict(name=name, kind=kind, status=status, intune=im, entra=em))
    rmm = {short(n) for n in kinds}
    extra = []
    for n, ms in sorted(mi.items()):
        if n in rmm: continue
        m = max(ms, key=lambda m: epoch(m.get('lastSyncDateTime')) or 0)
        extra.append(dict(name=m.get('deviceName') or n, os=m.get('operatingSystem'), compliance=m.get('complianceState') or 'unknown', last_sync=epoch(m.get('lastSyncDateTime')),
                          user=m.get('userPrincipalName')))
    counts = {k: sum(r['status'] == k for r in rows) for k in ('managed', 'noncompliant', 'stale', 'managed_other', 'entra_only', 'unmanaged')}
    counts.update(rmm=len(rows), intune=len(managed or []), entra=len(entra or []), not_in_rmm=len(extra))
    return dict(devices=rows, not_in_rmm=extra[:2000], counts=counts)


# ---------------------------------------------------------------------------------------------- sync
def fetch(cfg, opener=None):
    """(managed devices, Entra devices, why Intune could not be read or None). managed is None when the tenant has no
    Intune or the Intune permission has no consent: the report then compares with Entra ID only. Raises Problem."""
    g = Graph(cfg, opener).login()
    try: managed = g.managed(); why = None
    except Problem as e:
        if (e.detail or {}).get('status') not in (400, 403): raise
        managed = None
        why = ('Intune devices could not be read: the tenant has no Intune licence, or DeviceManagementManagedDevices.Read.All '
               'has no admin consent. Compared with Entra ID only.')
    entra = g.entra()
    return managed, entra, why


def sync(kinds=None, opener=None, now=None):
    """Read Intune and Entra ID and write the report. Returns it. Raises Problem (the error is kept in the report)."""
    cfg = settings(); need(cfg, 'Intune is not connected')
    now = now or time.time()
    kinds = kinds if kinds is not None else (CTX['registered']() if CTX.get('registered') else {})
    old = result()
    with LOCK:
        try:
            managed, entra, why = fetch(cfg, opener)
        except Problem as e:
            old.update(error=str(e)[:300], error_at=now); _write(RESULT, old); raise
        rep = compare(kinds, managed, entra, cfg.get('stale_days', 30), now)
        rep.update(synced=now, error=None, intune=managed is not None, intune_note=why, version=VERSION)
        _write(RESULT, rep)
    before = {d['name'] for d in old.get('devices') or [] if d.get('status') in ('unmanaged', 'entra_only')} if old.get('devices') is not None else None
    now_bad = [d['name'] for d in rep['devices'] if d['status'] in ('unmanaged', 'entra_only') and d['kind'] == 'windows']
    new_bad = [n for n in now_bad if before is not None and n not in before]
    if new_bad:
        _log('Intune sync: %d device%s newly without Intune management: %s' % (len(new_bad), 's' if len(new_bad) > 1 else '', ', '.join(new_bad[:10])))
        if cfg.get('notify'): _notify(new_bad)
    return rep


def _notify(names):
    def body():
        try:
            import hxnotify
            if hxnotify.configured():
                hxnotify.send('HyperX RMM: %d device%s not managed by Intune' % (len(names), 's' if len(names) > 1 else ''),
                              'These Windows devices have the HyperX agent but no Intune enrolment:\n' + '\n'.join(names[:50]) +
                              '\n\nSee Integrations > Intune and Entra ID. Nothing was changed.', severity='warning')
        except Exception: pass
    threading.Thread(target=body, daemon=True, name='intune-notify').start()


def _log(text):
    try: CTX['log']('Intune sync', text[:300])
    except Exception: pass


def loop():
    while True:
        WAKE.wait(60); WAKE.clear()
        try:
            cfg = settings()
            if not cfg: continue
            last = result(); due = max(last.get('synced') or 0, last.get('error_at') or 0) + cfg.get('interval_hours', 6) * 3600
            if time.time() >= due: sync()
        except Problem: pass
        except Exception as e: _log('Intune sync error: ' + type(e).__name__)


def start(registered, log):
    CTX.update(registered=registered, log=log)
    threading.Thread(target=loop, daemon=True, name='intune-sync').start()


# ---------------------------------------------------------------------------------------------- web
def public():
    cfg = settings(); out = dict(configured=bool(cfg), version=VERSION)
    if cfg:
        out.update({k: cfg.get(k) for k in ('tenant_id', 'client_id', 'interval_hours', 'stale_days', 'notify', 'changed', 'changed_by')})
        out['secret_set'] = bool(cfg.get('client_secret'))
        out['report'] = result()
    return out


def handle(r, d, who, log, kinds, opener=None):
    if r == 'test':
        cfg = clean(d, settings()); managed, entra, why = fetch(cfg, opener)
        rep = compare(kinds, managed, entra, cfg['stale_days'])
        return dict(ok=True, intune=managed is not None, intune_note=why, counts=rep['counts'])
    if r == 'save':
        cfg = clean(d, settings()); managed, entra, why = fetch(cfg, opener)
        cfg.update(changed=time.time(), changed_by=who); _write(FILE, cfg)
        rep = compare(kinds, managed, entra, cfg['stale_days']); rep.update(synced=time.time(), error=None, intune=managed is not None, intune_note=why, version=VERSION)
        _write(RESULT, rep)
        log(who, 'Intune and Entra ID sync connected (read only): %d HyperX devices, %d in Intune, %d in Entra ID' % (rep['counts']['rmm'], rep['counts']['intune'], rep['counts']['entra']))
        return public()
    if r == 'sync':
        rep = sync(kinds, opener); log(who, 'Intune and Entra ID sync run: %d not managed by Intune' % (rep['counts']['unmanaged'] + rep['counts']['entra_only']))
        return public()
    if r == 'remove':
        FILE.unlink(missing_ok=True); RESULT.unlink(missing_ok=True); log(who, 'Intune and Entra ID sync disconnected'); return dict(ok=True)
    raise ValueError('Unknown route')


def web(h, r, d, who, log, kinds):
    try: h.reply(200, handle(r, d, who, log, kinds))
    except Problem as e: h.reply(400, dict(error=str(e)))
