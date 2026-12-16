"""HyperX RMM Synology integration 1.0.0 (port of HyperX Ops' DSM capacity card, generalised).

Optional. Added on Administration -> Integrations (wizard) or with `hxsynology add` on the RMM server. Any number of
Synology NAS; each uses one DSM account in the administrators group (DSM's storage API answers administrators only).
Two-factor sign-in is supported: the wizard asks for one code and DSM then trusts HyperX RMM as a device.

Settings: /etc/hyperx-rmm/integrations/synology.json (root only, 0600)
    {"systems": {"NAS01": {"url": "https://nas01.example.com:5001", "username": "hx-rmm", "password": "...",
                           "device_id": "<DSM trusted-device token or null>", "pin": "<sha256>"|null,
                           "capacity_alerts": true, "added": ..., "added_by": ..., "info": {...last check...}}}}
The password and device token never leave this file.

The Ops collector (ops4.py collect, every five minutes) reads each NAS: model, DSM version, every volume (status,
used and total bytes) and every drive (status, temperature). Volumes become rows on Storage & backup; a degraded or
crashed volume or a failing drive raises the overall health like any other storage row.
"""
import concurrent.futures, contextlib, json, os, pathlib, re, time, urllib.parse
import hxhttp
from hxhttp import Problem, need

VERSION = '1.0.0'
DIR = pathlib.Path(os.environ.get('HX_INTEGRATIONS_DIR', '/etc/hyperx-rmm/integrations'))
FILE = DIR / 'synology.json'
NAME = re.compile(r'[A-Z0-9][A-Z0-9-]{0,62}\Z')
USER = re.compile(r'[^\s/\\:*?"<>|]{1,64}\Z')
OTP = re.compile(r'\d{6}\Z')
FPR = re.compile(r'[0-9a-f]{64}\Z')
MAX_SYSTEMS = 20
SESSION = 'HyperXRMM'
DEVICE = 'HyperX RMM'
EXAMPLE = 'https://nas01.example.com:5001'

AUTH_ERRORS = {
    400: 'DSM refused the user name or password.',
    401: 'This DSM account is disabled. Enable it in Control Panel → User & Group.',
    402: 'DSM denied this account permission to sign in. In Control Panel → User & Group → the user → Applications, allow DSM.',
    403: 'This account uses two-factor sign-in. Enter the current 6-digit code from the authenticator app.',
    404: 'DSM did not accept the two-factor code. Wait for a new code and try again.',
    406: 'DSM requires two-factor sign-in for this account, but it is not set up yet. Sign in to DSM once as this user in a browser, set up 2-factor authentication, then try again.',
    407: 'DSM blocked the RMM server\'s address (too many failed sign-ins). Unblock it in Control Panel → Security → Protection → Allow/Block List.',
    408: 'The account\'s password has expired. Sign in to DSM as this user in a browser and set a new password.',
    409: 'The account\'s password has expired. Sign in to DSM as this user in a browser and set a new password.',
    410: 'DSM requires this account to change its password. Sign in to DSM as this user in a browser and change it.',
}
API_ERRORS = {
    102: 'This DSM does not offer the API. DSM 6.2 or later is needed.',
    103: 'This DSM does not offer the method. DSM 6.2 or later is needed.',
    105: 'The account is not allowed to read storage information. Add it to the administrators group.',
    106: 'The DSM session timed out.',
    107: 'The DSM session was ended by another sign-in.',
    119: 'The DSM session is no longer valid.',
}

VOLUME_OK = {'normal'}
VOLUME_BUSY = {'repairing', 'rebuilding', 'expanding', 'data_scrubbing', 'parity_checking', 'background', 'migrating', 'converting', 'deploying', 'creating', 'optimizing'}
VOLUME_BAD = {'degraded': 'Degraded', 'crashed': 'Critical: crashed', 'read_only': 'Critical: read only', 'readonly': 'Critical: read only', 'attention': 'Attention'}
DISK_OK = {'normal', 'initialized', 'not_initialized', 'notinitialized', 'hotspare', 'hot_spare', 'not_use', 'none'}
DISK_WARN = {'warning', 'abnormal', 'warn'}
DISK_BAD = {'crashed', 'failing', 'sys_partition_failed', 'damaged', 'critical'}


# ---------------------------------------------------------------------------------------------- files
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


def configured(): return bool(settings()['systems'])


# ---------------------------------------------------------------------------------------------- DSM API
class DSM:
    def __init__(self, url, username, password, pin=None, device_id=None, timeout=15):
        self.url = hxhttp.clean_url(url, EXAMPLE); self.username = username; self.password = password
        self.device_id = device_id; self.http = hxhttp.Client(self.url, pin, 'DSM', timeout); self.info = None; self.sid = None

    def _post(self, api, method, params=None, version=None):
        x = self.info[api]; path = x.get('path', '')
        need(isinstance(path, str) and re.fullmatch(r'[A-Za-z0-9_.-]+\.cgi', path), 'Unexpected DSM API path')
        fields = dict(api=api, version=version or x.get('maxVersion', 1), method=method, **(params or {}))
        if self.sid: fields['_sid'] = self.sid
        d = self.http.json('/webapi/' + path, 'POST', form=fields)
        need(isinstance(d, dict), 'DSM sent an unexpected answer')
        if d.get('success') is not True:
            code = (d.get('error') or {}).get('code') if isinstance(d.get('error'), dict) else None
            if api == 'SYNO.API.Auth' and code in AUTH_ERRORS: raise Problem(AUTH_ERRORS[code], code=code, otp=code in (403, 404))
            raise Problem(API_ERRORS.get(code, f'DSM {api} {method} failed (error {code})'), code=code)
        return d.get('data') or {}

    def login(self, otp=None):
        q = urllib.parse.urlencode(dict(api='SYNO.API.Info', version=1, method='query', query='SYNO.API.Auth,SYNO.Core.System'))
        d = self.http.json('/webapi/query.cgi?' + q)
        need(isinstance(d, dict) and d.get('success') is True and isinstance(d.get('data'), dict), 'This address does not answer like Synology DSM (no /webapi/query.cgi)')
        self.info = d['data']
        need('SYNO.API.Auth' in self.info and 'SYNO.Core.System' in self.info, 'This DSM does not offer the APIs HyperX RMM needs. DSM 6.2 or later is needed.')
        p = dict(account=self.username, passwd=self.password, session=SESSION, format='sid', device_name=DEVICE)
        if otp:
            p.update(otp_code=otp, enable_device_token='yes')
        elif self.device_id: p['device_id'] = self.device_id
        r = self._post('SYNO.API.Auth', 'login', p, version=min(int(self.info['SYNO.API.Auth'].get('maxVersion', 6)), 6))
        self.sid = r.get('sid'); need(isinstance(self.sid, str) and self.sid, 'DSM did not return a session')
        if otp:
            did = r.get('did') or r.get('device_id')
            if isinstance(did, str) and did: self.device_id = did

    def logout(self):
        if not self.sid: return
        try: self._post('SYNO.API.Auth', 'logout', dict(session=SESSION))
        except Problem: pass
        finally: self.sid = None

    @contextlib.contextmanager
    def session(self, otp=None):
        self.login(otp)
        try: yield self
        finally: self.logout()

    def read(self):
        """Model, DSM version, volumes and drives (read only)."""
        system = {}
        try: system = self._post('SYNO.Core.System', 'info', version=1)
        except Problem as e:
            if e.detail.get('code') == 105: raise
        storage = self._post('SYNO.Core.System', 'info', dict(type='"storage"'), version=1)
        vols = storage.get('vol_info'); disks = storage.get('hdd_info') or []
        need(isinstance(vols, list) and vols, 'DSM lists no volumes for this account. Add the account to the administrators group, and check that the NAS has a volume.')
        return dict(checked=time.time(), model=text(system.get('model')), firmware=text(system.get('firmware_ver')),
                    temperature_warning=system.get('temperature_warn') is True, temperature=number(system.get('sys_temp')),
                    volumes=[volume(v) for v in vols if isinstance(v, dict)][:64],
                    disks=[disk(x) for x in disks if isinstance(x, dict)][:128])


def text(v, default=''):
    return str(v)[:120] if isinstance(v, (str, int, float)) and not isinstance(v, bool) else default


def number(v):
    try:
        if isinstance(v, bool): return None
        x = float(v); return x if x == x and 0 <= x < 1e19 else None
    except (TypeError, ValueError): return None


def volume(v):
    name = text(v.get('name') or v.get('id'), 'volume')
    label = text(v.get('vol_desc') or v.get('desc')) or name.replace('volume_', 'Volume ')
    return dict(name=name, label=label, status=text(v.get('status'), 'unknown').lower(), used=number(v.get('used_size')), total=number(v.get('total_size')))


def disk(x):
    return dict(name=text(x.get('diskno') or x.get('name') or x.get('id'), 'Drive'), model=text(x.get('model')).strip(),
                status=text(x.get('status'), 'unknown').lower(), temp=number(x.get('temp')), volume=text(x.get('volume')))


def volume_status(s):
    if s in VOLUME_OK: return 'Healthy'
    if s in VOLUME_BAD: return VOLUME_BAD[s]
    if s in VOLUME_BUSY: return 'Warning: ' + s.replace('_', ' ')
    return 'Unknown: ' + s.replace('_', ' ')


def drives_status(info):
    disks = info.get('disks') or []
    bad = [d['name'] + ' ' + d['status'].replace('_', ' ') for d in disks if d['status'] in DISK_BAD]
    warn = [d['name'] + ' ' + d['status'].replace('_', ' ') for d in disks if d['status'] in DISK_WARN or d['status'] not in DISK_OK | DISK_BAD]
    if bad: return 'Critical: ' + ', '.join(bad + warn)
    if warn: return 'Warning: ' + ', '.join(warn)
    if info.get('temperature_warning'): return 'Warning: system temperature high'
    return 'Healthy'


# ---------------------------------------------------------------------------------------------- wizard and CLI
def clean_name(v):
    need(isinstance(v, str) and NAME.fullmatch(v.strip().upper()), 'Give the NAS a short name: letters, digits and dashes, for example NAS01')
    return v.strip().upper()


def check(d, current=None):
    """Wizard step: sign in with the account and read the NAS. Returns what DSM shows (never the password)."""
    current = current or {}
    url = hxhttp.clean_url(d.get('url'), EXAMPLE)
    user = d.get('username'); need(isinstance(user, str) and USER.fullmatch(user.strip()), 'Enter the DSM user name')
    password = d.get('password') or (current.get('password') if current.get('url') == url and current.get('username') == user.strip() else None)
    need(isinstance(password, str) and 0 < len(password) <= 256, 'Enter the DSM password')
    otp = (d.get('otp') or '').strip() or None
    need(otp is None or OTP.fullmatch(otp), 'The two-factor code has 6 digits')
    same = current.get('url') == url and current.get('username') == user.strip()
    pin = d.get('pin') or (current.get('pin') if same else None) or None
    need(pin is None or isinstance(pin, str) and FPR.fullmatch(pin), 'Invalid certificate fingerprint')
    device_id = current.get('device_id') if same else None
    dsm = DSM(url, user.strip(), password, pin, device_id)
    with dsm.session(otp): info = dsm.read()
    if otp: need(dsm.device_id, 'DSM accepted the code but did not trust HyperX RMM as a device, so the next sign-in would ask again. Update DSM, or use an account without two-factor sign-in that is limited as described in the wizard.')
    return dict(url=url, username=user.strip(), password=password, pin=pin, device_id=dsm.device_id, info=info)


def save(name, d, actor, trusted_device=None):
    """trusted_device: the DSM device token a test with a two-factor code just received (so saving does not ask again)."""
    name = clean_name(name); s = settings(); systems = s['systems']
    need(name in systems or len(systems) < MAX_SYSTEMS, f'At most {MAX_SYSTEMS} Synology systems')
    old = systems.get(name) or {}
    url = hxhttp.clean_url(d.get('url'), EXAMPLE); user = str(d.get('username') or '').strip()
    current = dict(old) if old.get('url') == url and old.get('username') == user else {}
    if trusted_device: current.update(url=url, username=user, device_id=trusted_device)
    r = check(dict(d, otp=None), current)
    need(not any(k != name and v.get('url') == r['url'] for k, v in systems.items()), 'This NAS is already added under another name')
    alerts = d.get('capacity_alerts', old.get('capacity_alerts', True))
    systems[name] = dict(url=r['url'], username=r['username'], password=r['password'], device_id=r['device_id'], pin=r['pin'],
                         capacity_alerts=alerts is not False, added=old.get('added') or time.time(), added_by=old.get('added_by') or actor,
                         info=r['info'])
    _write(s); return public_one(name, systems[name])


def remove(name):
    s = settings(); need(name in s['systems'], 'Not a Synology system'); del s['systems'][name]; _write(s)


def set_alerts(name, on):
    s = settings(); need(name in s['systems'], 'Not a Synology system')
    s['systems'][name]['capacity_alerts'] = on is True; _write(s)


def public_one(name, v):
    return dict(name=name, url=v.get('url'), username=v.get('username'), pinned=hxhttp.pretty(v['pin']) if v.get('pin') else None,
                two_factor=bool(v.get('device_id')), capacity_alerts=v.get('capacity_alerts', True) is not False,
                added=v.get('added'), added_by=v.get('added_by'), info=v.get('info') or {})


def public():
    return dict(systems=[public_one(n, v) for n, v in sorted(settings()['systems'].items())])


# ---------------------------------------------------------------------------------------------- Ops collector
def read_one(name, v):
    dsm = DSM(v['url'], v['username'], v['password'], v.get('pin'), v.get('device_id'))
    with dsm.session(): return dsm.read()


def rows(name, v, info, cap):
    """Storage rows for one NAS from a successful read. cap is ops4.cap."""
    model = ' · '.join(x for x in (info.get('model'), ('DSM ' + info['firmware'].replace('DSM ', '')) if info.get('firmware') else '') if x)
    out = []
    for vol in info.get('volumes') or []:
        st = volume_status(vol['status'])
        r = cap('Synology', f"{name} / {vol['label']}", vol['used'], vol['total'], st, detail='DSM volume usage' + (' · ' + model if model else ''))
        if v.get('capacity_alerts', True) is False and r['percent'] is not None and st == 'Healthy':
            r['capacity_alert_excluded'] = True; r['level'] = 'healthy'; r['detail'] = (r['detail'] + ' | Capacity alerts excluded by policy').strip(' |')
        out.append(r)
    disks = info.get('disks') or []
    if disks:
        hot = max((d['temp'] for d in disks if d['temp'] is not None), default=None)
        st = drives_status(info)
        r = cap('Synology', f'{name} / drives', status=st,
                detail=f'{len(disks)} drive(s)' + (f' · hottest {hot:.0f} °C' if hot is not None else '') + (' · ' + model if model else ''))
        import hxalerts  # Settings -> Warnings & thresholds
        r['level'] = hxalerts.level('synology.drive_failing') if st.startswith('Critical') else hxalerts.level('synology.drive_warning') if st.startswith('Warning') else 'healthy'  # no capacity on this row
        out.append(r)
    return out


def collect(cap, timeout=40):
    """Storage rows for every configured NAS. A NAS that cannot be read gives one Unknown row with the reason."""
    systems = settings()['systems']
    if not systems: return []
    out = {}; seen = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, len(systems))) as ex:
        futs = {n: ex.submit(read_one, n, v) for n, v in systems.items()}
        for n, f in futs.items():
            try:
                info = f.result(timeout=timeout); out[n] = rows(n, systems[n], info, cap)
                seen[n] = dict(model=info.get('model', ''), firmware=info.get('firmware', ''), checked=info.get('checked'))
            except Exception as e:
                msg = str(e) if isinstance(e, Problem) else type(e).__name__
                out[n] = [cap('Synology', n, status='Unknown', detail='DSM not read: ' + msg[:180])]
    remember(seen)
    return [r for n in sorted(out) for r in out[n]]


def remember(seen, path=None):
    """Model and DSM version of each NAS from the last read, for Vulnerability Intelligence (Synology advisories).
    Keeps the previous value of a NAS that could not be read this time. Holds no address or credentials."""
    path = path or pathlib.Path(os.environ.get('HX4_STATE', '/var/lib/hyperx-rmm/ops')) / 'synology-systems.json'
    try:
        try: old = json.loads(path.read_text()).get('systems') or {}
        except (OSError, ValueError, AttributeError): old = {}
        names = set(settings()['systems'])
        data = {n: v for n, v in {**old, **seen}.items() if n in names and isinstance(v, dict)}
        tmp = path.with_name('.' + path.name + '.tmp'); tmp.write_text(json.dumps(dict(systems=data))); os.chmod(tmp, 0o644); os.replace(tmp, path)
    except OSError: pass


# ---------------------------------------------------------------------------------------------- command line
def _cli_check(d, current=None):
    """Run check() and walk the administrator through certificate trust and the two-factor code."""
    import getpass
    while True:
        try: return check(d, current)
        except Problem as e:
            cert = e.detail.get('certificate')
            if cert:
                print(('\nThe certificate CHANGED since you trusted it.\n' if e.detail.get('changed') else '\nDSM uses a certificate that is not publicly trusted (normal for DSM\'s own self-signed certificate).\n')
                      + f"  Subject:  {cert.get('subject', '?')}\n  Issuer:   {cert.get('issuer', '?')}\n  Expires:  {cert.get('notafter', '?')}\n"
                      + f"  SHA-256:  {hxhttp.pretty(cert['sha256'])}\n"
                      + 'Compare it with DSM (browser padlock -> certificate -> SHA-256 fingerprint) or run on any computer:\n'
                      + f"  openssl s_client -connect {d['url'].split('://')[1]} </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256")
                if input('Trust this certificate? Type yes: ').strip().lower() != 'yes': raise SystemExit('Not saved.')
                d['pin'] = cert['sha256']; continue
            if e.detail.get('otp'):
                print(str(e)); d['otp'] = input('Two-factor code: ').strip(); continue
            raise SystemExit('Not saved: ' + str(e))


def main(argv=None):
    import argparse, getpass
    ap = argparse.ArgumentParser(prog='hxsynology', description='HyperX RMM Synology integration (same as Administration -> Integrations -> Synology).')
    sub = ap.add_subparsers(dest='cmd', required=True)
    sub.add_parser('list', help='list the Synology systems')
    a = sub.add_parser('add', help='add a NAS, or sign in again (asks for everything)')
    a.add_argument('name', nargs='?')
    c = sub.add_parser('check', help='read a NAS now'); c.add_argument('name')
    r = sub.add_parser('remove', help='remove a NAS and its stored password'); r.add_argument('name')
    al = sub.add_parser('alerts', help='turn capacity alerts on or off'); al.add_argument('name'); al.add_argument('state', choices=('on', 'off'))
    o = ap.parse_args(argv)
    if o.cmd != 'list' and os.geteuid() != 0: raise SystemExit('Run as root (sudo).')
    if o.cmd == 'list':
        rows = public()['systems']
        if not rows: print('No Synology systems. Add one with: hxsynology add')
        for x in rows:
            i = x['info']; print(f"{x['name']:<12} {x['url']:<40} user {x['username']:<16} {i.get('model', '?')} DSM {str(i.get('firmware', '?')).replace('DSM ', '')} · {len(i.get('volumes') or [])} volume(s)"
                                 + (' · 2FA device trusted' if x['two_factor'] else '') + ('' if x['capacity_alerts'] else ' · capacity alerts off'))
        return
    if o.cmd == 'add':
        name = clean_name(o.name or input('Name for this NAS (for example NAS01): '))
        old = settings()['systems'].get(name, {})
        d = dict(url=input(f"DSM address [{old.get('url') or EXAMPLE}]: ").strip() or old.get('url') or '',
                 username=input(f"DSM user name [{old.get('username', 'hx-rmm')}]: ").strip() or old.get('username', 'hx-rmm'))
        d['password'] = getpass.getpass('DSM password: ')
        d['pin'] = old.get('pin')
        r = _cli_check(d, old)
        s = settings(); systems = s['systems']
        need(name in systems or len(systems) < MAX_SYSTEMS, f'At most {MAX_SYSTEMS} Synology systems')
        systems[name] = dict(url=r['url'], username=r['username'], password=r['password'], device_id=r['device_id'], pin=r['pin'],
                             capacity_alerts=old.get('capacity_alerts', True), added=old.get('added') or time.time(),
                             added_by=old.get('added_by') or 'root (hxsynology)', info=r['info'])
        _write(s); i = r['info']
        print(f"Saved {name}: {i['model']} DSM {i['firmware'].replace('DSM ', '')}, {len(i['volumes'])} volume(s), {len(i['disks'])} drive(s). Storage & backup shows it within five minutes.")
        return
    systems = settings()['systems']; name = o.name.upper()
    if name not in systems: raise SystemExit(f'No Synology system named {name}. See: hxsynology list')
    if o.cmd == 'check':
        try: i = read_one(name, systems[name])
        except Problem as e: raise SystemExit('Not read: ' + str(e))
        print(f"{name}: {i['model']} DSM {i['firmware'].replace('DSM ', '')} · drives: {drives_status(i)}")
        for v in i['volumes']:
            pct = f"{100 * v['used'] / v['total']:.1f}%" if v['used'] is not None and v['total'] else '?'
            print(f"  {v['label']:<20} {volume_status(v['status']):<22} {pct} used")
    elif o.cmd == 'remove': remove(name); print(f'Removed {name}. Delete the DSM account too if nothing else uses it.')
    else: set_alerts(name, o.state == 'on'); print(f'Capacity alerts {o.state} for {name}.')


if __name__ == '__main__':
    main()
