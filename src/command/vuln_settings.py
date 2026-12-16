"""HyperX RMM Vulnerability Intelligence 1.1: the "Vulnerability feeds" card and wizard on the Integrations page.

Settings: /etc/hyperx-rmm/integrations/vulnerabilities.json (root only, 0600), read by hyperx-rmm-vuln (ops/vuln/hxvuln.py)
    {"enabled": true, "feeds": {"osv": true, "msrc": true, "kev": true, "epss": true, "nvd": false,
                                "proxmox": true, "synology": true, "docker": true},
     "nvd_api_key": "", "notify": "high", "msrc_months": 6, "hide_unimportant": true, "offline": false,
     "changed": ..., "changed_by": ...}
"offline": true means the server downloads nothing; the feeds come from signed bundles (hyperx-rmm-vuln bundle import).

Off by default. The NVD API key never goes back to the browser; the page only learns whether one is set.
Routes (after api/): vuln/save, vuln/run, vuln/off, vuln/accept, vuln/unaccept.

Accepted risks: /etc/hyperx-rmm/integrations/vulnerability-exceptions.json (0600)
    {"exceptions": [{"cve": "CVE-2026-0001", "host": "" (every device) or "WEB01", "reason": "...", "until": epoch,
                     "by": "user @ client", "created": epoch}]}
An accepted risk only hides a finding from alerts and the open counts until its date; it never changes a device.
"""
import json, os, pathlib, re, subprocess, time

VERSION = '1.1.0'
DIR = pathlib.Path(os.environ.get('HX_INTEGRATIONS_DIR', '/etc/hyperx-rmm/integrations'))
FILE = DIR / 'vulnerabilities.json'
EXCEPTIONS = DIR / 'vulnerability-exceptions.json'
MAX_EXCEPTIONS = 2000
CVE_ID = re.compile(r'(?:CVE-\d{4}-\d{4,7}|[A-Z][A-Z0-9]{1,15}-[A-Za-z0-9:._-]{3,48})')
HOST = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,62}')
SLA_LEVELS = ('critical', 'high', 'medium', 'low')
SNAPSHOT = pathlib.Path(os.environ.get('HX_VULN_SNAPSHOT', '/var/lib/hyperx-rmm/ops/vulnerabilities.json'))
BUNDLE = pathlib.Path(os.environ.get('HX_VULN_BUNDLE', '/var/lib/hyperx-rmm/vuln/feeds/bundle.json'))
TRUSTED = DIR / 'vulnerability-bundle.pub'
UNIT = 'hyperx-rmm-vuln.service'
FEEDS = ('osv', 'msrc', 'kev', 'epss', 'nvd', 'proxmox', 'synology', 'docker')
NOTIFY = ('off', 'low', 'medium', 'high', 'critical')
DEFAULTS = dict(enabled=False, feeds=dict(osv=True, msrc=True, kev=True, epss=True, nvd=False, proxmox=True, synology=True, docker=True), nvd_api_key='', notify='high',
                msrc_months=6, hide_unimportant=True, offline=False,
                sla=dict(critical=7, high=30, medium=90, low=180))


class Problem(ValueError):
    def __init__(self, msg, **detail): super().__init__(msg); self.detail = detail


def need(ok, msg):
    if not ok: raise Problem(msg)


def load():
    d = json.loads(json.dumps(DEFAULTS))
    try:
        st = FILE.stat()
        if st.st_uid in (0, os.getuid()):
            x = json.loads(FILE.read_text())
            if isinstance(x, dict):
                d.update({k: x[k] for k in x if k in DEFAULTS or k in ('changed', 'changed_by')}); d['feeds'] = {**DEFAULTS['feeds'], **(x.get('feeds') or {})}
                d['sla'] = {**DEFAULTS['sla'], **(x.get('sla') if isinstance(x.get('sla'), dict) else {})}
    except (OSError, ValueError): pass
    return d


def _write(d, path=None):
    path = path or FILE
    DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_name('.' + path.name + '.tmp')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f: json.dump(d, f, indent=1)
    os.chmod(tmp, 0o600); os.replace(tmp, path)


def load_exceptions():
    try:
        st = EXCEPTIONS.stat()
        if st.st_uid in (0, os.getuid()):
            x = json.loads(EXCEPTIONS.read_text())
            if isinstance(x, dict) and isinstance(x.get('exceptions'), list): return [e for e in x['exceptions'] if isinstance(e, dict)]
    except (OSError, ValueError): pass
    return []


def accept(d, who, now=None):
    """Record an accepted risk for one CVE on one device (or every device) until a date. Replaces an earlier one."""
    now = now or time.time()
    need(isinstance(d, dict), 'Invalid request')
    cve = d.get('cve'); need(isinstance(cve, str) and CVE_ID.fullmatch(cve), 'Invalid CVE')
    host = d.get('host', ''); need(host == '' or (isinstance(host, str) and HOST.fullmatch(host)), 'Invalid device')
    reason = d.get('reason'); need(isinstance(reason, str), 'Give a reason')
    reason = ' '.join(''.join(ch if ch.isprintable() else ' ' for ch in reason).split())
    need(3 <= len(reason) <= 300, 'Give a reason (3 to 300 characters)')
    days = d.get('days'); need(type(days) is int and 1 <= days <= 365, 'Accept the risk for 1 to 365 days')
    rows = [e for e in load_exceptions() if not (e.get('cve') == cve and e.get('host') == host) and (e.get('until') or 0) > now - 30 * 86400]
    need(len(rows) < MAX_EXCEPTIONS, f'At most {MAX_EXCEPTIONS} accepted risks')
    e = dict(cve=cve, host=host, reason=reason, until=now + days * 86400, by=who, created=now)
    rows.append(e); _write(dict(exceptions=rows), EXCEPTIONS)
    return e


def unaccept(d):
    need(isinstance(d, dict) and isinstance(d.get('cve'), str) and isinstance(d.get('host', ''), str), 'Invalid request')
    rows = load_exceptions(); keep = [e for e in rows if not (e.get('cve') == d['cve'] and e.get('host') == d.get('host', ''))]
    need(len(keep) < len(rows), 'No accepted risk for that CVE')
    _write(dict(exceptions=keep), EXCEPTIONS)


def public():
    d = load(); out = {k: v for k, v in d.items() if k != 'nvd_api_key'}; out['nvd_key_set'] = bool(d.get('nvd_api_key'))
    try:
        s = json.loads(SNAPSHOT.read_text())
        out['last'] = dict(sampled=s.get('sampled'), enabled=s.get('enabled'), feeds=s.get('feeds') or {}, summary=s.get('summary') or {})
    except (OSError, ValueError): out['last'] = None
    out['bundle'] = None; out['bundle_key'] = TRUSTED.exists()
    try:
        b = json.loads(BUNDLE.read_text())
        if isinstance(b, dict): out['bundle'] = {k: b.get(k) for k in ('created', 'imported', 'files', 'bytes', 'fingerprint')}
    except (OSError, ValueError): pass
    return out


def clean(body, old):
    need(isinstance(body, dict), 'Invalid request')
    feeds = body.get('feeds'); need(isinstance(feeds, dict), 'Choose the feeds')
    d = dict(enabled=True, feeds={k: feeds.get(k) is True for k in FEEDS})
    need(d['feeds']['osv'] or d['feeds']['msrc'] or d['feeds']['proxmox'] or d['feeds']['synology'], 'Turn on at least one of the OSV.dev (Linux), Microsoft (Windows), Proxmox or Synology feeds')
    d['offline'] = body.get('offline') is True
    if d['offline']: d['feeds']['nvd'] = False  # the NVD is an online lookup
    need(body.get('notify') in NOTIFY, 'Choose when to send alerts'); d['notify'] = body['notify']
    m = body.get('msrc_months'); need(type(m) is int and 1 <= m <= 24, 'Microsoft history: 1 to 24 months'); d['msrc_months'] = m
    d['hide_unimportant'] = body.get('hide_unimportant') is not False
    sla = body.get('sla')
    if sla is None: d['sla'] = dict(old.get('sla') or DEFAULTS['sla'])
    else:
        need(isinstance(sla, dict) and all(type(sla.get(k)) is int and 1 <= sla[k] <= 365 for k in SLA_LEVELS), 'Fix-by targets: 1 to 365 days for each level')
        d['sla'] = {k: sla[k] for k in SLA_LEVELS}
    key = body.get('nvd_api_key')
    if key is None or key == '': d['nvd_api_key'] = old.get('nvd_api_key', '') if not body.get('clear_nvd_key') else ''
    else:
        need(isinstance(key, str) and re.fullmatch(r'[A-Za-z0-9-]{20,64}', key.strip()), 'The NVD API key looks wrong: paste the key from the NVD e-mail (letters, digits and dashes)')
        d['nvd_api_key'] = key.strip()
    return d


def start_run():
    try:
        r = subprocess.run(['systemctl', 'start', '--no-block', UNIT], capture_output=True, text=True, timeout=15)
        return r.returncode == 0
    except (OSError, subprocess.SubprocessError): return False


def handle(r, d, who, log):
    if r == 'vuln/save':
        old = load(); new = clean(d, old); new.update(changed=time.time(), changed_by=who); _write(new)
        on = [k for k in FEEDS if new['feeds'][k]]
        log(who, 'Vulnerability feeds turned on: ' + ', '.join(on) + '; alerts: ' + new['notify'] + ('; offline (signed bundles only)' if new['offline'] else ''))
        return dict(public(), started=start_run())
    if r == 'vuln/off':
        old = load(); old.update(enabled=False, changed=time.time(), changed_by=who); _write(old)
        log(who, 'Vulnerability feeds turned off'); start_run(); return public()
    if r == 'vuln/run':
        need(load()['enabled'], 'Turn the vulnerability feeds on first')
        log(who, 'Vulnerability check started'); return dict(started=start_run())
    if r == 'vuln/accept':
        e = accept(d, who)
        log(who, 'Vulnerability risk accepted: %s on %s until %s: %s' % (e['cve'], e['host'] or 'every device', time.strftime('%Y-%m-%d', time.gmtime(e['until'])), e['reason']))
        return dict(ok=True, exception=e, started=start_run())
    if r == 'vuln/unaccept':
        unaccept(d); log(who, 'Vulnerability risk acceptance removed: %s on %s' % (d['cve'], d.get('host') or 'every device'))
        return dict(ok=True, started=start_run())
    raise ValueError('Unknown route')


def web(h, r, d, who, log):
    try: h.reply(200, handle(r, d, who, log))
    except Problem as e: h.reply(400, dict(error=str(e), **e.detail))
