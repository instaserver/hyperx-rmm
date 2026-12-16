"""HyperX RMM Vulnerability Intelligence 1.0: the "Vulnerability feeds" card and wizard on the Integrations page.

Settings: /etc/hyperx-rmm/integrations/vulnerabilities.json (root only, 0600), read by hyperx-rmm-vuln (ops/vuln/hxvuln.py)
    {"enabled": true, "feeds": {"osv": true, "msrc": true, "kev": true, "epss": true, "nvd": false},
     "nvd_api_key": "", "notify": "high", "msrc_months": 6, "hide_unimportant": true, "changed": ..., "changed_by": ...}

Off by default. The NVD API key never goes back to the browser; the page only learns whether one is set.
Routes (after api/): vuln/save, vuln/run, vuln/off.
"""
import json, os, pathlib, re, subprocess, time

VERSION = '1.0.0'
DIR = pathlib.Path(os.environ.get('HX_INTEGRATIONS_DIR', '/etc/hyperx-rmm/integrations'))
FILE = DIR / 'vulnerabilities.json'
SNAPSHOT = pathlib.Path(os.environ.get('HX_VULN_SNAPSHOT', '/var/lib/hyperx-rmm/ops/vulnerabilities.json'))
UNIT = 'hyperx-rmm-vuln.service'
FEEDS = ('osv', 'msrc', 'kev', 'epss', 'nvd')
NOTIFY = ('off', 'low', 'medium', 'high', 'critical')
DEFAULTS = dict(enabled=False, feeds=dict(osv=True, msrc=True, kev=True, epss=True, nvd=False), nvd_api_key='', notify='high', msrc_months=6, hide_unimportant=True)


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
            if isinstance(x, dict): d.update({k: x[k] for k in x if k in DEFAULTS or k in ('changed', 'changed_by')}); d['feeds'] = {**DEFAULTS['feeds'], **(x.get('feeds') or {})}
    except (OSError, ValueError): pass
    return d


def _write(d):
    DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = FILE.with_name('.' + FILE.name + '.tmp')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f: json.dump(d, f, indent=1)
    os.chmod(tmp, 0o600); os.replace(tmp, FILE)


def public():
    d = load(); out = {k: v for k, v in d.items() if k != 'nvd_api_key'}; out['nvd_key_set'] = bool(d.get('nvd_api_key'))
    try:
        s = json.loads(SNAPSHOT.read_text())
        out['last'] = dict(sampled=s.get('sampled'), enabled=s.get('enabled'), feeds=s.get('feeds') or {}, summary=s.get('summary') or {})
    except (OSError, ValueError): out['last'] = None
    return out


def clean(body, old):
    need(isinstance(body, dict), 'Invalid request')
    feeds = body.get('feeds'); need(isinstance(feeds, dict), 'Choose the feeds')
    d = dict(enabled=True, feeds={k: feeds.get(k) is True for k in FEEDS})
    need(d['feeds']['osv'] or d['feeds']['msrc'], 'Turn on at least one of the OSV.dev (Linux) or Microsoft (Windows) feeds')
    need(body.get('notify') in NOTIFY, 'Choose when to send alerts'); d['notify'] = body['notify']
    m = body.get('msrc_months'); need(type(m) is int and 1 <= m <= 24, 'Microsoft history: 1 to 24 months'); d['msrc_months'] = m
    d['hide_unimportant'] = body.get('hide_unimportant') is not False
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
        log(who, 'Vulnerability feeds turned on: ' + ', '.join(on) + '; alerts: ' + new['notify'])
        return dict(public(), started=start_run())
    if r == 'vuln/off':
        old = load(); old.update(enabled=False, changed=time.time(), changed_by=who); _write(old)
        log(who, 'Vulnerability feeds turned off'); start_run(); return public()
    if r == 'vuln/run':
        need(load()['enabled'], 'Turn the vulnerability feeds on first')
        log(who, 'Vulnerability check started'); return dict(started=start_run())
    raise ValueError('Unknown route')


def web(h, r, d, who, log):
    try: h.reply(200, handle(r, d, who, log))
    except Problem as e: h.reply(400, dict(error=str(e), **e.detail))
