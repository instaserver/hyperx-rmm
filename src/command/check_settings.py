"""HX CONFIG CHECKS 1.0: settings for the Configuration checks page, saved by hxcommand under the Integrations API.

File: /etc/hyperx-rmm/integrations/config-checks.json (root only, 0600), read by the Sentinel collector (hxchecks.py)
    {"disabled": ["LNX-SSH-04"], "drift_alerts": true,
     "exceptions": [{"check": "WIN-AUTH-03", "host": "" or "FS01", "reason": "...", "until": epoch, "by": "...", "created": epoch}]}
Routes (after api/): checks/disable, checks/enable, checks/accept, checks/unaccept, checks/drift.
Nothing here changes a device: turning a check off or accepting a failure only changes what the page counts and alerts.
"""
import json, os, pathlib, re, subprocess, time

DIR = pathlib.Path(os.environ.get('HX_INTEGRATIONS_DIR', '/etc/hyperx-rmm/integrations'))
FILE = DIR / 'config-checks.json'
CHECK_ID = re.compile(r'(LNX|WIN)-[A-Z]{2,5}-\d{2}')
HOST = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,62}')
MAX_EXCEPTIONS = 2000


class Problem(ValueError):
    pass


def need(ok, msg):
    if not ok: raise Problem(msg)


def load():
    d = dict(disabled=[], exceptions=[], drift_alerts=True)
    try:
        st = FILE.stat()
        if st.st_uid in (0, os.getuid()):
            x = json.loads(FILE.read_text())
            if isinstance(x, dict):
                d['disabled'] = [i for i in x.get('disabled') or [] if isinstance(i, str) and CHECK_ID.fullmatch(i)]
                d['exceptions'] = [e for e in x.get('exceptions') or [] if isinstance(e, dict)]
                d['drift_alerts'] = x.get('drift_alerts') is not False
    except (OSError, ValueError): pass
    return d


def _write(d):
    DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = FILE.with_name('.' + FILE.name + '.tmp')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f: json.dump(d, f, indent=1)
    os.chmod(tmp, 0o600); os.replace(tmp, FILE)


def refresh():
    try: subprocess.run(['systemctl', 'start', '--no-block', 'hxsentinel.service'], capture_output=True, timeout=15)
    except (OSError, subprocess.SubprocessError): pass


def _check(d):
    need(isinstance(d, dict), 'Invalid request')
    c = d.get('check'); need(isinstance(c, str) and CHECK_ID.fullmatch(c), 'Invalid check')
    return c


def handle(r, d, who, log, now=None):
    now = now or time.time(); s = load()
    if r in ('checks/disable', 'checks/enable'):
        c = _check(d)
        s['disabled'] = sorted(set(s['disabled']) - {c} | ({c} if r == 'checks/disable' else set()))
        _write(s); log(who, 'Configuration check %s turned %s' % (c, 'off' if r == 'checks/disable' else 'on'))
    elif r == 'checks/accept':
        c = _check(d)
        host = d.get('host', ''); need(host == '' or (isinstance(host, str) and HOST.fullmatch(host)), 'Invalid device')
        reason = d.get('reason'); need(isinstance(reason, str), 'Give a reason')
        reason = ' '.join(''.join(ch if ch.isprintable() else ' ' for ch in reason).split()); need(3 <= len(reason) <= 300, 'Give a reason (3 to 300 characters)')
        days = d.get('days'); need(type(days) is int and 1 <= days <= 365, 'Accept the failure for 1 to 365 days')
        rows = [e for e in s['exceptions'] if not (e.get('check') == c and e.get('host') == host) and (e.get('until') or 0) > now - 30 * 86400]
        need(len(rows) < MAX_EXCEPTIONS, f'At most {MAX_EXCEPTIONS} accepted failures')
        rows.append(dict(check=c, host=host, reason=reason, until=now + days * 86400, by=who, created=now)); s['exceptions'] = rows
        _write(s); log(who, 'Configuration check %s accepted on %s until %s: %s' % (c, host or 'every device', time.strftime('%Y-%m-%d', time.gmtime(now + days * 86400)), reason))
    elif r == 'checks/unaccept':
        c = _check(d); host = d.get('host', '')
        keep = [e for e in s['exceptions'] if not (e.get('check') == c and e.get('host') == host)]
        need(len(keep) < len(s['exceptions']), 'Nothing accepted for that check'); s['exceptions'] = keep
        _write(s); log(who, 'Configuration check %s acceptance removed on %s' % (c, host or 'every device'))
    elif r == 'checks/drift':
        need(isinstance(d, dict) and type(d.get('on')) is bool, 'Invalid request'); s['drift_alerts'] = d['on']
        _write(s); log(who, 'Configuration drift alerts turned ' + ('on' if d['on'] else 'off'))
    else:
        raise ValueError('Unknown route')
    refresh()
    return dict(ok=True, disabled=s['disabled'], drift_alerts=s['drift_alerts'])


def web(h, r, d, who, log):
    try: h.reply(200, handle(r, d, who, log))
    except Problem as e: h.reply(400, dict(error=str(e)))
