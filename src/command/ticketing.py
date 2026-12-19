"""HX RMM ticketing 1.0.0: open tickets from Sentinel incidents and vulnerability findings in Jira, ServiceNow,
Zendesk or any system that takes a signed JSON webhook.

Optional, off until an administrator saves the wizard on the Integrations page. Creating a ticket only writes to the
ticketing system; nothing on a device changes. Tickets are opened by hand ("Create ticket" on the Integrations page),
or automatically for new incidents and findings at or above a level the administrator chose (off by default). Each
incident or vulnerability gets at most one ticket: the ticket number is remembered and shown next to it.

Settings (/etc/hxrmm/integrations/ticketing.json, root only, 0600). The credential never goes back to the browser.
    {"provider": "jira"|"servicenow"|"zendesk"|"webhook", "url": "https://example.atlassian.net",
     "user": "rmm@example.com" (Jira Cloud e-mail, ServiceNow user, Zendesk agent e-mail; empty for a Jira Data Center
             personal access token), "secret": "<API token, password or webhook signing secret>",
     "project": "OPS" (Jira project key), "issue_type": "Task" (Jira), "assignment_group": "" (ServiceNow),
     "auto": {"incidents": "off"|"critical"|"warning", "vulnerabilities": "off"|"kev"|"critical"|"high"},
     "changed": ..., "changed_by": ...}

Tickets opened (/var/lib/hxrmm/command/tickets.json):
    {"tickets": {"incident:<key>:<opened>": {"id": "OPS-12", "url": "...", "created": ..., "by": ..., "subject": ...},
                 "vuln:CVE-2026-0001": {...}}, "failures": {"<ref>": {"at": ..., "error": ...}}}
"""
import base64, hashlib, hmac, json, os, pathlib, re, ssl, threading, time, urllib.error, urllib.parse, urllib.request

VERSION = '1.0.0'
DIR = pathlib.Path(os.environ.get('HX_INTEGRATIONS_DIR', '/etc/hxrmm/integrations'))
FILE = DIR / 'ticketing.json'
TICKETS = pathlib.Path(os.environ.get('HX_TICKETS_STATE', '/var/lib/hxrmm/command/tickets.json'))
SENTINEL = pathlib.Path(os.environ.get('HX_SENTINEL_JSON', '/var/lib/hxrmm/ops/sentinel.json'))
VULN = pathlib.Path(os.environ.get('HX_VULN_SNAPSHOT', '/var/lib/hxrmm/ops/vulnerabilities.json'))
PROVIDERS = ('jira', 'servicenow', 'zendesk', 'webhook')
LABEL = {'jira': 'Jira', 'servicenow': 'ServiceNow', 'zendesk': 'Zendesk', 'webhook': 'Webhook'}
AUTO_INCIDENTS = ('off', 'critical', 'warning')
AUTO_VULNS = ('off', 'kev', 'critical', 'high')
PROJECT = re.compile(r'[A-Z][A-Z0-9_]{0,19}\Z')
ISSUE_TYPE = re.compile(r'[A-Za-z][A-Za-z0-9 _-]{0,39}\Z')
POLL = 60
AUTO_PER_ROUND = 10        # tickets opened automatically per minute at most (an incident storm must not flood the queue)
RETRY = 900                # seconds before a failed automatic ticket is tried again
MAX_TICKETS = 20000
TIMEOUT = 15
USER_AGENT = 'HX-RMM-Ticketing/1.0'
LOCK = threading.RLock()
CTX = {}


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


def tickets():
    d = _read(TICKETS) or {}
    if not isinstance(d.get('tickets'), dict): d['tickets'] = {}
    if not isinstance(d.get('failures'), dict): d['failures'] = {}
    return d


def _load_json(path):
    try:
        d = json.loads(path.read_text()); return d if isinstance(d, dict) else {}
    except (OSError, ValueError): return {}


# ---------------------------------------------------------------------------------------------- validation
def clean_url(v, provider):
    need(isinstance(v, str) and 0 < len(v.strip()) <= 500, 'Enter the address of your ' + LABEL[provider])
    v = v.strip()
    if '://' not in v: v = 'https://' + v
    u = urllib.parse.urlsplit(v)
    need(u.scheme == 'https' and u.hostname, 'The address must start with https://')
    need(not u.username and not u.password, 'Put the user name and token in their own fields, not in the address')
    need(not u.fragment, 'Remove the # part of the address')
    if provider == 'webhook': return v
    need(not u.query, 'Enter only the site address, for example https://example.atlassian.net')
    return f'https://{u.netloc.lower()}{u.path.rstrip("/")}'


def clean(body, old=None):
    need(isinstance(body, dict), 'Invalid request')
    old = old or {}
    p = body.get('provider'); need(p in PROVIDERS, 'Choose Jira, ServiceNow, Zendesk or a webhook')
    d = dict(provider=p, url=clean_url(body.get('url'), p))
    user = body.get('user', '')
    need(isinstance(user, str) and len(user.strip()) <= 254 and not re.search(r'[\s:]', user.strip()), 'The user name cannot contain spaces or a colon')
    d['user'] = user.strip()
    secret = body.get('secret')
    if secret in (None, '') and old.get('provider') == p and old.get('url') == d['url'] and old.get('user', '') == d['user']: secret = old.get('secret')
    need(isinstance(secret, str) and 8 <= len(secret.strip()) <= 4096 and not re.search(r'[\r\n]', secret), {
        'jira': 'Paste the Jira API token (Cloud) or personal access token (Data Center)', 'servicenow': 'Enter the ServiceNow password',
        'zendesk': 'Paste the Zendesk API token', 'webhook': 'Enter a signing secret of at least 8 characters'}[p])
    d['secret'] = secret.strip()
    if p == 'servicenow': need(d['user'], 'Enter the ServiceNow user name')
    if p == 'zendesk': need('@' in d['user'], 'Enter the e-mail address of the Zendesk agent the token belongs to')
    if p == 'jira':
        proj = str(body.get('project') or '').strip().upper(); need(PROJECT.fullmatch(proj), 'Enter the Jira project key, for example OPS')
        it = str(body.get('issue_type') or 'Task').strip(); need(ISSUE_TYPE.fullmatch(it), 'Enter the Jira issue type, for example Task')
        d.update(project=proj, issue_type=it)
    if p == 'servicenow':
        g = str(body.get('assignment_group') or '').strip(); need(len(g) <= 100 and not re.search(r'[\r\n]', g), 'Assignment group: at most 100 characters')
        d['assignment_group'] = g
    auto = body.get('auto') or {}
    need(isinstance(auto, dict) and auto.get('incidents', 'off') in AUTO_INCIDENTS and auto.get('vulnerabilities', 'off') in AUTO_VULNS, 'Choose when tickets are opened automatically')
    d['auto'] = dict(incidents=auto.get('incidents', 'off'), vulnerabilities=auto.get('vulnerabilities', 'off'))
    return d


# ---------------------------------------------------------------------------------------------- HTTP
def _auth(cfg):
    if cfg['provider'] == 'zendesk': pair = cfg['user'] + '/token:' + cfg['secret']
    elif cfg['provider'] == 'jira' and not cfg.get('user'): return {'Authorization': 'Bearer ' + cfg['secret']}
    else: pair = cfg['user'] + ':' + cfg['secret']
    return {'Authorization': 'Basic ' + base64.b64encode(pair.encode()).decode()}


def reason(e):
    import socket
    if isinstance(e, urllib.error.HTTPError):
        hint = {401: ' (the user name or token was refused)', 403: ' (the account lacks the right to do this)', 404: ' (not found: check the address and project)'}.get(e.code, '')
        detail = ''
        try:
            body = json.loads(e.read(65536) or b'{}')
            msgs = body.get('errorMessages') or list((body.get('errors') or {}).values()) if isinstance(body, dict) else []
            if isinstance(body, dict) and isinstance(body.get('error'), dict): msgs = [body['error'].get('message') or '', body['error'].get('detail') or '']
            elif isinstance(body, dict) and isinstance(body.get('error'), str): msgs = [body['error'], str(body.get('description') or '')]
            detail = '; '.join(str(m) for m in msgs if m)[:200]
        except Exception: pass
        return f'HTTP {e.code}{hint}' + (f': {detail}' if detail else '')
    if isinstance(e, urllib.error.URLError):
        r = e.reason
        if isinstance(r, ssl.SSLCertVerificationError): return 'Certificate not trusted'
        if isinstance(r, socket.gaierror): return 'Server name not found'
        if isinstance(r, (TimeoutError, socket.timeout)): return 'Timed out'
        if isinstance(r, ConnectionRefusedError): return 'Connection refused'
        return 'Could not connect'
    if isinstance(e, (TimeoutError, socket.timeout)): return 'Timed out'
    if isinstance(e, Problem): return str(e)
    if isinstance(e, ValueError): return 'The answer was not JSON: is this the right address?'
    return 'Failed (' + type(e).__name__ + ')'


def call(cfg, method, path, body=None, headers=None, opener=None, raw=None):
    url = cfg['url'] + path if path else cfg['url']
    h = {'Accept': 'application/json', 'User-Agent': USER_AGENT}
    if cfg['provider'] != 'webhook': h.update(_auth(cfg))
    h.update(headers or {})
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    if data is not None: h['Content-Type'] = 'application/json'
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    try:
        with (opener or OPENER).open(req, timeout=TIMEOUT) as r:
            need(200 <= r.status < 300, f'HTTP {r.status}')
            out = r.read(2 * 1024 * 1024)
            if not out.strip(): return {}
            try: return json.loads(out)
            except ValueError:
                if cfg['provider'] == 'webhook': return {}
                raise
    except Exception as e:
        if isinstance(e, Problem): raise
        raise Problem(reason(e))


def sign(secret, ts, body):
    return 'sha256=' + hmac.new(secret.encode(), str(ts).encode() + b'.' + body, hashlib.sha256).hexdigest()


def _webhook(cfg, event, payload, opener=None):
    ts = int(time.time())
    body = json.dumps(dict(payload, source='hyperx-rmm', event=event, time=ts), separators=(',', ':'), ensure_ascii=False).encode()
    signed = {'X-HX-Event': event, 'X-HX-Timestamp': str(ts), 'X-HX-Signature': sign(cfg['secret'], ts, body)}
    signed.update({'X-HyperX-' + k[5:]: v for k, v in list(signed.items())})   # the HyperX RMM 1.x names too
    return call(cfg, 'POST', '', raw=body, opener=opener, headers=signed)


# ---------------------------------------------------------------------------------------------- providers
def check(cfg, opener=None):
    """Read-only check of the address and credentials (the webhook gets a 'ticket.test' event). Returns what it found."""
    p = cfg['provider']
    if p == 'jira':
        me = call(cfg, 'GET', '/rest/api/2/myself', opener=opener)
        proj = call(cfg, 'GET', '/rest/api/2/project/' + urllib.parse.quote(cfg['project']), opener=opener)
        types = [t.get('name') for t in (proj.get('issueTypes') or []) if isinstance(t, dict)]
        need(not types or cfg['issue_type'] in types, f'Project {cfg["project"]} has no issue type "{cfg["issue_type"]}". It has: ' + ', '.join(map(str, types[:12])))
        return dict(account=me.get('displayName') or me.get('emailAddress') or me.get('name') or '?', project=proj.get('name') or cfg['project'], issue_types=types[:20])
    if p == 'servicenow':
        call(cfg, 'GET', '/api/now/table/incident?sysparm_limit=1&sysparm_fields=number', opener=opener)
        return dict(account=cfg['user'], table='incident')
    if p == 'zendesk':
        me = call(cfg, 'GET', '/api/v2/users/me.json', opener=opener).get('user') or {}
        need(me.get('id') and me.get('role') in ('agent', 'admin'), 'Zendesk did not accept the token as an agent (anonymous answer): check the e-mail address and the token')
        return dict(account=me.get('name') or me.get('email') or '?', role=me.get('role'))
    _webhook(cfg, 'ticket.test', dict(ref='test', title='HX RMM test ticket', severity='info', body='Test from the HX RMM ticketing wizard. You can ignore it.'), opener)
    return dict(account='webhook')


PRIORITY = {'critical': ('Highest', '1', 'urgent'), 'high': ('High', '2', 'high'), 'warning': ('High', '2', 'high'),
            'medium': ('Medium', '2', 'normal'), 'low': ('Low', '3', 'low'), 'info': ('Low', '3', 'low')}


def create(cfg, t, opener=None):
    """Open one ticket. t: {ref, title, body, severity, device, kind}. Returns {id, url}."""
    p = cfg['provider']; jira_pr, snow_urg, zd_pr = PRIORITY.get(t['severity'], PRIORITY['medium'])
    title = t['title'][:250]; body = t['body'][:30000]
    if p == 'jira':
        fields = dict(project=dict(key=cfg['project']), issuetype=dict(name=cfg['issue_type']), summary=title, description=body, labels=['hyperx-rmm', t['kind']])
        try: r = call(cfg, 'POST', '/rest/api/2/issue', dict(fields=dict(fields, priority=dict(name=jira_pr))), opener=opener)
        except Problem as e:
            if 'priority' not in str(e).lower(): raise
            r = call(cfg, 'POST', '/rest/api/2/issue', dict(fields=fields), opener=opener)  # priority not on the project's screen
        need(r.get('key'), 'Jira did not return an issue key')
        return dict(id=r['key'], url=cfg['url'] + '/browse/' + urllib.parse.quote(r['key']))
    if p == 'servicenow':
        rec = dict(short_description=title[:160], description=body, urgency=snow_urg, impact=snow_urg, category='software' if t['kind'] == 'vulnerability' else 'inquiry' if t['kind'] == 'help' else 'hardware',
                   correlation_id=('hyperx-rmm:' + t['ref'])[:100], correlation_display='HX RMM')
        if t.get('device'): rec['cmdb_ci'] = t['device']
        if cfg.get('assignment_group'): rec['assignment_group'] = cfg['assignment_group']
        r = (call(cfg, 'POST', '/api/now/table/incident?sysparm_fields=number,sys_id&sysparm_input_display_value=true', rec, opener=opener) or {}).get('result') or {}
        need(r.get('number') and r.get('sys_id'), 'ServiceNow did not return an incident number')
        return dict(id=r['number'], url=cfg['url'] + '/nav_to.do?uri=' + urllib.parse.quote('incident.do?sys_id=' + r['sys_id'], safe=''))
    if p == 'zendesk':
        r = (call(cfg, 'POST', '/api/v2/tickets.json', dict(ticket=dict(subject=title, comment=dict(body=body, public=False), priority=zd_pr,
                                                                          type='incident' if t['kind'] in ('incident', 'help') else 'problem',
                                                                          tags=['hyperx-rmm', t['kind']], external_id=('hyperx-rmm:' + t['ref'])[:255])), opener=opener) or {}).get('ticket') or {}
        need(r.get('id'), 'Zendesk did not return a ticket number')
        return dict(id=str(r['id']), url=cfg['url'] + '/agent/tickets/' + str(int(r['id'])))
    r = _webhook(cfg, 'ticket.create', dict(ref=t['ref'], kind=t['kind'], title=title, severity=t['severity'], device=t.get('device') or '', body=body), opener) or {}
    rid = str(r.get('id') or r.get('key') or r.get('number') or '')[:60] if isinstance(r, dict) else ''
    url = r.get('url') if isinstance(r, dict) and isinstance(r.get('url'), str) and r['url'].startswith('https://') else ''
    return dict(id=rid or 'sent', url=url[:500])


# ---------------------------------------------------------------------------------------------- what can get a ticket
def server_url():
    try:
        import hxsettings; return hxsettings.OPS_URL
    except Exception: return ''


def incidents(snapshot=None):
    """Open Sentinel incidents as ticket candidates."""
    s = _load_json(SENTINEL) if snapshot is None else snapshot; out = []
    for i in s.get('incidents') or []:
        if not isinstance(i, dict) or not i.get('key'): continue
        ref = 'incident:%s:%d' % (str(i['key'])[:200], int(float(i.get('first') or 0)))
        level = str(i.get('level') or 'warning').lower()
        body = '\n'.join([f'HX RMM Sentinel incident ({level.upper()})', '', f'Subject: {i.get("subject")}', f'Condition: {i.get("message")}',
                          'Opened: ' + time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(float(i.get('first') or 0))),
                          '', 'Open in HX RMM: ' + server_url() + '/#sentinel', '', 'Created by HX RMM. Nothing was changed on the device.'])
        out.append(dict(ref=ref, kind='incident', severity=level if level in ('critical', 'warning') else 'warning', title=f'[HX RMM] {level.capitalize()}: {i.get("subject")}: {i.get("message")}'[:250],
                        body=body, device=_device(i), subject=str(i.get('subject') or '')[:200], message=str(i.get('message') or '')[:300], since=i.get('first'),
                        maintenance=i.get('observation') == 'maintenance'))
    return out


def _device(i):
    m = re.match(r'(?:host|agent|resource|patch|posture|cert|vm)[:.]([A-Za-z0-9][A-Za-z0-9_.-]{0,62})', str(i.get('key') or ''))
    return m.group(1) if m else ''


def vulnerabilities(snapshot=None, limit=300):
    """Open, not accepted vulnerabilities (one candidate per CVE, listing the affected devices)."""
    s = _load_json(VULN) if snapshot is None else snapshot; out = []
    for c in (s.get('cves') or [])[:3000]:
        if not isinstance(c, dict) or not c.get('cve') or c.get('accepted'): continue
        hosts = [h for h in c.get('hosts') or [] if isinstance(h, dict) and not h.get('accepted')]
        if not hosts: continue
        lines = [f'{c["cve"]} ({str(c.get("level") or "").upper()}' + (f', CVSS {c["cvss"]}' if c.get('cvss') is not None else '') + (', known exploited (CISA KEV)' if c.get('kev') else '') + ')',
                 '', (c.get('summary') or '').strip()[:2000], '', 'Affected devices:']
        for h in hosts[:100]:
            lines.append(f'- {h.get("host")}: {h.get("package") or c.get("package") or ""} {h.get("installed") or ""}' + (f' (fixed in {h["fixed"]})' if h.get('fixed') else ' (no fix yet)')
                         + (' DUE ' + time.strftime('%Y-%m-%d', time.gmtime(h['due'])) if h.get('due') else ''))
        if len(hosts) > 100: lines.append(f'... and {len(hosts) - 100} more')
        fix = c.get('fix')
        if isinstance(fix, str) and fix: lines += ['', 'Proposed fix: ' + fix[:1000]]
        refs = [r for r in (c.get('refs') or []) if isinstance(r, str)][:6]
        if refs: lines += ['', 'References:'] + refs
        lines += ['', 'Open in HX RMM: ' + server_url() + '/#vulnerabilities', '', 'Created by HX RMM. Nothing was changed on any device.']
        level = c.get('level') if c.get('level') in ('critical', 'high', 'medium', 'low') else 'medium'
        out.append(dict(ref='vuln:' + c['cve'], kind='vulnerability', severity=level, kev=bool(c.get('kev')), cve=c['cve'], cvss=c.get('cvss'),
                        title=f'[HX RMM] {c["cve"]} ({level}) on {len(hosts)} device{"s" if len(hosts) != 1 else ""}' + (': ' + (c.get('package') or '') if c.get('package') else ''),
                        body='\n'.join(lines), device=hosts[0].get('host') if len(hosts) == 1 else '', devices=[h.get('host') for h in hosts[:20]], count=len(hosts)))
        if len(out) >= limit: break
    return out


def wanted(cand, auto):
    """True when a candidate should get a ticket automatically."""
    if cand['kind'] == 'incident':
        a = auto.get('incidents', 'off')
        return not cand.get('maintenance') and (a == 'warning' or a == 'critical' and cand['severity'] == 'critical')
    a = auto.get('vulnerabilities', 'off')
    if a == 'off': return False
    if cand.get('kev'): return True
    return a == 'critical' and cand['severity'] == 'critical' or a == 'high' and cand['severity'] in ('critical', 'high')


# ---------------------------------------------------------------------------------------------- opening tickets
def open_ticket(cand, who, cfg=None, opener=None, store=None):
    cfg = cfg or settings(); need(cfg, 'Ticketing is not set up')
    with LOCK:
        st = tickets() if store is None else store
        need(cand['ref'] not in st['tickets'], 'A ticket was already opened for this: ' + str((st['tickets'].get(cand['ref']) or {}).get('id')))
    r = create(cfg, cand, opener)
    with LOCK:
        st = tickets() if store is None else store
        st['tickets'][cand['ref']] = dict(id=r['id'], url=r['url'], created=time.time(), by=who, subject=cand['title'][:200], provider=cfg['provider'])
        st['failures'].pop(cand['ref'], None)
        if len(st['tickets']) > MAX_TICKETS:
            for k in sorted(st['tickets'], key=lambda k: st['tickets'][k].get('created') or 0)[:len(st['tickets']) - MAX_TICKETS]: del st['tickets'][k]
        if store is None: _write(TICKETS, st)
    return r


def auto_round(now=None, opener=None):
    """Open tickets for new candidates the automatic rules want. Returns how many were opened. Never raises."""
    cfg = settings(); now = now or time.time()
    if not cfg or (cfg.get('auto') or {}).get('incidents', 'off') == 'off' and (cfg.get('auto') or {}).get('vulnerabilities', 'off') == 'off': return 0
    st = tickets(); since = cfg.get('auto_since') or 0; n = 0
    for cand in incidents() + vulnerabilities():
        if n >= AUTO_PER_ROUND: break
        if cand['ref'] in st['tickets'] or not wanted(cand, cfg['auto']): continue
        if cand['kind'] == 'incident' and (cand.get('since') or 0) < since: continue  # opened before the rule was turned on
        if cand['ref'] in (cfg.get('auto_skip') or []): continue
        f = st['failures'].get(cand['ref'])
        if f and now - (f.get('at') or 0) < RETRY: continue
        try:
            r = open_ticket(cand, 'Automatic rule', cfg, opener); n += 1; st = tickets()
            _log(f'Ticket {r["id"]} opened in {LABEL[cfg["provider"]]}: {cand["title"]}')
        except Problem as e:
            with LOCK:
                st = tickets(); first = cand['ref'] not in st['failures']
                st['failures'][cand['ref']] = dict(at=now, error=str(e)[:200]); _write(TICKETS, st)
            if first: _log(f'Could not open a ticket in {LABEL[cfg["provider"]]} for {cand["title"]}: {e}')
    return n


def _log(text):
    try: CTX['log']('Ticketing', text[:300])
    except Exception: pass


def loop():
    while True:
        time.sleep(POLL)
        try: auto_round()
        except Exception as e: _log('Ticketing error: ' + type(e).__name__)


def start(log):
    CTX['log'] = log
    threading.Thread(target=loop, daemon=True, name='ticketing').start()


# ---------------------------------------------------------------------------------------------- web
def public():
    cfg = settings(); st = tickets()
    out = dict(configured=bool(cfg), version=VERSION)
    if cfg:
        out.update({k: cfg.get(k) for k in ('provider', 'url', 'user', 'project', 'issue_type', 'assignment_group', 'auto', 'changed', 'changed_by', 'account')})
        if cfg['provider'] == 'webhook':  # a webhook address can carry a key: show only where it goes
            u = urllib.parse.urlsplit(cfg['url']); out['url'] = f'https://{u.netloc}/…'
        out['secret_set'] = bool(cfg.get('secret'))
    inc = incidents(); vul = vulnerabilities()
    for c in inc + vul:
        c['ticket'] = st['tickets'].get(c['ref']); c['failure'] = st['failures'].get(c['ref']); c.pop('body', None)
        c['auto'] = bool(cfg) and wanted(c, cfg.get('auto') or {})
    out.update(incidents=inc, vulnerabilities=vul[:100], opened=len(st['tickets']))
    return out


def handle(r, d, who, log, opener=None):
    if r == 'test':
        cfg = clean(d, settings()); info = check(cfg, opener)
        return dict(ok=True, **info)
    if r == 'save':
        old = settings() or {}; cfg = clean(d, old); info = check(cfg, opener)
        cfg.update(changed=time.time(), changed_by=who, account=str(info.get('account') or '')[:120])
        prev_auto = old.get('auto') or {}
        turned_on = any(cfg['auto'][k] != 'off' and prev_auto.get(k, 'off') == 'off' for k in ('incidents', 'vulnerabilities'))
        cfg['auto_since'] = time.time() if turned_on else old.get('auto_since') or time.time()
        # Findings and incidents open now do not get automatic tickets when a rule is first turned on: only new ones.
        cfg['auto_skip'] = [c['ref'] for c in vulnerabilities(limit=3000)] if turned_on else old.get('auto_skip', [])
        _write(FILE, cfg)
        log(who, f'Ticketing connected: {LABEL[cfg["provider"]]} ({urllib.parse.urlsplit(cfg["url"]).netloc}); automatic tickets: incidents {cfg["auto"]["incidents"]}, vulnerabilities {cfg["auto"]["vulnerabilities"]}')
        return public()
    if r == 'create':
        ref = d.get('ref'); need(isinstance(ref, str) and 0 < len(ref) <= 300, 'Choose an incident or a vulnerability')
        cand = next((c for c in incidents() + vulnerabilities(limit=3000) if c['ref'] == ref), None)
        need(cand, 'That incident or vulnerability is no longer open')
        cfg = settings(); need(cfg, 'Ticketing is not set up')
        t = open_ticket(cand, who, cfg, opener)
        log(who, f'Ticket {t["id"]} opened in {LABEL[cfg["provider"]]}: {cand["title"]}')
        return dict(ok=True, ticket=t)
    if r == 'forget':
        ref = d.get('ref'); need(isinstance(ref, str), 'Choose a ticket')
        with LOCK:
            st = tickets(); need(ref in st['tickets'], 'No ticket recorded for that'); old = st['tickets'].pop(ref); _write(TICKETS, st)
        log(who, f'Ticket link removed: {old.get("id")} ({ref})'); return dict(ok=True)
    if r == 'remove':
        FILE.unlink(missing_ok=True); log(who, 'Ticketing disconnected'); return dict(ok=True)
    raise ValueError('Unknown route')


def web(h, r, d, who, log):
    try: h.reply(200, handle(r, d, who, log))
    except Problem as e: h.reply(400, dict(error=str(e), **e.detail))
