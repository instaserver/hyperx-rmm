"""HyperX RMM Microsoft 365 tenant health 1.0.0: licenses, MFA registration and risky sign-ins of one or more
Microsoft 365 tenants, read through Microsoft Graph.

Optional and read only. Each tenant is added on the Integrations page with an app registration in that tenant that
has only these Microsoft Graph *application* permissions (admin consent):

    Organization.Read.All        /organization, /subscribedSkus          tenant name, licenses (bought, assigned,
                                                                         expiring, suspended)
    AuditLog.Read.All            /reports/authenticationMethods/          who has registered MFA, admins without MFA
                                 userRegistrationDetails
    IdentityRiskyUser.Read.All   /identityProtection/riskyUsers          users at risk (Entra ID P2)
    IdentityRiskEvent.Read.All   /identityProtection/riskDetections      risky sign-ins and other detections of the
                                                                         last 7 days (Entra ID P1 or P2)

A permission without consent, or a tenant without the licence a report needs, only hides that part (the card says
which). HyperX RMM never writes to Microsoft 365: it does not dismiss risks, assign licences or change a user.

Settings (/etc/hyperx-rmm/integrations/m365.json, root only, 0600). Client secrets never go back to the browser.
    {"tenants": {"CONTOSO": {"tenant_id": "<GUID or domain>", "client_id": "<GUID>", "client_secret": "...",
                             "client": "<HyperX client id>"|null, "alerts": true, "added": ..., "added_by": ...}}}
Last readings (/var/lib/hyperx-rmm/command/m365.json, no secrets):
    {"tenants": {"CONTOSO": {"level": ..., "info": {...}, "error": null, "failures": 0, "checked": ..., "problems": [...]}},
     "events": [...]}

Readings run every POLL seconds and on "Check now". New warning or critical problems, a tenant that cannot be read
twice in a row and its return to normal go to the Activity log and (when set up) a notification.
"""
import datetime, json, os, pathlib, re, threading, time, urllib.parse, urllib.request
import intune_sync as G   # Microsoft Graph sign-in, paging and error texts (client credentials, no redirects)
from intune_sync import Problem, need

VERSION = '1.0.0'
DIR = pathlib.Path(os.environ.get('HX_INTEGRATIONS_DIR', '/etc/hyperx-rmm/integrations'))
FILE = DIR / 'm365.json'
RESULT = pathlib.Path(os.environ.get('HX_M365_STATE', '/var/lib/hyperx-rmm/command/m365.json'))
NAME = re.compile(r'[A-Z0-9][A-Z0-9-]{0,62}\Z')
CLIENT_REF = re.compile(r'[A-Za-z0-9_-]{1,64}\Z')
MAX_TENANTS = 100
POLL = 3600
FAILS = 2
EVENTS = 50
RISK_DAYS = 7
LEVELS = ('healthy', 'info', 'warning', 'critical')
PERMS = {'licenses': 'Organization.Read.All', 'mfa': 'AuditLog.Read.All', 'risky_users': 'IdentityRiskyUser.Read.All',
         'detections': 'IdentityRiskEvent.Read.All'}
NEEDS = {'mfa': 'AuditLog.Read.All with admin consent', 'risky_users': 'IdentityRiskyUser.Read.All with admin consent and Entra ID P2',
         'detections': 'IdentityRiskEvent.Read.All with admin consent and Entra ID P1 or P2'}
# skuPartNumber -> a name people know. Others are shown as their part number.
SKU_NAMES = {
    'O365_BUSINESS_ESSENTIALS': 'Microsoft 365 Business Basic', 'O365_BUSINESS_PREMIUM': 'Microsoft 365 Business Standard',
    'SPB': 'Microsoft 365 Business Premium', 'O365_BUSINESS': 'Microsoft 365 Apps for business',
    'SPE_E3': 'Microsoft 365 E3', 'SPE_E5': 'Microsoft 365 E5', 'SPE_F1': 'Microsoft 365 F3', 'ENTERPRISEPACK': 'Office 365 E3',
    'ENTERPRISEPREMIUM': 'Office 365 E5', 'STANDARDPACK': 'Office 365 E1', 'DESKLESSPACK': 'Office 365 F3',
    'EXCHANGESTANDARD': 'Exchange Online (Plan 1)', 'EXCHANGEENTERPRISE': 'Exchange Online (Plan 2)',
    'AAD_PREMIUM': 'Microsoft Entra ID P1', 'AAD_PREMIUM_P2': 'Microsoft Entra ID P2', 'EMS': 'Enterprise Mobility + Security E3',
    'EMSPREMIUM': 'Enterprise Mobility + Security E5', 'INTUNE_A': 'Microsoft Intune Plan 1', 'POWER_BI_PRO': 'Power BI Pro',
    'PROJECTPROFESSIONAL': 'Project Plan 3', 'VISIOCLIENT': 'Visio Plan 2', 'Microsoft_Teams_Premium': 'Teams Premium',
    'FLOW_FREE': 'Power Automate Free', 'POWER_BI_STANDARD': 'Power BI (free)', 'TEAMS_EXPLORATORY': 'Teams Exploratory',
}
FREE_SKUS = {'FLOW_FREE', 'POWER_BI_STANDARD', 'TEAMS_EXPLORATORY', 'WINDOWS_STORE', 'MICROSOFT_BUSINESS_CENTER', 'CCIBOTS_PRIVPREV_VIRAL',
             'POWERAPPS_VIRAL', 'STREAM', 'RIGHTS_MANAGEMENT_ADHOC', 'POWERAPPS_DEV', 'MCOPSTNC'}
LOCK = threading.RLock()
MEM = {}
EVENT_LOG = []
CTX = {}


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
    if not isinstance(d.get('tenants'), dict): d['tenants'] = {}
    return d


# ---------------------------------------------------------------------------------------------- wizard input
def clean_name(v):
    need(isinstance(v, str) and NAME.fullmatch(v.strip().upper()), 'Give the tenant a short name: letters, digits and dashes, for example CONTOSO')
    return v.strip().upper()


def config(d, old=None):
    """The tenant connection from the wizard. A saved secret is reused only for the same tenant and application
    (security review rule): change either and the secret must be pasted again."""
    need(isinstance(d, dict), 'Invalid request')
    old = old or {}
    cfg = G.clean(dict(tenant_id=d.get('tenant_id'), client_id=d.get('client_id'), client_secret=d.get('client_secret')), old)
    client = d.get('client') or None
    need(client is None or isinstance(client, str) and CLIENT_REF.fullmatch(client), 'Choose a HyperX client or none')
    return dict(tenant_id=cfg['tenant_id'], client_id=cfg['client_id'], client_secret=cfg['client_secret'], client=client)


# ---------------------------------------------------------------------------------------------- reading
def epoch(s): return G.epoch(s)


def problem(level, msg): return dict(level=level, text=str(msg)[:240])


def text(v, n=120):
    return ''.join(c for c in str(v) if c.isprintable())[:n] if isinstance(v, (str, int, float)) and not isinstance(v, bool) else ''


def count(n, word, plural=None): return f'{n} {word if n == 1 else plural or word + "s"}'


def parse(org, skus, reg, risky, detections, missing, now=None):
    """Pure. org: /organization rows. skus: /subscribedSkus rows. reg: userRegistrationDetails rows or None (not
    readable). risky: riskyUsers at risk or None. detections: riskDetections of the last RISK_DAYS days or None.
    missing: {part: why} for the parts that could not be read."""
    now = now or time.time()
    problems, lic_rows = [], []
    o = org[0] if isinstance(org, list) and org and isinstance(org[0], dict) else {}
    name = text(o.get('displayName'), 120)
    domain = next((text(x.get('name'), 120) for x in o.get('verifiedDomains') or [] if isinstance(x, dict) and x.get('isDefault')), '')
    paid = 0
    for s in skus or []:
        if not isinstance(s, dict): continue
        part = text(s.get('skuPartNumber'), 80); label = SKU_NAMES.get(part, part or '?')
        pre = s.get('prepaidUnits') if isinstance(s.get('prepaidUnits'), dict) else {}
        enabled, warn, susp = (int(pre.get(k) or 0) if isinstance(pre.get(k), int) else 0 for k in ('enabled', 'warning', 'suspended'))
        used = int(s.get('consumedUnits') or 0) if isinstance(s.get('consumedUnits'), int) else 0
        status = text(s.get('capabilityStatus'), 20)
        if s.get('appliesTo') not in (None, 'User') or (enabled == 0 and used == 0 and not warn and not susp): continue
        free = part in FREE_SKUS or enabled >= 10000
        if not free: paid += enabled
        lic_rows.append([label, str(enabled), str(used), str(max(enabled - used, 0)) if not free else '—', status or '—'])
        if susp: problems.append(problem('critical', f'{label}: {count(susp, "licence")} suspended'))
        if warn: problems.append(problem('warning', f'{label}: {count(warn, "licence")} expired, in the grace period'))
        if status == 'Suspended' and not susp: problems.append(problem('critical', f'{label} is suspended'))
        if not free and used > enabled: problems.append(problem('warning', f'{label}: {used} assigned but only {enabled} bought'))
        elif not free and enabled - used >= 1 and enabled >= 1:
            problems.append(problem('info', f'{label}: {count(enabled - used, "licence")} not assigned'))
    mfa = {}
    if reg is not None:
        members = [u for u in reg if isinstance(u, dict) and u.get('userType') in (None, 'member')]
        no_mfa = [u for u in members if u.get('isMfaRegistered') is not True]
        admins = [u for u in no_mfa if u.get('isAdmin') is True]
        mfa = dict(users=len(members), registered=len(members) - len(no_mfa), admins_without=sorted(text(u.get('userPrincipalName'), 120) for u in admins)[:50])
        if admins: problems.append(problem('critical', f'{count(len(admins), "administrator")} without MFA: ' + ', '.join(mfa['admins_without'][:5])))
        if len(no_mfa) - len(admins) > 0:
            pct = 100 * (len(members) - len(no_mfa)) / len(members)
            problems.append(problem('warning', f'{count(len(no_mfa) - len(admins), "user")} without MFA ({pct:.0f} % of users registered)'))
    risk_rows = []
    if risky is not None:
        at = [u for u in risky if isinstance(u, dict) and u.get('riskState') in ('atRisk', 'confirmedCompromised')]
        for lv, label in (('high', 'critical'), ('medium', 'warning'), ('low', 'info')):
            us = [u for u in at if u.get('riskLevel') == lv]
            if us: problems.append(problem(label, f'{count(len(us), "user")} at {lv} risk: ' + ', '.join(text(u.get('userPrincipalName'), 80) for u in us[:5])))
        comp = [u for u in at if u.get('riskState') == 'confirmedCompromised']
        if comp: problems.append(problem('critical', f'{count(len(comp), "user")} confirmed compromised: ' + ', '.join(text(u.get('userPrincipalName'), 80) for u in comp[:5])))
        for u in at[:200]:
            risk_rows.append(['User at risk', text(u.get('userPrincipalName'), 120), text(u.get('riskLevel'), 20), text(u.get('riskDetail'), 60) or '—',
                              datetime.datetime.fromtimestamp(epoch(u.get('riskLastUpdatedDateTime')) or 0, datetime.timezone.utc).strftime('%Y-%m-%d') if epoch(u.get('riskLastUpdatedDateTime')) else '—'])
    det_summary = None
    if detections is not None:
        recent = [x for x in detections if isinstance(x, dict) and (epoch(x.get('detectedDateTime')) or 0) >= now - RISK_DAYS * 86400]
        high = [x for x in recent if x.get('riskLevel') == 'high' and x.get('riskState') not in ('remediated', 'dismissed')]
        det_summary = dict(total=len(recent), high=len(high))
        if high: problems.append(problem('warning', f'{count(len(high), "high-risk sign-in")} or detection{"" if len(high) == 1 else "s"} in the last {RISK_DAYS} days: '
                                         + ', '.join(sorted({text(x.get("userPrincipalName"), 80) for x in high})[:5])))
        for x in sorted(recent, key=lambda x: epoch(x.get('detectedDateTime')) or 0, reverse=True)[:200]:
            loc = x.get('location') if isinstance(x.get('location'), dict) else {}
            where = ', '.join(t for t in (text(loc.get('city'), 40), text(loc.get('countryOrRegion'), 4)) if t)
            risk_rows.append([text(x.get('riskEventType'), 60) or 'Detection', text(x.get('userPrincipalName'), 120), text(x.get('riskLevel'), 20),
                              ' · '.join(t for t in (text(x.get('ipAddress'), 45), where) if t) or '—',
                              datetime.datetime.fromtimestamp(epoch(x.get('detectedDateTime')), datetime.timezone.utc).strftime('%Y-%m-%d %H:%M')])
    for part, why in sorted(missing.items()): problems.append(problem('info', f'Not shown: {why}'))
    worst = max((LEVELS.index(p['level']) for p in problems), default=0)
    facts = [('Tenant', name), ('Domain', domain), ('Paid licences', paid if skus is not None else ''),
             ('MFA registered', f'{mfa["registered"]} of {mfa["users"]} users' if mfa else ''),
             ('Admins without MFA', len(mfa['admins_without']) if mfa else ''),
             ('Users at risk', sum(1 for u in risky or [] if isinstance(u, dict) and u.get('riskState') in ('atRisk', 'confirmedCompromised')) if risky is not None else ''),
             (f'Risk detections ({RISK_DAYS} days)', f'{det_summary["total"]} ({det_summary["high"]} high)' if det_summary else '')]
    return dict(checked=now, product='Microsoft 365', tenant=name, domain=domain, level='healthy' if worst <= 1 else LEVELS[worst],
                problems=problems[:60], facts=[[a, text(b, 120)] for a, b in facts if b not in (None, '')],
                licences=dict(head=['Licence', 'Bought', 'Assigned', 'Free', 'Status'], rows=lic_rows[:200]),
                risks=dict(head=['What', 'User', 'Level', 'Detail', 'When (UTC)'], rows=risk_rows[:300]), mfa=mfa or None)


def _part(fn, part, missing):
    """One optional report: None (and the reason in `missing`) when its permission has no consent, or the tenant lacks
    the licence (Graph answers 403, or 400 for some licence errors). Other errors are raised."""
    try: return fn()
    except Problem as e:
        if (e.detail or {}).get('status') in (400, 403, 404): missing[part] = f'{part.replace("_", " ")} needs {NEEDS[part]}'; return None
        raise


def fetch(cfg, opener=None, now=None):
    now = now or time.time()
    g = G.Graph(cfg, opener).login()
    org = g.pages('/organization?$select=displayName,verifiedDomains')
    skus = g.pages('/subscribedSkus')
    missing = {}
    reg = _part(lambda: g.pages('/reports/authenticationMethods/userRegistrationDetails?$top=999'), 'mfa', missing)
    risky = _part(lambda: g.pages("/identityProtection/riskyUsers?$filter=" + urllib.parse.quote("riskState eq 'atRisk' or riskState eq 'confirmedCompromised'") + '&$top=500'), 'risky_users', missing)
    since = datetime.datetime.fromtimestamp(now - RISK_DAYS * 86400, datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    det = _part(lambda: g.pages('/identityProtection/riskDetections?$filter=' + urllib.parse.quote(f'detectedDateTime ge {since}') + '&$top=500'), 'detections', missing)
    return parse(org, skus, reg, risky, det, missing, now)


# ---------------------------------------------------------------------------------------------- saved tenants
def public_one(name, v, live=None):
    live = live or {}
    names = _client_names()
    return dict(name=name, tenant_id=v.get('tenant_id'), client_id=v.get('client_id'), secret_set=bool(v.get('client_secret')),
                client=v.get('client'), client_name=names.get(v.get('client')) if v.get('client') else None,
                alerts=v.get('alerts', True) is not False, added=v.get('added'), added_by=v.get('added_by'),
                level=live.get('level', 'unknown'), info=live.get('info') or {}, error=live.get('error'), failures=live.get('failures', 0), checked=live.get('checked'))


def _client_names():
    try:
        import hxclients
        return hxclients.names()
    except Exception: return {}


def readings():
    with LOCK:
        if MEM: return dict(MEM)
    d = _read(RESULT) or {}
    return d.get('tenants') if isinstance(d.get('tenants'), dict) else {}


def public():
    live = readings()
    with LOCK: events = list(EVENT_LOG)
    if not events: events = (_read(RESULT) or {}).get('events') or []
    return dict(version=VERSION, tenants=[public_one(n, v, live.get(n)) for n, v in sorted(settings()['tenants'].items())],
                clients=sorted(([k, v] for k, v in _client_names().items()), key=lambda x: x[1].lower()), events=events[:20])


def save(d, actor, fetch_fn=None):
    name = clean_name(d.get('name') or ''); s = settings(); tenants = s['tenants']
    need(name in tenants or len(tenants) < MAX_TENANTS, f'At most {MAX_TENANTS} tenants')
    old = tenants.get(name) or {}
    cfg = config(d, old)
    need(not any(k != name and v.get('tenant_id') == cfg['tenant_id'] for k, v in tenants.items()), 'This tenant is already added under another name')
    info = (fetch_fn or fetch)(cfg)
    tenants[name] = dict(cfg, alerts=d.get('alerts', old.get('alerts', True)) is not False, added=old.get('added') or time.time(), added_by=old.get('added_by') or actor)
    _write(FILE, s)
    _remember(name, dict(level=info['level'], info=info, error=None, failures=0, checked=info['checked'], problems=_notable(info)))
    return public_one(name, tenants[name], readings().get(name))


def remove(name):
    s = settings(); need(name in s['tenants'], 'Not an added tenant'); del s['tenants'][name]; _write(FILE, s)
    with LOCK: MEM.pop(name, None)
    _flush()


def set_alerts(name, on):
    s = settings(); need(name in s['tenants'], 'Not an added tenant'); s['tenants'][name]['alerts'] = on is True; _write(FILE, s)


# ---------------------------------------------------------------------------------------------- monitor
def _notable(info): return sorted({p['text'] for p in info.get('problems') or [] if p['level'] in ('warning', 'critical')})


def transitions(name, old, new):
    """(text, notify) events from one reading to the next. Pure; same rules as the appliance integrations."""
    out = []; who = f'{name} (Microsoft 365)'
    if new.get('failures', 0) >= FAILS:
        if not old or old.get('failures', 0) < FAILS: out.append((f'{who} cannot be read: {new.get("error") or "no answer"}', True))
        return out
    if new.get('failures'): return out
    if old and old.get('failures', 0) >= FAILS: out.append((f'{who} can be read again', True))
    if not old: return out
    before, now = set(old.get('problems') or []), set(new.get('problems') or [])
    for p in sorted(now - before): out.append((f'{who}: {p}', True))
    if before and not now and new.get('level') == 'healthy': out.append((f'{who} is healthy again', True))
    return out


def _event(text_, notify, alerts=True):
    with LOCK:
        EVENT_LOG.insert(0, dict(at=time.time(), text=text_[:300])); del EVENT_LOG[EVENTS:]
    try: CTX['log']('Integrations', text_[:300])
    except Exception: pass
    if notify and alerts:
        def body():
            try:
                import hxnotify
                if hxnotify.configured(): hxnotify.send('HyperX RMM: ' + text_[:120], text_)
            except Exception: pass
        threading.Thread(target=body, daemon=True, name='m365-notify').start()


def _remember(name, rec):
    with LOCK: MEM[name] = rec
    _flush()


def _flush():
    with LOCK: d = dict(version=VERSION, sampled=time.time(), tenants=dict(MEM), events=EVENT_LOG[:EVENTS])
    try: _write(RESULT, d)
    except OSError: pass


def check_one(name, v, fetch_fn=None):
    with LOCK: old = MEM.get(name)
    try:
        info = (fetch_fn or fetch)(v)
        new = dict(level=info['level'], info=info, error=None, failures=0, checked=info['checked'], problems=_notable(info))
    except Exception as e:
        msg = str(e) if isinstance(e, Problem) else type(e).__name__
        new = dict(level='unknown', info=(old or {}).get('info') or {}, error=msg[:240], failures=(old or {}).get('failures', 0) + 1,
                   checked=time.time(), problems=(old or {}).get('problems') or [])
    for t, notify in transitions(name, old, new): _event(t, notify, v.get('alerts', True) is not False)
    _remember(name, new)
    return new


def monitor():
    prev = _read(RESULT) or {}
    with LOCK:
        if isinstance(prev.get('events'), list): EVENT_LOG[:] = prev['events'][:EVENTS]
        if isinstance(prev.get('tenants'), dict): MEM.update({k: v for k, v in prev['tenants'].items() if isinstance(v, dict)})
    while True:
        started = time.monotonic()
        try:
            tenants = settings()['tenants']
            for name, v in sorted(tenants.items()):
                last = readings().get(name) or {}
                if time.time() - (last.get('checked') or 0) >= POLL - 60: check_one(name, v)
            with LOCK:
                for gone in [n for n in MEM if n not in tenants]: MEM.pop(gone, None)
        except Exception as e:
            try: CTX['log']('Integrations', 'Microsoft 365 monitor error: ' + type(e).__name__)
            except Exception: pass
        time.sleep(max(60.0, 300 - (time.monotonic() - started)))


def start(log):
    CTX.update(log=log)
    threading.Thread(target=monitor, daemon=True, name='m365-monitor').start()


# ---------------------------------------------------------------------------------------------- wizard routes
def handle(r, d, who, log, fetch_fn=None):
    if r == 'test':
        old = settings()['tenants'].get(clean_name(d['name'])) or {} if d.get('name') else {}
        return dict(info=(fetch_fn or fetch)(config(d, old)))
    if r == 'save':
        out = save(d, who, fetch_fn); log(who, f'Microsoft 365 tenant added: {out["name"]} ({out["tenant_id"]})'); return out
    name = clean_name(d.get('name') or '')
    v = settings()['tenants'].get(name); need(v, 'Not an added tenant')
    if r == 'check': return public_one(name, v, check_one(name, v, fetch_fn))
    if r == 'alerts':
        set_alerts(name, d.get('on') is True); log(who, f'Microsoft 365 {name}: alerts {"on" if d.get("on") is True else "off"}'); return dict(ok=True)
    if r == 'client':
        c = d.get('client') or None
        need(c is None or isinstance(c, str) and CLIENT_REF.fullmatch(c), 'Choose a HyperX client or none')
        s = settings(); s['tenants'][name]['client'] = c; _write(FILE, s)
        log(who, f'Microsoft 365 {name}: client {c or "none"}'); return dict(ok=True)
    if r == 'remove':
        remove(name); log(who, f'Microsoft 365 tenant removed: {name}'); return dict(ok=True)
    raise ValueError('Unknown route')


def web(h, r, d, who, log):
    try: h.reply(200, handle(r, d, who, log))
    except Problem as e: h.reply(400, dict(error=str(e)))
