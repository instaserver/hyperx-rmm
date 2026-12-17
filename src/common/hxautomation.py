#!/usr/bin/env python3
"""HyperX RMM automation workflows: when something happens, tell people, record it and prepare the next step.

A workflow is a trigger, optional conditions and up to five actions:

  trigger     incident        a Sentinel incident opens (at or above a severity, optionally matching text)
              metric          CPU, memory or the fullest disk of a device stays above (or below) a value for N minutes
              device_joined   a device becomes a member of a device group (static or dynamic)
              schedule        hourly, or daily at a time on chosen weekdays, in a time zone; optionally once per device
                              of a group
              vulnerability   a new vulnerability finding on a device (at or above a risk level, optionally only
                              known exploited)
  conditions  device in / not in a group, has / lacks a tag, platform, name pattern, severity at least, time of day,
              weekday, device covered / not covered by a policy (hxpolicies) (all or any must hold)
  actions     notify          through the notification channels (hxnotify) with a severity
              incident        open an automation incident; Sentinel shows it in the Incident center until an
                              administrator closes it on the Automation page
              tag / group     add the device to a tag or a static group (HyperX RMM data, not the device)
              check           a read-only check: the device's current health, or an uptime probe run now
              approval        an approval request for a Script Library script, a Patch management install or a
                              Proxmox snapshot of the device

No action changes a device. A script, patch or snapshot only happens when an administrator approves the request on
the Automation page; the browser then runs it through the same Script Library, Patch management or Proxmox call (and
checks) as if the administrator had started it there. A request that nobody approves expires.

Everything a workflow does is written to the audit log (service "automation") and to the workflow's run history.
Workflows are saved from the dashboard (Management > Automation); the engine runs every minute
(hyperx-rmm-automation.timer, root) because notification settings are root only.

Storage: /var/lib/hyperx-rmm/automation/automation.sqlite3 (group hxops-automation, shared with the dashboard).

Command line (run as root on the server):

    hxautomation.py run              evaluate every enabled workflow once (the timer does this)
    hxautomation.py list             workflows with their trigger and last run
    hxautomation.py approvals        pending approval requests
"""
from contextlib import contextmanager
import fcntl, fnmatch, json, os, pathlib, re, secrets, sqlite3, sys, time
from datetime import datetime, timedelta

DB = pathlib.Path(os.environ.get('HX_AUTOMATION_DB', '/var/lib/hyperx-rmm/automation/automation.sqlite3'))
OPS = pathlib.Path(os.environ.get('HX_AUTOMATION_OPS', '/var/lib/hyperx-rmm/ops'))

HOST = re.compile(r'[A-Z0-9][A-Z0-9-]{0,62}\Z')
TAG = re.compile(r'[A-Za-z0-9][A-Za-z0-9 _.:-]{0,31}\Z')
SCRIPT_ID = re.compile(r'[0-9a-f]{16}\Z')
PARAM_NAME = re.compile(r'[A-Za-z][A-Za-z0-9]{0,31}\Z')
PROBE_ID = re.compile(r'[0-9a-f]{8}\Z')
APPROVAL_ID = re.compile(r'[0-9a-f]{16}\Z')
HHMM = re.compile(r'([01][0-9]|2[0-3]):[0-5][0-9]\Z')

TRIGGERS = ('incident', 'metric', 'device_joined', 'schedule', 'vulnerability')
CONDITIONS = {
    'group': ('in', 'not_in'),
    'tag': ('has', 'lacks'),
    'platform': ('is', 'is_not'),
    'name': ('matches', 'not_matches'),
    'severity': ('at_least',),
    'time': ('between',),
    'weekday': ('in',),
    'policy': ('in', 'not_in'),     # HX POLICIES 1.0: the device is (not) covered by a policy
}
ACTIONS = ('notify', 'incident', 'tag', 'group', 'check', 'approval')
APPROVAL_KINDS = ('script', 'patch', 'snapshot')
CHECKS = ('device_health', 'probe')
METRICS = ('cpu', 'memory', 'disk')
# One scale for every source: Sentinel (warning, critical), vulnerabilities (low ... critical) and notices (info ...).
RANK = {'info': 0, 'low': 1, 'medium': 2, 'warning': 2, 'high': 3, 'critical': 4}
NOTIFY_SEVERITIES = ('info', 'warning', 'critical')
SCRIPT_TIMEOUTS = (60, 300, 600, 1800, 3600)
REBOOTS = ('never', 'if_required', 'ring')
MAX_WORKFLOWS, MAX_CONDITIONS, MAX_ACTIONS = 100, 10, 5
MAX_EVENTS_PER_RUN = 20       # per workflow and run: a flood of matches becomes one note, not a flood of notices
MAX_PENDING = 50              # pending approval requests per workflow
KEEP_RUNS, KEEP_DAYS = 5000, 90
SCHEDULE_GRACE = 30 * 60      # a schedule fires at most 30 minutes late (after a restart), never for older slots


class Error(ValueError):
    """A request that cannot be saved; the message is safe to show to the person."""


def need(ok, message):
    if not ok:
        raise Error(message)


def label(v, limit, what, empty=False):
    need(isinstance(v, str), what + ' must be text')
    v = ' '.join(v.split())
    need(empty or v, what + ' is required')
    need(len(v) <= limit and v.isprintable(), what + ' is too long or has unprintable characters')
    return v


def integer(v, lo, hi, what):
    need(type(v) is int and lo <= v <= hi, '%s must be a whole number from %d to %d' % (what, lo, hi))
    return v


# ---------------------------------------------------------------- storage

SCHEMA = '''
CREATE TABLE IF NOT EXISTS workflows(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  enabled INTEGER NOT NULL, definition TEXT NOT NULL, created REAL, updated REAL, actor TEXT);
CREATE TABLE IF NOT EXISTS runs(id INTEGER PRIMARY KEY, ts REAL NOT NULL, workflow INTEGER, name TEXT NOT NULL,
  trigger TEXT NOT NULL, device TEXT, outcome TEXT NOT NULL, detail TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS runs_ts ON runs(ts);
CREATE TABLE IF NOT EXISTS state(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS approvals(id TEXT PRIMARY KEY, created REAL NOT NULL, expires REAL NOT NULL,
  workflow INTEGER, name TEXT NOT NULL, kind TEXT NOT NULL, device TEXT NOT NULL, params TEXT NOT NULL,
  reason TEXT NOT NULL, state TEXT NOT NULL, decided REAL, actor TEXT, result TEXT);
CREATE TABLE IF NOT EXISTS incidents(id INTEGER PRIMARY KEY, key TEXT NOT NULL, opened REAL NOT NULL, closed REAL,
  level TEXT NOT NULL, subject TEXT NOT NULL, message TEXT NOT NULL, workflow INTEGER, name TEXT NOT NULL,
  closed_by TEXT);
CREATE INDEX IF NOT EXISTS incidents_open ON incidents(closed);
'''


@contextmanager
def db(write=False):
    if not write and not DB.exists():
        c = sqlite3.connect(':memory:')   # nothing saved yet: an empty store answers every read
        c.executescript(SCHEMA)
    elif not write:
        c = sqlite3.connect(DB.as_uri() + '?mode=ro', uri=True, timeout=10)   # Sentinel reads from a read-only mount
    else:
        old = os.umask(0o007)             # the folder is shared with the hxops-automation group (setgid)
        try:
            DB.parent.mkdir(parents=True, exist_ok=True)
            c = sqlite3.connect(DB, timeout=10, isolation_level=None)
        finally:
            os.umask(old)
    c.row_factory = sqlite3.Row
    try:
        if write:
            c.executescript(SCHEMA)
            c.execute('BEGIN IMMEDIATE')
            try:
                yield c
                c.execute('COMMIT')
            except BaseException:
                c.execute('ROLLBACK')
                raise
        else:
            yield c
    finally:
        c.close()


def get_state(c, key, default=None):
    r = c.execute('SELECT value FROM state WHERE key=?', (key,)).fetchone()
    return json.loads(r['value']) if r else default


def set_state(c, key, value):
    c.execute('INSERT OR REPLACE INTO state VALUES(?,?)', (key, json.dumps(value, separators=(',', ':'))))


# ---------------------------------------------------------------- validation

def _zone(name):
    from zoneinfo import ZoneInfo
    try:
        return ZoneInfo(name)
    except Exception:
        raise Error('Unknown time zone: ' + str(name)[:60])


def _group_id(v, groups, static=False):
    need(type(v) is int and v in groups, 'Choose a device group')
    need(not static or groups[v] == 'static', 'Devices can be added by hand only to a static group')
    return v


def clean_trigger(t, groups):
    need(isinstance(t, dict) and t.get('type') in TRIGGERS, 'Choose a trigger')
    kind = t['type']
    if kind == 'incident':
        lvl = t.get('min_level', 'warning')
        need(lvl in ('warning', 'critical'), 'An incident trigger fires on warning or critical')
        return {'type': kind, 'min_level': lvl, 'contains': label(t.get('contains', ''), 80, 'Text', empty=True)}
    if kind == 'metric':
        need(t.get('metric') in METRICS, 'Choose CPU, memory or disk')
        need(t.get('op', 'above') in ('above', 'below'), 'Choose above or below')
        return {'type': kind, 'metric': t['metric'], 'op': t.get('op', 'above'), 'value': integer(t.get('value'), 1, 100, 'The threshold'),
                'minutes': integer(t.get('minutes', 5), 0, 1440, 'The duration')}
    if kind == 'device_joined':
        return {'type': kind, 'group': _group_id(t.get('group'), groups)}
    if kind == 'schedule':
        every = t.get('every')
        need(every in ('hourly', 'daily'), 'A schedule runs hourly or daily')
        at = t.get('time', '08:00')
        need(isinstance(at, str) and HHMM.fullmatch(at), 'Enter the time as HH:MM')
        days = t.get('days', list(range(7)))
        need(isinstance(days, list) and days and all(type(d) is int and 0 <= d <= 6 for d in days), 'Choose at least one weekday')
        group = t.get('group')
        return {'type': kind, 'every': every, 'time': at, 'days': sorted(set(days)),
                'group': None if group in (None, '') else _group_id(group, groups)}
    lvl = t.get('min_level', 'high')
    need(lvl in ('low', 'medium', 'high', 'critical'), 'Choose a risk level')
    need(type(t.get('kev_only', False)) is bool, 'Invalid known-exploited setting')
    return {'type': kind, 'min_level': lvl, 'kev_only': t.get('kev_only', False)}


def clean_condition(x, groups):
    need(isinstance(x, dict) and x.get('field') in CONDITIONS, 'Unknown condition')
    f, op, v = x['field'], x.get('op'), x.get('value')
    need(op in CONDITIONS[f], 'Unknown comparison for ' + f)
    if f == 'group':
        v = _group_id(v, groups)
    elif f == 'tag':
        v = label(v, 32, 'Tag')
        need(TAG.fullmatch(v), 'A tag uses letters, digits, spaces and . _ : - (up to 32)')
    elif f == 'platform':
        need(v in ('windows', 'linux'), 'A platform is Windows or Linux')
    elif f == 'name':
        v = label(v, 64, 'Name pattern')
    elif f == 'severity':
        need(v in RANK, 'Unknown severity')
    elif f == 'time':
        need(isinstance(v, str) and re.fullmatch(r'\d\d:\d\d-\d\d:\d\d', v) and all(HHMM.fullmatch(p) for p in v.split('-')),
             'Enter the time window as HH:MM-HH:MM')
    elif f == 'weekday':
        need(isinstance(v, list) and v and all(type(d) is int and 0 <= d <= 6 for d in v), 'Choose at least one weekday')
        v = sorted(set(v))
    elif f == 'policy':
        need(type(v) is int and v > 0, 'Choose a policy')
    return {'field': f, 'op': op, 'value': v}


def clean_action(a, groups):
    need(isinstance(a, dict) and a.get('type') in ACTIONS, 'Unknown action')
    kind = a['type']
    if kind == 'notify':
        need(a.get('severity', 'warning') in NOTIFY_SEVERITIES, 'A notice is info, warning or critical')
        return {'type': kind, 'severity': a.get('severity', 'warning'), 'message': label(a.get('message', ''), 300, 'Message', empty=True)}
    if kind == 'incident':
        need(a.get('level', 'warning') in ('warning', 'critical'), 'An incident is warning or critical')
        return {'type': kind, 'level': a.get('level', 'warning')}
    if kind == 'tag':
        tag = label(a.get('tag'), 32, 'Tag')
        need(TAG.fullmatch(tag), 'A tag uses letters, digits, spaces and . _ : - (up to 32)')
        return {'type': kind, 'tag': tag}
    if kind == 'group':
        return {'type': kind, 'group': _group_id(a.get('group'), groups, static=True)}
    if kind == 'check':
        need(a.get('check') in CHECKS, 'Choose a check')
        if a['check'] == 'probe':
            need(isinstance(a.get('probe'), str) and PROBE_ID.fullmatch(a['probe']), 'Choose an uptime probe')
            return {'type': kind, 'check': 'probe', 'probe': a['probe']}
        return {'type': kind, 'check': 'device_health'}
    need(a.get('kind') in APPROVAL_KINDS, 'Choose what the approval request is for')
    out = {'type': kind, 'kind': a['kind'], 'expires_hours': integer(a.get('expires_hours', 24), 1, 168, 'The expiry')}
    if a['kind'] == 'script':
        need(isinstance(a.get('script'), str) and SCRIPT_ID.fullmatch(a['script']), 'Choose a Script Library script')
        out.update(script=a['script'], script_name=label(a.get('script_name', ''), 80, 'Script name', empty=True),
                   timeout=a.get('timeout', 300))
        need(out['timeout'] in SCRIPT_TIMEOUTS, 'Invalid time limit')
        # HX SCRIPT LIBRARY 1.1.0: parameter values for the run, and optionally one saved version of the script. The
        # Script Library checks the values against the script's own definitions again when the approved run starts.
        params = a.get('params') or {}
        need(isinstance(params, dict) and len(params) <= 20, 'At most 20 script parameters')
        for k, v in params.items():
            need(isinstance(k, str) and PARAM_NAME.fullmatch(k), 'Invalid script parameter name')
            need(type(v) in (str, int, bool) and (not isinstance(v, str) or (len(v) <= 8192 and 'HX_SECRET_' not in v.upper())),
                 'Invalid value for the script parameter ' + k)
        if params:
            out['params'] = params
        if a.get('version') is not None:
            need(type(a['version']) is int and a['version'] >= 1, 'Invalid script version')
            out['version'] = a['version']
    elif a['kind'] == 'patch':
        need(a.get('reboot', 'never') in REBOOTS, 'Invalid restart policy')
        out['reboot'] = a.get('reboot', 'never')
    return out


def clean(d, groups):
    """A complete, validated workflow definition. groups maps group id to 'static' or 'dynamic'."""
    need(isinstance(d, dict), 'Invalid workflow')
    out = {'name': label(d.get('name'), 60, 'Workflow name'), 'description': label(d.get('description', ''), 300, 'Description', empty=True)}
    need(type(d.get('enabled', True)) is bool, 'Invalid enabled setting')
    out['enabled'] = d.get('enabled', True)
    out['trigger'] = clean_trigger(d.get('trigger'), groups)
    conds = d.get('conditions', [])
    need(isinstance(conds, list) and len(conds) <= MAX_CONDITIONS, 'At most %d conditions' % MAX_CONDITIONS)
    out['conditions'] = [clean_condition(x, groups) for x in conds]
    need(d.get('match', 'all') in ('all', 'any'), 'Conditions match all or any')
    out['match'] = d.get('match', 'all')
    acts = d.get('actions')
    need(isinstance(acts, list) and 1 <= len(acts) <= MAX_ACTIONS, 'Add one to %d actions' % MAX_ACTIONS)
    out['actions'] = [clean_action(a, groups) for a in acts]
    out['cooldown'] = integer(d.get('cooldown', 60), 0, 10080, 'The quiet period')
    tz = d.get('tz', 'UTC')     # for the schedule and the time and weekday conditions
    need(isinstance(tz, str) and len(tz) <= 64, 'Unknown time zone')
    _zone(tz)
    out['tz'] = tz
    device_actions = [a['type'] for a in out['actions'] if a['type'] in ('tag', 'group', 'approval') or a.get('check') == 'device_health']
    if out['trigger']['type'] == 'schedule' and out['trigger']['group'] is None:
        need(not device_actions, 'A schedule without a device group has no device for: ' + ', '.join(sorted(set(device_actions))))
    return out


# ---------------------------------------------------------------- sources

def read_json(name):
    try:
        d = json.loads((OPS / name).read_text())
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


class Context:
    """What the engine knows on one run. Sources are read once, on first use."""

    def __init__(self, now, sentinel=None, vulns=None, groups=None):
        self.now = now
        self._sentinel, self._vulns, self._groups = sentinel, vulns, groups

    @property
    def sentinel(self):
        if self._sentinel is None:
            s = read_json('sentinel.json')
            fresh = isinstance(s.get('sampled'), (int, float)) and 0 <= self.now - s['sampled'] <= 600
            self._sentinel = s if fresh else {'stale': True, 'hosts': [], 'incidents': []}
        return self._sentinel

    @property
    def vulns(self):
        if self._vulns is None:
            self._vulns = read_json('vulnerabilities.json')
        return self._vulns

    @property
    def groups(self):
        """hxgroups.snapshot(): groups with members, and tags and groups per device."""
        if self._groups is None:
            import hxgroups
            try:
                self._groups = hxgroups.snapshot()
            except Exception:
                self._groups = {'groups': [], 'devices': {}, 'known': [], 'tags': []}
        return self._groups

    @property
    def policies(self):
        """hxpolicies.Resolver for the policy condition (None when policies cannot be read)."""
        if not hasattr(self, '_policies'):
            try:
                import hxpolicies
                self._policies = hxpolicies.Resolver()
            except Exception:
                self._policies = None
        return self._policies

    def members(self, gid):
        g = next((g for g in self.groups.get('groups', []) if g['id'] == gid), None)
        return list(g['members']) if g else []

    def platform(self, device):
        for h in self.sentinel.get('hosts', []):
            if h.get('name') == device and h.get('kind') in ('windows', 'linux'):
                return h['kind']
        import hxgroups
        return next((d['platform'] for d in hxgroups.devices() if d['name'] == device), '')

    def host(self, device):
        return next((h for h in self.sentinel.get('hosts', []) if h.get('name') == device), None)


def incident_device(key, known):
    """The device a Sentinel incident is about, or None (cluster, storage, certificates ...)."""
    if not isinstance(key, str):
        return None
    if key.startswith('agent:'):
        name = key[6:]
        return name if HOST.fullmatch(name) else None
    first = key.split(':', 1)[0]
    return first if HOST.fullmatch(first) and first in known else None


def disk_max(row):
    vals = [v for v in (row.get('disks') or {}).values() if isinstance(v, (int, float)) and not isinstance(v, bool)]
    return max(vals) if vals else None


# ---------------------------------------------------------------- triggers
# Each returns a list of events: {'key', 'device', 'severity', 'title', 'detail'}. 'baseline' is the trigger's memory
# (in the state table) and is changed in place. On the first run of a trigger nothing fires: what already exists
# becomes the baseline, so turning a workflow on does not send a notice for every old incident or finding.

def t_incident(t, ctx, mem, first):
    known = set(ctx.groups.get('known', []))
    seen = set(mem.get('seen', []))
    if ctx.sentinel.get('stale'):
        return []          # keep the baseline: stale data is not "every incident resolved"
    now_open, out = set(), []
    for inc in ctx.sentinel.get('incidents', []):
        key = inc.get('key')
        if not isinstance(key, str) or key.startswith('automation:'):
            continue       # our own incidents never trigger workflows
        ident = '%s@%s' % (key, inc.get('first'))
        now_open.add(ident)
        if first or ident in seen or RANK.get(inc.get('level'), -1) < RANK[t['min_level']]:
            continue
        text = '%s %s' % (inc.get('subject', ''), inc.get('message', ''))
        if t['contains'] and t['contains'].lower() not in text.lower():
            continue
        out.append({'key': ident, 'device': incident_device(key, known), 'severity': inc.get('level'),
                    'title': 'Incident opened: %s' % str(inc.get('subject', ''))[:120], 'detail': str(inc.get('message', ''))[:300]})
    mem['seen'] = sorted(now_open)
    return out


def t_metric(t, ctx, mem, first):
    if ctx.sentinel.get('stale'):
        return []
    since, fired, out = mem.setdefault('since', {}), mem.setdefault('fired', {}), []
    for h in ctx.sentinel.get('hosts', []):
        name = h.get('name')
        if not isinstance(name, str) or not HOST.fullmatch(name):
            continue
        v = disk_max(h) if t['metric'] == 'disk' else h.get(t['metric'])
        if not isinstance(v, (int, float)) or isinstance(v, bool):
            continue       # no sample: neither starts nor ends a streak
        hit = v > t['value'] if t['op'] == 'above' else v < t['value']
        if not hit:
            since.pop(name, None)
            fired.pop(name, None)
            continue
        since.setdefault(name, ctx.now)
        if name not in fired and ctx.now - since[name] >= t['minutes'] * 60:
            fired[name] = ctx.now
            what = {'cpu': 'CPU', 'memory': 'Memory', 'disk': 'Fullest disk'}[t['metric']]
            out.append({'key': '%s@%d' % (name, since[name]), 'device': name, 'severity': 'warning',
                        'title': '%s %s %d%% on %s' % (what, t['op'], t['value'], name),
                        'detail': '%s at %s%%%s' % (what, round(v, 1), ' for %d minutes' % t['minutes'] if t['minutes'] else '')})
    known = {h.get('name') for h in ctx.sentinel.get('hosts', [])}
    for d in (since, fired):
        for name in [n for n in d if n not in known]:
            d.pop(name)
    return out


def t_device_joined(t, ctx, mem, first):
    g = next((g for g in ctx.groups.get('groups', []) if g['id'] == t['group']), None)
    if g is None:
        return []
    members = set(g['members'])
    if not members and not ctx.groups.get('known'):
        return []          # no device list right now: do not treat everyone as new later
    before = set(mem.get('members', []))
    mem['members'] = sorted(members)
    if first:
        return []
    return [{'key': '%s>%s' % (name, g['id']), 'device': name, 'severity': 'info',
             'title': '%s joined %s' % (name, g['name']), 'detail': 'New member of the %s group %s' % (g['kind'], g['name'])}
            for name in sorted(members - before)]


def schedule_slot(t, now, tz):
    """The slot (a string) that is due at 'now' in time zone tz, or None."""
    local = datetime.fromtimestamp(now, _zone(tz))
    hh, mm = map(int, t['time'].split(':'))
    if t['every'] == 'hourly':
        at = local.replace(minute=mm, second=0, microsecond=0)
        if at > local:
            at -= timedelta(hours=1)
    else:
        at = local.replace(hour=hh, minute=mm, second=0, microsecond=0)
        if at > local:
            at -= timedelta(days=1)
    if at.weekday() not in t['days'] or (local - at).total_seconds() > SCHEDULE_GRACE:
        return None
    return at.strftime('%Y-%m-%dT%H:%M')


def t_schedule(t, ctx, mem, first):
    slot = schedule_slot(t, ctx.now, t.get('tz', 'UTC'))
    if slot is None or slot == mem.get('last'):
        return []
    mem['last'] = slot
    title = 'Scheduled run %s (%s)' % (slot.replace('T', ' '), t.get('tz', 'UTC'))
    if t['group'] is None:
        return [{'key': slot, 'device': None, 'severity': 'info', 'title': title, 'detail': ''}]
    return [{'key': '%s>%s' % (slot, name), 'device': name, 'severity': 'info', 'title': title, 'detail': ''}
            for name in ctx.members(t['group'])]


def t_vulnerability(t, ctx, mem, first):
    v = ctx.vulns
    if v.get('enabled') is not True or not isinstance(v.get('cves'), list):
        return []
    seen, now_open, out = set(mem.get('seen', [])), set(), []
    for c in v['cves']:
        if not isinstance(c, dict) or not isinstance(c.get('cve'), str):
            continue
        for h in c.get('hosts') or []:
            if not isinstance(h, dict) or not isinstance(h.get('host'), str) or h.get('accepted'):
                continue
            ident = '%s@%s' % (c['cve'], h['host'])
            now_open.add(ident)
            if first or ident in seen or RANK.get(c.get('level'), -1) < RANK[t['min_level']]:
                continue
            if t['kev_only'] and not (c.get('kev') or c.get('exploited')):
                continue
            fix = ' Fixed in %s.' % h['fixed'] if h.get('fixed') else ' No fix yet.'
            out.append({'key': ident, 'device': h['host'] if HOST.fullmatch(h['host']) else None, 'severity': c.get('level'),
                        'title': '%s on %s (%s)' % (c['cve'], h['host'], c.get('level')),
                        'detail': ('%s %s.' % (h.get('package') or c.get('package') or '', h.get('installed') or '')).strip() + fix
                                  + (' Known exploited.' if c.get('kev') or c.get('exploited') else '')})
    mem['seen'] = sorted(now_open)
    return out


TRIGGER_RUN = {'incident': t_incident, 'metric': t_metric, 'device_joined': t_device_joined, 'schedule': t_schedule,
               'vulnerability': t_vulnerability}


# ---------------------------------------------------------------- conditions

def condition(x, ev, ctx):
    f, op, v = x['field'], x['op'], x['value']
    dev = ev.get('device')
    if f == 'severity':
        return RANK.get(ev.get('severity'), 0) >= RANK[v]
    if f in ('time', 'weekday'):
        return True        # checked in local time by conditions_hold
    if dev is None:
        return op in ('not_in', 'lacks', 'is_not', 'not_matches')
    info = ctx.groups.get('devices', {}).get(dev, {'tags': [], 'groups': []})
    if f == 'group':
        inside = dev in ctx.members(v)
        return inside if op == 'in' else not inside
    if f == 'tag':
        has = any(t.lower() == v.lower() for t in info.get('tags', []))
        return has if op == 'has' else not has
    if f == 'platform':
        same = ctx.platform(dev) == v
        return same if op == 'is' else not same
    if f == 'policy':
        inside = bool(ctx.policies) and ctx.policies.covers(dev, v)
        return inside if op == 'in' else not inside
    hit = fnmatch.fnmatchcase(dev.upper(), v.upper())
    return hit if op == 'matches' else not hit


def local_ok(x, when):
    if x['field'] == 'weekday':
        return when.weekday() in x['value']
    a, b = x['value'].split('-')
    t = when.strftime('%H:%M')
    return a <= t < b if a <= b else t >= a or t < b    # 22:00-06:00 spans midnight


def conditions_hold(wf, ev, ctx, tz='UTC'):
    conds = wf['conditions']
    if not conds:
        return True
    when = datetime.fromtimestamp(ctx.now, _zone(tz))
    results = [local_ok(x, when) if x['field'] in ('time', 'weekday') else condition(x, ev, ctx) for x in conds]
    return all(results) if wf['match'] == 'all' else any(results)


# ---------------------------------------------------------------- actions

def ops_url():
    try:
        import hxsettings
        return hxsettings.OPS_URL
    except Exception:
        return ''


def a_check(a, ev, ctx):
    if a['check'] == 'probe':
        import hxprobes
        cfg = hxprobes.load()
        p = next((p for p in cfg.get('probes', []) if p['id'] == a['probe']), None)
        if p is None:
            return 'failed', 'Uptime probe no longer exists'
        r = hxprobes.run(p, ctx.now)
        return 'ok', 'Probe %s: %s (%s)' % (p['name'], r.get('level'), r.get('status'))
    dev = ev.get('device')
    if not dev:
        return 'skipped', 'No device'
    h = ctx.host(dev)
    if h is None:
        return 'ok', '%s: not in the current Sentinel data' % dev
    disk = disk_max(h)
    incidents = [i for i in ctx.sentinel.get('incidents', []) if incident_device(i.get('key'), {dev}) == dev]
    parts = ['%s: %s' % (dev, h.get('status', 'unknown'))]
    for k, v in (('CPU', h.get('cpu')), ('memory', h.get('memory')), ('fullest disk', disk)):
        if isinstance(v, (int, float)):
            parts.append('%s %s%%' % (k, round(v, 1)))
    parts.append('%d open incident%s' % (len(incidents), '' if len(incidents) == 1 else 's'))
    return 'ok', ', '.join(parts)


def a_incident(c, a, wf, wid, ev, ctx):
    key = 'automation:%d:%s' % (wid, ev.get('device') or '-')
    if c.execute('SELECT 1 FROM incidents WHERE key=? AND closed IS NULL', (key,)).fetchone():
        return 'ok', 'Incident already open'
    subject = ev.get('device') or wf['name']
    c.execute('INSERT INTO incidents(key, opened, level, subject, message, workflow, name) VALUES(?,?,?,?,?,?,?)',
              (key, ctx.now, a['level'], subject, ('%s: %s' % (wf['name'], ev['title']))[:300], wid, wf['name']))
    return 'ok', 'Opened a %s incident' % a['level']


def a_approval(c, a, wf, wid, ev, ctx):
    dev = ev.get('device')
    if not dev:
        return 'skipped', 'No device'
    params = {k: a[k] for k in ('script', 'script_name', 'timeout', 'reboot', 'params', 'version') if k in a}
    sig = json.dumps(params, sort_keys=True)
    for r in c.execute("SELECT params FROM approvals WHERE state='pending' AND kind=? AND device=?", (a['kind'], dev)):
        if json.dumps(json.loads(r['params']), sort_keys=True) == sig:
            return 'ok', 'The same request is already waiting for approval'
    if c.execute("SELECT count(*) FROM approvals WHERE state='pending' AND workflow=?", (wid,)).fetchone()[0] >= MAX_PENDING:
        return 'failed', 'Too many requests waiting for approval (%d)' % MAX_PENDING
    aid = secrets.token_hex(8)
    c.execute('INSERT INTO approvals(id, created, expires, workflow, name, kind, device, params, reason, state) VALUES(?,?,?,?,?,?,?,?,?,?)',
              (aid, ctx.now, ctx.now + a['expires_hours'] * 3600, wid, wf['name'], a['kind'], dev, sig,
               ('%s. %s' % (ev['title'], ev.get('detail', ''))).strip()[:400], 'pending'))
    what = {'script': 'run script %s' % (a.get('script_name') or a.get('script')), 'patch': 'install approved updates',
            'snapshot': 'take a Proxmox snapshot'}[a['kind']]
    return 'ok', 'Approval requested: %s on %s (id %s)' % (what, dev, aid)


def notify_body(wf, ev, results):
    lines = [ev['title']]
    if ev.get('detail'):
        lines.append(ev['detail'])
    if ev.get('device'):
        lines.append('Device: ' + ev['device'])
    lines += [m for kind, m in results if kind in ('check', 'approval', 'incident')]
    url = ops_url()
    if url:
        lines.append(url + '/#automation')
    return '\n'.join(lines)


def perform(c, wf, wid, ev, ctx):
    """Run the workflow's actions for one event, in order. Returns [(action type, outcome, message)]."""
    import hxgroups
    actor = 'Automation: ' + wf['name']
    done, notes = [], []
    for a in wf['actions']:
        kind = a['type']
        try:
            if kind == 'notify':
                import hxnotify
                body = notify_body(wf, ev, notes)
                if a['message']:
                    body = a['message'] + '\n\n' + body
                res = ('ok', hxnotify.send('HyperX Automation: ' + wf['name'], body, severity=a['severity']))
            elif kind == 'incident':
                res = a_incident(c, a, wf, wid, ev, ctx)
            elif kind in ('tag', 'group'):
                if not ev.get('device'):
                    res = ('skipped', 'No device')
                elif kind == 'tag':
                    hxgroups.apply('tag_add', {'hosts': [ev['device']], 'tag': a['tag']}, actor)
                    res = ('ok', 'Tagged %s with %s' % (ev['device'], a['tag']))
                else:
                    hxgroups.apply('group_add', {'id': a['group'], 'hosts': [ev['device']]}, actor)
                    res = ('ok', 'Added %s to group %d' % (ev['device'], a['group']))
            elif kind == 'check':
                res = a_check(a, ev, ctx)
            else:
                res = a_approval(c, a, wf, wid, ev, ctx)
        except hxgroups.Error as e:
            res = ('failed', str(e)[:200])
        except Exception as e:
            res = ('failed', 'Action failed (%s)' % type(e).__name__)
        done.append((kind, res[0], res[1]))
        notes.append((kind, res[1]))
    return done


def audit(action, target, result, detail):
    try:
        import hxaudit
        hxaudit.record('automation', action, actor='automation', target=target or '', result=result, detail=detail, wait=True)
    except Exception:
        pass


# ---------------------------------------------------------------- engine

def trigger_sig(t):
    return json.dumps(t, sort_keys=True)


def run(now=None, ctx=None):
    """Evaluate every enabled workflow once. Returns the number of events acted on."""
    now = time.time() if now is None else now
    ctx = ctx or Context(now)
    acted = 0
    with db(write=True) as c:
        expire(c, now)
        for row in c.execute('SELECT * FROM workflows WHERE enabled=1 ORDER BY id').fetchall():
            wf = json.loads(row['definition'])
            wid, t = row['id'], dict(wf['trigger'], tz=wf.get('tz', 'UTC'))
            key = 'trigger:%d' % wid
            mem = get_state(c, key, {})
            first = mem.get('sig') != trigger_sig(t)
            if first:
                mem = {'sig': trigger_sig(t)}
            try:
                events = TRIGGER_RUN[t['type']](t, ctx, mem, first)
            except Exception as e:
                events = []
                log_run(c, now, wid, wf, t['type'], None, 'error', {'error': 'Trigger failed (%s)' % type(e).__name__})
            set_state(c, key, mem)
            events = [ev for ev in events if conditions_hold(wf, ev, ctx, t['tz'])]
            if len(events) > MAX_EVENTS_PER_RUN:
                log_run(c, now, wid, wf, t['type'], None, 'limited',
                        {'note': '%d matches at once: acted on the first %d' % (len(events), MAX_EVENTS_PER_RUN)})
                events = events[:MAX_EVENTS_PER_RUN]
            cool = get_state(c, 'cooldown:%d' % wid, {})
            for ev in events:
                slot = ev.get('device') or '*'
                if wf['cooldown'] and now - cool.get(slot, 0) < wf['cooldown'] * 60:
                    continue
                cool[slot] = now
                done = perform(c, wf, wid, ev, ctx)
                outcome = 'ok' if all(r[1] in ('ok', 'skipped') for r in done) else 'failed'
                detail = {'event': ev['title'], 'detail': ev.get('detail', ''), 'actions': [{'type': k, 'result': r, 'message': m} for k, r, m in done]}
                log_run(c, now, wid, wf, t['type'], ev.get('device'), outcome, detail)
                audit('automation.run', ev.get('device') or wf['name'], 'ok' if outcome == 'ok' else 'failed',
                      {'workflow': wf['name'], 'trigger': t['type'], 'event': ev['title'], 'actions': ', '.join('%s %s' % (k, r) for k, r, _ in done)})
                acted += 1
            set_state(c, 'cooldown:%d' % wid, {k: v for k, v in cool.items() if now - v < 10080 * 60})
        c.execute('DELETE FROM runs WHERE ts < ?', (now - KEEP_DAYS * 86400,))
        c.execute('DELETE FROM runs WHERE id <= (SELECT max(id) FROM runs) - ?', (KEEP_RUNS,))
        c.execute('DELETE FROM incidents WHERE closed IS NOT NULL AND closed < ?', (now - KEEP_DAYS * 86400,))
        c.execute("DELETE FROM approvals WHERE state != 'pending' AND created < ?", (now - KEEP_DAYS * 86400,))
    return acted


def log_run(c, now, wid, wf, trigger, device, outcome, detail):
    c.execute('INSERT INTO runs(ts, workflow, name, trigger, device, outcome, detail) VALUES(?,?,?,?,?,?,?)',
              (now, wid, wf['name'], trigger, device, outcome, json.dumps(detail)))


def expire(c, now):
    for r in c.execute("SELECT id, kind, device, name FROM approvals WHERE state='pending' AND expires < ?", (now,)).fetchall():
        c.execute("UPDATE approvals SET state='expired', decided=? WHERE id=?", (now, r['id']))
        audit('automation.approval_expired', r['device'], 'ok', {'request': r['id'], 'kind': r['kind'], 'workflow': r['name']})


# ---------------------------------------------------------------- dashboard

def group_kinds():
    import hxgroups
    try:
        return {g['id']: g['kind'] for g in hxgroups.snapshot().get('groups', [])}
    except Exception:
        return {}


def public_approval(r):
    d = dict(r)
    d['params'] = json.loads(d['params'])
    return d


def snapshot(now=None):
    """Everything the Automation page shows."""
    now = time.time() if now is None else now
    with db() as c:
        wfs = []
        for r in c.execute('SELECT * FROM workflows ORDER BY name COLLATE NOCASE'):
            last = c.execute('SELECT ts, outcome FROM runs WHERE workflow=? ORDER BY id DESC LIMIT 1', (r['id'],)).fetchone()
            wfs.append({'id': r['id'], 'enabled': bool(r['enabled']), 'definition': json.loads(r['definition']),
                        'updated': r['updated'], 'actor': r['actor'], 'last_run': dict(last) if last else None,
                        'runs_7d': c.execute('SELECT count(*) FROM runs WHERE workflow=? AND ts>=?', (r['id'], now - 7 * 86400)).fetchone()[0]})
        runs = [dict(r, detail=json.loads(r['detail'])) for r in c.execute('SELECT * FROM runs ORDER BY id DESC LIMIT 200')]
        pending = [public_approval(r) for r in c.execute("SELECT * FROM approvals WHERE state='pending' AND expires>=? ORDER BY created", (now,))]
        decided = [public_approval(r) for r in c.execute("SELECT * FROM approvals WHERE state!='pending' OR expires<? ORDER BY coalesce(decided, expires) DESC LIMIT 100", (now,))]
        incidents = [dict(r) for r in c.execute('SELECT * FROM incidents ORDER BY closed IS NOT NULL, id DESC LIMIT 100')]
    return {'schema': 1, 'now': now, 'workflows': wfs, 'runs': runs, 'approvals': pending, 'decided': decided, 'incidents': incidents,
            'limits': {'workflows': MAX_WORKFLOWS, 'conditions': MAX_CONDITIONS, 'actions': MAX_ACTIONS}}


def sentinel_observations(now=None):
    """Automation incidents for Sentinel's Incident center: [(key, subject, level, message)]. Open ones are bad;
    ones closed in the last day are healthy, so Sentinel resolves its copy too."""
    now = time.time() if now is None else now
    out = {}
    with db() as c:
        for r in c.execute('SELECT * FROM incidents WHERE closed IS NULL OR closed >= ? ORDER BY id', (now - 86400,)):
            if r['closed'] is None:
                out[r['key']] = (r['key'], r['subject'], r['level'], r['message'])
            elif r['key'] not in out:
                out[r['key']] = (r['key'], r['subject'], 'healthy', 'Closed by ' + (r['closed_by'] or 'an administrator'))
    return list(out.values())


def simulate(d, now=None, ctx=None):
    """What the workflow would act on right now, treating everything current as new. Changes nothing."""
    now = time.time() if now is None else now
    wf = clean(d, group_kinds())
    ctx = ctx or Context(now)
    t = dict(wf['trigger'], tz=wf['tz'])
    if t['type'] == 'schedule':
        events = [{'device': n, 'title': 'Scheduled run', 'severity': 'info'} for n in (ctx.members(t['group']) if t['group'] else [None])]
    elif t['type'] == 'metric':
        events = t_metric(dict(t, minutes=0), ctx, {}, False)
    elif t['type'] == 'device_joined':
        events = t_device_joined(t, ctx, {'members': []}, False)
    else:
        events = TRIGGER_RUN[t['type']](t, ctx, {}, False)
    events = [ev for ev in events if conditions_hold(wf, ev, ctx, t.get('tz', 'UTC'))]
    return {'matches': len(events), 'events': [{'device': ev.get('device'), 'title': ev['title']} for ev in events[:50]]}


def apply(action, d, actor, now=None):
    """One change from the dashboard (administrators only; the dashboard refuses Read-only users first)."""
    need(isinstance(d, dict), 'Invalid request')
    actor = label(actor, 120, 'Operator')
    now = time.time() if now is None else now
    if action == 'simulate':
        return simulate(d.get('workflow'), now)
    kinds = group_kinds() if action == 'workflow_save' else {}
    with db(write=True) as c:
        if action == 'workflow_save':
            wf = clean(d.get('workflow'), kinds)
            wid = d.get('id')
            clash = c.execute('SELECT id FROM workflows WHERE name=?', (wf['name'],)).fetchone()
            if wid is not None:
                need(type(wid) is int and c.execute('SELECT 1 FROM workflows WHERE id=?', (wid,)).fetchone(), 'Unknown workflow')
                need(not clash or clash['id'] == wid, 'A workflow with that name exists')
                c.execute('UPDATE workflows SET name=?, enabled=?, definition=?, updated=?, actor=? WHERE id=?',
                          (wf['name'], int(wf['enabled']), json.dumps(wf), now, actor, wid))
            else:
                need(not clash, 'A workflow with that name exists')
                need(c.execute('SELECT count(*) FROM workflows').fetchone()[0] < MAX_WORKFLOWS, 'Workflow limit reached (%d)' % MAX_WORKFLOWS)
                wid = c.execute('INSERT INTO workflows(name, enabled, definition, created, updated, actor) VALUES(?,?,?,?,?,?)',
                                (wf['name'], int(wf['enabled']), json.dumps(wf), now, now, actor)).lastrowid
            return {'id': wid}
        if action in ('workflow_enable', 'workflow_delete'):
            wid = d.get('id')
            row = c.execute('SELECT * FROM workflows WHERE id=?', (wid,)).fetchone() if type(wid) is int else None
            need(row, 'Unknown workflow')
            if action == 'workflow_delete':
                c.execute('DELETE FROM workflows WHERE id=?', (wid,))
                c.execute('DELETE FROM state WHERE key IN (?,?)', ('trigger:%d' % wid, 'cooldown:%d' % wid))
                c.execute("UPDATE approvals SET state='cancelled', decided=?, actor=? WHERE workflow=? AND state='pending'", (now, actor, wid))
                return {'ok': True}
            need(type(d.get('enabled')) is bool, 'Invalid enabled setting')
            wf = json.loads(row['definition'])
            wf['enabled'] = d['enabled']
            c.execute('UPDATE workflows SET enabled=?, definition=?, updated=?, actor=? WHERE id=?', (int(d['enabled']), json.dumps(wf), now, actor, wid))
            return {'ok': True}
        if action in ('approval_approve', 'approval_reject', 'approval_result'):
            aid = d.get('id')
            need(isinstance(aid, str) and APPROVAL_ID.fullmatch(aid), 'Unknown request')
            r = c.execute('SELECT * FROM approvals WHERE id=?', (aid,)).fetchone()
            need(r, 'Unknown request')
            if action == 'approval_result':
                # The browser reports how the approved step went (it ran it through the owning page's API).
                need(r['state'] == 'approved', 'This request is not waiting for a result')
                need(type(d.get('ok')) is bool, 'Invalid result')
                c.execute('UPDATE approvals SET state=?, result=? WHERE id=?',
                          ('done' if d['ok'] else 'failed', label(d.get('message', ''), 300, 'Result', empty=True), aid))
                return {'ok': True}
            need(r['state'] == 'pending', 'This request was already %s' % r['state'])
            need(r['expires'] >= now, 'This request has expired')
            if action == 'approval_reject':
                c.execute("UPDATE approvals SET state='rejected', decided=?, actor=?, result=? WHERE id=?",
                          (now, actor, label(d.get('reason', ''), 200, 'Reason', empty=True), aid))
                return {'ok': True}
            c.execute("UPDATE approvals SET state='approved', decided=?, actor=? WHERE id=?", (now, actor, aid))
            return {'approval': public_approval(c.execute('SELECT * FROM approvals WHERE id=?', (aid,)).fetchone())}
        if action == 'incident_close':
            iid = d.get('id')
            need(type(iid) is int and c.execute('SELECT 1 FROM incidents WHERE id=? AND closed IS NULL', (iid,)).fetchone(), 'Unknown or closed incident')
            c.execute('UPDATE incidents SET closed=?, closed_by=? WHERE id=?', (now, actor, iid))
            return {'ok': True}
    raise Error('Unknown action')


# ---------------------------------------------------------------- command line

@contextmanager
def single(path=None):
    p = pathlib.Path(path or str(DB) + '.lock')
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, 'w') as f:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise SystemExit('Another automation run is in progress')
        yield


def main(argv):
    if argv[:1] == ['run']:
        with single():
            n = run()
        print('HyperX Automation: acted on %d event%s' % (n, '' if n == 1 else 's'))
        return 0
    if argv[:1] == ['list']:
        for w in snapshot()['workflows']:
            last = w['last_run']
            print('%4d  %-3s %-14s %-40s %s' % (w['id'], 'on' if w['enabled'] else 'off', w['definition']['trigger']['type'], w['definition']['name'][:40],
                                               time.strftime('%Y-%m-%d %H:%M', time.localtime(last['ts'])) + ' ' + last['outcome'] if last else 'never'))
        return 0
    if argv[:1] == ['approvals']:
        for a in snapshot()['approvals']:
            print('%s  %-8s %-16s %s' % (a['id'], a['kind'], a['device'], a['name']))
        return 0
    print(__doc__.split('Command line')[1].strip(), file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
