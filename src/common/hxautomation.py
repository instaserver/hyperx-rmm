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
              event           a server event: a device goes offline or enrolls, a patch run finishes (or fails), a
                              user asks for help, a certificate expires soon or fails to renew or install, HyperX
                              Anti-Virus finds a threat (read from the webhook journal, hxwebhooks.journal)
  conditions  device in / not in a group, has / lacks a tag, platform, name pattern, severity at least, time of day,
              weekday, device covered / not covered by a policy (hxpolicies) (all or any must hold)
  actions     notify          through the notification channels (hxnotify) with a severity
              incident        open an automation incident; Sentinel shows it in the Incident center until an
                              administrator closes it on the Automation page
              tag / group     add the device to a tag or a static group (HyperX RMM data, not the device)
              check           a read-only check: the device's current health, or an uptime probe run now
              approval        an approval request for a Script Library script, a Patch management install or a
                              Proxmox snapshot of the device
              playbook        an auto-fix playbook on the device (see below)
              ticket          open a ticket for the device (HyperX PSA, hxpsa), once while the same ticket is open

Only a playbook can change a device without a person in the loop, and only when an administrator made both the
playbook automatic and turned on auto-fix for the server. Any other script, patch or snapshot happens when an
administrator approves the request on the Automation page; the browser then runs it through the same Script Library,
Patch management or Proxmox call (and checks) as if the administrator had started it there. A request that nobody
approves expires.

Auto-fix playbooks (HX SMART ALERTING 1.0): up to five remediation steps (restart a service, run a Script Library
script, clean up temporary files, wait) that a workflow starts for one device, then a check that the problem is gone:
the Sentinel incident that fired the workflow resolved, or the metric is back under its threshold. A playbook that did
not help (or a step that failed) escalates: a notification at the playbook's severity and an automation incident.
  mode   approval    every run waits for an administrator's approval first (the default)
         automatic   runs at once, but only while auto-fix is turned on for the server; otherwise it asks for approval
A playbook runs at most max_runs times per device in 24 hours. The run that is approved or queued keeps a copy of the
playbook as it was, so a later edit never changes what was approved. Steps run on hyperx-rmm-autofix.timer
("hxautomation.py fixes", root) through the Remote broker's Script Library socket, over the same audited path as any
library run (operator "Auto-fix: <playbook>"); a server with script runs turned off (script-library.disabled) runs none.

Everything a workflow does is written to the audit log (service "automation") and to the workflow's run history.
Workflows are saved from the dashboard (Management > Automation); the engine runs every minute
(hyperx-rmm-automation.timer, root) because notification settings are root only.

Storage: /var/lib/hyperx-rmm/automation/automation.sqlite3 (group hxops-automation, shared with the dashboard).

Command line (run as root on the server):

    hxautomation.py run              evaluate every enabled workflow once (the timer does this)
    hxautomation.py list             workflows with their trigger and last run
    hxautomation.py approvals        pending approval requests
    hxautomation.py fixes            run the queued auto-fix playbook steps (hyperx-rmm-autofix.timer does this)
    hxautomation.py playbooks        auto-fix playbooks and their recent runs
"""
from contextlib import contextmanager
import fcntl, fnmatch, json, os, pathlib, re, secrets, sqlite3, sys, time
import hxshared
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

TRIGGERS = ('incident', 'metric', 'device_joined', 'schedule', 'vulnerability', 'event')
# HX AUTOMATION 1.1: server events (the webhook journal, hxwebhooks.journal) that can start a workflow
EVENT_TRIGGERS = {
    'device.offline': 'A device goes offline',
    'device.enrolled': 'A new device enrolls',
    'patch_run.finished': 'A patch run finishes',
    'help.requested': 'A user asks for help',
    'certificate.expiring': 'A certificate is about to expire',
    'certificate.failed': 'A certificate renewal or install fails',
    'av.detection': 'HyperX Anti-Virus finds a threat',
}
PATCH_FAILED = ('failed', 'partial', 'timeout', 'error')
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
ACTIONS = ('notify', 'incident', 'tag', 'group', 'check', 'approval', 'playbook', 'ticket')
TICKET_PRIORITIES = ('low', 'normal', 'high', 'urgent')
APPROVAL_KINDS = ('script', 'patch', 'snapshot', 'playbook')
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
# Auto-fix playbooks
MAX_PLAYBOOKS, MAX_STEPS = 50, 5
STEP_TYPES = ('service_restart', 'script', 'disk_cleanup', 'wait')
PLAYBOOK_MODES = ('approval', 'automatic')
PLATFORMS = ('any', 'windows', 'linux')
ESCALATE = ('off', 'warning', 'critical')
SERVICE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.@-]{0,95}\Z')
SERVICE_DENY = re.compile(r'(?i)ssh|hyperx|hxagent')     # the agent and its path back must stay up
FIX_ID = re.compile(r'[0-9a-f]{16}\Z')
FIX_ACTIVE = ('approval', 'queued', 'running', 'verifying', 'ran', 'steps_failed')
FIX_PARALLEL = 4              # fixes (on different devices) whose steps run at the same time
VERIFY_GRACE = 30 * 60        # verification waits this long for fresh Sentinel data, then reports "could not verify"
BROKER_SOCKET = os.environ.get('HX_ACTION_SOCKET', '/run/hyperx-remote/actions.sock')
OUTPUT = 2000                 # characters of a step's output kept with the run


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
CREATE TABLE IF NOT EXISTS playbooks(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, definition TEXT NOT NULL,
  created REAL, updated REAL, actor TEXT);
CREATE TABLE IF NOT EXISTS fixes(id TEXT PRIMARY KEY, created REAL NOT NULL, playbook INTEGER, name TEXT NOT NULL,
  definition TEXT NOT NULL, device TEXT NOT NULL, workflow INTEGER, wname TEXT, reason TEXT NOT NULL, source TEXT,
  verify TEXT, state TEXT NOT NULL, approval TEXT, steps TEXT, started REAL, finished REAL, verify_at REAL, result TEXT);
CREATE INDEX IF NOT EXISTS fixes_state ON fixes(state);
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
            hxshared.group_writable(DB)   # SQLite makes it 0640: the other service of the group must write too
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
    if kind == 'event':
        need(t.get('event') in EVENT_TRIGGERS, 'Choose a server event')
        need(type(t.get('failed_only', True)) is bool, 'Invalid failed-runs setting')
        out = {'type': kind, 'event': t['event']}
        if t['event'] == 'patch_run.finished':
            out['failed_only'] = t.get('failed_only', True)
        return out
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
        need(v in ('windows', 'linux', 'macos'), 'A platform is Windows, Linux or macOS')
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


def clean_action(a, groups, playbooks=None):
    need(isinstance(a, dict) and a.get('type') in ACTIONS, 'Unknown action')
    kind = a['type']
    if kind == 'playbook':
        need(type(a.get('playbook')) is int and a['playbook'] in (playbooks or {}), 'Choose an auto-fix playbook')
        return {'type': kind, 'playbook': a['playbook']}
    if kind == 'ticket':
        need(a.get('priority', 'normal') in TICKET_PRIORITIES, 'A ticket priority is low, normal, high or urgent')
        return {'type': kind, 'priority': a.get('priority', 'normal'), 'subject': label(a.get('subject', ''), 120, 'Ticket subject', empty=True)}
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
    need(a.get('kind') in APPROVAL_KINDS[:3], 'Choose what the approval request is for')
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


def clean(d, groups, playbooks=None):
    """A complete, validated workflow definition. groups maps group id to 'static' or 'dynamic'; playbooks maps
    playbook id to its definition."""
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
    out['actions'] = [clean_action(a, groups, playbooks) for a in acts]
    out['cooldown'] = integer(d.get('cooldown', 60), 0, 10080, 'The quiet period')
    tz = d.get('tz', 'UTC')     # for the schedule and the time and weekday conditions
    need(isinstance(tz, str) and len(tz) <= 64, 'Unknown time zone')
    _zone(tz)
    out['tz'] = tz
    device_actions = [a['type'] for a in out['actions'] if a['type'] in ('tag', 'group', 'approval', 'playbook') or a.get('check') == 'device_health']
    if out['trigger']['type'] == 'schedule' and out['trigger']['group'] is None:
        need(not device_actions, 'A schedule without a device group has no device for: ' + ', '.join(sorted(set(device_actions))))
    return out


def clean_step(x):
    need(isinstance(x, dict) and x.get('type') in STEP_TYPES, 'Unknown playbook step')
    kind = x['type']
    if kind == 'service_restart':
        name = x.get('service')
        need(isinstance(name, str) and SERVICE.fullmatch(name), 'Enter the service name (letters, digits and _ . @ -)')
        need(not SERVICE_DENY.search(name), 'The agent and SSH services cannot be restarted by a playbook')
        return {'type': kind, 'service': name}
    if kind == 'script':
        need(isinstance(x.get('script'), str) and SCRIPT_ID.fullmatch(x['script']), 'Choose a Script Library script')
        need(x.get('timeout', 300) in SCRIPT_TIMEOUTS, 'Invalid time limit')
        return {'type': kind, 'script': x['script'], 'script_name': label(x.get('script_name', ''), 80, 'Script name', empty=True),
                'timeout': x.get('timeout', 300)}
    if kind == 'disk_cleanup':
        return {'type': kind, 'days': integer(x.get('days', 7), 1, 90, 'Files older than (days)')}
    return {'type': kind, 'minutes': integer(x.get('minutes', 2), 1, 10, 'The wait')}


def clean_playbook(d):
    """A complete, validated auto-fix playbook."""
    need(isinstance(d, dict), 'Invalid playbook')
    out = {'name': label(d.get('name'), 60, 'Playbook name'), 'description': label(d.get('description', ''), 300, 'Description', empty=True)}
    need(d.get('mode', 'approval') in PLAYBOOK_MODES, 'A playbook asks for approval or runs automatically')
    need(d.get('platform', 'any') in PLATFORMS, 'Choose Windows, Linux or any platform')
    steps = d.get('steps')
    need(isinstance(steps, list) and 1 <= len(steps) <= MAX_STEPS, 'Add one to %d steps' % MAX_STEPS)
    out.update(mode=d.get('mode', 'approval'), platform=d.get('platform', 'any'), steps=[clean_step(x) for x in steps],
               verify_minutes=integer(d.get('verify_minutes', 10), 0, 120, 'The check after the steps (minutes)'),
               max_runs=integer(d.get('max_runs', 3), 1, 10, 'Runs per device in 24 hours'))
    need(d.get('escalate', 'critical') in ESCALATE, 'Escalate with a warning, a critical notice or not at all')
    need(type(d.get('escalate_incident', True)) is bool and type(d.get('notify_fixed', False)) is bool, 'Invalid escalation setting')
    out.update(escalate=d.get('escalate', 'critical'), escalate_incident=d.get('escalate_incident', True), notify_fixed=d.get('notify_fixed', False))
    return out


def playbook_map(c):
    return {r['id']: json.loads(r['definition']) for r in c.execute('SELECT id, definition FROM playbooks')}


# ---------------------------------------------------------------- sources

def read_json(name):
    try:
        d = json.loads((OPS / name).read_text())
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


class Context:
    """What the engine knows on one run. Sources are read once, on first use."""

    def __init__(self, now, sentinel=None, vulns=None, groups=None, events=None):
        self.now = now
        self._sentinel, self._vulns, self._groups = sentinel, vulns, groups
        self._events = events          # tests: a list of journal rows instead of hxwebhooks.journal()
        self._journal = {}

    def journal_head(self):
        if self._events is not None:
            return max((e['seq'] for e in self._events), default=0)
        import hxwebhooks
        return hxwebhooks.journal_head()

    def journal(self, after):
        """Server events after sequence number 'after' (read once per run for each starting point)."""
        if after not in self._journal:
            if self._events is not None:
                self._journal[after] = [e for e in self._events if e['seq'] > after]
            else:
                import hxwebhooks
                self._journal[after] = hxwebhooks.journal(after)
        return self._journal[after]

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
            if h.get('name') == device and h.get('kind') in ('windows', 'linux', 'macos'):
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
        if inc.get('flapping'):
            continue       # HX SMART ALERTING 1.0: a flapping incident does not start workflows again and again
        out.append({'key': ident, 'device': incident_device(key, known), 'severity': inc.get('level'), 'source': key,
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
                        'check': {'metric': t['metric'], 'op': t['op'], 'value': t['value']},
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


def _host(x):
    return x if isinstance(x, str) and HOST.fullmatch(x) else None


def event_item(event, data, hosts):
    """A journal row as a workflow event, or None when it does not fit (bad data)."""
    if not isinstance(data, dict):
        return None
    dev = _host(data.get('device') or data.get('host')) or next((h for h in hosts if _host(h)), None)
    who = dev or 'the server'
    if event == 'device.offline':
        return dev and ('warning', '%s went offline' % dev, str(data.get('status') or '')[:200])
    if event == 'device.enrolled':
        return dev and ('info', '%s enrolled' % dev, ('Platform: %s' % data['platform']) if data.get('platform') else '')
    if event == 'patch_run.finished':
        state = str(data.get('state') or '')
        bad = state in PATCH_FAILED
        return ('warning' if bad else 'info', 'Patch run on %s %s' % (who, 'failed (%s)' % state if bad else 'finished (%s)' % (state or 'done')),
                str(data.get('message') or '')[:300])
    if event == 'help.requested':
        return ('warning' if data.get('urgency') == 'high' else 'info',
                'Help request from %s on %s' % (str(data.get('user') or 'a user')[:60], who), str(data.get('subject') or '')[:200])
    if event == 'certificate.expiring':
        days = data.get('days') if type(data.get('days')) is int else None
        sev = 'critical' if data.get('level') in ('cert.expired', 'cert.expiring_soon') or (days is not None and days <= 7) else 'warning'
        when = 'expired %d days ago' % -days if days is not None and days < 0 else 'expires in %s days' % days if days is not None else 'expires soon'
        return sev, 'Certificate %s %s' % (str(data.get('name') or '?')[:80], when), ', '.join(str(n) for n in (data.get('names') or [])[:5])
    if event == 'certificate.failed':
        what = 'install failed' if data.get('event') == 'deploy_failed' else 'renewal failed'
        return 'warning', 'Certificate %s: %s%s' % (str(data.get('name') or '?')[:80], what, ' on ' + dev if dev else ''), str(data.get('message') or '')[:300]
    if event == 'av.detection':
        sev = data.get('severity') if data.get('severity') in RANK else 'high'
        return (sev, 'Threat on %s: %s' % (who, str(data.get('name') or data.get('rule') or 'detection')[:100]),
                ' '.join(x for x in (str(data.get('path') or '')[:200], ('Action: %s' % data['action']) if data.get('action') else '') if x))
    return None


def t_event(t, ctx, mem, first):
    head = ctx.journal_head()
    if first or not isinstance(mem.get('seq'), int) or mem['seq'] > head:
        mem['seq'] = head          # start from now; a journal that was reset starts again from its end
        return []
    out = []
    for row in ctx.journal(mem['seq']):
        mem['seq'] = max(mem['seq'], row['seq'])
        if row['event'] != t['event']:
            continue
        data, hosts = row.get('data'), [h for h in row.get('hosts') or [] if isinstance(h, str)]
        if t['event'] == 'patch_run.finished' and t.get('failed_only', True) and isinstance(data, dict) and data.get('state') not in PATCH_FAILED:
            continue
        item = event_item(t['event'], data, hosts)
        if not item:
            continue
        dev = _host((data or {}).get('device') or (data or {}).get('host')) or next((h for h in hosts if _host(h)), None)
        out.append({'key': 'event:%d' % row['seq'], 'device': dev, 'severity': item[0], 'title': item[1], 'detail': item[2]})
    return out


TRIGGER_RUN = {'incident': t_incident, 'metric': t_metric, 'device_joined': t_device_joined, 'schedule': t_schedule,
               'vulnerability': t_vulnerability, 'event': t_event}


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


def a_ticket(a, wf, ev, actor):
    """Open a PSA ticket for the event's device (HyperX PSA, hxpsa)."""
    dev = ev.get('device')
    if not dev:
        return 'skipped', 'No device for a ticket'
    import hxpsa
    subject = (a.get('subject') or ev['title'])[:120]
    desc = '%s\n%s\n\nOpened by the automation workflow %s.' % (ev['title'], ev.get('detail', ''), wf['name'])
    subject = ' '.join(subject.split())
    with hxpsa.db() as c:
        same = c.execute('SELECT id FROM tickets WHERE device=? AND subject=? AND status NOT IN (%s)' % ','.join('?' * len(hxpsa.DONE)),
                         (dev.upper(), subject) + tuple(hxpsa.DONE)).fetchone()
    if same:
        return 'ok', 'Ticket %s for %s is still open' % (same[0], dev)
    try:
        r = hxpsa.apply('ticket_open', {'device': dev, 'subject': subject, 'description': desc.strip()[:4000], 'priority': a['priority']}, actor)
    except hxpsa.Error as e:
        return 'failed', str(e)[:200]
    tid = r.get('id') if isinstance(r, dict) else r
    return 'ok', 'Opened ticket %s for %s' % (tid, dev) if tid else 'Opened a ticket for %s' % dev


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


# ---------------------------------------------------------------- auto-fix playbooks

def approval_kind(aid):
    """The kind of a pending approval request ('script', 'patch', 'snapshot', 'playbook'), or None (hxrbac uses it:
    approving a playbook run is Administrator only)."""
    if not (isinstance(aid, str) and APPROVAL_ID.fullmatch(aid)):
        return None
    with db() as c:
        r = c.execute('SELECT kind FROM approvals WHERE id=?', (aid,)).fetchone()
    return r['kind'] if r else None


def autofix_enabled(c):
    return get_state(c, 'autofix', {}).get('enabled') is True


def a_playbook(c, a, wf, wid, ev, ctx):
    """Start (or ask approval for) an auto-fix playbook on the event's device."""
    dev = ev.get('device')
    if not dev:
        return 'skipped', 'No device'
    row = c.execute('SELECT * FROM playbooks WHERE id=?', (a['playbook'],)).fetchone()
    if row is None:
        return 'failed', 'The auto-fix playbook no longer exists'
    pb = json.loads(row['definition'])
    if pb['platform'] != 'any':
        plat = ctx.platform(dev)
        if plat and plat != pb['platform']:
            return 'skipped', '%s is a %s device; %s is for %s' % (dev, plat.capitalize(), pb['name'], pb['platform'].capitalize())
    active = c.execute('SELECT id, state FROM fixes WHERE playbook=? AND device=? AND state IN (%s)' % ','.join('?' * len(FIX_ACTIVE)),
                       (row['id'], dev) + FIX_ACTIVE).fetchone()
    if active:
        return 'ok', '%s is already %s on %s (run %s)' % (pb['name'], 'waiting for approval' if active['state'] == 'approval' else 'running', dev, active['id'])
    used = c.execute("SELECT count(*) FROM fixes WHERE playbook=? AND device=? AND created>=? AND state NOT IN ('rejected','expired','cancelled')",
                     (row['id'], dev, ctx.now - 86400)).fetchone()[0]
    if used >= pb['max_runs']:
        return 'skipped', '%s already ran %d time%s on %s in 24 hours (limit %d)' % (pb['name'], used, '' if used == 1 else 's', dev, pb['max_runs'])
    fid = secrets.token_hex(8)
    reason = ('%s. %s' % (ev['title'], ev.get('detail', ''))).strip()[:400]
    automatic = pb['mode'] == 'automatic' and autofix_enabled(c)
    approval = None
    if not automatic:
        approval = secrets.token_hex(8)
        c.execute('INSERT INTO approvals(id, created, expires, workflow, name, kind, device, params, reason, state) VALUES(?,?,?,?,?,?,?,?,?,?)',
                  (approval, ctx.now, ctx.now + 24 * 3600, wid, wf['name'], 'playbook', dev,
                   json.dumps({'playbook': row['id'], 'playbook_name': pb['name'], 'fix': fid}, sort_keys=True), reason, 'pending'))
    c.execute('INSERT INTO fixes(id, created, playbook, name, definition, device, workflow, wname, reason, source, verify, state, approval) '
              'VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',
              (fid, ctx.now, row['id'], pb['name'], json.dumps(pb), dev, wid, wf['name'], reason, ev.get('source'),
               json.dumps(ev['check']) if ev.get('check') else None, 'queued' if automatic else 'approval', approval))
    audit('automation.fix_queued', dev, 'ok', {'playbook': pb['name'], 'workflow': wf['name'], 'run': fid,
                                               'mode': 'automatic' if automatic else 'approval'})
    if automatic:
        return 'ok', 'Auto-fix %s started on %s (run %s)' % (pb['name'], dev, fid)
    why = '' if pb['mode'] == 'approval' else ' (auto-fix is turned off for the server)'
    return 'ok', 'Approval requested: auto-fix %s on %s%s (id %s)' % (pb['name'], dev, why, approval)


def fix_check(fix, ctx):
    """Is the problem that started this fix gone? True, False, or None when it cannot be told right now."""
    if ctx.sentinel.get('stale'):
        return None
    if fix['source']:
        return not any(i.get('key') == fix['source'] for i in ctx.sentinel.get('incidents', []))
    chk = json.loads(fix['verify']) if fix['verify'] else None
    if chk:
        h = ctx.host(fix['device'])
        v = (disk_max(h) if chk['metric'] == 'disk' else h.get(chk['metric'])) if h else None
        if not isinstance(v, (int, float)) or isinstance(v, bool):
            return None
        return not (v > chk['value'] if chk['op'] == 'above' else v < chk['value'])
    return True


def settle_fixes(c, now, ctx):
    """Finish auto-fix runs whose steps are done: verify, then report or escalate."""
    for r in c.execute("SELECT * FROM fixes WHERE state IN ('ran','steps_failed','verifying')").fetchall():
        pb = json.loads(r['definition'])
        if r['state'] == 'verifying' and now < r['verify_at']:
            continue
        if r['state'] == 'steps_failed':
            state, msg = 'failed', r['result'] or 'A step failed'
        elif r['state'] == 'ran' and not (r['source'] or r['verify']):
            state, msg = 'done', 'Steps completed (nothing to check afterwards)'
        else:
            ok = fix_check(r, ctx)
            if ok is None and now < (r['verify_at'] or now) + VERIFY_GRACE:
                continue
            state, msg = {True: ('fixed', 'The problem is gone after the steps'),
                          False: ('not_fixed', 'The problem is still there after the steps'),
                          None: ('not_fixed', 'Could not check the result: no fresh Sentinel data')}[ok]
        c.execute('UPDATE fixes SET state=?, finished=?, result=? WHERE id=?', (state, now, msg[:300], r['id']))
        if r['approval']:
            c.execute('UPDATE approvals SET state=?, result=? WHERE id=?', ('done' if state in ('fixed', 'done') else 'failed', msg[:300], r['approval']))
        audit('automation.fix_result', r['device'], 'ok' if state in ('fixed', 'done') else 'failed',
              {'playbook': r['name'], 'run': r['id'], 'state': state, 'result': msg})
        steps = '\n'.join('  %s: %s' % (x.get('label', x.get('type')), x.get('message', '')) for x in json.loads(r['steps'] or '[]'))
        body = '%s on %s: %s.\nWhy it ran: %s\nSteps:\n%s' % (r['name'], r['device'], msg, r['reason'], steps or '  (none)')
        url = ops_url()
        if url:
            body += '\n' + url + '/#automation'
        try:
            import hxnotify
            if state in ('fixed', 'done'):
                if pb.get('notify_fixed'):
                    hxnotify.send('HyperX Auto-fix: %s fixed %s' % (r['name'], r['device']), body, severity='info')
                continue
            if pb.get('escalate', 'critical') != 'off':
                hxnotify.send('HyperX Auto-fix: %s did not fix %s' % (r['name'], r['device']), body, severity=pb['escalate'])
        except Exception:
            pass
        if pb.get('escalate_incident', True):
            key = 'automation:fix:%d:%s' % (r['playbook'] or 0, r['device'])
            if not c.execute('SELECT 1 FROM incidents WHERE key=? AND closed IS NULL', (key,)).fetchone():
                c.execute('INSERT INTO incidents(key, opened, level, subject, message, workflow, name) VALUES(?,?,?,?,?,?,?)',
                          (key, now, 'critical' if pb.get('escalate') == 'critical' else 'warning', r['device'],
                           ('Auto-fix %s: %s' % (r['name'], msg))[:300], r['workflow'], r['wname'] or r['name']))


# --- the step runner (hyperx-rmm-autofix.timer, root)

def q(v):
    return "'" + v.replace("'", "'\\''") + "'"


def step_script(step, kind):
    """(shell, body) of a generated step script for a Linux or Windows device."""
    if step['type'] == 'service_restart':
        if kind == 'linux':
            return 'bash', (f"u={q(step['service'])}; case \"$u\" in *.*) ;; *) u=\"$u.service\";; esac\n"
                            "systemctl cat -- \"$u\" >/dev/null 2>&1 || { echo \"Unit $u not found\"; exit 3; }\n"
                            "systemctl restart -- \"$u\" || exit 1\n"
                            "for i in $(seq 1 30); do systemctl is-active --quiet -- \"$u\" && { echo \"$u restarted and active\"; exit 0; }; sleep 2; done\n"
                            "echo \"$u did not become active ($(systemctl is-active -- \"$u\"))\"; exit 1\n")
        n = step['service'].replace("'", "''")
        return 'powershell', (f"$ErrorActionPreference='Stop'; $n='{n}'; $s=Get-Service -Name $n -ErrorAction SilentlyContinue\n"
                              "if(-not $s){Write-Output \"Service $n not found\"; exit 3}\n"
                              "try{Restart-Service -InputObject $s -Force; $s.WaitForStatus('Running',[TimeSpan]::FromSeconds(120))}catch{Write-Output $_.Exception.Message; exit 1}\n"
                              "Write-Output \"$n restarted and running\"; exit 0\n")
    days = int(step['days'])
    if kind == 'linux':
        return 'bash', ("before=$(df -Pk / | awk 'NR==2{print $4}')\n"
                        f"command -v journalctl >/dev/null && journalctl --vacuum-time={days}d >/dev/null 2>&1\n"
                        "command -v apt-get >/dev/null && apt-get clean >/dev/null 2>&1\n"
                        "command -v dnf >/dev/null && dnf clean packages >/dev/null 2>&1\n"
                        f"find /tmp /var/tmp -xdev -type f -atime +{days} -delete 2>/dev/null\n"
                        "after=$(df -Pk / | awk 'NR==2{print $4}')\n"
                        "echo \"Freed about $(( (after-before)/1024 )) MB on /\"; exit 0\n")
    return 'powershell', ("$ErrorActionPreference='SilentlyContinue'; $before=(Get-PSDrive C).Free\n"
                          f"$cut=(Get-Date).AddDays(-{days})\n"
                          "$paths=@(\"$env:SystemRoot\\Temp\") + @(Get-ChildItem 'C:\\Users' -Directory -Force | ForEach-Object { Join-Path $_.FullName 'AppData\\Local\\Temp' })\n"
                          "foreach($p in $paths){ if(Test-Path -LiteralPath $p){ Get-ChildItem -LiteralPath $p -Recurse -File -Force | "
                          "Where-Object { $_.LastWriteTime -lt $cut } | Remove-Item -Force } }\n"
                          "$after=(Get-PSDrive C).Free\n"
                          "Write-Output ('Freed about {0} MB on C:' -f [math]::Round(($after-$before)/1MB)); exit 0\n")


STEP_LABEL = {'service_restart': 'Restart service', 'script': 'Run script', 'disk_cleanup': 'Clean up temporary files', 'wait': 'Wait'}


def broker(req, timeout, path=None):
    """One request to the Remote broker's action socket (root only); the answer dict. Raises RuntimeError."""
    import socket
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.settimeout(timeout); s.connect(path or BROKER_SOCKET)
        s.sendall(json.dumps(req).encode() + b'\n'); buf = b''
        while not buf.endswith(b'\n'):
            b = s.recv(65536)
            if not b:
                raise RuntimeError('The Remote service closed the connection')
            buf += b
            need(len(buf) <= 1024 * 1024, 'Invalid answer from the Remote service')
        d = json.loads(buf)
        if not isinstance(d, dict):
            raise RuntimeError('Invalid answer from the Remote service')
        if 'error' in d:
            raise RuntimeError(str(d['error'])[:300])
        return d
    except socket.timeout:
        raise RuntimeError('No answer from the Remote service in time') from None
    except (FileNotFoundError, ConnectionRefusedError):
        raise RuntimeError('The Remote service (hxremote-native) is not running') from None
    finally:
        s.close()


def run_step(step, fix, kind, call, sleep):
    """One step on the device: (passed, message)."""
    if step['type'] == 'wait':
        sleep(step['minutes'] * 60)
        return True, 'Waited %d min' % step['minutes']
    actor, target = ('Auto-fix: ' + fix['name'])[:80], ('Auto-fix ' + fix['name'])[:80]
    if step['type'] == 'script':
        req = {'op': 'run', 'host': fix['device'], 'script': step['script'], 'timeout': step['timeout'], 'actor': actor, 'target': target}
        limit = step['timeout']
    else:
        shell, body = step_script(step, kind)
        req = {'op': 'run', 'host': fix['device'], 'name': STEP_LABEL[step['type']], 'shell': shell, 'body': body, 'timeout': 300,
               'actor': actor, 'target': target}
        limit = 300
    try:
        d = call(req, limit + 600)
    except Exception as e:
        return False, str(e)[:300]
    out = (d.get('output') or '').strip()
    last = out.splitlines()[-1][:200] if out else ''
    if d.get('state') == 'success':
        return True, last or 'Done'
    return False, (d.get('message') or last or 'Step failed (%s)' % d.get('state'))[:300]


def fix_kind(device):
    try:
        import hxgroups
        return next((x['platform'] for x in hxgroups.devices() if x['name'] == device), '')
    except Exception:
        return ''


def execute_fix(fix, call=broker, sleep=time.sleep, kind=None, now=time.time):
    """Run one claimed fix's steps in order; the first failure stops the rest. Records the outcome."""
    pb = json.loads(fix['definition'])
    kind = kind or fix_kind(fix['device'])
    results, ok = [], True
    if kind not in ('windows', 'linux'):
        ok, results = False, [{'type': 'device', 'label': 'Device', 'state': 'failed', 'message': '%s is not an enrolled agent' % fix['device']}]
    for step in pb['steps'] if ok else []:
        passed, msg = run_step(step, fix, kind, call, sleep)
        label_ = STEP_LABEL[step['type']] + (' ' + step.get('service', '') if step['type'] == 'service_restart' else
                                              ' ' + (step.get('script_name') or step.get('script', '')) if step['type'] == 'script' else '')
        results.append({'type': step['type'], 'label': label_.strip(), 'state': 'passed' if passed else 'failed', 'message': msg[:OUTPUT]})
        if not passed:
            ok = False
            break
    t = now()
    verify = bool(fix['source'] or fix['verify'])
    state = ('verifying' if verify else 'ran') if ok else 'steps_failed'
    first_fail = next((x for x in results if x['state'] == 'failed'), None)
    result = None if ok else '%s failed: %s' % (first_fail['label'], first_fail['message'])
    with db(write=True) as c:
        c.execute('UPDATE fixes SET state=?, steps=?, finished=?, verify_at=?, result=? WHERE id=?',
                  (state, json.dumps(results), t, t + pb['verify_minutes'] * 60 if verify else None, result and result[:300], fix['id']))
    audit('automation.fix_run', fix['device'], 'ok' if ok else 'failed',
          {'playbook': fix['name'], 'run': fix['id'], 'steps': '; '.join('%s %s' % (x['label'], x['state']) for x in results)})
    return state


def run_fixes(now=None, call=broker, sleep=time.sleep, kinds=None):
    """Claim the queued fixes and run their steps (FIX_PARALLEL at a time, one per device). Returns how many ran."""
    import concurrent.futures
    now = time.time() if now is None else now
    with db(write=True) as c:
        c.execute("UPDATE fixes SET state='steps_failed', result=? WHERE state='running' AND started < ?",
                  ('The auto-fix runner stopped during the steps', now - 4 * 3600))
        busy = {r['device'] for r in c.execute("SELECT device FROM fixes WHERE state='running'")}
        claimed = []
        for r in c.execute("SELECT * FROM fixes WHERE state='queued' ORDER BY created").fetchall():
            if r['device'] in busy:
                continue
            pb = json.loads(r['definition'])
            if r['approval'] is None and not (pb['mode'] == 'automatic' and autofix_enabled(c)):
                c.execute("UPDATE fixes SET state='cancelled', finished=?, result=? WHERE id=?", (now, 'Auto-fix was turned off before it ran', r['id']))
                continue
            busy.add(r['device'])
            c.execute("UPDATE fixes SET state='running', started=? WHERE id=?", (now, r['id']))
            claimed.append(dict(r))
    if not claimed:
        return 0
    t0 = time.time()
    clock = lambda: now + (time.time() - t0)
    with concurrent.futures.ThreadPoolExecutor(max_workers=FIX_PARALLEL) as pool:
        list(pool.map(lambda f: execute_fix(f, call, sleep, (kinds or {}).get(f['device']), clock), claimed))
    return len(claimed)


def notify_body(wf, ev, results):
    lines = [ev['title']]
    if ev.get('detail'):
        lines.append(ev['detail'])
    if ev.get('device'):
        lines.append('Device: ' + ev['device'])
    lines += [m for kind, m in results if kind in ('check', 'approval', 'incident', 'playbook', 'ticket')]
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
            elif kind == 'playbook':
                res = a_playbook(c, a, wf, wid, ev, ctx)
            elif kind == 'ticket':
                res = a_ticket(a, wf, ev, actor)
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
        settle_fixes(c, now, ctx)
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
        c.execute('DELETE FROM fixes WHERE state NOT IN (%s) AND created < ?' % ','.join('?' * len(FIX_ACTIVE)), FIX_ACTIVE + (now - KEEP_DAYS * 86400,))
    return acted


def log_run(c, now, wid, wf, trigger, device, outcome, detail):
    c.execute('INSERT INTO runs(ts, workflow, name, trigger, device, outcome, detail) VALUES(?,?,?,?,?,?,?)',
              (now, wid, wf['name'], trigger, device, outcome, json.dumps(detail)))


def expire(c, now):
    for r in c.execute("SELECT id, kind, device, name FROM approvals WHERE state='pending' AND expires < ?", (now,)).fetchall():
        c.execute("UPDATE approvals SET state='expired', decided=? WHERE id=?", (now, r['id']))
        c.execute("UPDATE fixes SET state='expired', finished=? WHERE approval=? AND state='approval'", (now, r['id']))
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
        playbooks = [{'id': r['id'], 'definition': json.loads(r['definition']), 'updated': r['updated'], 'actor': r['actor'],
                      'runs_7d': c.execute('SELECT count(*) FROM fixes WHERE playbook=? AND created>=?', (r['id'], now - 7 * 86400)).fetchone()[0],
                      'fixed_7d': c.execute("SELECT count(*) FROM fixes WHERE playbook=? AND created>=? AND state IN ('fixed','done')", (r['id'], now - 7 * 86400)).fetchone()[0]}
                     for r in c.execute('SELECT * FROM playbooks ORDER BY name COLLATE NOCASE')]
        fixes = [dict({k: r[k] for k in r.keys() if k != 'definition'}, steps=json.loads(r['steps'] or '[]'))
                 for r in c.execute('SELECT * FROM fixes ORDER BY created DESC LIMIT 100')]
        autofix = get_state(c, 'autofix', {'enabled': False})
    return {'schema': 1, 'now': now, 'workflows': wfs, 'runs': runs, 'approvals': pending, 'decided': decided, 'incidents': incidents,
            'playbooks': playbooks, 'fixes': fixes, 'autofix': autofix,
            'limits': {'workflows': MAX_WORKFLOWS, 'conditions': MAX_CONDITIONS, 'actions': MAX_ACTIONS, 'playbooks': MAX_PLAYBOOKS, 'steps': MAX_STEPS}}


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
    with db() as c:
        books = playbook_map(c)
    wf = clean(d, group_kinds(), books)
    ctx = ctx or Context(now)
    t = dict(wf['trigger'], tz=wf['tz'])
    if t['type'] == 'schedule':
        events = [{'device': n, 'title': 'Scheduled run', 'severity': 'info'} for n in (ctx.members(t['group']) if t['group'] else [None])]
    elif t['type'] == 'metric':
        events = t_metric(dict(t, minutes=0), ctx, {}, False)
    elif t['type'] == 'device_joined':
        events = t_device_joined(t, ctx, {'members': []}, False)
    elif t['type'] == 'event':
        return {'matches': 0, 'events': [], 'note': 'Server events start this workflow as they happen; there is nothing to match right now.'}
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
            wf = clean(d.get('workflow'), kinds, playbook_map(c))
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
                c.execute("UPDATE fixes SET state='cancelled', finished=?, result=? WHERE workflow=? AND state IN ('approval','queued')",
                          (now, 'Workflow deleted by ' + actor, wid))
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
                c.execute("UPDATE fixes SET state='rejected', finished=? WHERE approval=? AND state='approval'", (now, aid))
                return {'ok': True}
            c.execute("UPDATE approvals SET state='approved', decided=?, actor=? WHERE id=?", (now, actor, aid))
            if r['kind'] == 'playbook':
                # The server runs it (hyperx-rmm-autofix.timer), exactly as the copy kept with the request.
                n = c.execute("UPDATE fixes SET state='queued' WHERE approval=? AND state='approval'", (aid,)).rowcount
                c.execute('UPDATE approvals SET result=? WHERE id=?', ('Queued on the server' if n else 'The run no longer exists', aid))
            return {'approval': public_approval(c.execute('SELECT * FROM approvals WHERE id=?', (aid,)).fetchone())}
        if action == 'playbook_save':
            pb = clean_playbook(d.get('playbook'))
            pid = d.get('id')
            clash = c.execute('SELECT id FROM playbooks WHERE name=?', (pb['name'],)).fetchone()
            if pid is not None:
                need(type(pid) is int and c.execute('SELECT 1 FROM playbooks WHERE id=?', (pid,)).fetchone(), 'Unknown playbook')
                need(not clash or clash['id'] == pid, 'A playbook with that name exists')
                c.execute('UPDATE playbooks SET name=?, definition=?, updated=?, actor=? WHERE id=?', (pb['name'], json.dumps(pb), now, actor, pid))
            else:
                need(not clash, 'A playbook with that name exists')
                need(c.execute('SELECT count(*) FROM playbooks').fetchone()[0] < MAX_PLAYBOOKS, 'Playbook limit reached (%d)' % MAX_PLAYBOOKS)
                pid = c.execute('INSERT INTO playbooks(name, definition, created, updated, actor) VALUES(?,?,?,?,?)',
                                (pb['name'], json.dumps(pb), now, now, actor)).lastrowid
            return {'id': pid}
        if action == 'playbook_delete':
            pid = d.get('id')
            need(type(pid) is int and c.execute('SELECT 1 FROM playbooks WHERE id=?', (pid,)).fetchone(), 'Unknown playbook')
            users = [json.loads(r['definition'])['name'] for r in c.execute('SELECT definition FROM workflows')
                     if any(a.get('type') == 'playbook' and a.get('playbook') == pid for a in json.loads(r['definition'])['actions'])]
            need(not users, 'Remove the playbook from these workflows first: ' + ', '.join(users[:5]))
            c.execute('DELETE FROM playbooks WHERE id=?', (pid,))
            for f in c.execute("SELECT id, approval FROM fixes WHERE playbook=? AND state IN ('approval','queued')", (pid,)).fetchall():
                c.execute("UPDATE fixes SET state='cancelled', finished=?, result=? WHERE id=?", (now, 'Playbook deleted by ' + actor, f['id']))
                if f['approval']:
                    c.execute("UPDATE approvals SET state='cancelled', decided=?, actor=? WHERE id=? AND state='pending'", (now, actor, f['approval']))
            return {'ok': True}
        if action == 'autofix_switch':
            need(type(d.get('enabled')) is bool, 'Invalid auto-fix setting')
            set_state(c, 'autofix', {'enabled': d['enabled'], 'by': actor, 'at': now})
            return {'ok': True}
        if action == 'fix_cancel':
            fid = d.get('id')
            need(isinstance(fid, str) and FIX_ID.fullmatch(fid), 'Unknown auto-fix run')
            f = c.execute('SELECT * FROM fixes WHERE id=?', (fid,)).fetchone()
            need(f and f['state'] in ('approval', 'queued'), 'Only a run that has not started can be cancelled')
            c.execute("UPDATE fixes SET state='cancelled', finished=?, result=? WHERE id=?", (now, 'Cancelled by ' + actor, fid))
            if f['approval']:
                c.execute("UPDATE approvals SET state='cancelled', decided=?, actor=? WHERE id=? AND state='pending'", (now, actor, f['approval']))
            return {'ok': True}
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
    if argv[:1] == ['fixes']:
        with single(str(DB) + '.fixes.lock'):
            n = run_fixes()
        print('HyperX Auto-fix: ran %d playbook%s' % (n, '' if n == 1 else 's'))
        return 0
    if argv[:1] == ['playbooks']:
        snap = snapshot()
        print('Auto-fix for the server: %s' % ('on' if snap['autofix'].get('enabled') else 'off'))
        for b in snap['playbooks']:
            print('%4d  %-9s %-40s %d runs, %d fixed (7 days)' % (b['id'], b['definition']['mode'], b['definition']['name'][:40], b['runs_7d'], b['fixed_7d']))
        for f in snap['fixes'][:20]:
            print('%s  %-12s %-16s %s' % (f['id'], f['state'], f['device'], f['name']))
        return 0
    if argv[:1] == ['approvals']:
        for a in snapshot()['approvals']:
            print('%s  %-8s %-16s %s' % (a['id'], a['kind'], a['device'], a['name']))
        return 0
    print(__doc__.split('Command line')[1].strip(), file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
