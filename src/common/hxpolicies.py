#!/usr/bin/env python3
"""HX RMM policies and maintenance windows (HX POLICIES 1.0).

A policy bundles the settings that usually differ between customers or kinds of device, and is assigned to every
device, to clients, to sites or to device groups:

  monitors    device alert rules of Settings > Warnings & thresholds (hxalerts) with their own severity and threshold:
              CPU, memory and disk use, and how long an agent may stay silent
  patching    the Patch Center ring the devices follow (its own maintenance window, delay and restart policy)
  routing     which notification channels hear about the devices' incidents, and from which severity on
              (no channels: the incidents are shown but nobody is notified)
  workflows   automation workflows can be limited to the devices a policy covers (hxautomation condition "policy")

Inheritance
  Settings are worked out per device and per setting, from the general to the specific:
      All devices  <  client  <  site  <  device group
  A more specific policy overrides only the settings it sets; everything else comes from the level above, and what
  no policy sets keeps the server-wide setting (Warnings & thresholds, Notifications, the Patch Center ring). Two
  policies at the same level (a device in two groups) apply in priority order: the higher priority wins. A ring
  chosen for a device on Patch Center itself always wins over a policy.

Maintenance windows
  A window mutes alerts for its devices (every device, clients, sites, groups or single devices) while it is open:
  Sentinel neither opens nor notifies incidents about them, and an incident that is already open stays open. A window
  is one-off (a start and an end) or weekly (weekdays, a start time and a length, in the server's time zone, like
  Patch Center rings).

Storage: the device groups database (/var/lib/hxrmm/groups/groups.sqlite3, tables policies and windows), which the
dashboard writes and Sentinel, Patch Center and the automation engine read. Every change is in the audit log (the
dashboard's POST /api/policies) and in the policies' Recent changes.

    import hxpolicies
    r = hxpolicies.Resolver()
    r.effective('FS01')            # merged settings with the policy each came from
    r.alerts('FS01', base)         # an hxalerts settings dict with the device's monitor overrides
    r.maintenance(now)             # {device names} in an open maintenance window

Command line (run as root on the server):

    hxpolicies.py list               policies with what they set and where they apply
    hxpolicies.py device HOST        the effective settings of one device and where each comes from
    hxpolicies.py windows            maintenance windows and which are open now
"""
import json, os, re, sqlite3, sys, time

import hxgroups
from hxgroups import Error, need, label

MAX_POLICIES, MAX_WINDOWS, MAX_TARGETS, MAX_HOSTS = 100, 200, 100, 2000   # hosts: every device (protocol.MAX_AGENTS)
LEVELS = ('all', 'client', 'site', 'group')          # general to specific
LEVEL_LABEL = {'all': 'All devices', 'client': 'Client', 'site': 'Site', 'group': 'Device group', 'host': 'Device'}
# Device alert rules a policy may override (hxalerts keys). Every other rule is server-wide.
MONITORS = ('resource.cpu_warning', 'resource.cpu_critical', 'resource.memory_warning', 'resource.memory_critical',
            'resource.disk_warning', 'resource.disk_critical', 'agent.offline')
ROUTING_SEVERITIES = ('info', 'warning', 'critical')
RING = re.compile(r'[A-Za-z0-9][A-Za-z0-9 ._-]{0,31}\Z')     # Patch Center ring names
HHMM = re.compile(r'([01][0-9]|2[0-3]):([0-5][0-9])\Z')
MAX_ONCE = 14 * 86400                                       # a one-off window lasts at most two weeks
KEEP_ENDED = 30 * 86400                                     # ended one-off windows are removed after 30 days
DAYS = ('Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun')

SCHEMA = '''
CREATE TABLE IF NOT EXISTS policies(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  description TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1, priority INTEGER NOT NULL DEFAULT 50,
  settings TEXT NOT NULL, targets TEXT NOT NULL, created REAL, updated REAL, actor TEXT);
CREATE TABLE IF NOT EXISTS windows(id INTEGER PRIMARY KEY, name TEXT NOT NULL, note TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1, targets TEXT NOT NULL, schedule TEXT NOT NULL, created REAL, updated REAL, actor TEXT)
'''


# ---------------------------------------------------------------- storage

class _DB:
    """hxgroups.db() plus the policy tables. A reader on a read-only file system, or before the dashboard saved the
    first policy, sees no tables: read() answers with nothing configured."""
    def __init__(self, write=False):
        self.write = write
        self.cm = hxgroups.db(write)

    def __enter__(self):
        c = self.cm.__enter__()
        try:
            for stmt in SCHEMA.strip().split(';\n'):
                c.execute(stmt)
        except sqlite3.OperationalError:
            if self.write:
                raise
        return c

    def __exit__(self, *exc):
        return self.cm.__exit__(*exc)


def db(write=False):
    return _DB(write)


def _has_tables(c):
    return {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name IN ('policies','windows')")} == {'policies', 'windows'}


def _policy(r):
    return {'id': r['id'], 'name': r['name'], 'description': r['description'], 'enabled': bool(r['enabled']),
            'priority': r['priority'], 'settings': json.loads(r['settings']), 'targets': json.loads(r['targets']),
            'updated': r['updated'], 'actor': r['actor']}


def _window(r):
    return {'id': r['id'], 'name': r['name'], 'note': r['note'], 'enabled': bool(r['enabled']),
            'targets': json.loads(r['targets']), 'schedule': json.loads(r['schedule']), 'updated': r['updated'], 'actor': r['actor']}


def read(c=None):
    """(policies, windows) as saved; empty lists when nothing was saved yet or the store cannot be read."""
    if c is None:
        try:
            with db() as c:
                return read(c)
        except sqlite3.Error:
            return [], []
    if not _has_tables(c):
        return [], []
    return ([_policy(r) for r in c.execute('SELECT * FROM policies ORDER BY name COLLATE NOCASE')],
            [_window(r) for r in c.execute('SELECT * FROM windows ORDER BY name COLLATE NOCASE, id')])


# ---------------------------------------------------------------- validation

def _int(v, lo, hi, what):
    need(type(v) is int and lo <= v <= hi, '%s must be a whole number from %d to %d' % (what, lo, hi))
    return v


def _ids(v, what):
    need(isinstance(v, list) and len(v) <= MAX_TARGETS and all(type(x) is int and x > 0 for x in v), 'Invalid ' + what)
    return sorted(set(v))


def clean_targets(t, c, hosts_allowed=False):
    """{'all': bool, 'clients': [id], 'sites': [id], 'groups': [id], 'hosts': [name]} naming only things that exist."""
    need(isinstance(t, dict), 'Choose where it applies')
    out = {'all': t.get('all', False) is True, 'clients': _ids(t.get('clients', []), 'client list'),
           'sites': _ids(t.get('sites', []), 'site list'), 'groups': _ids(t.get('groups', []), 'group list')}
    need(type(t.get('all', False)) is bool, 'Invalid "every device" setting')
    if hosts_allowed:
        hs = t.get('hosts', [])
        need(isinstance(hs, list) and len(hs) <= MAX_HOSTS, 'At most %d devices' % MAX_HOSTS)
        out['hosts'] = hxgroups.hosts([h.upper() if isinstance(h, str) else h for h in hs])
    import hxclients
    tables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    clients = ({r['id'] for r in c.execute('SELECT id FROM clients')} if 'clients' in tables else set()) | {hxclients.DEFAULT}
    sites = {r['id'] for r in c.execute('SELECT id FROM sites')} if 'sites' in tables else set()
    groups = {r['id'] for r in c.execute('SELECT id FROM groups')}
    need(all(x in clients for x in out['clients']), 'Unknown client')
    need(all(x in sites for x in out['sites']), 'Unknown site')
    need(all(x in groups for x in out['groups']), 'Unknown device group')
    return out


def _empty(t):
    return not (t['all'] or t['clients'] or t['sites'] or t['groups'] or t.get('hosts'))


def clean_settings(s):
    import hxalerts, hxnotify
    need(isinstance(s, dict), 'Invalid policy settings')
    need(set(s) <= {'monitors', 'patching', 'routing'}, 'Unknown policy section')
    out = {}
    mon = s.get('monitors') or {}
    need(isinstance(mon, dict) and set(mon) <= set(MONITORS), 'Unknown monitor in the policy')
    if mon:
        out['monitors'] = {}
        for k in MONITORS:
            if k not in mon:
                continue
            v, rule = mon[k], hxalerts.BY_KEY[k]
            need(isinstance(v, dict) and v.get('severity') in hxalerts.SEVERITIES, rule[2] + ': choose critical, warning or off')
            item = {'severity': v['severity']}
            if rule[5]:
                unit, _, lo, hi = rule[5]
                item['value'] = _int(v.get('value'), lo, hi, '%s (%s)' % (rule[2], unit))
            out['monitors'][k] = item
    pat = s.get('patching') or {}
    need(isinstance(pat, dict) and set(pat) <= {'ring'}, 'Invalid patching settings')
    if pat.get('ring') not in (None, ''):
        need(isinstance(pat['ring'], str) and RING.fullmatch(pat['ring']), 'Ring name: 1–32 letters, digits, spaces, . _ -')
        out['patching'] = {'ring': pat['ring']}
    rt = s.get('routing')
    if rt is not None:
        need(isinstance(rt, dict) and set(rt) <= {'channels', 'min_severity'}, 'Invalid alert routing')
        ch = rt.get('channels')
        need(isinstance(ch, list) and len(ch) == len(set(ch)) and all(x in hxnotify.CHANNELS for x in ch), 'Unknown notification channel')
        need(rt.get('min_severity', 'info') in ROUTING_SEVERITIES, 'The lowest severity is info, warning or critical')
        out['routing'] = {'channels': [x for x in hxnotify.CHANNELS if x in ch], 'min_severity': rt.get('min_severity', 'info')}
    return out


def clean_schedule(s, now):
    need(isinstance(s, dict) and s.get('kind') in ('once', 'weekly'), 'A window is one-off or weekly')
    if s['kind'] == 'once':
        a, b = s.get('start'), s.get('end')
        need(all(isinstance(x, (int, float)) and not isinstance(x, bool) and 1e9 < x < 1e10 for x in (a, b)), 'Enter a start and an end')
        need(a < b, 'The end must be after the start')
        need(b - a <= MAX_ONCE, 'A one-off window can last up to 14 days')
        return {'kind': 'once', 'start': int(a), 'end': int(b)}
    days = s.get('days')
    need(isinstance(days, list) and days and all(type(d) is int and 0 <= d <= 6 for d in days), 'Choose at least one weekday')
    need(isinstance(s.get('at'), str) and HHMM.fullmatch(s['at']), 'Enter the start time as HH:MM (24-hour)')
    return {'kind': 'weekly', 'days': sorted(set(days)), 'at': s['at'], 'minutes': _int(s.get('minutes'), 15, 1440, 'The length in minutes')}


# ---------------------------------------------------------------- schedule

def window_span(sched, now):
    """(start, end) of the occurrence open at `now`, else None. Weekly windows use the server's local time and may run
    past midnight."""
    if sched['kind'] == 'once':
        return (sched['start'], sched['end']) if sched['start'] <= now < sched['end'] else None
    m = HHMM.fullmatch(sched['at'])
    lt = time.localtime(now)
    for back in (0, 1):
        day = time.localtime(time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday - back, 12, 0, 0, 0, 0, -1)))
        if day.tm_wday not in sched['days']:
            continue
        start = time.mktime((day.tm_year, day.tm_mon, day.tm_mday, int(m[1]), int(m[2]), 0, 0, 0, -1))
        if start <= now < start + sched['minutes'] * 60:
            return start, start + sched['minutes'] * 60
    return None


def next_start(sched, now):
    """When the window opens next (now or later), or None (a one-off window that ended)."""
    if sched['kind'] == 'once':
        return sched['start'] if sched['end'] > now else None
    m = HHMM.fullmatch(sched['at'])
    lt = time.localtime(now)
    for ahead in range(0, 8):
        day = time.localtime(time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday + ahead, 12, 0, 0, 0, 0, -1)))
        if day.tm_wday not in sched['days']:
            continue
        start = time.mktime((day.tm_year, day.tm_mon, day.tm_mday, int(m[1]), int(m[2]), 0, 0, 0, -1))
        if start + sched['minutes'] * 60 > now:
            return start
    return None


def describe_schedule(sched):
    if sched['kind'] == 'once':
        f = '%Y-%m-%d %H:%M'
        return '%s to %s' % (time.strftime(f, time.localtime(sched['start'])), time.strftime(f, time.localtime(sched['end'])))
    h, m = divmod(sched['minutes'], 60)
    return 'Every %s at %s for %s' % (', '.join(DAYS[d] for d in sched['days']), sched['at'], ('%d h' % h if h else '') + (' %d min' % m if m else '').strip())


# ---------------------------------------------------------------- resolving

class Resolver:
    """Policies and windows applied to the current devices. Build one per run: it reads the store, the client
    assignments and the device groups once."""

    def __init__(self, devs=None, policies=None, windows=None):
        import hxclients
        self.devs = hxgroups.devices() if devs is None else devs
        if policies is None or windows is None:
            p, w = read()
            policies = p if policies is None else policies
            windows = w if windows is None else windows
        self.policies = [p for p in policies if p['enabled']]
        self.all_policies = policies
        self.windows = windows
        try:
            snap = hxgroups.snapshot(self.devs)
            self.groups = {g['id']: set(g['members']) for g in snap['groups']}
            self.group_names = {g['id']: g['name'] for g in snap['groups']}
        except sqlite3.Error:
            self.groups, self.group_names = {}, {}
        try:
            self.cmap = hxclients.mapping()
            self.client_names = hxclients.names()
            with hxclients.db() as c:
                sites = c.execute('SELECT id, client, name FROM sites').fetchall()
            self.site_names = {r['id']: r['name'] for r in sites}
            self.site_clients = {r['id']: r['client'] for r in sites}
        except sqlite3.Error:
            self.cmap, self.client_names, self.site_names, self.site_clients = {}, {hxclients.DEFAULT: 'Default'}, {}, {}
        self.default_client = hxclients.DEFAULT
        self._chains = {}

    def names(self):
        return sorted({d['name'] for d in self.devs})

    def _where(self, host):
        client, site = self.cmap.get(host.upper(), (self.default_client, None))
        return client, site, [gid for gid, m in self.groups.items() if host in m]

    def matches(self, targets, host, where=None):
        """The most specific level at which targets cover host, as (level, label), or None."""
        client, site, groups = where or self._where(host)
        hit = None
        if targets.get('all'):
            hit = ('all', LEVEL_LABEL['all'])
        if client in targets.get('clients', []):
            hit = ('client', self.client_names.get(client, 'Client %d' % client))
        if site is not None and site in targets.get('sites', []):
            hit = ('site', self.site_names.get(site, 'Site %d' % site))
        gs = [g for g in groups if g in targets.get('groups', [])]
        if gs:
            hit = ('group', ', '.join(sorted(self.group_names.get(g, 'Group %d' % g) for g in gs)))
        if host in targets.get('hosts', []):
            hit = ('host', host)
        return hit

    def chain(self, host):
        """The enabled policies covering host, in the order they apply (the last one wins)."""
        if host not in self._chains:
            where, out = self._where(host), []
            for p in self.policies:
                hit = self.matches(p['targets'], host, where)
                if hit:
                    out.append((LEVELS.index(hit[0]), p['priority'], p['id'], p, hit))
            self._chains[host] = [(p, hit) for *_, p, hit in sorted(out, key=lambda x: x[:3])]
        return self._chains[host]

    def covers(self, host, pid):
        return any(p['id'] == pid for p, _ in self.chain(host))

    def effective(self, host):
        """{'policies': [...], 'monitors': {key: {severity, value?, policy}}, 'ring': {value, policy} or None,
        'routing': {channels, min_severity, policy} or None}"""
        out = {'policies': [], 'monitors': {}, 'ring': None, 'routing': None}
        for p, (level, via) in self.chain(host):
            out['policies'].append({'id': p['id'], 'name': p['name'], 'level': level, 'via': via})
            s = p['settings']
            for k, v in (s.get('monitors') or {}).items():
                out['monitors'][k] = dict(v, policy=p['id'])
            if s.get('patching', {}).get('ring'):
                out['ring'] = {'value': s['patching']['ring'], 'policy': p['id']}
            if 'routing' in s:
                out['routing'] = dict(s['routing'], policy=p['id'])
        return out

    def alerts(self, host, base):
        """base (an hxalerts settings dict) with the device's monitor overrides; base itself when there are none."""
        mon = self.effective(host)['monitors']
        if not mon:
            return base
        rules = {k: dict(v) for k, v in base['rules'].items()}
        for k, v in mon.items():
            rules[k] = {x: v[x] for x in ('severity', 'value') if x in v}
        return dict(base, rules=rules)

    def rings(self, hosts=None):
        """{host: ring name} for the devices whose policies choose a Patch Center ring."""
        out = {}
        for h in (self.names() if hosts is None else hosts):
            r = self.effective(h)['ring']
            if r:
                out[h] = r['value']
        return out

    def routing(self, host):
        return self.effective(host)['routing']

    def window_hosts(self, w):
        return {h for h in self.names() if self.matches(w['targets'], h)} | set(w['targets'].get('hosts', []))

    def open_windows(self, now=None):
        now = time.time() if now is None else now
        return [w for w in self.windows if w['enabled'] and window_span(w['schedule'], now)]

    def maintenance(self, now=None):
        """{device names} in an open maintenance window."""
        out = set()
        for w in self.open_windows(now):
            out |= self.window_hosts(w)
        return out


# ---------------------------------------------------------------- the page

def snapshot(now=None, devs=None):
    """Everything the Policies page shows: policies, windows (with their state now) and every device's effective
    settings."""
    now = time.time() if now is None else now
    with db() as c:
        if _has_tables(c):
            policies, windows = read(c)
            changes = [dict(r) for r in c.execute("SELECT ts, actor, summary FROM changes WHERE summary LIKE 'Policy%' "
                                                  "OR summary LIKE 'Maintenance window%' ORDER BY id DESC LIMIT 25")]
        else:
            policies, windows, changes = [], [], []
    r = Resolver(devs, policies, windows)
    devices = {}
    open_now = {w['id'] for w in r.open_windows(now)}
    in_window = {}
    for w in windows:
        hs = sorted(r.window_hosts(w))
        span = window_span(w['schedule'], now) if w['enabled'] else None
        w.update(hosts_now=hs, open=w['id'] in open_now, ends=span[1] if span else None,
                 next=None if span or not w['enabled'] else next_start(w['schedule'], now), text=describe_schedule(w['schedule']))
        if w['id'] in open_now:
            for h in hs:
                in_window.setdefault(h, []).append(w['id'])
    for h in r.names():
        e = r.effective(h)
        e['maintenance'] = in_window.get(h, [])
        devices[h] = e
    for p in policies:
        p['devices'] = sum(1 for e in devices.values() if any(x['id'] == p['id'] for x in e['policies']))
    import hxalerts, hxnotify
    catalog = [{'key': k, 'label': hxalerts.BY_KEY[k][2], 'group': hxalerts.BY_KEY[k][1], 'default': hxalerts.BY_KEY[k][4],
                'unit': hxalerts.BY_KEY[k][5][0] if hxalerts.BY_KEY[k][5] else None,
                'value': hxalerts.BY_KEY[k][5][1] if hxalerts.BY_KEY[k][5] else None,
                'min': hxalerts.BY_KEY[k][5][2] if hxalerts.BY_KEY[k][5] else None,
                'max': hxalerts.BY_KEY[k][5][3] if hxalerts.BY_KEY[k][5] else None} for k in MONITORS]
    return {'schema': 1, 'now': now, 'tz': time.strftime('%Z', time.localtime(now)),
            'utc_offset': -time.altzone if time.localtime(now).tm_isdst > 0 else -time.timezone,
            'policies': policies, 'windows': windows, 'devices': devices, 'changes': changes,
            'monitors': catalog, 'severities': list(hxalerts.SEVERITIES),
            'channels': [{'key': k, 'label': hxnotify.LABEL[k]} for k in hxnotify.CHANNELS],
            'clients': [{'id': k, 'name': v} for k, v in sorted(r.client_names.items(), key=lambda x: (x[0] != r.default_client, x[1].lower()))],
            'sites': [{'id': k, 'name': v, 'client': r.site_clients.get(k)} for k, v in sorted(r.site_names.items(), key=lambda x: x[1].lower())],
            'groups': [{'id': k, 'name': v} for k, v in sorted(r.group_names.items(), key=lambda x: x[1].lower())],
            'limits': {'policies': MAX_POLICIES, 'windows': MAX_WINDOWS, 'hosts': MAX_HOSTS}}


# ---------------------------------------------------------------- changes

def _where_text(t):
    parts = (['every device'] if t['all'] else []) + ['%d client(s)' % len(t['clients'])] * bool(t['clients']) + \
        ['%d site(s)' % len(t['sites'])] * bool(t['sites']) + ['%d group(s)' % len(t['groups'])] * bool(t['groups']) + \
        ['%d device(s)' % len(t.get('hosts', []))] * bool(t.get('hosts'))
    return ', '.join(parts) or 'nothing'


def apply(action, d, actor, now=None):
    """Make one change requested by an administrator. d is the request body; returns a short result."""
    need(isinstance(d, dict), 'Invalid request')
    actor = label(actor, 120, 'Operator')
    now = time.time() if now is None else now
    with db(write=True) as c:
        for r in c.execute('SELECT id, schedule FROM windows').fetchall():   # one-off windows that ended long ago
            sched = json.loads(r['schedule'])
            if sched['kind'] == 'once' and sched['end'] < now - KEEP_ENDED:
                c.execute('DELETE FROM windows WHERE id=?', (r['id'],))
        if action == 'policy_save':
            pid = d.get('id')
            name = label(d.get('name'), 60, 'Policy name')
            desc = label(d.get('description', ''), 300, 'Description', empty=True)
            need(type(d.get('enabled', True)) is bool, 'Invalid enabled setting')
            prio = _int(d.get('priority', 50), 1, 100, 'Priority')
            settings = clean_settings(d.get('settings', {}))
            targets = clean_targets(d.get('targets', {}), c)
            clash = c.execute('SELECT id FROM policies WHERE name=?', (name,)).fetchone()
            row = (name, desc, int(d.get('enabled', True)), prio, json.dumps(settings), json.dumps(targets), now, actor)
            if pid is not None:
                need(type(pid) is int and c.execute('SELECT 1 FROM policies WHERE id=?', (pid,)).fetchone(), 'Unknown policy')
                need(not clash or clash['id'] == pid, 'A policy with that name exists')
                c.execute('UPDATE policies SET name=?, description=?, enabled=?, priority=?, settings=?, targets=?, updated=?, actor=? WHERE id=?', row + (pid,))
                hxgroups.log(c, actor, 'Policy %s changed: applies to %s%s' % (name, _where_text(targets), '' if d.get('enabled', True) else ' (off)'))
            else:
                need(not clash, 'A policy with that name exists')
                need(c.execute('SELECT count(*) FROM policies').fetchone()[0] < MAX_POLICIES, 'Policy limit reached (%d)' % MAX_POLICIES)
                pid = c.execute('INSERT INTO policies(name, description, enabled, priority, settings, targets, updated, actor, created) '
                                'VALUES(?,?,?,?,?,?,?,?,?)', row + (now,)).lastrowid
                hxgroups.log(c, actor, 'Policy %s created: applies to %s' % (name, _where_text(targets)))
            return {'id': pid}
        if action == 'policy_delete':
            pid = d.get('id')
            row = c.execute('SELECT name FROM policies WHERE id=?', (pid,)).fetchone() if type(pid) is int else None
            need(row, 'Unknown policy')
            c.execute('DELETE FROM policies WHERE id=?', (pid,))
            hxgroups.log(c, actor, 'Policy %s deleted' % row['name'])
            return {'ok': True}
        if action == 'window_save':
            wid = d.get('id')
            name = label(d.get('name'), 60, 'Window name')
            note = label(d.get('note', ''), 300, 'Note', empty=True)
            need(type(d.get('enabled', True)) is bool, 'Invalid enabled setting')
            targets = clean_targets(d.get('targets', {}), c, hosts_allowed=True)
            need(not _empty(targets), 'Choose the devices the window applies to')
            sched = clean_schedule(d.get('schedule'), now)
            row = (name, note, int(d.get('enabled', True)), json.dumps(targets), json.dumps(sched), now, actor)
            if wid is not None:
                need(type(wid) is int and c.execute('SELECT 1 FROM windows WHERE id=?', (wid,)).fetchone(), 'Unknown maintenance window')
                c.execute('UPDATE windows SET name=?, note=?, enabled=?, targets=?, schedule=?, updated=?, actor=? WHERE id=?', row + (wid,))
                verb = 'changed'
            else:
                need(c.execute('SELECT count(*) FROM windows').fetchone()[0] < MAX_WINDOWS, 'Maintenance window limit reached (%d)' % MAX_WINDOWS)
                wid = c.execute('INSERT INTO windows(name, note, enabled, targets, schedule, updated, actor, created) VALUES(?,?,?,?,?,?,?,?)',
                                row + (now,)).lastrowid
                verb = 'created'
            hxgroups.log(c, actor, 'Maintenance window %s %s: %s, %s%s' % (name, verb, describe_schedule(sched), _where_text(targets),
                                                                          '' if d.get('enabled', True) else ' (off)'))
            return {'id': wid}
        if action == 'window_now':
            # "Mute now": a one-off window from now for the chosen devices.
            minutes = _int(d.get('minutes'), 15, 7 * 1440, 'The length in minutes')
            targets = clean_targets(d.get('targets', {}), c, hosts_allowed=True)
            need(not _empty(targets), 'Choose the devices to mute')
            name = label(d.get('name') or 'Muted by ' + actor.split(' @ ')[0], 60, 'Window name')
            need(c.execute('SELECT count(*) FROM windows').fetchone()[0] < MAX_WINDOWS, 'Maintenance window limit reached (%d)' % MAX_WINDOWS)
            sched = {'kind': 'once', 'start': int(now), 'end': int(now) + minutes * 60}
            wid = c.execute('INSERT INTO windows(name, note, enabled, targets, schedule, updated, actor, created) VALUES(?,?,1,?,?,?,?,?)',
                            (name, label(d.get('note', ''), 300, 'Note', empty=True), json.dumps(targets), json.dumps(sched), now, actor, now)).lastrowid
            hxgroups.log(c, actor, 'Maintenance window %s started now for %d min: %s' % (name, minutes, _where_text(targets)))
            return {'id': wid}
        if action in ('window_end', 'window_delete'):
            wid = d.get('id')
            row = c.execute('SELECT * FROM windows WHERE id=?', (wid,)).fetchone() if type(wid) is int else None
            need(row, 'Unknown maintenance window')
            if action == 'window_delete':
                c.execute('DELETE FROM windows WHERE id=?', (wid,))
                hxgroups.log(c, actor, 'Maintenance window %s deleted' % row['name'])
                return {'ok': True}
            sched = json.loads(row['schedule'])
            need(sched['kind'] == 'once' and sched['start'] <= now < sched['end'], 'Only an open one-off window can be ended early; turn a weekly window off instead')
            sched['end'] = int(now)
            c.execute('UPDATE windows SET schedule=?, updated=?, actor=? WHERE id=?', (json.dumps(sched), now, actor, wid))
            hxgroups.log(c, actor, 'Maintenance window %s ended early' % row['name'])
            return {'ok': True}
    raise Error('Unknown action')


# ---------------------------------------------------------------- command line

def main(argv):
    if argv[:1] == ['list']:
        s = snapshot()
        for p in s['policies']:
            sets = ', '.join(k for k in ('monitors', 'patching', 'routing') if k in p['settings']) or 'nothing'
            print('%4d  %-3s  p%-3d %4d devices  %-30s sets %s; applies to %s' % (p['id'], 'on' if p['enabled'] else 'off', p['priority'],
                                                                         p['devices'], p['name'], sets, _where_text(p['targets'])))
        return 0
    if len(argv) == 2 and argv[0] == 'device':
        r = Resolver()
        host = argv[1].upper()
        e = r.effective(host)
        names = {p['id']: p['name'] for p in r.policies}
        print('Policies:   ', ' < '.join('%s (%s: %s)' % (p['name'], LEVEL_LABEL[p['level']], p['via']) for p in e['policies']) or '—')
        for k, v in sorted(e['monitors'].items()):
            print('%-26s %s%s  from %s' % (k, v['severity'], ' at %s' % v['value'] if 'value' in v else '', names.get(v['policy'])))
        print('Patch ring: ', '%s  from %s' % (e['ring']['value'], names.get(e['ring']['policy'])) if e['ring'] else '— (Patch Center decides)')
        rt = e['routing']
        print('Routing:    ', ('%s from %s on, from %s' % (', '.join(rt['channels']) or 'no channels', rt['min_severity'], names.get(rt['policy']))) if rt else '— (Notifications decides)')
        print('Maintenance:', 'yes' if host in r.maintenance() else 'no')
        return 0
    if argv[:1] == ['windows']:
        s = snapshot()
        for w in s['windows']:
            print('%4d  %-6s %-30s %s; %d devices' % (w['id'], 'OPEN' if w['open'] else 'on' if w['enabled'] else 'off', w['name'], w['text'], len(w['hosts_now'])))
        return 0
    print(__doc__.split('Command line')[1].strip(), file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
