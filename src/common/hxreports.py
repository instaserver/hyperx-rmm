#!/usr/bin/env python3
"""HyperX RMM scheduled reports: weekly or monthly PDF and CSV reports, e-mailed through the notification settings.

Reports
  patch            Patch compliance: pending updates and restarts per device (agent patch scans)
  vulnerabilities  Open, overdue and accepted findings, and the mean time to fix (Vulnerability Intelligence)
  inventory        Operating system and hardware per device, and how much software each one reports
  backups          VM and container backups (Proxmox Backup Server), failed backup tasks, and the server's own backup
  posture          Security posture per device: antivirus, firewall, encryption, Secure Boot, administrators, updates
  uptime           Device availability (share of minutes with an agent heartbeat) and uptime probe availability
  lifecycle        Warranties and software licenses: expired, ending soon, seats in use (src/common/hxlifecycle.py)
  refresh          Hardware age, devices past their lifespan, and a refresh plan per year with estimated costs
  fields           Custom fields: every device with its client, site and custom field values, and every client's
                   client field values (HX CUSTOM FIELDS 1.1)

Each schedule picks reports, PDF and/or CSV, weekly (a weekday) or monthly (a day 1-28) at a time, optionally one
device group (use a group per site), and up to 20 recipients (none: the E-mail channel's own recipients). A weekly
report covers the seven days before it is sent; a monthly report covers the previous calendar month. Figures that
describe the current state (pending updates, open findings) are as of the moment the report is made.

Schedules live in /var/lib/hyperx-rmm/reports/reports.sqlite3 (group hxops-reports, written by the dashboard; the
Read-only role can see them but not change them). hyperx-rmm-reports.timer runs "hxreports.py run" every minute as
root: it works out the next send time in the notification time zone (Administration > Notifications), builds the
reports that are due from the dashboard's own data files and sends them by e-mail through hxnotify. Nothing here
changes a device.

Command line (run as root on the server):

    hxreports.py run                       send the reports that are due (the timer does this)
    hxreports.py list                      schedules with their next send time
    hxreports.py send ID                   send one schedule now
    hxreports.py build KIND[,KIND] pdf|csv FILE [--group G] [--monthly]   write a report to a file
"""
from contextlib import contextmanager
import calendar, csv, datetime, io, json, os, pathlib, re, sqlite3, sys, time, zipfile
import hxshared

DB = pathlib.Path(os.environ.get('HX_REPORTS_DB', '/var/lib/hyperx-rmm/reports/reports.sqlite3'))
OPS = pathlib.Path(os.environ.get('HX_REPORTS_OPS', '/var/lib/hyperx-rmm/ops'))
VULN_DB = pathlib.Path(os.environ.get('HX_REPORTS_VULN_DB', '/var/lib/hyperx-rmm/vuln/vuln.db'))

KINDS = {
    'patch': 'Patch compliance',
    'vulnerabilities': 'Vulnerabilities',
    'inventory': 'Hardware & software inventory',
    'backups': 'Backups',
    'posture': 'Security posture',
    'uptime': 'Uptime',
    'lifecycle': 'Warranties & licenses',
    'refresh': 'Hardware age & refresh plan',
    'fields': 'Custom fields',
}
FORMATS = ('pdf', 'csv')
FREQUENCIES = ('weekly', 'monthly')
WEEKDAYS = ('Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday')
MAX_SCHEDULES = 50
MAX_RECIPIENTS = 20
PDF_ROWS = 600                 # rows per table in a PDF; the CSV always has every row
RETRY = 1800                   # a failed send is tried again after 30 minutes
ATTEMPTS = 3                   # ... up to three times, then the schedule waits for its next period
HHMM = re.compile(r'([01]\d|2[0-3]):([0-5]\d)\Z')
EMAIL = re.compile(r'[^@\s<>,;"]{1,64}@[A-Za-z0-9.-]{1,253}\Z')
DAY = 86400


class Error(ValueError):
    """A request that cannot be saved; the message is safe to show to the person."""


def need(ok, message):
    if not ok:
        raise Error(message)


# ---------------------------------------------------------------------------------------------- storage

SCHEMA = '''
CREATE TABLE IF NOT EXISTS schedules(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  kinds TEXT NOT NULL, formats TEXT NOT NULL, frequency TEXT NOT NULL, weekday INTEGER NOT NULL DEFAULT 0,
  monthday INTEGER NOT NULL DEFAULT 1, at TEXT NOT NULL, group_id INTEGER, group_name TEXT, recipients TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1, created REAL, updated REAL, actor TEXT,
  next_run REAL, last_run REAL, last_ok INTEGER, last_message TEXT, attempts INTEGER NOT NULL DEFAULT 0,
  send_now TEXT);
CREATE TABLE IF NOT EXISTS runs(id INTEGER PRIMARY KEY, schedule_id INTEGER, name TEXT, ts REAL NOT NULL, ok INTEGER,
  message TEXT, trigger TEXT, period TEXT);
CREATE TABLE IF NOT EXISTS changes(id INTEGER PRIMARY KEY, ts REAL NOT NULL, actor TEXT NOT NULL, summary TEXT NOT NULL);
'''


@contextmanager
def db(write=False):
    if not write and not DB.exists():
        c = sqlite3.connect(':memory:')       # nothing saved yet: an empty store answers every read
    else:
        old = os.umask(0o007)                  # the folder is shared with the hxops-reports group (setgid)
        try:
            DB.parent.mkdir(parents=True, exist_ok=True)
            c = sqlite3.connect(DB, timeout=10, isolation_level=None)
            hxshared.group_writable(DB)   # SQLite makes it 0640: the other service of the group must write too
        finally:
            os.umask(old)
    c.row_factory = sqlite3.Row
    try:
        c.executescript(SCHEMA)
        if 'client_id' not in {r[1] for r in c.execute('PRAGMA table_info(schedules)')}:   # HX CLIENTS 1.0
            try:
                c.execute('ALTER TABLE schedules ADD COLUMN client_id INTEGER')
            except sqlite3.OperationalError:
                pass   # a reader without write access: schedules from before clients cover a group or every device
        if write:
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


def _log(c, actor, summary):
    c.execute('INSERT INTO changes(ts, actor, summary) VALUES(?,?,?)', (time.time(), actor[:200], summary[:300]))
    c.execute('DELETE FROM changes WHERE id <= (SELECT max(id) FROM changes) - 500')


def _row(r):
    d = dict(r)
    for k in ('kinds', 'formats', 'recipients'):
        d[k] = json.loads(d[k] or '[]')
    d['enabled'] = bool(d['enabled'])
    d['last_ok'] = None if d['last_ok'] is None else bool(d['last_ok'])
    d['send_now'] = bool(d['send_now'])
    return d


def schedules():
    with db() as c:
        return [_row(r) for r in c.execute('SELECT * FROM schedules ORDER BY name COLLATE NOCASE')]


def snapshot():
    """Everything the Reports page shows."""
    with db() as c:
        rows = [_row(r) for r in c.execute('SELECT * FROM schedules ORDER BY name COLLATE NOCASE')]
        runs = [dict(r) for r in c.execute('SELECT * FROM runs ORDER BY id DESC LIMIT 50')]
        changes = [dict(r) for r in c.execute('SELECT ts, actor, summary FROM changes ORDER BY id DESC LIMIT 25')]
    groups = []
    try:
        import hxgroups
        groups = [{'id': g['id'], 'name': g['name'], 'count': len(g['members'])} for g in hxgroups.snapshot()['groups']]
    except Exception:
        pass
    clients = []
    try:   # HX CLIENTS 1.0: a report can cover one client's devices
        import hxclients
        clients = [{'id': c['id'], 'name': c['name'], 'count': c['devices']} for c in hxclients.snapshot()['clients']]
    except Exception:
        pass
    return {'schema': 1, 'schedules': rows, 'runs': runs, 'changes': changes, 'groups': groups, 'clients': clients if len(clients) > 1 else [],
            'kinds': [{'key': k, 'title': v} for k, v in KINDS.items()], 'weekdays': list(WEEKDAYS)}


def _client(ref):
    """(id, name) of a client named 'client:ID' (HX CLIENTS 1.0), or (None, None)."""
    if isinstance(ref, str) and ref.startswith('client:'):
        ref = ref[7:]
        need(ref.isdigit(), 'Unknown client')
        ref = int(ref)
    if ref in (None, '', 0):
        return None, None
    import hxclients
    name = hxclients.names().get(ref)
    need(name, 'That client no longer exists')
    return ref, name


def _group(ref):
    """(id, name) of a device group, or (None, None) for every device."""
    if ref in (None, '', 0, '0'):
        return None, None
    import hxgroups
    with hxgroups.db() as c:
        g = hxgroups._find(c, int(ref) if isinstance(ref, str) and ref.isdigit() else ref)
    need(g, 'That device group no longer exists')
    return g['id'], g['name']


def clean(d):
    """Validate a schedule from the browser. Returns the columns to store."""
    need(isinstance(d, dict), 'Expected a schedule')
    name = d.get('name')
    need(isinstance(name, str) and name.strip(), 'Give the schedule a name')
    name = ' '.join(name.split())
    need(len(name) <= 80 and name.isprintable(), 'The name is too long or has unprintable characters')
    kinds = d.get('kinds')
    need(isinstance(kinds, list) and kinds and all(k in KINDS for k in kinds), 'Choose at least one report')
    kinds = [k for k in KINDS if k in kinds]
    formats = d.get('formats')
    need(isinstance(formats, list) and formats and all(f in FORMATS for f in formats), 'Choose PDF, CSV or both')
    formats = [f for f in FORMATS if f in formats]
    freq = d.get('frequency')
    need(freq in FREQUENCIES, 'Choose weekly or monthly')
    weekday, monthday = d.get('weekday', 0), d.get('monthday', 1)
    need(type(weekday) is int and 0 <= weekday <= 6, 'Choose a day of the week')
    need(type(monthday) is int and 1 <= monthday <= 28, 'Choose a day of the month from 1 to 28')
    at = d.get('at', '07:00')
    need(isinstance(at, str) and HHMM.match(at), 'The time must look like 07:00')
    to = d.get('recipients', [])
    if isinstance(to, str):
        to = [t for t in re.split(r'[\s,;]+', to) if t]
    need(isinstance(to, list) and len(to) <= MAX_RECIPIENTS and all(isinstance(t, str) and EMAIL.match(t) for t in to),
         f'Enter up to {MAX_RECIPIENTS} e-mail addresses, or none to use the E-mail channel\'s recipients')
    g = d.get('group')
    cid = None
    if isinstance(g, str) and g.startswith('client:'):   # HX CLIENTS 1.0: one client's devices
        cid, gname = _client(g); gid = None
    else:
        gid, gname = _group(g)
    return dict(name=name, kinds=json.dumps(kinds), formats=json.dumps(formats), frequency=freq, weekday=weekday,
                monthday=monthday, at=at, group_id=gid, group_name=gname, client_id=cid, recipients=json.dumps(list(dict.fromkeys(to))),
                enabled=1 if d.get('enabled', True) is not False else 0)


def apply(action, d, actor):
    """A change from the dashboard: save, delete, enable or send_now. Returns {'ok': True, ...}."""
    need(isinstance(d, dict), 'Expected a request')
    now = time.time()
    with db(write=True) as c:
        if action == 'save':
            cols = clean(d.get('schedule'))
            sid = d.get('id')
            if sid is None:
                need(c.execute('SELECT count(*) FROM schedules').fetchone()[0] < MAX_SCHEDULES, f'Up to {MAX_SCHEDULES} schedules')
                need(not c.execute('SELECT 1 FROM schedules WHERE name=?', (cols['name'],)).fetchone(), 'A schedule with that name exists')
                cur = c.execute('INSERT INTO schedules(%s, created, updated, actor) VALUES(%s,?,?,?)' % (
                    ', '.join(cols), ','.join('?' * len(cols))), (*cols.values(), now, now, actor))
                sid = cur.lastrowid
                _log(c, actor, f'Added report schedule "{cols["name"]}"')
            else:
                need(type(sid) is int and c.execute('SELECT 1 FROM schedules WHERE id=?', (sid,)).fetchone(), 'Unknown schedule')
                need(not c.execute('SELECT 1 FROM schedules WHERE name=? AND id<>?', (cols['name'], sid)).fetchone(), 'A schedule with that name exists')
                # The timer works out the next send time again from the new settings.
                c.execute('UPDATE schedules SET %s, updated=?, actor=?, next_run=NULL, attempts=0 WHERE id=?' % ', '.join(k + '=?' for k in cols),
                          (*cols.values(), now, actor, sid))
                _log(c, actor, f'Changed report schedule "{cols["name"]}"')
            return {'ok': True, 'id': sid}
        sid = d.get('id')
        need(type(sid) is int, 'Unknown schedule')
        r = c.execute('SELECT name, enabled FROM schedules WHERE id=?', (sid,)).fetchone()
        need(r, 'Unknown schedule')
        if action == 'delete':
            c.execute('DELETE FROM schedules WHERE id=?', (sid,))
            _log(c, actor, f'Deleted report schedule "{r["name"]}"')
        elif action == 'enable':
            on = d.get('enabled') is True
            c.execute('UPDATE schedules SET enabled=?, next_run=NULL, attempts=0, updated=?, actor=? WHERE id=?', (int(on), now, actor, sid))
            _log(c, actor, ('Resumed' if on else 'Paused') + f' report schedule "{r["name"]}"')
        elif action == 'send_now':
            c.execute('UPDATE schedules SET send_now=? WHERE id=?', (actor[:200] or 'dashboard', sid))
            _log(c, actor, f'Asked to send report "{r["name"]}" now')
        else:
            raise Error('Unknown action')
    return {'ok': True}


# ---------------------------------------------------------------------------------------------- time

def zone(cfg=None):
    """The notification time zone (Administration > Notifications), or the server's own."""
    try:
        import hxnotify
        cfg = hxnotify.load() if cfg is None else cfg
        tz = cfg.get('timezone')
        return hxnotify._zone(tz) if tz else None
    except Exception:
        return None


def _local(ts, tz):
    return datetime.datetime.fromtimestamp(ts, tz) if tz else datetime.datetime.fromtimestamp(ts)


def _at(day, hhmm, tz):
    h, m = map(int, hhmm.split(':'))
    naive = datetime.datetime(day.year, day.month, day.day, h, m)
    return naive.replace(tzinfo=tz).timestamp() if tz else naive.timestamp()


def next_run(s, after, tz=None):
    """The first send time of schedule s strictly after the timestamp `after`."""
    d = _local(after, tz).date()
    for _ in range(400):
        if s['frequency'] == 'weekly':
            hit = d.weekday() == s['weekday']
        else:
            hit = d.day == s['monthday']
        if hit:
            t = _at(d, s['at'], tz)
            if t > after:
                return t
        d += datetime.timedelta(days=1)
    raise Error('No send time found')


def period(frequency, when, tz=None, scheduled=True):
    """(start, end, label) that a report sent at `when` covers. A scheduled monthly report covers the previous calendar
    month; every other report covers the 7 (weekly) or 30 (monthly) days before `when`."""
    if frequency == 'monthly' and scheduled:
        d = _local(when, tz).date().replace(day=1)
        prev = (d - datetime.timedelta(days=1)).replace(day=1)
        start, end = _at(prev, '00:00', tz), _at(d, '00:00', tz)
        return start, end, prev.strftime('%B %Y')
    days = 30 if frequency == 'monthly' else 7
    start = when - days * DAY
    a, b = _local(start, tz), _local(when, tz)
    return start, when, f'{a:%d %b %Y} to {b:%d %b %Y}'


# ---------------------------------------------------------------------------------------------- data

def _read(name):
    try:
        d = json.loads((OPS / name).read_text())
        return d if isinstance(d, dict) else None
    except (OSError, ValueError):
        return None


def _date(ts, tz=None, time_too=False):
    if not isinstance(ts, (int, float)) or isinstance(ts, bool) or ts <= 0:
        return ''
    return _local(ts, tz).strftime('%Y-%m-%d %H:%M' if time_too else '%Y-%m-%d')


def _pct(part, whole):
    return f'{100.0 * part / whole:.0f}%' if whole else '-'


def _platform(kind):
    return {'windows': 'Windows', 'linux': 'Linux'}.get(kind, kind or '')


class Scope:
    """Which devices a report covers: every device, the members of one device group, or one client's devices."""

    def __init__(self, group=None, client=None):
        if isinstance(group, str) and group.startswith('client:'):
            group, client = None, group
        self.client_id, self.client_name = _client(client)
        self.group_id, self.group_name = _group(group)
        if self.client_id is not None:   # HX CLIENTS 1.0
            import hxclients
            self.names = hxclients.hosts_of([self.client_id])
            self.group_name = self.client_name
        elif self.group_id is None:
            self.names = None
        else:
            import hxgroups
            self.names = set(hxgroups.resolve(self.group_id))

    def has(self, name):
        return self.names is None or str(name).upper() in self.names

    @property
    def label(self):
        if self.client_id is not None:
            return f'Client "{self.client_name}" ({len(self.names)} devices)'
        return 'All devices' if self.names is None else f'Device group "{self.group_name}" ({len(self.names)} devices)'


def _section(kind):
    return {'kind': kind, 'title': KINDS[kind], 'tiles': [], 'notes': [], 'tables': [], 'csv': None}


def _table(title, header, rows, widths=None, levels=None, empty='Nothing to report.'):
    return {'title': title, 'header': header, 'rows': rows, 'widths': widths, 'levels': levels, 'empty': empty}


def patch_report(scope, start, end, tz, now):
    s = _section('patch')
    comp = _read('compliance.json')
    rows = [r for r in (comp or {}).get('updates') or [] if isinstance(r, dict) and scope.has(r.get('name'))]
    if comp is None:
        s['notes'].append('No patch data yet: agents send a patch scan every 6 hours.')
    elif comp.get('stale') or not 0 <= now - (comp.get('sampled') or 0) <= 3600:
        s['notes'].append('The compliance data is more than an hour old; check hyperx-rmm-collect.timer.')
    good = sum(r.get('level') == 'healthy' for r in rows)
    pending = sum(1 for r in rows if (r.get('pending') or 0) > 0)
    reboot = sum(1 for r in rows if r.get('reboot'))
    unknown = sum(r.get('level') not in ('healthy', 'warning', 'critical') for r in rows)
    updates = sum(r.get('pending') or 0 for r in rows)
    s['tiles'] = [('Devices', str(len(rows))), ('Compliant', _pct(good, len(rows)), 'healthy' if rows and good == len(rows) else 'warning' if rows else None),
                  ('Up to date', str(good)), ('With pending updates', str(pending), 'warning' if pending else None),
                  ('Updates pending', str(updates)), ('Restart required', str(reboot), 'warning' if reboot else None),
                  ('No recent scan', str(unknown), 'warning' if unknown else None)]
    order = {'critical': 0, 'warning': 1, 'unknown': 2, 'healthy': 3}
    rows.sort(key=lambda r: (order.get(r.get('level'), 2), r.get('name') or ''))
    items = lambda r: '; '.join(str(x) for x in (r.get('items') or [])[:50])
    table = [[r.get('name'), _platform(r.get('kind')), r.get('status'), '' if r.get('pending') is None else r.get('pending'),
              '' if r.get('reboot') is None else 'Yes' if r['reboot'] else 'No', _date(r.get('sampled'), tz, True), items(r)] for r in rows]
    s['tables'].append(_table('Devices', ['Device', 'Platform', 'Status', 'Pending', 'Restart', 'Last scan', 'Pending updates'],
                              table, [1.4, 0.9, 1.6, 0.7, 0.7, 1.3, 5], empty='No device has sent a patch scan.'))
    s['csv'] = (['device', 'platform', 'status', 'level', 'pending_updates', 'restart_required', 'last_scan', 'updates'],
                [[r.get('name'), r.get('kind'), r.get('status'), r.get('level'), r.get('pending'), r.get('reboot'),
                  _date(r.get('sampled'), tz, True), items(r)] for r in rows])
    return s


def _mttr(scope, start, end, data):
    """(mean days to fix, number fixed, note) for findings resolved in [start, end)."""
    try:
        con = sqlite3.connect('file:%s?mode=ro' % VULN_DB, uri=True, timeout=5)
        try:
            found = con.execute('SELECT host, first_seen, resolved_at FROM findings WHERE resolved_at>=? AND resolved_at<?', (start, end)).fetchall()
        finally:
            con.close()
        note = ''
    except sqlite3.Error:
        # The findings store is root-only; the dashboard uses the 50 most recent fixes in the dashboard file instead.
        found = [(r.get('host'), r.get('first_seen'), r.get('resolved_at')) for r in data.get('resolved') or []
                 if isinstance(r, dict) and isinstance(r.get('resolved_at'), (int, float)) and start <= r['resolved_at'] < end]
        note = 'Mean time to fix is based on the 50 most recent fixes of the last 30 days.'
    took = [b - a for h, a, b in found if scope.has(h) and isinstance(a, (int, float)) and isinstance(b, (int, float)) and b >= a]
    return (round(sum(took) / len(took) / DAY, 1) if took else None), len(took), note


def vulnerabilities_report(scope, start, end, tz, now):
    s = _section('vulnerabilities')
    data = _read('vulnerabilities.json')
    if not data or data.get('enabled') is not True:
        s['notes'].append('Vulnerability Intelligence is off. Turn it on under Integrations > Vulnerability feeds.')
        s['csv'] = (['cve'], [])
        return s
    rows, accepted = [], []
    for c in data.get('cves') or []:
        for h in c.get('hosts') or []:
            if not scope.has(h.get('host')):
                continue
            acc = h.get('accepted')
            if acc:
                status = 'Accepted until ' + _date(acc.get('until'), tz)
                accepted.append([c['cve'], h.get('host'), c.get('level'), _date(acc.get('until'), tz), acc.get('by', ''), acc.get('reason', '')])
            elif h.get('overdue'):
                status = 'Overdue'
            elif not h.get('fixed'):
                status = 'No fix yet'
            else:
                status = 'Open'
            rows.append(dict(cve=c['cve'], level=c.get('level'), host=h.get('host'), package=h.get('package'), installed=h.get('installed'),
                             fixed=h.get('fixed') or '', first=h.get('first_seen'), due=h.get('due'), status=status,
                             kev='Yes' if c.get('kev') or c.get('exploited') else 'No', cvss=c.get('cvss'), epss=c.get('epss'),
                             accepted=bool(acc), overdue=bool(h.get('overdue') and not acc)))
    live = [r for r in rows if not r['accepted']]
    mttr, fixed, note = _mttr(scope, start, end, data)
    s['tiles'] = [('Open findings', str(len(live)), 'warning' if live else 'healthy'),
                  ('Critical', str(sum(r['level'] == 'critical' for r in live)), 'critical' if any(r['level'] == 'critical' for r in live) else None),
                  ('High', str(sum(r['level'] == 'high' for r in live)), 'high' if any(r['level'] == 'high' for r in live) else None),
                  ('Overdue', str(sum(r['overdue'] for r in live)), 'critical' if any(r['overdue'] for r in live) else None),
                  ('Known exploited', str(sum(r['kev'] == 'Yes' for r in live))),
                  ('Accepted risks', str(len(accepted))),
                  ('Devices affected', str(len({r['host'] for r in live}))),
                  ('Fixed in period', str(fixed), 'healthy' if fixed else None),
                  ('Mean time to fix', '-' if mttr is None else f'{mttr} days')]
    if note:
        s['notes'].append(note)
    if data.get('truncated'):
        s['notes'].append('The dashboard lists the 3,000 most urgent CVEs; less urgent ones are left out.')
    lv = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'none': 4}
    rows.sort(key=lambda r: (r['accepted'], not r['overdue'], lv.get(r['level'], 5), r['cve'], r['host'] or ''))
    ranked = sorted(((h, p) for h, p in (data.get('hosts') or {}).items() if isinstance(p, dict) and isinstance(p.get('score'), (int, float)) and scope.has(h)),
                    key=lambda t: (-t[1]['score'], t[0]))
    s['tables'].append(_table('Devices by risk', ['#', 'Device', 'Score', 'Risk', 'Open', 'Critical', 'High', 'Exploited', 'Overdue', 'Fix available'],
                              [[str(i + 1), h, str(p['score']), p.get('risk', ''), str(p.get('open', 0)), str(p.get('critical', 0)), str(p.get('high', 0)),
                                str(p.get('kev', 0)), str(p.get('overdue', 0)), str(p.get('fixable', 0))] for i, (h, p) in enumerate(ranked[:50])],
                              [0.4, 1.6, 0.7, 0.9, 0.7, 0.8, 0.7, 0.9, 0.8, 1.0], levels=3, empty='No device has open findings.'))
    s['tables'].append(_table('Open and overdue findings', ['CVE', 'Level', 'Device', 'Package', 'Installed', 'Fixed in', 'Found', 'Fix by', 'Status', 'Exploited'],
                              [[r['cve'], r['level'], r['host'], r['package'], r['installed'], r['fixed'], _date(r['first'], tz), _date(r['due'], tz), r['status'], r['kev']]
                               for r in rows if not r['accepted']], [1.4, 0.8, 1.1, 1.5, 1.4, 1.4, 0.9, 0.9, 1.0, 0.7], levels=1, empty='No open findings.'))
    s['tables'].append(_table('Accepted risks', ['CVE', 'Device', 'Level', 'Until', 'Accepted by', 'Reason'], accepted,
                              [1.4, 1.1, 0.8, 0.9, 1.6, 4], levels=2, empty='No accepted risks.'))
    s['csv'] = (['cve', 'level', 'device', 'package', 'installed', 'fixed_version', 'first_seen', 'fix_by', 'status', 'known_exploited', 'cvss', 'epss'],
                [[r['cve'], r['level'], r['host'], r['package'], r['installed'], r['fixed'], _date(r['first'], tz), _date(r['due'], tz), r['status'],
                  r['kev'], r['cvss'], r['epss']] for r in rows])
    return s


def inventory_report(scope, start, end, tz, now):
    s = _section('inventory')
    data = _read('inventory.json')
    if data is None:
        s['notes'].append('No inventory yet: agents send it after their next patch scan.')
    rows = [h for h in (data or {}).get('hosts') or [] if isinstance(h, dict) and scope.has(h.get('name'))]
    rows.sort(key=lambda h: h.get('name') or '')
    hw = lambda h, k: (h.get('hardware') or {}).get(k, '') if isinstance(h.get('hardware'), dict) else ''
    mem = lambda h: f"{hw(h, 'memory_mb') / 1024:.0f} GB" if isinstance(hw(h, 'memory_mb'), int) else ''
    oses = {}
    for h in rows:
        if h.get('os'):
            oses[h['os']] = oses.get(h['os'], 0) + 1
    s['tiles'] = [('Devices', str(len(rows))), ('Windows', str(sum(h.get('kind') == 'windows' for h in rows))),
                  ('Linux', str(sum(h.get('kind') == 'linux' for h in rows))), ('Operating systems', str(len(oses))),
                  ('Software entries', f"{sum(h.get('packages') or 0 for h in rows):,}"),
                  ('Waiting or stale', str(sum(bool(h.get('waiting') or h.get('stale')) for h in rows)))]
    s['tables'].append(_table('Operating systems', ['Operating system', 'Devices'], [[k, v] for k, v in sorted(oses.items(), key=lambda x: (-x[1], x[0]))],
                              [6, 1], empty='No operating system reported yet.'))
    s['tables'].append(_table('Devices', ['Device', 'Operating system', 'Vendor', 'Model', 'Serial', 'CPU', 'Memory', 'Software', 'Last inventory'],
                              [[h.get('name'), h.get('os') or 'Waiting', hw(h, 'vendor'), hw(h, 'model'), hw(h, 'serial'), hw(h, 'cpu'), mem(h),
                                h.get('packages') or 0, _date(h.get('received'), tz)] for h in rows],
                              [1.1, 1.9, 1.1, 1.4, 1.1, 2.0, 0.7, 0.7, 0.9], empty='No device has sent an inventory.'))
    s['csv'] = (['device', 'platform', 'operating_system', 'kernel', 'vendor', 'model', 'serial', 'bios', 'cpu', 'cores', 'memory_mb',
                 'software_entries', 'windows_updates', 'last_inventory', 'stale'],
                [[h.get('name'), h.get('kind'), h.get('os'), h.get('kernel'), hw(h, 'vendor'), hw(h, 'model'), hw(h, 'serial'), hw(h, 'bios'),
                  hw(h, 'cpu'), hw(h, 'cores'), hw(h, 'memory_mb'), h.get('packages'), h.get('hotfixes'), _date(h.get('received'), tz, True),
                  bool(h.get('stale'))] for h in rows])
    return s


def backups_report(scope, start, end, tz, now):
    s = _section('backups')
    comp = _read('compliance.json') or {}
    b = comp.get('backups') if isinstance(comp.get('backups'), dict) else {}
    rows = [r for r in b.get('rows') or [] if isinstance(r, dict) and scope.has(r.get('name'))]
    names = {str(r.get('vmid')): r.get('name') for r in b.get('rows') or [] if isinstance(r, dict)}
    failed = [f for f in b.get('failed') or [] if isinstance(f, dict) and isinstance(f.get('time'), (int, float)) and start <= f['time'] < end
              and (scope.names is None or (f.get('guest') in names and scope.has(names[f['guest']])))]
    if not b.get('available'):
        s['notes'].append('VM and container backups appear once the Proxmox integration (with Proxmox Backup Server) is set up.')
    for n in (b.get('notes') or [])[:10]:
        s['notes'].append(str(n))
    if scope.names is not None:
        s['notes'].append('VMs and containers are matched to the group by name.')
    s['notes'].append('Failed backup tasks: Proxmox keeps the last 7 days of task history that HyperX RMM reads.')
    current = sum(r.get('level') == 'healthy' for r in rows)
    late = sum(r.get('status') in ('Backup aging', 'Backup overdue') for r in rows)
    missing = sum(r.get('last') is None and r.get('level') != 'disabled' for r in rows)
    s['tiles'] = [('VMs and containers', str(len(rows))), ('Current', str(current), 'healthy' if rows and current == len(rows) else None),
                  ('Aging or overdue', str(late), 'warning' if late else None), ('Without a backup', str(missing), 'critical' if missing else None),
                  ('Failed tasks', str(len(failed)), 'critical' if failed else None)]
    if scope.names is None:
        try:
            import hxbackup
            st = hxbackup.read_status(); lvl, msg = hxbackup.health(st, now)
            ok = (st.get('last_success') or {}).get('finished')
            s['tiles'].append(('HyperX RMM self-backup', {'healthy': 'OK', 'warning': 'Check', 'critical': 'Failing'}.get(lvl, 'Unknown'), lvl))
            s['notes'].append('HyperX RMM self-backup: ' + msg + (f' (newest {_date(ok, tz, True)})' if ok else ''))
        except Exception:
            pass
    order = {'critical': 0, 'warning': 1, 'unknown': 2, 'healthy': 3, 'disabled': 4}
    rows.sort(key=lambda r: (order.get(r.get('level'), 2), r.get('name') or ''))
    age = lambda r: '' if r.get('age_hours') is None else f"{r['age_hours']:.0f} h"
    s['tables'].append(_table('VMs and containers', ['Name', 'ID', 'Node', 'Latest backup', 'Age', 'Storage', 'Verification', 'Status'],
                              [[r.get('name'), r.get('vmid'), r.get('node'), _date(r.get('last'), tz, True), age(r), r.get('storage') or '',
                                r.get('verification'), r.get('status')] for r in rows], [1.8, 0.6, 1, 1.3, 0.6, 1.2, 1.2, 2.2],
                              empty='No VM or container backups to report.'))
    s['tables'].append(_table('Failed backup tasks', ['Time', 'Node', 'Guest', 'Result'],
                              [[_date(f['time'], tz, True), f.get('node'), (names.get(f.get('guest')) or f.get('guest')), f.get('status')] for f in failed],
                              [1.2, 1, 1.5, 5], empty='No failed backup task in this period.'))
    s['csv'] = (['name', 'vmid', 'node', 'latest_backup', 'age_hours', 'storage', 'verification', 'status', 'level'],
                [[r.get('name'), r.get('vmid'), r.get('node'), _date(r.get('last'), tz, True), r.get('age_hours'), r.get('storage'),
                  r.get('verification'), r.get('status'), r.get('level')] for r in rows])
    return s


POSTURE_CHECKS = (('antivirus', 'Antivirus'), ('firewall', 'Firewall'), ('encryption', 'Encryption'), ('secure_boot', 'Secure Boot'),
                  ('admins', 'Administrators'), ('updates', 'Automatic updates'))


def posture_report(scope, start, end, tz, now):
    s = _section('posture')
    data = _read('posture.json')
    if data is None:
        s['notes'].append('No posture data yet: agents send a posture report at most once an hour.')
    rows = [h for h in (data or {}).get('hosts') or [] if isinstance(h, dict) and scope.has(h.get('name'))]
    count = lambda lvl: sum(h.get('level') == lvl for h in rows)
    s['tiles'] = [('Devices', str(len(rows))), ('Healthy', str(count('healthy')), 'healthy' if count('healthy') else None),
                  ('Warning', str(count('warning')), 'warning' if count('warning') else None),
                  ('Critical', str(count('critical')), 'critical' if count('critical') else None),
                  ('Waiting or stale', str(sum(h.get('state') in ('waiting', 'stale') for h in rows)))]
    fails = []
    for key, label in POSTURE_CHECKS:
        cells = [(h.get('checks') or {}).get(key) or {} for h in rows]
        fails.append([label, sum(c.get('level') == 'critical' for c in cells), sum(c.get('level') == 'warning' for c in cells),
                      sum(c.get('level') == 'healthy' for c in cells), sum(c.get('level') == 'na' for c in cells)])
    s['tables'].append(_table('Checks', ['Check', 'Critical', 'Warning', 'Healthy', 'Not applicable'], fails, [3, 1, 1, 1, 1]))
    order = {'critical': 0, 'warning': 1, 'unknown': 2, 'info': 3, 'healthy': 4}
    rows.sort(key=lambda h: (order.get(h.get('level'), 2), h.get('name') or ''))
    cell = lambda h, k: ((h.get('checks') or {}).get(k) or {}).get('text', '')
    s['tables'].append(_table('Devices', ['Device', 'Overall'] + [l for _, l in POSTURE_CHECKS],
                              [[h.get('name'), h.get('level') if h.get('state') == 'current' else h.get('state')] + [cell(h, k) for k, _ in POSTURE_CHECKS] for h in rows],
                              [1.1, 0.8, 1.5, 1.2, 1.3, 1.1, 1.3, 1.3], levels=1, empty='No device has sent a posture report.'))
    s['csv'] = (['device', 'platform', 'operating_system', 'state', 'overall'] + [k for k, _ in POSTURE_CHECKS] + [k + '_level' for k, _ in POSTURE_CHECKS] + ['last_report'],
                [[h.get('name'), h.get('kind'), h.get('os'), h.get('state'), h.get('level')] + [cell(h, k) for k, _ in POSTURE_CHECKS] +
                 [((h.get('checks') or {}).get(k) or {}).get('level', '') for k, _ in POSTURE_CHECKS] + [_date(h.get('sampled'), tz, True)] for h in rows])
    return s


def availability(start, end, names=None):
    """{device: (percent, minutes seen)}: the share of minutes in [start, end) with an agent heartbeat, counted from the
    dashboard history (one CPU sample a minute). A device enrolled during the period is counted from its first sample."""
    out = {}
    try:
        con = sqlite3.connect('file:%s?mode=ro' % (OPS / 'history.sqlite3'), uri=True, timeout=5)
    except sqlite3.Error:
        return out
    try:
        have = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        seen, first = {}, {}
        if 'metrics_hour' in have:
            for n, cnt in con.execute("SELECT name, sum(n) FROM metrics_hour WHERE metric='cpu' AND ts>=? AND ts<? GROUP BY name", (int(start) // 3600 * 3600, int(end))):
                seen[n] = cnt or 0
            for t in ('metrics_day', 'metrics_hour'):
                if t in have:
                    for n, ts in con.execute(f"SELECT name, min(ts) FROM {t} WHERE metric='cpu' GROUP BY name"):
                        first[n] = min(first.get(n, ts), ts)
        else:
            for n, cnt in con.execute("SELECT name, count(DISTINCT ts/60) FROM metrics WHERE metric='cpu' AND ts>=? AND ts<? GROUP BY name", (int(start), int(end))):
                seen[n] = cnt or 0
        for n, ts in con.execute("SELECT name, min(ts) FROM metrics WHERE metric='cpu' GROUP BY name"):
            first[n] = min(first.get(n, ts), ts)
        for n, cnt in seen.items():
            if names is not None and n not in names:
                continue
            begin = max(start, first.get(n, start))
            minutes = max(1.0, (end - begin) / 60)
            out[n] = (min(100.0, round(100.0 * cnt / minutes, 2)), cnt)
    except sqlite3.Error:
        pass
    finally:
        con.close()
    return out


def uptime_report(scope, start, end, tz, now):
    s = _section('uptime')
    sentinel = _read('sentinel.json') or {}
    fleet = _read('agent-fleet.json') or {}
    hosts = {h['name']: h for h in sentinel.get('hosts') or [] if isinstance(h, dict) and isinstance(h.get('name'), str)}
    agents = {a['name']: a for a in fleet.get('agents') or [] if isinstance(a, dict) and isinstance(a.get('name'), str) and a.get('enrolled')}
    names = sorted(n for n in set(hosts) | set(agents) if scope.has(n))
    avail = availability(start, end, set(names))
    rows = []
    for n in names:
        h, a = hosts.get(n, {}), agents.get(n, {})
        pct, _ = avail.get(n, (None, 0))
        up = h.get('uptime') if isinstance(h.get('uptime'), (int, float)) and not isinstance(h.get('uptime'), bool) else None
        boot = _date(now - (h.get('age') or 0) - up, tz, True) if up is not None and h.get('status') == 'online' else ''
        rows.append(dict(name=n, kind=h.get('kind') or a.get('kind'), status=h.get('status') or a.get('status') or '', pct=pct, boot=boot,
                         last=a.get('last_seen'), incidents=0))
    measured = [r['pct'] for r in rows if r['pct'] is not None]
    below = sum(1 for p in measured if p < 99)
    s['tiles'] = [('Devices', str(len(rows))), ('Online now', str(sum(r['status'] == 'online' for r in rows))),
                  ('Average availability', f'{sum(measured) / len(measured):.2f}%' if measured else '-'),
                  ('Below 99%', str(below), 'warning' if below else None)]
    s['notes'].append('Availability is the share of minutes in the period with an agent heartbeat; a device enrolled during the period counts from its first heartbeat.')
    rows.sort(key=lambda r: (r['pct'] if r['pct'] is not None else -1, r['name']))
    s['tables'].append(_table('Devices', ['Device', 'Platform', 'Status now', 'Availability', 'Running since', 'Last heartbeat'],
                              [[r['name'], _platform(r['kind']), r['status'], '-' if r['pct'] is None else f"{r['pct']:.2f}%", r['boot'],
                                _date(r['last'], tz, True)] for r in rows], [1.5, 1, 1.5, 1, 1.4, 1.4], empty='No enrolled device.'))
    csv_rows = [['device', r['name'], r['kind'], r['status'], r['pct'], r['boot'], _date(r['last'], tz, True)] for r in rows]
    if scope.names is None:
        days = '30' if end - start > 8 * DAY else '7'
        probes = [p for p in sentinel.get('probes') or [] if isinstance(p, dict)]
        prow = []
        for p in probes:
            u = (p.get('uptime') or {}).get(days)
            prow.append([p.get('name'), p.get('kind'), p.get('target'), p.get('status') or '', '-' if u is None else f'{u:.2f}%'])
            csv_rows.append(['probe', p.get('name'), p.get('kind'), p.get('status'), u, '', _date(p.get('checked'), tz, True)])
        if probes:
            pu = [(p.get('uptime') or {}).get(days) for p in probes]
            pu = [x for x in pu if isinstance(x, (int, float))]
            s['tiles'].append(('Probe availability', f'{sum(pu) / len(pu):.2f}%' if pu else '-'))
        s['tables'].append(_table(f'Uptime probes (last {days} days)', ['Probe', 'Type', 'Target', 'Status now', 'Availability'], prow,
                                  [1.6, 0.7, 2.6, 2, 1], empty='No uptime probes. Add them under Monitoring > Uptime probes.'))
    s['csv'] = (['type', 'name', 'platform_or_kind', 'status_now', 'availability_percent', 'running_since', 'last_seen'], csv_rows)
    return s


def lifecycle_report(scope, start, end, tz, now):
    import hxlifecycle   # HX ASSET LIFECYCLE 1.0
    return hxlifecycle.warranties_report(scope, start, end, tz, now)


def refresh_report(scope, start, end, tz, now):
    import hxlifecycle   # HX ASSET LIFECYCLE 1.0
    return hxlifecycle.refresh_report(scope, start, end, tz, now)


def fields_report(scope, start, end, tz, now):
    """HX CUSTOM FIELDS 1.1: the values as they are now, one row per device and one per client."""
    import hxgroups, hxclients
    s = _section('fields')
    devs = [d for d in hxgroups.devices() if scope.has(d['name'])]
    snap = hxgroups.snapshot(devs)
    cl = hxclients.snapshot(devs)
    clients = {c['id']: c for c in cl['clients']}
    site = lambda c, sid: next((x['name'] for x in c['sites'] if x['id'] == sid), '') if c else ''
    dfields, cfields = snap['fields'], snap['client_fields']
    if not dfields and not cfields:
        s['notes'].append('No custom fields yet. Add them under Devices > Groups & tags.')
    rows, csv_rows, used = [], [], set()
    for d in sorted(devs, key=lambda d: d['name']):
        where = cl['devices'].get(d['name']) or {'client': hxclients.DEFAULT, 'site': None}
        c = clients.get(where['client'])
        used.add(where['client'])
        own = snap['devices'].get(d['name'], {}).get('fields', {})
        cv = c['fields'] if c else {}
        rows.append([d['name'], c['name'] if c else '', site(c, where['site'])] + [own.get(f['key'], '') for f in dfields])
        csv_rows.append([d['name'], d['platform'], c['name'] if c else '', site(c, where['site'])] + [own.get(f['key'], '') for f in dfields]
                        + [cv.get(f['key'], '') for f in cfields])
    filled = sum(1 for r in rows if any(r[3:]))
    s['tiles'] = [('Devices', str(len(rows))), ('Device fields', str(len(dfields))), ('Client fields', str(len(cfields))),
                  ('Devices with values', str(filled)), ('Clients', str(len(used)))]
    n = max(len(dfields), 1)
    s['tables'].append(_table('Devices', ['Device', 'Client', 'Site'] + [f['label'] for f in dfields], rows,
                              [1.2, 1.4, 1.2] + [max(4.0 / n, 0.7)] * len(dfields), empty='No devices.'))
    if cfields:
        crow = [[clients[i]['name']] + [clients[i]['fields'].get(f['key'], '') for f in cfields]
                for i in sorted(used, key=lambda i: clients[i]['name'].lower()) if i in clients]
        s['tables'].append(_table('Clients', ['Client'] + [f['label'] for f in cfields], crow,
                                  [1.6] + [max(5.0 / len(cfields), 0.7)] * len(cfields), empty='No clients.'))
    s['csv'] = (['device', 'platform', 'client', 'site'] + ['field.' + f['key'] for f in dfields] + ['client_field.' + f['key'] for f in cfields],
                csv_rows)
    return s


BUILDERS = {'patch': patch_report, 'vulnerabilities': vulnerabilities_report, 'inventory': inventory_report,
            'backups': backups_report, 'posture': posture_report, 'uptime': uptime_report,
            'lifecycle': lifecycle_report, 'refresh': refresh_report, 'fields': fields_report}


def build(kinds, group=None, frequency='weekly', now=None, tz=None, scheduled=False, client=None):
    """The report data: {'title', 'scope', 'period', 'sections': [...]}. group may also be 'client:ID'."""
    now = time.time() if now is None else now
    need(kinds and all(k in KINDS for k in kinds), 'Choose at least one report')
    scope = Scope(group, client)
    start, end, label = period(frequency, now, tz, scheduled)
    sections = [BUILDERS[k](scope, start, end, tz, now) for k in KINDS if k in kinds]
    title = KINDS[kinds[0]] if len(kinds) == 1 else 'HyperX RMM report'
    return {'title': title, 'scope': scope.label, 'group': scope.group_name, 'period': label, 'frequency': frequency,
            'start': start, 'end': end, 'generated': now, 'sections': sections, 'tz': tz}


# ---------------------------------------------------------------------------------------------- output

def pdf(report):
    import hxpdf
    period = ('Month: ' if report['frequency'] == 'monthly' and 'to' not in report['period'] else 'Period: ') + report['period']
    doc = hxpdf.Document(report['title'], subtitle=f"{report['scope']}  ·  {period}  ·  made {_date(report['generated'], report['tz'], True)}")
    if len(report['sections']) > 1:
        doc.paragraph('Contents: ' + ', '.join(s['title'] for s in report['sections']), size=10, color=hxpdf.INK)
    for s in report['sections']:
        if len(report['sections']) > 1:
            doc.heading(s['title'], 16)
        if s['tiles']:
            doc.tiles(s['tiles'])
        for n in s['notes']:
            doc.paragraph(n)
        for t in s['tables']:
            doc.heading(t['title'], 11.5)
            rows = t['rows']
            doc.table(t['header'], rows[:PDF_ROWS], t['widths'], levels=t['levels'], empty=t['empty'])
            if len(rows) > PDF_ROWS:
                doc.paragraph(f'{len(rows) - PDF_ROWS:,} more rows are in the CSV export.')
    return doc.render(report['generated'])


def _csv_bytes(header, rows):
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator='\r\n')
    w.writerow(header)
    for r in rows:
        # A cell that starts with = + - @ could run as a formula in a spreadsheet: prefix it with an apostrophe.
        w.writerow(["'" + c if isinstance(c, str) and c[:1] in ('=', '+', '-', '@', '\t', '\r') else ('' if c is None else c) for c in r])
    return ('﻿' + buf.getvalue()).encode('utf-8')


def slug(text):
    return re.sub(r'[^a-z0-9]+', '-', text.lower()).strip('-')[:60] or 'report'


def files(report, formats, base=None):
    """[(file name, MIME type, bytes)] for the formats asked for: one PDF with every section and one CSV per section."""
    day = _local(report['generated'], report['tz']).strftime('%Y-%m-%d')
    base = base or 'hyperx-' + slug(report['title'] if len(report['sections']) == 1 else 'report') + (
        '-' + slug(report['group']) if report['group'] else '')
    out = []
    if 'pdf' in formats:
        out.append((f'{base}-{day}.pdf', 'application/pdf', pdf(report)))
    if 'csv' in formats:
        for s in report['sections']:
            if s['csv']:
                out.append((f"hyperx-{slug(s['kind'])}{'-' + slug(report['group']) if report['group'] else ''}-{day}.csv", 'text/csv', _csv_bytes(*s['csv'])))
    return out


def bundle(items, name):
    """Several files as one ZIP (for a CSV download with more than one report)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as z:
        for fname, _, data in items:
            z.writestr(fname, data)
    return name, 'application/zip', buf.getvalue()


def summary_text(report):
    lines = [f"{report['title']}", f"{report['scope']} · {report['period']}", '']
    for s in report['sections']:
        lines.append(s['title'])
        lines.append('  ' + ' · '.join(f'{t[0]}: {t[1]}' for t in s['tiles']))
        lines.append('')
    try:
        import hxsettings
        lines.append('Open HyperX RMM: ' + hxsettings.OPS_URL + '/#reports')
    except Exception:
        pass
    lines.append('This report was sent by a schedule in HyperX RMM (Administration › Reports).')
    return '\n'.join(lines)


# ---------------------------------------------------------------------------------------------- sending

def send(s, now=None, tz=None, scheduled=True, sender=None):
    """Build and e-mail one schedule. Returns (ok, message)."""
    import hxnotify
    now = time.time() if now is None else now
    try:
        report = build(s['kinds'], s.get('group_id'), s['frequency'], now, tz, scheduled, client=s.get('client_id'))
    except Error as e:
        return False, str(e), ''
    except Exception as e:
        return False, 'The report could not be built (' + type(e).__name__ + ')', ''
    attach = files(report, s['formats'], 'hyperx-' + slug(s['name']))
    subject = f"HyperX RMM report: {s['name']} ({report['period']})"
    ok, why = (sender or hxnotify.send_mail)(subject, summary_text(report), attach, s.get('recipients') or None)
    return ok, ('Sent to ' + (', '.join(s['recipients']) if s.get('recipients') else 'the E-mail channel recipients')) if ok else why, report['period']


def run(now=None, sender=None, tz=None):
    """Send every report that is due. Called every minute by hyperx-rmm-reports.timer. Returns a list of outcomes."""
    now = time.time() if now is None else now
    tz = zone() if tz is None else tz
    out = []
    with db(write=True) as c:
        due = []
        for r in c.execute('SELECT * FROM schedules').fetchall():
            s = _row(r)
            if s['send_now']:
                due.append((s, 'manual', r['send_now']))
            elif not s['enabled']:
                if s['next_run'] is not None:
                    c.execute('UPDATE schedules SET next_run=NULL WHERE id=?', (s['id'],))
            elif s['next_run'] is None:
                c.execute('UPDATE schedules SET next_run=? WHERE id=?', (next_run(s, now, tz), s['id']))
            elif s['next_run'] <= now:
                due.append((s, 'schedule', ''))
    for s, trigger, by in due:
        ok, msg, label = send(s, now, tz, scheduled=trigger == 'schedule', sender=sender)
        with db(write=True) as c:
            if not c.execute('SELECT 1 FROM schedules WHERE id=?', (s['id'],)).fetchone():
                continue
            c.execute('INSERT INTO runs(schedule_id, name, ts, ok, message, trigger, period) VALUES(?,?,?,?,?,?,?)',
                      (s['id'], s['name'], now, int(ok), msg[:500], 'Sent now by ' + by if trigger == 'manual' else 'Schedule', label))
            c.execute('DELETE FROM runs WHERE id <= (SELECT max(id) FROM runs) - 1000')
            if trigger == 'manual':
                c.execute('UPDATE schedules SET send_now=NULL, last_run=?, last_ok=?, last_message=? WHERE id=?', (now, int(ok), msg[:500], s['id']))
            else:
                attempts = 0 if ok else s['attempts'] + 1
                nxt = now + RETRY if not ok and attempts < ATTEMPTS else next_run(s, now, tz)
                c.execute('UPDATE schedules SET last_run=?, last_ok=?, last_message=?, next_run=?, attempts=? WHERE id=?',
                          (now, int(ok), msg[:500], nxt, 0 if ok or attempts >= ATTEMPTS else attempts, s['id']))
        out.append(f"{s['name']}: {'sent' if ok else 'failed'} ({msg})")
    return out


def main(argv):
    if argv == ['run']:
        for line in run():
            print(line, flush=True)
        try:   # HX ASSET LIFECYCLE 1.0: at most one warranty and license expiry reminder a day
            import hxlifecycle
            out = hxlifecycle.remind()
            if out:
                print('Lifecycle reminder: ' + out, flush=True)
        except Exception as e:
            print('Lifecycle reminder failed: ' + type(e).__name__, flush=True)
    elif argv == ['list']:
        tz = zone()
        for s in schedules():
            print(f"{s['id']:>3}  {s['name']:<32} {s['frequency']:<8} {'on ' if s['enabled'] else 'off'}  next "
                  f"{_date(s['next_run'], tz, True) or '-':<17} {', '.join(s['kinds'])}")
    elif len(argv) == 2 and argv[0] == 'send' and argv[1].isdigit():
        s = next((x for x in schedules() if x['id'] == int(argv[1])), None)
        need(s, 'Unknown schedule')
        ok, msg, _ = send(s, tz=zone(), scheduled=False)
        print(('Sent: ' if ok else 'Failed: ') + msg)
        return 0 if ok else 1
    elif len(argv) >= 3 and argv[0] == 'build' and argv[2] in FORMATS:
        rest = argv[3:]
        need(rest, 'Give a file name')
        group = rest[rest.index('--group') + 1] if '--group' in rest else None
        report = build(argv[1].split(','), group, 'monthly' if '--monthly' in rest else 'weekly', tz=zone())
        items = files(report, [argv[2]])
        data = items[0][2] if len(items) == 1 else bundle(items, 'x.zip')[2]
        pathlib.Path(rest[0]).write_bytes(data)
        print('Wrote ' + rest[0])
    else:
        print(__doc__.split('Command line')[1], file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main(sys.argv[1:]))
    except Error as e:
        print(e, file=sys.stderr)
        sys.exit(2)
