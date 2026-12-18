#!/usr/bin/env python3
"""HyperX RMM scheduled reports: weekly or monthly PDF and CSV reports, e-mailed through the notification settings.

Reports
  health           Health summary: a health score, availability, alerts raised in the period and open now, and the
                   devices that need attention (HX CLIENT REPORTS 1.0)
  patch            Patch compliance: pending updates and restarts per device (agent patch scans)
  vulnerabilities  Open, overdue and accepted findings, and the mean time to fix (Vulnerability Intelligence)
  inventory        Operating system and hardware per device, and how much software each one reports
  backups          VM and container backups (Proxmox Backup Server), failed backup tasks, and the server's own backup
  tickets          Tickets opened, resolved and open, SLA results, time to resolve and time worked (Tickets, hxpsa)
  posture          Security posture per device: antivirus, firewall, encryption, Secure Boot, administrators, updates
  uptime           Device availability (share of minutes with an agent heartbeat) and uptime probe availability
  lifecycle        Warranties and software licenses: expired, ending soon, seats in use (src/common/hxlifecycle.py)
  refresh          Hardware age, devices past their lifespan, and a refresh plan per year with estimated costs
  fields           Custom fields: every device with its client, site and custom field values, and every client's
                   client field values (HX CUSTOM FIELDS 1.1)
  custom:ID        A report made with the report builder (HX REPORT BUILDER 1.0): one row per device with the columns,
                   filters and sort order you chose, from inventory, patch status, clients, tags, custom fields and
                   asset lifecycle data

Each schedule picks reports, PDF and/or CSV, weekly (a weekday) or monthly (a day 1-28) at a time, optionally one
device group (use a group per site) or one client, and up to 20 recipients (none: the E-mail channel's own recipients).
A client report schedule ("each client") sends every client with devices its own report, to that client's report
contacts and the schedule's recipients. Report branding (company name, logo, accent colour, cover note and footer)
gives every PDF a cover page in your own name (HX CLIENT REPORTS 1.0). A weekly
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
    hxreports.py build KIND[,KIND] pdf|csv FILE [--group G | --client ID] [--monthly]   write a report to a file
"""
from contextlib import contextmanager
import calendar, csv, datetime, io, json, os, pathlib, re, sqlite3, sys, time, zipfile
import hxshared

DB = pathlib.Path(os.environ.get('HX_REPORTS_DB', '/var/lib/hyperx-rmm/reports/reports.sqlite3'))
OPS = pathlib.Path(os.environ.get('HX_REPORTS_OPS', '/var/lib/hyperx-rmm/ops'))
VULN_DB = pathlib.Path(os.environ.get('HX_REPORTS_VULN_DB', '/var/lib/hyperx-rmm/vuln/vuln.db'))
# Sentinel's incident history (root only): the timer counts the alerts of the whole period from it; the dashboard falls
# back to the most recent events in sentinel.json.
SENTINEL_DB = pathlib.Path(os.environ.get('HX_REPORTS_SENTINEL_DB', '/var/lib/hyperx-rmm/sentinel-state/history.sqlite3'))

KINDS = {
    'health': 'Health summary',
    'patch': 'Patch compliance',
    'vulnerabilities': 'Vulnerabilities',
    'inventory': 'Hardware & software inventory',
    'backups': 'Backups',
    'tickets': 'Tickets',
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
EACH_CLIENT = 'each_client'    # a schedule that sends every client its own report (HX CLIENT REPORTS 1.0)
MAX_CONTACTS = 10              # report contacts per client; with a client schedule's own recipients at most 20
MAX_LOGO = 300 * 1024          # the logo is a JPEG the browser makes from the uploaded picture
CLIENT_KINDS = ['health', 'patch', 'backups', 'tickets']   # the suggested client report
COLOR = re.compile(r'#[0-9a-fA-F]{6}\Z')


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
CREATE TABLE IF NOT EXISTS branding(id INTEGER PRIMARY KEY CHECK(id = 1), company TEXT NOT NULL DEFAULT '', accent TEXT NOT NULL DEFAULT '',
  footer TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '', logo BLOB, updated REAL, actor TEXT);
CREATE TABLE IF NOT EXISTS client_contacts(client INTEGER PRIMARY KEY, recipients TEXT NOT NULL, updated REAL, actor TEXT);
CREATE TABLE IF NOT EXISTS custom(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, spec TEXT NOT NULL,
  updated REAL, actor TEXT);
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
        have = {r[1] for r in c.execute('PRAGMA table_info(schedules)')}
        for col, decl in (('client_id', 'INTEGER'),                              # HX CLIENTS 1.0
                          ('per_client', 'INTEGER NOT NULL DEFAULT 0'),          # HX CLIENT REPORTS 1.0
                          ('retry_clients', 'TEXT')):
            if col not in have:
                try:
                    c.execute('ALTER TABLE schedules ADD COLUMN %s %s' % (col, decl))
                except sqlite3.OperationalError:
                    pass   # a reader without write access: _row fills in the default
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
    d['per_client'] = bool(d.get('per_client'))
    d['retry_clients'] = json.loads(d['retry_clients']) if d.get('retry_clients') else None
    return d


def branding(c=None, logo=False):
    """The report branding: company, accent, footer, note, has_logo (and logo, the JPEG bytes, when asked)."""
    if c is None:
        with db() as c:
            return branding(c, logo)
    r = c.execute('SELECT * FROM branding WHERE id=1').fetchone()
    out = {'company': '', 'accent': '', 'footer': '', 'note': '', 'has_logo': False, 'updated': None, 'actor': None}
    if r:
        out.update({k: r[k] for k in ('company', 'accent', 'footer', 'note', 'updated', 'actor')})
        out['has_logo'] = bool(r['logo'])
        if logo:
            out['logo'] = bytes(r['logo']) if r['logo'] else None
    return out


def contacts(c=None):
    """{client id: [addresses]}: who receives each client's report."""
    if c is None:
        with db() as c:
            return contacts(c)
    return {r['client']: json.loads(r['recipients']) for r in c.execute('SELECT client, recipients FROM client_contacts')}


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
    with db() as c:   # HX CLIENT REPORTS 1.0
        brand, who = branding(c), contacts(c)
        mine = customs(c)
    return {'schema': 1, 'schedules': rows, 'runs': runs, 'changes': changes, 'groups': groups, 'clients': clients if len(clients) > 1 else [],
            'client_list': [dict(cl, contacts=who.get(cl['id'], [])) for cl in clients], 'branding': brand,
            'client_kinds': CLIENT_KINDS, 'max_contacts': MAX_CONTACTS,
            'kinds': [{'key': k, 'title': v} for k, v in KINDS.items()] + [{'key': 'custom:%d' % r['id'], 'title': r['name'], 'custom': True} for r in mine],
            'weekdays': list(WEEKDAYS), 'custom': mine, 'columns': columns(), 'ops': OPS_LABELS}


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
    kinds = order_kinds(d.get('kinds'))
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
    to = addresses(d.get('recipients', []), MAX_RECIPIENTS,
                   f'Enter up to {MAX_RECIPIENTS} e-mail addresses, or none to use the E-mail channel\'s recipients')
    g = d.get('group')
    cid, each = None, g == EACH_CLIENT
    if each:   # HX CLIENT REPORTS 1.0: every client gets its own report
        gid = gname = None
        need(len(to) <= MAX_RECIPIENTS - MAX_CONTACTS, f'A client report schedule has up to {MAX_RECIPIENTS - MAX_CONTACTS} recipients of its own '
             f'(each client adds up to {MAX_CONTACTS} report contacts)')
    elif isinstance(g, str) and g.startswith('client:'):   # HX CLIENTS 1.0: one client's devices
        cid, gname = _client(g); gid = None
    else:
        gid, gname = _group(g)
    return dict(name=name, kinds=json.dumps(kinds), formats=json.dumps(formats), frequency=freq, weekday=weekday,
                monthday=monthday, at=at, group_id=gid, group_name=gname, client_id=cid, per_client=int(each),
                recipients=json.dumps(to), enabled=1 if d.get('enabled', True) is not False else 0)


def addresses(to, limit, message):
    """A list of e-mail addresses from a list or a comma, semicolon or space separated string, without repeats."""
    if isinstance(to, str):
        to = [t for t in re.split(r'[\s,;]+', to) if t]
    need(isinstance(to, list) and len(to) <= limit and all(isinstance(t, str) and EMAIL.match(t) for t in to), message)
    return list(dict.fromkeys(to))


def _text(d, key, limit, what):
    v = d.get(key, '')
    need(isinstance(v, str), f'{what} must be text')
    v = ' '.join(v.split())
    need(len(v) <= limit and v.isprintable(), f'{what} is too long (up to {limit} characters) or has unprintable characters')
    return v


def clean_branding(d, old_logo=None):
    """Validate report branding from the browser. logo: 'keep', None (remove) or a data:image/jpeg;base64 URL."""
    import base64, hxpdf
    need(isinstance(d, dict), 'Expected branding')
    accent = d.get('accent') or ''
    need(accent == '' or (isinstance(accent, str) and COLOR.match(accent)), 'The accent colour must look like #0A5273')
    logo = d.get('logo', 'keep')
    if logo == 'keep':
        logo = old_logo
    elif logo is not None:
        need(isinstance(logo, str) and logo.startswith('data:image/jpeg;base64,'), 'The logo could not be read; choose a PNG or JPEG picture')
        try:
            logo = base64.b64decode(logo.split(',', 1)[1], validate=True)
        except ValueError:
            raise Error('The logo could not be read; choose a PNG or JPEG picture')
        need(len(logo) <= MAX_LOGO, 'The logo is too large; choose a smaller picture')
        info = hxpdf.jpeg_info(logo)
        need(info and info[0] <= 2000 and info[1] <= 2000, 'The logo could not be read; choose a PNG or JPEG picture')
    return dict(company=_text(d, 'company', 80, 'The company name'), accent=accent.lower(), footer=_text(d, 'footer', 160, 'The footer'),
                note=_text(d, 'note', 400, 'The cover note'), logo=logo)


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
                c.execute('UPDATE schedules SET %s, updated=?, actor=?, next_run=NULL, attempts=0, retry_clients=NULL WHERE id=?' % ', '.join(k + '=?' for k in cols),
                          (*cols.values(), now, actor, sid))
                _log(c, actor, f'Changed report schedule "{cols["name"]}"')
            return {'ok': True, 'id': sid}
        if action == 'branding_save':   # HX CLIENT REPORTS 1.0
            old = c.execute('SELECT logo FROM branding WHERE id=1').fetchone()
            b = clean_branding(d.get('branding'), old['logo'] if old else None)
            c.execute('INSERT OR REPLACE INTO branding(id, company, accent, footer, note, logo, updated, actor) VALUES(1,?,?,?,?,?,?,?)',
                      (b['company'], b['accent'], b['footer'], b['note'], b['logo'], now, actor))
            _log(c, actor, 'Changed the report branding' + (' (logo removed)' if old and old['logo'] and not b['logo'] else ''))
            return {'ok': True}
        if action == 'custom_save':   # HX REPORT BUILDER 1.0
            spec = clean_custom(d.get('report'))
            rid = d.get('id')
            if rid is None:
                need(c.execute('SELECT count(*) FROM custom').fetchone()[0] < MAX_CUSTOM, f'Up to {MAX_CUSTOM} custom reports')
                need(not c.execute('SELECT 1 FROM custom WHERE name=?', (spec['name'],)).fetchone(), 'A custom report with that name exists')
                rid = c.execute('INSERT INTO custom(name, spec, updated, actor) VALUES(?,?,?,?)', (spec['name'], json.dumps(spec), now, actor)).lastrowid
                _log(c, actor, f'Added custom report "{spec["name"]}"')
            else:
                need(type(rid) is int and c.execute('SELECT 1 FROM custom WHERE id=?', (rid,)).fetchone(), 'Unknown custom report')
                need(not c.execute('SELECT 1 FROM custom WHERE name=? AND id<>?', (spec['name'], rid)).fetchone(), 'A custom report with that name exists')
                c.execute('UPDATE custom SET name=?, spec=?, updated=?, actor=? WHERE id=?', (spec['name'], json.dumps(spec), now, actor, rid))
                _log(c, actor, f'Changed custom report "{spec["name"]}"')
            return {'ok': True, 'id': rid}
        if action == 'custom_delete':
            rid = d.get('id')
            r = c.execute('SELECT name FROM custom WHERE id=?', (rid,)).fetchone() if type(rid) is int else None
            need(r, 'Unknown custom report')
            used = [x['name'] for x in c.execute('SELECT name, kinds FROM schedules') if 'custom:%d' % rid in json.loads(x['kinds'] or '[]')]
            need(not used, 'Schedules still send this report; take it out of them first: ' + ', '.join(used[:5]))
            c.execute('DELETE FROM custom WHERE id=?', (rid,))
            _log(c, actor, f'Deleted custom report "{r["name"]}"')
            return {'ok': True}
        if action == 'contacts_save':
            cid, cname = _client(d.get('client'))
            need(cid is not None, 'Unknown client')
            to = addresses(d.get('recipients', []), MAX_CONTACTS, f'Enter up to {MAX_CONTACTS} e-mail addresses for this client')
            if to:
                c.execute('INSERT OR REPLACE INTO client_contacts(client, recipients, updated, actor) VALUES(?,?,?,?)', (cid, json.dumps(to), now, actor))
            else:
                c.execute('DELETE FROM client_contacts WHERE client=?', (cid,))
            _log(c, actor, f'Changed the report contacts of client "{cname}"')
            return {'ok': True}
        sid = d.get('id')
        need(type(sid) is int, 'Unknown schedule')
        r = c.execute('SELECT name, enabled FROM schedules WHERE id=?', (sid,)).fetchone()
        need(r, 'Unknown schedule')
        if action == 'delete':
            c.execute('DELETE FROM schedules WHERE id=?', (sid,))
            _log(c, actor, f'Deleted report schedule "{r["name"]}"')
        elif action == 'enable':
            on = d.get('enabled') is True
            c.execute('UPDATE schedules SET enabled=?, next_run=NULL, attempts=0, retry_clients=NULL, updated=?, actor=? WHERE id=?', (int(on), now, actor, sid))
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


# ---------------------------------------------------------------------------------------------- HX CLIENT REPORTS 1.0

def _num(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def alerts_opened(start, end):
    """([(ts, subject, level, message)] of the alerts opened in [start, end), note). Sentinel's own history is root
    only: the dashboard counts from the 100 most recent events in sentinel.json instead, and says so."""
    try:
        con = sqlite3.connect('file:%s?mode=ro' % SENTINEL_DB, uri=True, timeout=5)
        try:
            rows = con.execute("SELECT ts, subject, level, message FROM events WHERE ts>=? AND ts<? AND message LIKE 'Opened:%' "
                               "ORDER BY ts", (start, end)).fetchall()
        finally:
            con.close()
        return [tuple(r) for r in rows], ''
    except sqlite3.Error:
        ev = (_read('sentinel.json') or {}).get('events') or []
        rows = [(e['ts'], e.get('subject'), e.get('level'), e.get('message')) for e in ev
                if isinstance(e, dict) and _num(e.get('ts')) and start <= e['ts'] < end and str(e.get('message', '')).startswith('Opened:')]
        return sorted(rows), 'Alerts are counted from the 100 most recent monitoring events.'


def _grade(score):
    return None if score is None else 'healthy' if score >= 90 else 'warning' if score >= 75 else 'critical'


def health_report(scope, start, end, tz, now):
    """A summary for a client or a manager: one health score, the state of each area and the devices that need
    attention. The score is the average of the areas that apply: availability, patch compliance, backup coverage and
    security posture (each 0-100)."""
    s = _section('health')
    sentinel = _read('sentinel.json') or {}
    fleet = _read('agent-fleet.json') or {}
    comp = _read('compliance.json') or {}
    posture = _read('posture.json') or {}
    vulns = _read('vulnerabilities.json') or {}
    hosts = {h['name']: h for h in sentinel.get('hosts') or [] if isinstance(h, dict) and isinstance(h.get('name'), str)}
    agents = {a['name']: a for a in fleet.get('agents') or [] if isinstance(a, dict) and isinstance(a.get('name'), str) and a.get('enrolled')}
    names = sorted(n for n in set(hosts) | set(agents) if scope.has(n))
    status = {n: (hosts.get(n) or {}).get('status') or (agents.get(n) or {}).get('status') or 'unknown' for n in names}
    online = sum(v == 'online' for v in status.values())
    dev = {n: [] for n in names}

    avail = availability(start, end, set(names))
    measured = [avail[n][0] for n in names if n in avail]
    a_score = round(sum(measured) / len(measured), 2) if measured else None

    patch = [r for r in comp.get('updates') or [] if isinstance(r, dict) and scope.has(r.get('name'))]
    good = sum(r.get('level') == 'healthy' for r in patch)
    p_score = round(100.0 * good / len(patch)) if patch else None
    for r in patch:
        if r.get('name') in dev:
            if (r.get('pending') or 0) > 0:
                dev[r['name']].append(f"{r['pending']} update{'s' if r['pending'] != 1 else ''} pending")
            if r.get('reboot'):
                dev[r['name']].append('Restart required')

    b = comp.get('backups') if isinstance(comp.get('backups'), dict) else {}
    brows = [r for r in b.get('rows') or [] if isinstance(r, dict) and scope.has(r.get('name')) and r.get('level') != 'disabled']
    current = sum(r.get('level') == 'healthy' for r in brows)
    b_score = round(100.0 * current / len(brows)) if brows else None
    for r in brows:
        if r.get('level') in ('warning', 'critical') and r.get('name') in dev:
            dev[r['name']].append('Backup: ' + str(r.get('status') or r['level']))

    prows = [h for h in posture.get('hosts') or [] if isinstance(h, dict) and scope.has(h.get('name')) and h.get('state') == 'current']
    crit = sum(h.get('level') == 'critical' for h in prows)
    s_score = round(100.0 * (len(prows) - crit) / len(prows)) if prows else None
    for h in prows:
        if h.get('level') in ('warning', 'critical') and h.get('name') in dev:
            dev[h['name']].append('Security posture ' + h['level'])

    open_v, overdue = {'critical': 0, 'high': 0}, 0
    if vulns.get('enabled') is True:
        for c in vulns.get('cves') or []:
            for h in c.get('hosts') or []:
                if not scope.has(h.get('host')) or h.get('accepted'):
                    continue
                if c.get('level') in open_v:
                    open_v[c['level']] += 1
                if h.get('overdue'):
                    overdue += 1
                    if h.get('host') in dev:
                        dev[h['host']].append('Overdue fix: ' + str(c.get('cve')))

    events, note = alerts_opened(start, end)
    events = [e for e in events if scope.names is None or scope.has(e[1])]
    raised = {}
    for e in events:
        raised[e[1]] = raised.get(e[1], 0) + 1
    for n, k in raised.items():
        if n in dev:
            dev[n].append(f"{k} alert{'s' if k != 1 else ''} in the period")
    live = [i for i in sentinel.get('incidents') or [] if isinstance(i, dict) and (scope.names is None or scope.has(i.get('subject')))]
    for n in names:
        if status[n] != 'online':
            dev[n].insert(0, 'Offline now' if status[n] == 'offline' else 'Status ' + str(status[n]))

    parts = [x for x in (a_score, p_score, b_score, s_score) if x is not None]
    score = round(sum(parts) / len(parts)) if parts else None
    s['score'] = score
    s['tiles'] = [('Health score', '-' if score is None else f'{score}/100', _grade(score)),
                  ('Devices', str(len(names))), ('Online now', str(online), 'healthy' if names and online == len(names) else 'warning' if names else None),
                  ('Availability', '-' if a_score is None else f'{a_score:.2f}%', _grade(a_score)),
                  ('Alerts in period', str(len(events)), 'warning' if events else 'healthy'),
                  ('Open alerts now', str(len(live)), 'critical' if any(i.get('level') == 'critical' for i in live) else 'warning' if live else None)]
    area = lambda label, value, sc, text: [label, value, _grade(sc) or 'unknown', text]
    s['tables'].append(_table('Areas', ['Area', 'Result', 'Status', 'What it means'], [
        area('Availability', '-' if a_score is None else f'{a_score:.2f}% average', a_score,
             'Share of minutes each device was reachable in the period.' if measured else 'No heartbeat history yet.'),
        area('Patching', f'{good} of {len(patch)} devices up to date' if patch else '-', p_score,
             'Devices with no pending updates in their last patch scan.' if patch else 'No patch scans yet.'),
        area('Backups', f'{current} of {len(brows)} current' if brows else '-', b_score,
             'VMs and containers with a recent backup.' if brows else 'No backups to report (needs Proxmox Backup Server).'),
        area('Security posture', f'{len(prows) - crit} of {len(prows)} without critical findings' if prows else '-', s_score,
             'Antivirus, firewall, encryption and the other posture checks.' if prows else 'No posture reports yet.'),
        ['Vulnerabilities', f"{open_v['critical']} critical, {open_v['high']} high open" if vulns.get('enabled') is True else '-',
         'critical' if overdue or open_v['critical'] else 'warning' if open_v['high'] else 'healthy' if vulns.get('enabled') is True else 'unknown',
         f'{overdue} fix{"es" if overdue != 1 else ""} past the due date.' if vulns.get('enabled') is True else 'Vulnerability Intelligence is off.'],
        ['Alerts', f'{len(events)} raised, {len(live)} open now', 'critical' if any(i.get('level') == 'critical' for i in live) else 'warning' if live else 'healthy',
         'Monitoring alerts opened in the period, and those still open.']], [1.3, 2.2, 0.9, 4.2], levels=2))
    if score is not None:
        s['notes'].append('The health score is the average of availability, patch compliance, backup coverage and security posture, '
                          'counting only the areas with data. 90 or more is good, 75 to 89 needs a look, below 75 needs attention.')
    if note:
        s['notes'].append(note)
    need_rows = sorted(((n, v) for n, v in dev.items() if v), key=lambda x: (-len(x[1]), x[0]))
    s['tables'].append(_table('Devices that need attention', ['Device', 'Status now', 'Availability', 'What needs attention'],
                              [[n, status[n], '-' if n not in avail else f'{avail[n][0]:.2f}%', '; '.join(dict.fromkeys(v))] for n, v in need_rows],
                              [1.3, 0.9, 0.9, 6], empty='Every device is in good shape.'))
    s['tables'].append(_table('Alerts in the period', ['Opened', 'Device or service', 'Level', 'Alert'],
                              [[_date(e[0], tz, True), e[1], e[2], str(e[3] or '')[len('Opened: '):] if str(e[3] or '').startswith('Opened: ') else e[3]]
                               for e in reversed(events)], [1.2, 1.6, 0.8, 5.5], levels=2, empty='No alerts were raised in this period.'))
    s['csv'] = (['device', 'status_now', 'availability_percent', 'needs_attention'],
                [[n, status[n], avail[n][0] if n in avail else '', '; '.join(dict.fromkeys(dev[n]))] for n in names])
    return s


SLA_TEXT = {'met': 'Met', 'breached': 'Breached', 'running': 'Running', 'at_risk': 'At risk', 'paused': 'Paused'}


def tickets_report(scope, start, end, tz, now):
    """Tickets (HX PSA 1.0) for the scope: a client's tickets, the tickets about a group's devices, or every ticket.
    Opened and resolved in the period, open now, SLA results and the time worked in the period."""
    import hxpsa
    s = _section('tickets')
    con = None
    try:
        con = sqlite3.connect('file:%s?mode=ro' % hxpsa.DB, uri=True, timeout=5)
        con.row_factory = sqlite3.Row
        con.execute('SELECT 1 FROM tickets LIMIT 1')
    except sqlite3.Error:
        if con is not None:
            con.close()
        s['notes'].append('No tickets yet. Tickets are opened under Tickets, from alerts or by clients in the client portal.')
        s['tiles'] = [('Opened', '0'), ('Resolved', '0'), ('Open now', '0')]
        s['csv'] = (['ticket'], [])
        return s
    try:
        by_plan = {r['id']: hxpsa._plan_row(r) for r in con.execute('SELECT * FROM plans')}
        rows = [dict(r) for r in con.execute("SELECT * FROM tickets WHERE created < ? AND (status NOT IN ('resolved', 'closed') OR coalesce(resolved, updated) >= ?) "
                                             "ORDER BY created", (end, start))]
        if scope.client_id is not None:
            rows = [t for t in rows if t['client'] == scope.client_id]
        elif scope.names is not None:
            rows = [t for t in rows if t['device'] and scope.has(t['device'])]
        for t in rows:
            p = by_plan.get(t['plan']) or by_plan.get(hxpsa.STANDARD)
            ev = [dict(r) for r in con.execute('SELECT at, actor, what, status FROM events WHERE ticket=? ORDER BY at, id', (t['id'],))]
            t['sla'] = hxpsa.sla(t, p, ev, now) if p else {'response': {'state': 'running'}, 'resolve': {'state': 'running'}}
        ids = {t['id'] for t in rows}
        a, b = _local(start, tz).strftime('%Y-%m-%d'), _local(end - 1, tz).strftime('%Y-%m-%d')
        work = [dict(r) for r in con.execute('SELECT ticket, minutes, billable FROM entries WHERE minutes > 0 AND work_date BETWEEN ? AND ?', (a, b))]
    finally:
        con.close()
    if scope.client_id is not None or scope.names is not None:
        work = [w for w in work if w['ticket'] in ids]
    done = lambda t: t['status'] in hxpsa.DONE
    opened = [t for t in rows if start <= t['created'] < end]
    resolved = [t for t in rows if done(t) and t['resolved'] and start <= t['resolved'] < end]
    still = [t for t in rows if not done(t)]
    state = lambda t: 'breached' if 'breached' in (t['sla']['response']['state'], t['sla']['resolve']['state']) else (
        'at_risk' if 'at_risk' in (t['sla']['response']['state'], t['sla']['resolve']['state']) else t['sla']['resolve']['state'])
    met = sum(state(t) == 'met' for t in resolved)
    breached = sum(state(t) == 'breached' for t in opened + [t for t in still if t not in opened])
    took = [(t['resolved'] - t['created']) / 3600 for t in resolved if t['resolved'] >= t['created']]
    hours = lambda m: f'{m / 60:.1f} h'
    s['tiles'] = [('Opened', str(len(opened))), ('Resolved', str(len(resolved)), 'healthy' if resolved else None),
                  ('Open now', str(len(still)), 'warning' if still else None),
                  ('Resolved within SLA', _pct(met, len(resolved)), _grade(100.0 * met / len(resolved)) if resolved else None),
                  ('SLA breached', str(breached), 'critical' if breached else None),
                  ('Average time to resolve', f'{sum(took) / len(took):.1f} h' if took else '-'),
                  ('Time worked', hours(sum(w['minutes'] for w in work))),
                  ('Billable time', hours(sum(w['minutes'] for w in work if w['billable'])))]
    s['tables'].append(_table('By priority', ['Priority', 'Opened', 'Resolved', 'Open now'],
                              [[p.capitalize(), sum(t['priority'] == p for t in opened), sum(t['priority'] == p for t in resolved),
                                sum(t['priority'] == p for t in still)] for p in hxpsa.PRIORITIES], [2, 1, 1, 1]))
    listed = sorted(rows, key=lambda t: (done(t), -t['created']))
    s['tables'].append(_table('Tickets', ['#', 'Subject', 'Device', 'Priority', 'Status', 'Opened', 'Resolved', 'SLA'],
                              [[t['id'], t['subject'], t['device'], t['priority'].capitalize(), t['status'].capitalize(), _date(t['created'], tz, True),
                                _date(t['resolved'], tz, True) if done(t) else '', SLA_TEXT.get(state(t), state(t))] for t in listed],
                              [0.5, 3.6, 1.1, 0.8, 0.8, 1.2, 1.2, 0.8], empty='No tickets in this period.'))
    s['csv'] = (['ticket', 'subject', 'device', 'priority', 'status', 'opened', 'first_response', 'resolved', 'response_sla', 'resolution_sla'],
                [[t['id'], t['subject'], t['device'], t['priority'], t['status'], _date(t['created'], tz, True), _date(t['first_response'], tz, True),
                  _date(t['resolved'], tz, True), t['sla']['response']['state'], t['sla']['resolve']['state']] for t in listed])
    return s


# ---------------------------------------------------------------------------------------------- HX REPORT BUILDER 1.0
# A custom report is one table with a row per device: the columns, filters and sort order are chosen on the Reports
# page. Values come from the same data files as the other reports; nothing here asks a device anything.

MAX_CUSTOM = 50
MAX_FILTERS = 8
CUSTOM = re.compile(r'custom:([1-9][0-9]{0,8})\Z')
# key: (label, PDF width, kind). kind: text, number or date (YYYY-MM-DD, compared as text)
COLUMNS = {
    'device': ('Device', 1.2, 'text'), 'platform': ('Platform', 0.8, 'text'), 'os': ('Operating system', 1.8, 'text'),
    'client': ('Client', 1.2, 'text'), 'site': ('Site', 1.0, 'text'), 'tags': ('Tags', 1.2, 'text'),
    'kernel': ('Kernel', 1.2, 'text'), 'vendor': ('Vendor', 1.0, 'text'), 'model': ('Model', 1.3, 'text'),
    'serial': ('Serial', 1.1, 'text'), 'cpu': ('CPU', 1.8, 'text'), 'cores': ('Cores', 0.5, 'number'),
    'memory_gb': ('Memory (GB)', 0.7, 'number'), 'software': ('Software entries', 0.7, 'number'),
    'last_inventory': ('Last inventory', 0.9, 'date'), 'patch_status': ('Patch status', 1.2, 'text'),
    'pending_updates': ('Pending updates', 0.7, 'number'), 'restart_required': ('Restart required', 0.7, 'text'),
    'last_patch_scan': ('Last patch scan', 0.9, 'date'), 'purchased': ('Purchased', 0.9, 'date'),
    'warranty_end': ('Warranty end', 0.9, 'date'), 'warranty': ('Warranty', 0.8, 'text'),
    'age_years': ('Age (years)', 0.6, 'number'), 'replace_by': ('Replace by', 0.9, 'date'), 'refresh': ('Refresh', 0.7, 'text'),
}
OPS_LABELS = {'is': 'is', 'contains': 'contains', 'not_contains': 'does not contain', 'empty': 'is empty',
              'not_empty': 'is not empty', 'gt': 'is more than', 'lt': 'is less than'}


def columns():
    """The columns the builder offers: the fixed ones, then every device custom field as field.<key>."""
    out = [{'key': k, 'label': v[0], 'kind': v[2]} for k, v in COLUMNS.items()]
    try:
        import hxgroups
        out += [{'key': 'field.' + f['key'], 'label': f['label'], 'kind': 'number' if f.get('type') == 'number' else 'text'}
                for f in hxgroups.snapshot([])['fields']]
    except Exception:
        pass
    return out


def _column(key):
    if key in COLUMNS:
        return COLUMNS[key]
    if isinstance(key, str) and re.fullmatch(r'field\.[a-z0-9_]{1,40}', key):
        return (key[6:].replace('_', ' ').capitalize(), 1.0, 'text')
    return None


def clean_custom(d):
    """Validate a custom report from the browser: {name, columns, filters, sort, descending}."""
    need(isinstance(d, dict), 'Expected a report')
    name = _text(d, 'name', 80, 'The name')
    need(name, 'Give the report a name')
    cols = d.get('columns')
    need(isinstance(cols, list) and 1 <= len(cols) <= 20, 'Choose 1 to 20 columns')
    need(all(_column(c) for c in cols), 'Unknown column')
    cols = list(dict.fromkeys(cols))
    if 'device' not in cols:
        cols.insert(0, 'device')
    flt = d.get('filters') or []
    need(isinstance(flt, list) and len(flt) <= MAX_FILTERS, f'Up to {MAX_FILTERS} filters')
    out = []
    for f in flt:
        need(isinstance(f, dict) and _column(f.get('column')) and f.get('op') in OPS_LABELS, 'Every filter needs a column and a condition')
        v = f.get('value', '')
        v = '' if v is None else str(v).strip()
        need(len(v) <= 200 and v.isprintable(), 'A filter value is too long')
        if f['op'] in ('gt', 'lt') and _column(f['column'])[2] == 'number':
            try:
                float(v)
            except ValueError:
                raise Error(f'"{_column(f["column"])[0]}" {OPS_LABELS[f["op"]]} needs a number') from None
        if f['op'] in ('gt', 'lt') and _column(f['column'])[2] == 'date':
            need(re.fullmatch(r'\d{4}-\d{2}-\d{2}', v), f'"{_column(f["column"])[0]}" {OPS_LABELS[f["op"]]} needs a date such as 2026-01-31')
        need(f['op'] in ('empty', 'not_empty') or v, 'A filter needs a value')
        out.append({'column': f['column'], 'op': f['op'], 'value': '' if f['op'] in ('empty', 'not_empty') else v})
    sort = d.get('sort') or 'device'
    need(sort in cols, 'Sort by one of the chosen columns')
    return {'name': name, 'columns': cols, 'filters': out, 'sort': sort, 'descending': d.get('descending') is True}


def customs(c=None):
    if c is None:
        with db() as c:
            return customs(c)
    return [dict(json.loads(r['spec']), id=r['id'], updated=r['updated'], actor=r['actor'])
            for r in c.execute('SELECT * FROM custom ORDER BY name COLLATE NOCASE')]


def order_kinds(kinds):
    """The built-in reports in their usual order, then custom reports as chosen. Checks that every one exists."""
    need(isinstance(kinds, list) and kinds and all(isinstance(k, str) for k in kinds), 'Choose at least one report')
    mine = [k for k in dict.fromkeys(kinds) if k not in KINDS]
    if mine:
        need(all(CUSTOM.match(k) for k in mine), 'Choose at least one report')
        with db() as c:
            have = {r['id'] for r in c.execute('SELECT id FROM custom')}
        need(all(int(k[7:]) in have for k in mine), 'That custom report no longer exists')
    return [k for k in KINDS if k in kinds] + mine


def device_facts(scope, tz=None, now=None):
    """Every column's value for every device in scope: {name: {column: value}}."""
    import hxgroups
    devs = [d for d in hxgroups.devices() if scope.has(d['name'])]
    inv = {h.get('name'): h for h in (_read('inventory.json') or {}).get('hosts') or [] if isinstance(h, dict)}
    comp = {r.get('name'): r for r in (_read('compliance.json') or {}).get('updates') or [] if isinstance(r, dict)}
    try:
        snap = hxgroups.snapshot(devs)
    except Exception:
        snap = {'devices': {}}
    try:
        import hxclients
        cl = hxclients.snapshot(devs)
        clients = {c['id']: c for c in cl['clients']}
    except Exception:
        cl, clients = {'devices': {}}, {}
    try:
        import hxlifecycle
        life = {r['name']: r for r in hxlifecycle.overview(now)['devices']}
    except Exception:
        life = {}
    out = {}
    for d in devs:
        n = d['name']; h = inv.get(n) or {}; hw = h.get('hardware') if isinstance(h.get('hardware'), dict) else {}
        p = comp.get(n) or {}; lf = life.get(n) or {}; own = snap['devices'].get(n) or {}
        where = cl['devices'].get(n) or {}; c = clients.get(where.get('client'))
        mem = hw.get('memory_mb')
        row = {'device': n, 'platform': _platform(d['platform']), 'os': d.get('os') or h.get('os') or '',
               'client': c['name'] if c else '', 'site': next((x['name'] for x in c['sites'] if x['id'] == where.get('site')), '') if c else '',
               'tags': ', '.join(own.get('tags') or []), 'kernel': h.get('kernel') or '', 'vendor': hw.get('vendor') or '',
               'model': hw.get('model') or '', 'serial': hw.get('serial') or '', 'cpu': hw.get('cpu') or '',
               'cores': hw.get('cores') if _num(hw.get('cores')) else None,
               'memory_gb': round(mem / 1024, 1) if _num(mem) else None, 'software': h.get('packages') if _num(h.get('packages')) else None,
               'last_inventory': _date(h.get('received'), tz) if h.get('received') else '', 'patch_status': p.get('status') or '',
               'pending_updates': p.get('pending') if _num(p.get('pending')) else None,
               'restart_required': '' if p.get('reboot') is None else 'Yes' if p.get('reboot') else 'No',
               'last_patch_scan': _date(p.get('sampled'), tz) if p.get('sampled') else '',
               'purchased': lf.get('purchased') or '', 'warranty_end': lf.get('warranty_end') or '', 'warranty': lf.get('warranty') or '',
               'age_years': lf.get('age_years'), 'replace_by': lf.get('replace_by') or '', 'refresh': lf.get('refresh') or ''}
        for k, v in (own.get('fields') or {}).items():
            row['field.' + k] = v
        out[n] = row
    return out


def _match(value, f, kind):
    v = '' if value is None else str(value)
    op, want = f['op'], f['value']
    if op == 'empty':
        return v == ''
    if op == 'not_empty':
        return v != ''
    if op == 'is':
        return v.lower() == want.lower()
    if op == 'contains':
        return want.lower() in v.lower()
    if op == 'not_contains':
        return want.lower() not in v.lower()
    if v == '':
        return False
    if kind == 'number':
        try:
            a, b = float(v), float(want)
        except ValueError:
            return False
    else:
        a, b = v, want
    return a > b if op == 'gt' else a < b


def custom_report(rid, scope, tz, now):
    with db() as c:
        r = c.execute('SELECT * FROM custom WHERE id=?', (rid,)).fetchone()
    need(r, 'That custom report no longer exists')
    spec = json.loads(r['spec'])
    s = {'kind': 'custom-' + slug(spec['name']), 'title': spec['name'], 'tiles': [], 'notes': [], 'tables': [], 'csv': None}
    facts = device_facts(scope, tz, now)
    rows = [f for f in facts.values() if all(_match(f.get(x['column']), x, (_column(x['column']) or ('', 0, 'text'))[2]) for x in spec['filters'])]
    kind = (_column(spec['sort']) or ('', 0, 'text'))[2]
    key = spec['sort']
    filled = [x for x in rows if x.get(key) not in (None, '')]
    blank = [x for x in rows if x.get(key) in (None, '')]
    filled.sort(key=lambda x: (float(x[key]) if kind == 'number' and _num(x[key]) else str(x[key]).lower()), reverse=spec.get('descending', False))
    rows = filled + sorted(blank, key=lambda x: x['device'])   # empty values last either way
    cols = [k for k in spec['columns'] if _column(k)]
    s['tiles'] = [('Devices', str(len(rows))), ('Devices in scope', str(len(facts)))]
    if spec['filters']:
        s['notes'].append('Filters: ' + '; '.join(f'{_column(f["column"])[0]} {OPS_LABELS[f["op"]]}' + (f' "{f["value"]}"' if f['value'] else '')
                                                  for f in spec['filters']))
    cell = lambda v: '' if v is None else v
    named = {c['key']: c['label'] for c in columns()}
    labels = [named.get(k) or _column(k)[0] for k in cols]
    s['tables'].append(_table('Devices', labels, [[cell(x.get(k)) for k in cols] for x in rows], [_column(k)[1] for k in cols],
                              empty='No device matches.'))
    s['csv'] = (cols, [[cell(x.get(k)) for k in cols] for x in rows])
    return s


BUILDERS = {'health': health_report, 'tickets': tickets_report, 'patch': patch_report, 'vulnerabilities': vulnerabilities_report, 'inventory': inventory_report,
            'backups': backups_report, 'posture': posture_report, 'uptime': uptime_report,
            'lifecycle': lifecycle_report, 'refresh': refresh_report, 'fields': fields_report}


def build(kinds, group=None, frequency='weekly', now=None, tz=None, scheduled=False, client=None):
    """The report data: {'title', 'scope', 'period', 'sections': [...]}. group may also be 'client:ID'."""
    now = time.time() if now is None else now
    kinds = order_kinds(kinds)
    scope = Scope(group, client)
    start, end, label = period(frequency, now, tz, scheduled)
    sections = [BUILDERS[k](scope, start, end, tz, now) if k in KINDS else custom_report(int(k[7:]), scope, tz, now) for k in kinds]
    title = sections[0]['title'] if len(kinds) == 1 else 'HyperX RMM report'
    return {'title': title, 'scope': scope.label, 'group': scope.group_name, 'period': label, 'frequency': frequency,
            'start': start, 'end': end, 'generated': now, 'sections': sections, 'tz': tz}


# ---------------------------------------------------------------------------------------------- output

def pdf(report, brand=None):
    """The PDF of a report. With report branding (a company name or a logo) it opens with a cover page in that name."""
    import hxpdf
    if brand is None:
        try:
            brand = branding(logo=True)
        except sqlite3.Error:
            brand = {}
    company, logo = brand.get('company') or '', brand.get('logo')
    period = ('Month: ' if report['frequency'] == 'monthly' and 'to' not in report['period'] else 'Period: ') + report['period']
    made = _date(report['generated'], report['tz'], True)
    many = len(report['sections']) > 1
    if company or logo:   # HX CLIENT REPORTS 1.0
        who = report['group'] or 'All devices'
        kind = ('Monthly' if report['frequency'] == 'monthly' else 'Weekly') + ' IT report'
        doc = hxpdf.Document(f'{who} · {kind}', author=company, brand=hxpdf.hex_color(brand.get('accent')), logo=logo, cover=True,
                             footer=' · '.join(x for x in (brand.get('footer') or company, who, report['period']) if x))
        first = next((s for s in report['sections'] if s['kind'] == 'health'), report['sections'][0] if report['sections'] else None)
        doc.cover(kind, who, [period, 'Covers ' + report['scope'][0].lower() + report['scope'][1:], 'Made ' + made,
                              'Contents: ' + ', '.join(s['title'] for s in report['sections'])],
                  figures=(first['tiles'][:6] if first else ()),
                  note=brand.get('note') or (f'Prepared by {company} from the monitoring of your devices. ' if company else '') +
                  'Figures that describe the current state, such as pending updates, are as of the moment the report was made.')
    else:
        doc = hxpdf.Document(report['title'], subtitle=f"{report['scope']}  ·  {period}  ·  made {made}")
        if many:
            doc.paragraph('Contents: ' + ', '.join(s['title'] for s in report['sections']), size=10, color=hxpdf.INK)
    for s in report['sections']:
        if many or company or logo:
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
    return ('\ufeff' + buf.getvalue()).encode('utf-8')


def slug(text):
    return re.sub(r'[^a-z0-9]+', '-', text.lower()).strip('-')[:60] or 'report'


def files(report, formats, base=None, brand=None):
    """[(file name, MIME type, bytes)] for the formats asked for: one PDF with every section and one CSV per section."""
    day = _local(report['generated'], report['tz']).strftime('%Y-%m-%d')
    base = base or 'hyperx-' + slug(report['title'] if len(report['sections']) == 1 else 'report') + (
        '-' + slug(report['group']) if report['group'] else '')
    out = []
    if 'pdf' in formats:
        out.append((f'{base}-{day}.pdf', 'application/pdf', pdf(report, brand)))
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


def summary_text(report, brand=None):
    """The e-mail text. brand set: a client report, in the company's name and without links into HyperX RMM."""
    if brand is not None:
        company = brand.get('company') or 'Your IT team'
        lines = [f"{company}: IT report for {report['group'] or 'all devices'}", report['period'], '',
                 'Your report is attached as a PDF. The headline figures:', '']
    else:
        lines = [f"{report['title']}", f"{report['scope']} · {report['period']}", '']
    for s in report['sections']:
        lines.append(s['title'])
        lines.append('  ' + ' · '.join(f'{t[0]}: {t[1]}' for t in s['tiles']))
        lines.append('')
    if brand is not None:
        if brand.get('footer'):
            lines.append(brand['footer'])
        return '\n'.join(lines)
    try:
        import hxsettings
        lines.append('Open HyperX RMM: ' + hxsettings.OPS_URL + '/#reports')
    except Exception:
        pass
    lines.append('This report was sent by a schedule in HyperX RMM (Administration › Reports).')
    return '\n'.join(lines)


# ---------------------------------------------------------------------------------------------- sending

def _clients_with_devices():
    import hxclients
    return [c for c in hxclients.snapshot()['clients'] if c['devices'] > 0]


def deliver(s, now=None, tz=None, scheduled=True, sender=None, only=None):
    """Build and e-mail one schedule. Returns (ok, message, period label, ids of the clients whose report failed).
    A client report schedule sends each client with devices its own report (only: just these client ids)."""
    import hxnotify
    now = time.time() if now is None else now
    send_mail = sender or hxnotify.send_mail
    if not s.get('per_client'):
        try:
            report = build(s['kinds'], s.get('group_id'), s['frequency'], now, tz, scheduled, client=s.get('client_id'))
        except Error as e:
            return False, str(e), '', []
        except Exception as e:
            return False, 'The report could not be built (' + type(e).__name__ + ')', '', []
        attach = files(report, s['formats'], 'hyperx-' + slug(s['name']))
        subject = f"HyperX RMM report: {s['name']} ({report['period']})"
        ok, why = send_mail(subject, summary_text(report), attach, s.get('recipients') or None)
        return ok, ('Sent to ' + (', '.join(s['recipients']) if s.get('recipients') else 'the E-mail channel recipients')) if ok else why, report['period'], []
    # HX CLIENT REPORTS 1.0: one report per client, to its report contacts and the schedule's own recipients
    label = period(s['frequency'], now, tz, scheduled)[2]
    try:
        targets = [c for c in _clients_with_devices() if only is None or c['id'] in only]
        brand, who = branding(logo=True), contacts()
    except Exception as e:
        return False, 'The clients could not be read (' + type(e).__name__ + ')', label, list(only or [])
    if not targets:
        return False, 'No client has devices yet', label, []
    company = brand.get('company') or 'HyperX RMM'
    sent, failed = [], []
    for cl in targets:
        try:
            report = build(s['kinds'], None, s['frequency'], now, tz, scheduled, client=cl['id'])
            attach = files(report, s['formats'], slug(brand.get('company') or 'hyperx') + '-it-report-' + slug(cl['name']), brand=brand)
            to = list(dict.fromkeys(who.get(cl['id'], []) + s.get('recipients', [])))
            ok, why = send_mail(f"{company} IT report for {cl['name']} ({report['period']})", summary_text(report, brand), attach, to or None)
        except Error as e:
            ok, why = False, str(e)
        except Exception as e:
            ok, why = False, 'The report could not be built (' + type(e).__name__ + ')'
        (sent if ok else failed).append((cl, why))
    if not failed:
        return True, f"Sent {len(sent)} client report{'s' if len(sent) != 1 else ''}", label, []
    why = '; '.join(f"{cl['name']}: {w}" for cl, w in failed[:5]) + (f' and {len(failed) - 5} more' if len(failed) > 5 else '')
    return False, f'Sent {len(sent)} of {len(targets)} client reports. Failed: {why}', label, [cl['id'] for cl, _ in failed]


def send(s, now=None, tz=None, scheduled=True, sender=None):
    """Build and e-mail one schedule. Returns (ok, message, period label)."""
    return deliver(s, now, tz, scheduled, sender)[:3]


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
        # A retry of a client report schedule sends only the clients whose report failed.
        only = set(s['retry_clients']) if trigger == 'schedule' and s['retry_clients'] else None
        ok, msg, label, failed = deliver(s, now, tz, scheduled=trigger == 'schedule', sender=sender, only=only)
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
                retry = not ok and attempts < ATTEMPTS
                nxt = now + RETRY if retry else next_run(s, now, tz)
                c.execute('UPDATE schedules SET last_run=?, last_ok=?, last_message=?, next_run=?, attempts=?, retry_clients=? WHERE id=?',
                          (now, int(ok), msg[:500], nxt, attempts if retry else 0, json.dumps(failed) if retry and failed else None, s['id']))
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
        group = rest[rest.index('--group') + 1] if '--group' in rest and rest.index('--group') + 1 < len(rest) else None
        client = rest[rest.index('--client') + 1] if '--client' in rest and rest.index('--client') + 1 < len(rest) else None
        need(client is None or client.isdigit(), 'The client is its number (hyperx-rmm-clients list)')
        report = build(argv[1].split(','), group, 'monthly' if '--monthly' in rest else 'weekly', tz=zone(), client=int(client) if client else None)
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
