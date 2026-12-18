#!/usr/bin/env python3
"""HyperX RMM tickets, time and SLAs (HX PSA 1.0): a light service desk inside the console.

Built-in tickets per client, with time entries, SLA timers and a monthly billing summary per client. It works next to
the ticketing integrations (Jira, ServiceNow, Zendesk, webhooks): a ticket can carry the number of the external ticket
it belongs to, so the time worked here still adds up per client when the conversation happens elsewhere.

HyperX RMM is licensed for non-commercial use. The billing summary is informational: it adds up hours and the rates
you entered, it does not issue invoices or take payments.

Tickets
  A ticket belongs to one client (hxclients), optionally one of its sites and one device. Priority: urgent, high,
  normal, low. Status: new, open, waiting (on the customer; the resolution clock stops), resolved, closed.
  The first note, time entry or status change after "new" is the first response.

SLA plans
  A plan has a response and a resolution target (minutes) per priority, counted round the clock or in business hours
  (days of the week and a start and end time in the plan's time zone). Plan 1, "Standard", always exists. Each client
  can have its own plan; tickets keep the plan they were opened under. A target at 75% used is "at risk".

Billing
  Per client: an hourly rate (else the server default) and optionally contract hours included each month. Billable
  time is rounded up per entry to the rounding step (default 15 minutes). With contract hours, only the hours past the
  contract are charged (overage). Amounts are kept in cents.

Client portal (HX PORTAL 1.0)
  A note can be shared with the client: people at the client read it in the client portal (/portal/), with the
  ticket's subject, status and priority. Notes stay internal unless shared. Portal accounts open tickets and reply;
  their replies are notes "from the client" (no time, never billable). The portal shows a client only the tickets it
  opened there and tickets with at least one shared note, never time, rates, assignees or the history.

Storage: /var/lib/hyperx-rmm/psa/psa.sqlite3 (group hxops-psa, written by the dashboard), in the nightly self-backup.

Who may do what (hxrbac)
  Seeing tickets: everyone who signs in, limited to their clients when their role is limited to clients.
  Opening and working tickets, logging time: the Tickets and time permission (a device permission: a role limited to
  clients holds it for its own clients only). SLA plans, rates and billing settings: Settings. The billing summary is
  not shown to roles limited to clients or device groups.

Command line (run as root on the server):

    hxpsa.py list                    open tickets with their SLA state
    hxpsa.py billing YYYY-MM         the billing summary of a month, as CSV
"""
import calendar, contextlib, csv, datetime, io, json, os, pathlib, re, sqlite3, sys, time
import hxshared

try:
    from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
except ImportError:   # pragma: no cover
    ZoneInfo = None
    ZoneInfoNotFoundError = Exception

VERSION = '1.0.0'
DB = pathlib.Path(os.environ.get('HX_PSA_DB', '/var/lib/hyperx-rmm/psa/psa.sqlite3'))
PRIORITIES = ('urgent', 'high', 'normal', 'low')
STATUSES = ('new', 'open', 'waiting', 'resolved', 'closed')
DONE = ('resolved', 'closed')
STANDARD = 1
DEFAULT_TARGETS = {'urgent': [15, 240], 'high': [60, 480], 'normal': [240, 1440], 'low': [480, 4320]}   # minutes
AT_RISK = 0.75
MAX_OPEN_LIST = 2000
MAX_ENTRY_MINUTES = 24 * 60
SETTING_DEFAULTS = {'currency': 'USD', 'default_rate': 0, 'rounding': 15}
CURRENCY = re.compile(r'[A-Z]{3}\Z')
DAY = re.compile(r'([01]\d|2[0-3]):[0-5]\d\Z')
DATE = re.compile(r'\d{4}-\d{2}-\d{2}\Z')
MONTH = re.compile(r'\d{4}-(0[1-9]|1[0-2])\Z')
HOST = re.compile(r'[A-Za-z0-9][A-Za-z0-9-]{0,62}\Z')
EXTERNAL = re.compile(r'[A-Za-z0-9][A-Za-z0-9 #._:/-]{0,79}\Z')
# HX PORTAL 1.0: columns added after 1.0 (tickets.portal: the portal account that opened it; entries.shared: the client
# reads it in the portal; entries.from_client: written by the client in the portal).
MIGRATIONS = (('tickets', 'portal', 'INTEGER'), ('entries', 'shared', 'INTEGER NOT NULL DEFAULT 0'),
              ('entries', 'from_client', 'INTEGER NOT NULL DEFAULT 0'),
              ('tickets', 'merged_into', 'INTEGER'))   # HX PSA 1.1: the ticket this one was merged into
PORTAL_LIST = 500
# Actions that change server-wide terms (plans, rates): the Settings permission. Everything else: Tickets and time.
SETTINGS_ACTIONS = ('plan_save', 'plan_delete', 'terms_save', 'settings_save', 'reply_save', 'reply_delete')

SCHEMA = '''
CREATE TABLE IF NOT EXISTS plans(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, business INTEGER NOT NULL DEFAULT 0,
  tz TEXT NOT NULL DEFAULT 'UTC', days TEXT NOT NULL DEFAULT '12345', start TEXT NOT NULL DEFAULT '08:00', end TEXT NOT NULL DEFAULT '17:00',
  targets TEXT NOT NULL, updated REAL, actor TEXT);
CREATE TABLE IF NOT EXISTS terms(client INTEGER PRIMARY KEY, plan INTEGER REFERENCES plans(id) ON DELETE SET NULL, rate INTEGER,
  contract_minutes INTEGER NOT NULL DEFAULT 0, updated REAL, actor TEXT);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS tickets(id INTEGER PRIMARY KEY, client INTEGER NOT NULL, site INTEGER, device TEXT NOT NULL DEFAULT '',
  subject TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', priority TEXT NOT NULL, status TEXT NOT NULL, assignee TEXT NOT NULL DEFAULT '',
  plan INTEGER NOT NULL, response_min INTEGER NOT NULL, resolve_min INTEGER NOT NULL, external TEXT NOT NULL DEFAULT '',
  created REAL NOT NULL, created_by TEXT NOT NULL, updated REAL NOT NULL, first_response REAL, resolved REAL, portal INTEGER);
CREATE INDEX IF NOT EXISTS tickets_client ON tickets(client, status);
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, ticket INTEGER NOT NULL REFERENCES tickets(id) ON DELETE CASCADE, at REAL NOT NULL,
  actor TEXT NOT NULL, what TEXT NOT NULL, status TEXT);
CREATE INDEX IF NOT EXISTS events_ticket ON events(ticket);
CREATE TABLE IF NOT EXISTS entries(id INTEGER PRIMARY KEY, ticket INTEGER NOT NULL REFERENCES tickets(id) ON DELETE CASCADE, at REAL NOT NULL,
  author TEXT NOT NULL, work_date TEXT NOT NULL, minutes INTEGER NOT NULL DEFAULT 0, billable INTEGER NOT NULL DEFAULT 0, text TEXT NOT NULL DEFAULT '',
  shared INTEGER NOT NULL DEFAULT 0, from_client INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS entries_date ON entries(work_date);
CREATE TABLE IF NOT EXISTS replies(id INTEGER PRIMARY KEY, title TEXT NOT NULL UNIQUE COLLATE NOCASE, text TEXT NOT NULL,
  updated REAL NOT NULL, actor TEXT NOT NULL);
'''
MAX_REPLIES = 200


class Error(ValueError):
    """A request that cannot be saved; the message is safe to show to the person."""


def need(ok, message):
    if not ok:
        raise Error(message)


def text(v, limit, what, empty=False, lines=False):
    need(isinstance(v, str), what + ' must be text')
    v = v.strip() if lines else ' '.join(v.split())
    if lines:
        v = '\n'.join(' '.join(l.split()) for l in v.replace('\r', '').split('\n'))
    need(empty or v, what + ' is required')
    need(len(v) <= limit and all(ch.isprintable() or ch == '\n' for ch in v), what + ' is too long or has unprintable characters')
    return v


def number(v, lo, hi, what):
    need(type(v) in (int, float) and v == v and lo <= v <= hi, '%s must be a number from %s to %s' % (what, lo, hi))
    return v


@contextlib.contextmanager
def db(write=False):
    if not write and not DB.exists():
        c = sqlite3.connect(':memory:')   # nothing saved yet: an empty store answers every read
    else:
        old = os.umask(0o007)   # the folder is shared with the hxops-psa group (setgid)
        try:
            DB.parent.mkdir(parents=True, exist_ok=True)
            c = sqlite3.connect(DB, timeout=10, isolation_level=None)
            hxshared.group_writable(DB)   # SQLite makes it 0640: the other service of the group must write too
        finally:
            os.umask(old)
    c.row_factory = sqlite3.Row
    try:
        c.execute('PRAGMA foreign_keys=ON')
        c.executescript(SCHEMA)
        _migrate(c)
        if not c.execute('SELECT 1 FROM plans WHERE id=?', (STANDARD,)).fetchone():
            c.execute("INSERT INTO plans(id, name, business, targets, updated, actor) VALUES(?, 'Standard', 0, ?, ?, 'HyperX RMM')",
                      (STANDARD, json.dumps(DEFAULT_TARGETS), time.time()))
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


def _migrate(c):
    for table, col, decl in MIGRATIONS:
        if col not in {r[1] for r in c.execute('PRAGMA table_info(%s)' % table)}:
            try:
                c.execute('ALTER TABLE %s ADD COLUMN %s %s' % (table, col, decl))
            except sqlite3.OperationalError:   # read-only, or another process added it first
                pass


# ---------------------------------------------------------------- settings, plans, terms

def settings(c):
    out = dict(SETTING_DEFAULTS)
    for r in c.execute('SELECT key, value FROM settings'):
        if r['key'] in out:
            try:
                out[r['key']] = json.loads(r['value'])
            except ValueError:
                pass
    return out


def _plan_row(r):
    p = dict(r)
    try:
        t = json.loads(p['targets'])
    except ValueError:
        t = {}
    p['targets'] = {k: list(t.get(k) or DEFAULT_TARGETS[k]) for k in PRIORITIES}
    p['business'] = bool(p['business'])
    p.pop('actor', None)
    return p


def plans(c):
    return [_plan_row(r) for r in c.execute('SELECT * FROM plans ORDER BY id != 1, name COLLATE NOCASE')]


def plan(c, pid):
    r = c.execute('SELECT * FROM plans WHERE id=?', (pid,)).fetchone()
    return _plan_row(r) if r else None


def terms(c, client):
    r = c.execute('SELECT * FROM terms WHERE client=?', (client,)).fetchone()
    return {'client': client, 'plan': (r['plan'] if r and r['plan'] else STANDARD), 'rate': (r['rate'] if r and r['rate'] is not None else None),
            'contract_minutes': (r['contract_minutes'] if r else 0)}


# ---------------------------------------------------------------- working time

def _zone(name):
    if ZoneInfo is None:
        return datetime.timezone.utc
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError, OSError):
        return datetime.timezone.utc


def _known_zone(name):
    if name == 'UTC' or ZoneInfo is None:
        return True
    try:
        ZoneInfo(name)
        return True
    except (ZoneInfoNotFoundError, ValueError, OSError):
        return False


def _windows(p, a, b):
    """The business-hours windows (start, end epoch seconds) of plan p that touch [a, b]."""
    tz = _zone(p['tz'])
    day = datetime.datetime.fromtimestamp(a, tz).date() - datetime.timedelta(days=1)
    last = datetime.datetime.fromtimestamp(b, tz).date()
    sh, sm = map(int, p['start'].split(':'))
    eh, em = map(int, p['end'].split(':'))
    n = 0
    while day <= last and n < 4000:
        n += 1
        if str(day.isoweekday()) in p['days']:
            ws = datetime.datetime(day.year, day.month, day.day, sh, sm, tzinfo=tz).timestamp()
            we = datetime.datetime(day.year, day.month, day.day, eh, em, tzinfo=tz).timestamp()
            if we > ws:
                yield ws, we
        day += datetime.timedelta(days=1)


def working(p, a, b):
    """Seconds of plan time between a and b (round the clock, or business hours only)."""
    if b <= a:
        return 0.0
    if not p['business']:
        return b - a
    return sum(max(0.0, min(b, we) - max(a, ws)) for ws, we in _windows(p, a, b))


def add_working(p, a, seconds):
    """The moment when `seconds` of plan time have passed after a."""
    if seconds <= 0:
        return a
    if not p['business']:
        return a + seconds
    if not p['days'] or p['start'] >= p['end']:
        return None
    left, cursor = seconds, a
    for _ in range(62):   # look ahead in 30-day steps, at most about five years
        horizon = cursor + 30 * 86400
        for ws, we in _windows(p, cursor, horizon):
            s = max(ws, cursor)
            if we <= s:
                continue
            if we - s >= left:
                return s + left
            left -= we - s
            cursor = we
        cursor = max(cursor, horizon)
    return None


def _waiting(events, created, end):
    """Intervals (start, end) the ticket spent waiting on the customer, before end."""
    out, since = [], None
    for e in events:
        if e['status'] is None or e['at'] > end:
            continue
        if e['status'] == 'waiting' and since is None:
            since = e['at']
        elif e['status'] != 'waiting' and since is not None:
            out.append((since, e['at'])); since = None
    if since is not None:
        out.append((since, end))
    return out


def sla(t, p, events, now=None):
    """Response and resolution timers of ticket t under plan p: target (minutes), used (minutes), state
    (met, breached, running, at_risk, paused), due (epoch, when it runs)."""
    now = now or time.time()
    out = {}
    # Response: from opening to the first response; waiting does not stop it.
    end = t['first_response'] or now
    used = working(p, t['created'], end)
    out['response'] = _timer(p, t['response_min'], used, t['first_response'] is not None, False, now)
    # Resolution: active time (not waiting on the customer) until resolved.
    end = t['resolved'] if t['status'] in DONE and t['resolved'] else now
    used = working(p, t['created'], end) - sum(working(p, a, b) for a, b in _waiting(events, t['created'], end))
    out['resolve'] = _timer(p, t['resolve_min'], max(0.0, used), t['status'] in DONE, t['status'] == 'waiting', now)
    return out


def _timer(p, target, used, stopped, paused, now):
    target_s = target * 60
    r = {'target': target, 'used': round(used / 60, 1), 'due': None}
    if stopped:
        r['state'] = 'met' if used <= target_s else 'breached'
    elif used > target_s:
        r['state'] = 'breached'
    else:
        r['state'] = 'paused' if paused else ('at_risk' if used >= AT_RISK * target_s else 'running')
        if not paused:
            r['due'] = add_working(p, now, target_s - used)
    return r


# ---------------------------------------------------------------- reading

def _clients():
    try:
        import hxclients
        snap = hxclients.snapshot()
        return {cl['id']: cl for cl in snap['clients']}, snap['devices']
    except Exception:
        return {1: {'id': 1, 'name': 'Default', 'sites': []}}, {}


def _ticket(c, tid):
    need(type(tid) is int, 'Unknown ticket')
    r = c.execute('SELECT * FROM tickets WHERE id=?', (tid,)).fetchone()
    need(r, 'Unknown ticket')
    return dict(r)


def _events(c, tid):
    return [dict(r) for r in c.execute('SELECT at, actor, what, status FROM events WHERE ticket=? ORDER BY at, id', (tid,))]


def _describe(c, t, now, plans_by_id, names):
    p = plans_by_id.get(t['plan']) or plans_by_id[STANDARD]
    ev = _events(c, t['id'])
    t = dict(t)
    t['sla'] = sla(t, p, ev, now)
    t['plan_name'] = p['name']
    t['client_name'] = names.get(t['client'], {}).get('name', '#%d' % t['client'])
    row = c.execute('SELECT coalesce(sum(minutes),0) m, coalesce(sum(CASE WHEN billable THEN minutes END),0) b FROM entries WHERE ticket=?', (t['id'],)).fetchone()
    t['minutes'], t['billable_minutes'] = row['m'], row['b']
    return t


def snapshot(clients=None, ticket=None, status='active', now=None):
    """Tickets (active: not closed; or 'all'), plans, settings and the clients' terms. clients: ids the person may see
    (None: every client). ticket: also return one ticket's entries and history."""
    now = now or time.time()
    names, devices = _clients()
    with db() as c:
        ps = plans(c)
        by_id = {p['id']: p for p in ps}
        q, args = 'SELECT * FROM tickets', []
        where = []
        if status == 'active':
            where.append("status != 'closed'")
        if clients is not None:
            where.append('client IN (%s)' % ','.join('?' * len(clients)) if clients else '0')
            args += list(clients)
        if where:
            q += ' WHERE ' + ' AND '.join(where)
        q += ' ORDER BY id DESC LIMIT %d' % MAX_OPEN_LIST
        rows = [_describe(c, dict(r), now, by_id, names) for r in c.execute(q, args).fetchall()]
        out = {'schema': 1, 'version': VERSION, 'now': now, 'priorities': PRIORITIES, 'statuses': STATUSES,
               'tickets': rows, 'plans': ps, 'settings': settings(c),
               'replies': [dict(r) for r in c.execute('SELECT id, title, text FROM replies ORDER BY title COLLATE NOCASE')],
               'clients': [{'id': k, 'name': v['name'], 'sites': [{'id': s['id'], 'name': s['name']} for s in v.get('sites', [])],
                            **terms(c, k)} for k, v in names.items() if clients is None or k in clients],
               'devices': {h: v['client'] for h, v in devices.items() if clients is None or v['client'] in clients}}
        if ticket is not None:
            t = c.execute('SELECT * FROM tickets WHERE id=?', (ticket,)).fetchone()
            if t and (clients is None or t['client'] in clients):
                d = _describe(c, dict(t), now, by_id, names)
                d['entries'] = [dict(r) for r in c.execute('SELECT * FROM entries WHERE ticket=? ORDER BY at DESC, id DESC', (ticket,))]
                d['history'] = _events(c, ticket)
                out['ticket'] = d
        out['counts'] = {'open': sum(1 for t in rows if t['status'] not in DONE),
                         'breached': sum(1 for t in rows if t['status'] not in DONE and 'breached' in (t['sla']['response']['state'], t['sla']['resolve']['state'])),
                         'at_risk': sum(1 for t in rows if t['status'] not in DONE and 'at_risk' in (t['sla']['response']['state'], t['sla']['resolve']['state']))}
    return out


# ---------------------------------------------------------------- changing

class Scope:
    """Which tickets a person may change: clients (None: all) and a device check (a role scoped to device groups may
    only name its own devices)."""
    def __init__(self, clients=None, device_ok=None, admin=True):
        self.clients, self.device_ok, self.admin = clients, device_ok or (lambda h: True), admin

    def client(self, cid):
        need(self.clients is None or cid in self.clients, 'Your role does not cover this client')

    def device(self, host):
        need(not host or self.device_ok(host), 'Your role does not cover the device %s' % host)


def scope_of(session):
    """The Scope of a signed-in session (hxrbac roles; a client limit and a device-group scope both apply)."""
    import hxrbac
    role = hxrbac.role_of(session)
    clients = role.get('clients')
    groups = role.get('groups')
    ok = (lambda h: hxrbac.in_scope(role, [h])) if (groups is not None or clients is not None) else None
    return Scope(set(clients) if clients is not None else None, ok, hxrbac.is_admin(session))


def _log(c, tid, actor, what, status=None, at=None):
    c.execute('INSERT INTO events(ticket, at, actor, what, status) VALUES(?,?,?,?,?)', (tid, at or time.time(), actor, what[:300], status))


def _client_of_device(host):
    try:
        import hxclients
        return hxclients.client_of(host)
    except Exception:
        return 1


def _respond(c, t, now):
    if t['first_response'] is None:
        c.execute('UPDATE tickets SET first_response=? WHERE id=?', (now, t['id']))


def _plan_fields(d, c, existing=None):
    name = text(d.get('name'), 60, 'Plan name')
    clash = c.execute('SELECT id FROM plans WHERE name=?', (name,)).fetchone()
    need(not clash or (existing and clash['id'] == existing), 'A plan with that name exists')
    business = bool(d.get('business'))
    tz = text(d.get('tz') or 'UTC', 64, 'Time zone')
    need(re.fullmatch(r'[A-Za-z0-9_+/-]{1,64}', tz) and _known_zone(tz), 'Unknown time zone')
    days = ''.join(sorted(set(str(d.get('days') or ''))))
    need(re.fullmatch(r'[1-7]{0,7}', days), 'Days are numbers 1 (Monday) to 7 (Sunday)')
    start, end = str(d.get('start') or '08:00'), str(d.get('end') or '17:00')
    need(DAY.fullmatch(start) and DAY.fullmatch(end), 'Business hours are HH:MM')
    if business:
        need(days, 'Pick at least one business day')
        need(start < end, 'Business hours must end after they start')
    t = d.get('targets')
    need(isinstance(t, dict), 'Targets are required')
    targets = {}
    for k in PRIORITIES:
        v = t.get(k)
        need(isinstance(v, list) and len(v) == 2, 'Targets for %s are required' % k)
        resp = int(number(v[0], 1, 525600, 'Response target (minutes)'))
        res = int(number(v[1], 1, 525600, 'Resolution target (minutes)'))
        need(resp <= res, 'The %s response target cannot be longer than its resolution target' % k)
        targets[k] = [resp, res]
    return name, int(business), tz, days, start, end, json.dumps(targets)


def apply(action, d, actor, scope=None, now=None):
    """One change from the Tickets page. scope: what the person may touch (hxpsa.Scope; None: everything)."""
    need(isinstance(d, dict), 'Invalid request')
    actor = text(actor, 120, 'Operator')
    scope = scope or Scope()
    now = now or time.time()
    if action == 'ticket_open':
        device = d.get('device') or ''
        need(isinstance(device, str) and (not device or HOST.fullmatch(device)), 'Invalid device name')
        device = device.upper()
        client = d.get('client')
        if client in (None, '') and device:
            client = _client_of_device(device)
        need(type(client) is int, 'Pick a client')
        names, _ = _clients()
        need(client in names, 'Unknown client')
        scope.client(client)
        scope.device(device)
        if device:
            need(_client_of_device(device) == client, 'The device %s belongs to another client' % device)
        site = d.get('site')
        if site in (None, ''):
            site = None
        else:
            need(type(site) is int and any(s['id'] == site for s in names[client].get('sites', [])), 'That site is not one of the client\'s sites')
    with db(write=True) as c:
        if action == 'ticket_open':
            subject = text(d.get('subject'), 160, 'Subject')
            desc = text(d.get('description') or '', 8000, 'Description', empty=True, lines=True)
            prio = d.get('priority') or 'normal'
            need(prio in PRIORITIES, 'Unknown priority')
            assignee = text(d.get('assignee') or '', 120, 'Assignee', empty=True)
            external = text(d.get('external') or '', 80, 'External ticket', empty=True)
            need(not external or EXTERNAL.fullmatch(external), 'External ticket: letters, digits and # . _ : / - only')
            tm = terms(c, client)
            p = plan(c, tm['plan']) or plan(c, STANDARD)
            resp, res = p['targets'][prio]
            tid = c.execute('INSERT INTO tickets(client, site, device, subject, description, priority, status, assignee, plan, response_min, '
                            'resolve_min, external, created, created_by, updated) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                            (client, site, device, subject, desc, prio, 'new', assignee, p['id'], resp, res, external, now, actor, now)).lastrowid
            _log(c, tid, actor, 'Opened (%s, plan %s)' % (prio, p['name']), 'new', now)
            return {'id': tid}
        if action == 'ticket_update':
            t = _ticket(c, d.get('id'))
            scope.client(t['client'])
            scope.device(t['device'])
            changes, sets = [], {}
            if 'status' in d and d['status'] != t['status']:
                st = d['status']
                need(st in STATUSES, 'Unknown status')
                sets['status'] = st
                if st in DONE and t['resolved'] is None:
                    sets['resolved'] = now
                if st not in DONE:
                    sets['resolved'] = None
                changes.append('Status %s → %s' % (t['status'], st))
                if t['status'] == 'new' or st != 'new':
                    _respond(c, t, now)
            if 'priority' in d and d['priority'] != t['priority']:
                need(d['priority'] in PRIORITIES, 'Unknown priority')
                p = plan(c, t['plan']) or plan(c, STANDARD)
                sets['priority'] = d['priority']
                sets['response_min'], sets['resolve_min'] = p['targets'][d['priority']]
                changes.append('Priority %s → %s' % (t['priority'], d['priority']))
            if 'assignee' in d:
                a = text(d.get('assignee') or '', 120, 'Assignee', empty=True)
                if a != t['assignee']:
                    sets['assignee'] = a; changes.append('Assigned to %s' % (a or 'nobody'))
            if 'subject' in d:
                s = text(d.get('subject'), 160, 'Subject')
                if s != t['subject']:
                    sets['subject'] = s; changes.append('Subject changed')
            if 'external' in d:
                e = text(d.get('external') or '', 80, 'External ticket', empty=True)
                need(not e or EXTERNAL.fullmatch(e), 'External ticket: letters, digits and # . _ : / - only')
                if e != t['external']:
                    sets['external'] = e; changes.append('External ticket %s' % (e or 'removed'))
            if not sets:
                return {'id': t['id'], 'changed': False}
            sets['updated'] = now
            c.execute('UPDATE tickets SET %s WHERE id=?' % ', '.join(k + '=?' for k in sets), (*sets.values(), t['id']))
            _log(c, t['id'], actor, '; '.join(changes), sets.get('status'), now)
            return {'id': t['id'], 'changed': True}
        if action == 'entry_add':
            t = _ticket(c, d.get('ticket'))
            scope.client(t['client'])
            scope.device(t['device'])
            note = text(d.get('text') or '', 8000, 'Note', empty=True, lines=True)
            minutes = int(number(d.get('minutes') or 0, 0, MAX_ENTRY_MINUTES, 'Minutes'))
            need(note or minutes, 'Write a note or enter the time worked')
            day = d.get('date') or datetime.date.fromtimestamp(now).isoformat()
            need(isinstance(day, str) and DATE.fullmatch(day), 'Date must be YYYY-MM-DD')
            try:
                datetime.date.fromisoformat(day)
            except ValueError:
                raise Error('Date must be YYYY-MM-DD')
            billable = 1 if minutes and d.get('billable', True) else 0
            shared = 1 if d.get('shared') is True else 0   # HX PORTAL 1.0: the client reads it in the portal
            need(note or not shared, 'Write the note you want to share with the client')
            eid = c.execute('INSERT INTO entries(ticket, at, author, work_date, minutes, billable, text, shared) VALUES(?,?,?,?,?,?,?,?)',
                            (t['id'], now, actor, day, minutes, billable, note, shared)).lastrowid
            _respond(c, t, now)
            sets = 'updated=?' + (", status='open'" if t['status'] == 'new' else '')
            c.execute('UPDATE tickets SET %s WHERE id=?' % sets, (now, t['id']))
            what = ('%d min%s' % (minutes, ' billable' if billable else '')) if minutes else 'Note'
            what += ' shared with the client' if shared else ''
            _log(c, t['id'], actor, what + (' added' if not shared else ''), 'open' if t['status'] == 'new' else None, now)
            return {'id': eid}
        if action == 'ticket_merge':   # HX PSA 1.1: fold a duplicate into another ticket of the same client
            src, dst = _ticket(c, d.get('id')), _ticket(c, d.get('into'))
            need(src['id'] != dst['id'], 'Choose another ticket to merge into')
            for t in (src, dst):
                scope.client(t['client']); scope.device(t['device'])
            need(src['client'] == dst['client'], 'Both tickets must belong to the same client')
            need(dst['merged_into'] is None, 'Ticket #%d was itself merged into #%d' % (dst['id'], dst['merged_into'] or 0))
            need(src['merged_into'] is None, 'This ticket was already merged')
            moved = c.execute('UPDATE entries SET ticket=? WHERE ticket=?', (dst['id'], src['id'])).rowcount
            if src['description']:
                c.execute('INSERT INTO entries(ticket, at, author, work_date, minutes, billable, text, shared) VALUES(?,?,?,?,0,0,?,0)',
                          (dst['id'], now, actor, datetime.date.fromtimestamp(now).isoformat(),
                           'From #%d %s:\n%s' % (src['id'], src['subject'], src['description'])[:8000]))
            c.execute("UPDATE tickets SET status='closed', resolved=COALESCE(resolved, ?), merged_into=?, updated=? WHERE id=?",
                      (now, dst['id'], now, src['id']))
            if src['portal'] is not None and dst['portal'] is None:   # the client keeps seeing the conversation in the portal
                c.execute('UPDATE tickets SET portal=? WHERE id=?', (src['portal'], dst['id']))
            c.execute('UPDATE tickets SET updated=? WHERE id=?', (now, dst['id']))
            _log(c, src['id'], actor, 'Merged into #%d' % dst['id'], 'closed', now)
            _log(c, dst['id'], actor, '#%d %s merged in (%d entr%s)' % (src['id'], src['subject'], moved, 'y' if moved == 1 else 'ies'), None, now)
            return {'id': dst['id'], 'moved': moved}
        if action == 'entry_delete':
            e = c.execute('SELECT * FROM entries WHERE id=?', (d.get('id'),)).fetchone()
            need(e, 'Unknown entry')
            t = _ticket(c, e['ticket'])
            scope.client(t['client'])
            need(e['author'].split(' @ ')[0] == actor.split(' @ ')[0] or scope.admin, 'Only the person who wrote an entry (or an Administrator) can delete it')
            need(not e['from_client'] or scope.admin, 'Only an Administrator can delete a reply from the client')
            c.execute('DELETE FROM entries WHERE id=?', (e['id'],))
            _log(c, t['id'], actor, 'Entry of %s deleted (%d min)' % (e['author'].split(' @ ')[0], e['minutes']), None, now)
            return {'ok': True}
        if action == 'plan_save':
            fields = _plan_fields(d, c, d.get('id'))
            if d.get('id'):
                need(plan(c, d.get('id')), 'Unknown plan')
                c.execute('UPDATE plans SET name=?, business=?, tz=?, days=?, start=?, end=?, targets=?, updated=?, actor=? WHERE id=?',
                          (*fields, now, actor, d['id']))
                return {'id': d['id']}
            need(c.execute('SELECT count(*) FROM plans').fetchone()[0] < 50, 'Plan limit reached (50)')
            pid = c.execute('INSERT INTO plans(name, business, tz, days, start, end, targets, updated, actor) VALUES(?,?,?,?,?,?,?,?,?)',
                            (*fields, now, actor)).lastrowid
            return {'id': pid}
        if action == 'plan_delete':
            p = plan(c, d.get('id'))
            need(p, 'Unknown plan')
            need(p['id'] != STANDARD, 'The Standard plan cannot be deleted')
            need(not c.execute("SELECT 1 FROM tickets WHERE plan=? AND status != 'closed'", (p['id'],)).fetchone(),
                 'Tickets that are not closed still use this plan')
            c.execute('UPDATE tickets SET plan=? WHERE plan=?', (STANDARD, p['id']))
            c.execute('DELETE FROM plans WHERE id=?', (p['id'],))
            return {'ok': True}
        if action == 'terms_save':
            client = d.get('client')
            names, _ = _clients()
            need(type(client) is int and client in names, 'Unknown client')
            pid = d.get('plan') or STANDARD
            need(plan(c, pid), 'Unknown plan')
            rate = d.get('rate')
            rate = None if rate in (None, '') else int(round(number(rate, 0, 100000, 'Hourly rate') * 100))
            contract = int(round(number(d.get('contract_hours') or 0, 0, 10000, 'Contract hours') * 60))
            c.execute('INSERT INTO terms(client, plan, rate, contract_minutes, updated, actor) VALUES(?,?,?,?,?,?) ON CONFLICT(client) DO UPDATE SET '
                      'plan=excluded.plan, rate=excluded.rate, contract_minutes=excluded.contract_minutes, updated=excluded.updated, actor=excluded.actor',
                      (client, pid, rate, contract, now, actor))
            return {'ok': True}
        if action == 'reply_save':   # HX PSA 1.1: canned replies, inserted into a note on the ticket page
            title = text(d.get('title'), 80, 'Title')
            body = text(d.get('text'), 4000, 'Reply text', lines=True)
            rid = d.get('id')
            clash = c.execute('SELECT id FROM replies WHERE title=? COLLATE NOCASE', (title,)).fetchone()
            need(not clash or clash['id'] == rid, 'A reply with that title exists')
            if rid is None:
                need(c.execute('SELECT count(*) FROM replies').fetchone()[0] < MAX_REPLIES, 'Up to %d canned replies' % MAX_REPLIES)
                rid = c.execute('INSERT INTO replies(title, text, updated, actor) VALUES(?,?,?,?)', (title, body, now, actor)).lastrowid
            else:
                need(type(rid) is int and c.execute('UPDATE replies SET title=?, text=?, updated=?, actor=? WHERE id=?',
                                                    (title, body, now, actor, rid)).rowcount, 'Unknown reply')
            return {'id': rid}
        if action == 'reply_delete':
            need(type(d.get('id')) is int and c.execute('DELETE FROM replies WHERE id=?', (d['id'],)).rowcount, 'Unknown reply')
            return {'ok': True}
        if action == 'settings_save':
            cur = d.get('currency', 'USD')
            need(isinstance(cur, str) and CURRENCY.fullmatch(cur), 'Currency is a three-letter code such as USD or EUR')
            rate = int(round(number(d.get('default_rate') or 0, 0, 100000, 'Default hourly rate') * 100))
            rounding = d.get('rounding', 15)
            need(rounding in (1, 5, 6, 10, 15, 30, 60), 'Rounding is 1, 5, 6, 10, 15, 30 or 60 minutes')
            for k, v in (('currency', cur), ('default_rate', rate), ('rounding', rounding)):
                c.execute('INSERT INTO settings(key, value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value', (k, json.dumps(v)))
            return {'ok': True}
    raise Error('Unknown action')


# ---------------------------------------------------------------- client portal (HX PORTAL 1.0)

def _portal_visible(c, client, tid=None):
    """Tickets of a client that its portal shows: opened in the portal, or with at least one shared note."""
    q = ('SELECT * FROM tickets t WHERE client=? AND (portal IS NOT NULL OR EXISTS (SELECT 1 FROM entries e WHERE e.ticket=t.id AND e.shared=1))')
    args = [client]
    if tid is not None:
        q += ' AND id=?'
        args.append(tid)
    return q + ' ORDER BY (status IN (\'resolved\', \'closed\')), updated DESC LIMIT %d' % PORTAL_LIST, args


def _portal_row(t):
    return {'id': t['id'], 'subject': t['subject'], 'status': t['status'], 'priority': t['priority'], 'device': t['device'],
            'created': t['created'], 'updated': t['updated'], 'resolved': t['resolved'], 'from_portal': t['portal'] is not None}


def portal_tickets(client):
    """The tickets a client sees in the portal (no time, rates, assignees or history)."""
    need(type(client) is int, 'Unknown client')
    with db() as c:
        return [_portal_row(r) for r in c.execute(*_portal_visible(c, client))]


def portal_ticket(client, tid):
    """One ticket for the portal with its shared notes and the client's replies, oldest first."""
    need(type(client) is int and type(tid) is int, 'Unknown ticket')
    with db() as c:
        t = c.execute(*_portal_visible(c, client, tid)).fetchone()
        need(t, 'Unknown ticket')
        out = _portal_row(t)
        out['description'] = t['description'] if t['portal'] is not None else ''   # a technician's description stays internal
        out['opened_by'] = t['created_by'].split(' @ ')[0] if t['portal'] is not None else ''
        out['messages'] = [{'at': e['at'], 'author': e['author'].split(' @ ')[0], 'from_client': bool(e['from_client']), 'text': e['text']}
                           for e in c.execute('SELECT * FROM entries WHERE ticket=? AND shared=1 AND text != \'\' ORDER BY at, id', (tid,))]
    return out


def portal_open(client, account, actor, d, devices, now=None):
    """A ticket opened in the portal by account (its id) for client. devices: the client's device names (upper case)."""
    need(isinstance(d, dict), 'Invalid request')
    device = d.get('device') or ''
    need(isinstance(device, str) and (not device or device.upper() in devices), 'Pick one of your devices, or none')
    prio = d.get('priority') or 'normal'
    need(prio in PRIORITIES, 'Unknown priority')
    now = now or time.time()
    r = apply('ticket_open', {'client': client, 'device': device.upper(), 'subject': d.get('subject'), 'priority': prio,
                              'description': d.get('description') or ''}, actor, Scope({client}), now)
    with db(write=True) as c:
        c.execute('UPDATE tickets SET portal=? WHERE id=?', (int(account), r['id']))
        _log(c, r['id'], actor, 'Opened in the client portal', None, now)
    return r


def portal_reply(client, tid, actor, text_, now=None):
    """The client's reply to one of its tickets. A ticket waiting on the client, or resolved, opens again."""
    need(type(client) is int and type(tid) is int, 'Unknown ticket')
    note = text(text_, 8000, 'Reply', lines=True)
    actor = text(actor, 120, 'Name')
    now = now or time.time()
    with db(write=True) as c:
        t = c.execute(*_portal_visible(c, client, tid)).fetchone()
        need(t, 'Unknown ticket')
        need(t['status'] != 'closed', 'This ticket is closed. Open a new ticket instead.')
        c.execute('INSERT INTO entries(ticket, at, author, work_date, minutes, billable, text, shared, from_client) VALUES(?,?,?,?,0,0,?,1,1)',
                  (tid, now, actor, datetime.date.fromtimestamp(now).isoformat(), note))
        if t['status'] in ('waiting', 'resolved'):
            c.execute("UPDATE tickets SET status='open', resolved=NULL, updated=? WHERE id=?", (now, tid))
            _log(c, tid, actor, 'Reply from the client portal; status %s → open' % t['status'], 'open', now)
        else:
            c.execute('UPDATE tickets SET updated=? WHERE id=?', (now, tid))
            _log(c, tid, actor, 'Reply from the client portal', None, now)
    return {'ok': True}


# ---------------------------------------------------------------- billing

def _round_up(minutes, step):
    return -(-minutes // step) * step if step > 1 else minutes


def billing(month, clients=None):
    """The billing summary of a month (YYYY-MM): per client, billable and non-billable time, contract hours, overage
    and amount (cents), with every entry. clients: ids to include (None: all)."""
    need(isinstance(month, str) and MONTH.fullmatch(month), 'Month must be YYYY-MM')
    y, m = map(int, month.split('-'))
    first, last = '%s-01' % month, '%s-%02d' % (month, calendar.monthrange(y, m)[1])
    names, _ = _clients()
    with db() as c:
        st = settings(c)
        rows = [dict(r) for r in c.execute(
            'SELECT e.id, e.work_date, e.author, e.minutes, e.billable, e.text, t.id ticket, t.subject, t.client, t.device, t.external '
            'FROM entries e JOIN tickets t ON t.id=e.ticket WHERE e.minutes > 0 AND e.work_date BETWEEN ? AND ? ORDER BY e.work_date, e.id', (first, last))]
        ids = sorted({r['client'] for r in rows} | {cid for cid in names if terms(c, cid)['contract_minutes']})
        out = []
        for cid in ids:
            if clients is not None and cid not in clients:
                continue
            tm = terms(c, cid)
            rate = tm['rate'] if tm['rate'] is not None else st['default_rate']
            mine = [r for r in rows if r['client'] == cid]
            for r in mine:
                r['rounded'] = _round_up(r['minutes'], st['rounding']) if r['billable'] else 0
                r['author'] = r['author'].split(' @ ')[0]
            billable = sum(r['rounded'] for r in mine)
            charged = max(0, billable - tm['contract_minutes']) if tm['contract_minutes'] else billable
            out.append({'client': cid, 'name': names.get(cid, {}).get('name', '#%d' % cid), 'rate': rate, 'contract_minutes': tm['contract_minutes'],
                        'minutes': sum(r['minutes'] for r in mine), 'billable_minutes': billable,
                        'non_billable_minutes': sum(r['minutes'] for r in mine if not r['billable']),
                        'included_minutes': min(billable, tm['contract_minutes']), 'charged_minutes': charged,
                        'amount': int(round(charged * rate / 60)), 'tickets': len({r['ticket'] for r in mine}),
                        'by_tech': _sum_by(mine, 'author'), 'entries': mine})
    return {'month': month, 'currency': st['currency'], 'rounding': st['rounding'], 'clients': out,
            'total': {'minutes': sum(x['minutes'] for x in out), 'billable_minutes': sum(x['billable_minutes'] for x in out),
                      'amount': sum(x['amount'] for x in out)},
            'note': 'Informational summary of time worked; HyperX RMM does not issue invoices.'}


def _sum_by(rows, key):
    out = {}
    for r in rows:
        out[r[key]] = out.get(r[key], 0) + r['minutes']
    return [{'name': k, 'minutes': v} for k, v in sorted(out.items(), key=lambda x: -x[1])]


def _cell(v):
    v = str(v)
    return "'" + v if v[:1] in ('=', '+', '-', '@', '\t', '\r') else v   # a spreadsheet must not run a cell as a formula


def billing_csv(report):
    f = io.StringIO()
    w = csv.writer(f)
    w.writerow(['Client', 'Date', 'Ticket', 'Subject', 'Device', 'External ticket', 'Technician', 'Minutes', 'Billable', 'Rounded minutes', 'Note'])
    for cl in report['clients']:
        for e in cl['entries']:
            w.writerow([_cell(x) for x in (cl['name'], e['work_date'], e['ticket'], e['subject'], e['device'], e['external'], e['author'],
                                           e['minutes'], 'yes' if e['billable'] else 'no', e['rounded'], e['text'][:500])])
    w.writerow([])
    w.writerow(['Client', 'Billable hours', 'Non-billable hours', 'Contract hours', 'Charged hours', 'Rate per hour', 'Amount (%s)' % report['currency']])
    for cl in report['clients']:
        w.writerow([_cell(cl['name']), '%.2f' % (cl['billable_minutes'] / 60), '%.2f' % (cl['non_billable_minutes'] / 60),
                    '%.2f' % (cl['contract_minutes'] / 60), '%.2f' % (cl['charged_minutes'] / 60), '%.2f' % (cl['rate'] / 100), '%.2f' % (cl['amount'] / 100)])
    w.writerow([])
    w.writerow([report['note']])
    return f.getvalue().encode()


# ---------------------------------------------------------------- command line

def main(argv):
    if argv[:1] == ['list']:
        for t in snapshot()['tickets']:
            if t['status'] in DONE:
                continue
            print('#%-5d %-8s %-8s %-20s %-10s %-10s %s' % (t['id'], t['priority'], t['status'], t['client_name'][:20],
                                                         t['sla']['response']['state'], t['sla']['resolve']['state'], t['subject']))
        return 0
    if argv[:1] == ['billing'] and len(argv) == 2:
        try:
            sys.stdout.write(billing_csv(billing(argv[1])).decode())
        except Error as e:
            print(e, file=sys.stderr)
            return 2
        return 0
    print(__doc__.split('Command line')[1].split('\n', 2)[2].rstrip())
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
