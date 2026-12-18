#!/usr/bin/env python3
"""HyperX RMM asset lifecycle: warranties, software licenses, hardware age and refresh planning.

One SQLite file (/var/lib/hyperx-rmm/docs/lifecycle.sqlite3, in the device documentation folder that the dashboard
shares through group hxops-docs) holds:

  assets    per device: purchase date, warranty end and coverage, supplier, order reference, replacement cost,
            device class (workstation or server) and an optional lifespan of its own
  licenses  software licenses and subscriptions: seats, expiry (none for perpetual licenses), renewal cost, the devices
            they are assigned to, and an optional software name that counts installs from the software inventory
  settings  lifespans per device class, how early to warn, how far ahead to plan refreshes, default replacement costs
            and the currency they are in
  reminders which expiry reminders were already sent, so each warning goes out once

Hardware age counts from the purchase date. Without one it is estimated from the firmware (BIOS/UEFI) release date
that agents report in their inventory; a firmware update moves that date forward, so the estimate is a lower bound
("at least"). A device is due for refresh when its age reaches the lifespan of its class.

The dashboard shows everything under Protection > Asset lifecycle and on the device page (Lifecycle tab).
Administrators and roles with the "Device groups and docs" permission change it; the settings need the "Settings"
permission. Read-only users see everything. Nothing here changes a device.

Two scheduled reports use it (src/common/hxreports.py): "Warranties & licenses" and "Hardware age & refresh plan".
hyperx-rmm-reports.timer also calls remind() every minute; it sends at most one notification a day, listing the
warranties and licenses that entered the warning window or expired since the last reminder.

Command line (run as root on the server):

    hxlifecycle.py list                  devices with their age, warranty and refresh status
    hxlifecycle.py licenses              licenses with their seats and expiry
    hxlifecycle.py remind                send the expiry reminder now if anything is due
"""
from contextlib import contextmanager
import datetime, json, os, pathlib, re, sqlite3, sys, time
import hxshared

DB = pathlib.Path(os.environ.get('HX_LIFECYCLE_DB', '/var/lib/hyperx-rmm/docs/lifecycle.sqlite3'))
OPS = pathlib.Path(os.environ.get('HX_LIFECYCLE_OPS', '/var/lib/hyperx-rmm/ops'))

HOST = re.compile(r'[A-Z0-9][A-Z0-9-]{0,62}\Z')
CURRENCY = re.compile(r'[A-Z]{3}\Z')
CLASSES = ('auto', 'workstation', 'server')
LICENSE_KINDS = {'subscription': 'Subscription', 'perpetual': 'Perpetual', 'support': 'Support contract', 'other': 'Other'}
MAX_LICENSES = 500
MAX_DEVICES = 2000              # devices assigned to one license
MAX_MONEY = 10_000_000
FIRST_YEAR, LAST_YEAR = 1990, 2100

DEFAULTS = {
    'lifespan_workstation': 4,  # years
    'lifespan_server': 6,
    'warn_days': 90,            # a warranty or license within this many days of its end is "expiring"
    'plan_months': 12,          # devices whose replacement date falls within this window are "due"
    'cost_workstation': None,   # default replacement cost when a device has none of its own
    'cost_server': None,
    'currency': '',
}
LIMITS = {'lifespan_workstation': (1, 15), 'lifespan_server': (1, 15), 'warn_days': (1, 365), 'plan_months': (1, 60)}

LEVEL = {'expired': 'critical', 'expiring': 'warning', 'active': 'healthy', 'perpetual': 'healthy', 'unknown': 'unknown',
         'overdue': 'critical', 'due': 'warning', 'ok': 'healthy'}
STATUS_TEXT = {'expired': 'Expired', 'expiring': 'Ending soon', 'active': 'Active', 'perpetual': 'Perpetual',
               'unknown': 'Not recorded', 'overdue': 'Past its lifespan', 'due': 'Due for refresh', 'ok': 'Within lifespan'}


class Error(ValueError):
    """A request that cannot be saved; the message is safe to show to the person."""


def need(ok, message):
    if not ok:
        raise Error(message)


# ---------------------------------------------------------------- validation

def host(v):
    need(isinstance(v, str) and HOST.fullmatch(v.upper()), 'Invalid device name')
    return v.upper()


def line(v, limit, what, empty=True):
    if v is None:
        v = ''
    need(isinstance(v, str), what + ' must be text')
    v = ' '.join(v.split())
    need(empty or v, what + ' is required')
    need(len(v) <= limit and v.isprintable(), '%s is longer than %d characters or has characters that are not allowed' % (what, limit))
    return v


def block(v, limit, what):
    if v is None:
        v = ''
    need(isinstance(v, str), what + ' must be text')
    v = v.replace('\r\n', '\n').replace('\r', '\n').strip()
    need(len(v) <= limit, '%s is longer than %d characters' % (what, limit))
    need(all(c in '\n\t' or (ord(c) >= 32 and ord(c) != 127 and not 0xD800 <= ord(c) <= 0xDFFF) for c in v),
         what + ' has characters that are not allowed')
    return v


def day(v, what):
    """'YYYY-MM-DD' or None."""
    if v in (None, ''):
        return None
    need(isinstance(v, str) and re.fullmatch(r'\d{4}-\d{2}-\d{2}', v), what + ' must be a date (YYYY-MM-DD)')
    try:
        d = datetime.date.fromisoformat(v)
    except ValueError:
        raise Error(what + ' is not a valid date') from None
    need(FIRST_YEAR <= d.year <= LAST_YEAR, '%s must be between %d and %d' % (what, FIRST_YEAR, LAST_YEAR))
    return v


def money(v, what):
    if v in (None, ''):
        return None
    if isinstance(v, str):
        try:
            v = float(v.replace(',', '').strip())
        except ValueError:
            raise Error(what + ' must be a number') from None
    need(isinstance(v, (int, float)) and not isinstance(v, bool) and v == v and 0 <= v <= MAX_MONEY,
         '%s must be a number from 0 to %d' % (what, MAX_MONEY))
    return round(float(v), 2)


def whole(v, lo, hi, what, empty=False):
    if empty and v in (None, ''):
        return None
    if isinstance(v, str) and v.strip().isdigit():
        v = int(v.strip())
    need(type(v) is int and lo <= v <= hi, '%s must be a whole number from %d to %d' % (what, lo, hi))
    return v


# ---------------------------------------------------------------- storage

SCHEMA = '''
CREATE TABLE IF NOT EXISTS assets(host TEXT PRIMARY KEY, class TEXT NOT NULL DEFAULT 'auto', purchased TEXT,
  warranty_end TEXT, coverage TEXT NOT NULL DEFAULT '', supplier TEXT NOT NULL DEFAULT '', order_ref TEXT NOT NULL DEFAULT '',
  cost REAL, lifespan INTEGER, notes TEXT NOT NULL DEFAULT '', updated REAL NOT NULL, updated_by TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS licenses(id INTEGER PRIMARY KEY, name TEXT NOT NULL, vendor TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL, seats INTEGER, expires TEXT, cost REAL, auto_renew INTEGER NOT NULL DEFAULT 0,
  match TEXT NOT NULL DEFAULT '', devices TEXT NOT NULL DEFAULT '[]', notes TEXT NOT NULL DEFAULT '',
  created REAL NOT NULL, created_by TEXT NOT NULL, updated REAL NOT NULL, updated_by TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS reminders(key TEXT PRIMARY KEY, band TEXT NOT NULL, ts REAL NOT NULL);
'''


@contextmanager
def db(write=False):
    if not write and not DB.exists():
        c = sqlite3.connect(':memory:')     # nothing saved yet: an empty store answers every read
    else:
        old = os.umask(0o007)               # the folder is shared with the hxops-docs group (setgid)
        try:
            DB.parent.mkdir(parents=True, exist_ok=True)
            c = sqlite3.connect(DB, timeout=10, isolation_level=None)
            hxshared.group_writable(DB)   # SQLite makes it 0640: the other service of the group must write too
        finally:
            os.umask(old)
    c.row_factory = sqlite3.Row
    try:
        c.executescript(SCHEMA)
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


def settings(c=None):
    if c is None:
        with db() as c:
            return settings(c)
    out = dict(DEFAULTS)
    for r in c.execute('SELECT key, value FROM settings'):
        if r['key'] in DEFAULTS:
            try:
                out[r['key']] = json.loads(r['value'])
            except ValueError:
                pass
    return out


# ---------------------------------------------------------------- what the agents report

def _read(name):
    try:
        d = json.loads((OPS / name).read_text())
        return d if isinstance(d, dict) else None
    except (OSError, ValueError):
        return None


def known_devices():
    """{NAME: {'kind', 'os', 'hardware'}} for every device with an inventory or an enrolled agent."""
    out = {}
    for h in (_read('inventory.json') or {}).get('hosts') or []:
        if isinstance(h, dict) and isinstance(h.get('name'), str) and HOST.fullmatch(h['name'].upper()):
            out[h['name'].upper()] = {'kind': h.get('kind') or '', 'os': h.get('os') or '',
                                      'hardware': h.get('hardware') if isinstance(h.get('hardware'), dict) else {}}
    for a in (_read('agent-fleet.json') or {}).get('agents') or []:
        if isinstance(a, dict) and a.get('enrolled') and isinstance(a.get('name'), str) and HOST.fullmatch(a['name'].upper()):
            out.setdefault(a['name'].upper(), {'kind': a.get('kind') or '', 'os': '', 'hardware': {}})
    return out


def installs(patterns):
    """{pattern: number of devices whose software inventory has a program or package containing it} (case-insensitive).
    None when the inventory store cannot be read."""
    patterns = [p for p in dict.fromkeys(patterns) if p]
    if not patterns:
        return {}
    try:
        con = sqlite3.connect('file:%s?mode=ro' % (OPS / 'inventory.db'), uri=True, timeout=5)
    except sqlite3.Error:
        return None
    out = {}
    try:
        for p in patterns:
            like = '%' + p.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_') + '%'
            out[p] = con.execute("SELECT count(DISTINCT host) FROM packages WHERE name LIKE ? ESCAPE '\\'", (like,)).fetchone()[0]
    except sqlite3.Error:
        return None
    finally:
        con.close()
    return out


def firmware_date(hw):
    """The firmware release date an agent reported (hardware.bios_date, 'YYYY-MM-DD'), or None."""
    v = (hw or {}).get('bios_date')
    try:
        d = datetime.date.fromisoformat(v) if isinstance(v, str) and re.fullmatch(r'\d{4}-\d{2}-\d{2}', v) else None
    except ValueError:
        return None
    return d if d and FIRST_YEAR <= d.year <= LAST_YEAR else None


def auto_class(dev):
    """Windows Server and Linux count as servers; other Windows editions as workstations."""
    os_name = str((dev or {}).get('os') or '')
    kind = (dev or {}).get('kind')
    if 'server' in os_name.lower():
        return 'server'
    if kind == 'linux':
        return 'workstation' if re.search(r'desktop|workstation', os_name, re.I) else 'server'
    return 'workstation'


# ---------------------------------------------------------------- dates

def today(now=None):
    return datetime.date.fromtimestamp(time.time() if now is None else now)


def add_years(d, years):
    try:
        return d.replace(year=d.year + years)
    except ValueError:              # 29 February
        return d.replace(year=d.year + years, day=28)


def add_months(d, months):
    m = d.month - 1 + months
    y, m = d.year + m // 12, m % 12 + 1
    return d.replace(year=y, month=m, day=min(d.day, 28 if m == 2 else 30 if m in (4, 6, 9, 11) else 31))


def expiry(end, now_day, warn_days):
    """(status, days left) for an end date: expired, expiring (within warn_days), active, or unknown."""
    if not end:
        return 'unknown', None
    left = (datetime.date.fromisoformat(end) - now_day).days
    if left < 0:
        return 'expired', left
    return ('expiring' if left <= warn_days else 'active'), left


# ---------------------------------------------------------------- reading

def _asset(r):
    d = dict(r)
    return d


def _license(r):
    d = dict(r)
    d['devices'] = json.loads(d['devices'] or '[]')
    d['auto_renew'] = bool(d['auto_renew'])
    return d


def device_row(name, dev, rec, cfg, now_day):
    """Everything the dashboard and the reports show about one device."""
    dev, rec = dev or {}, rec or {}
    hw = dev.get('hardware') or {}
    cls = rec.get('class') if rec.get('class') in ('workstation', 'server') else auto_class(dev)
    since, source = None, None
    if rec.get('purchased'):
        since, source = datetime.date.fromisoformat(rec['purchased']), 'purchase'
    elif firmware_date(hw):
        since, source = firmware_date(hw), 'firmware'
    life = rec.get('lifespan') or cfg['lifespan_' + cls]
    replace_by = add_years(since, life) if since else None
    if replace_by is None:
        refresh = 'unknown'
    elif replace_by <= now_day:
        refresh = 'overdue'
    elif replace_by <= add_months(now_day, cfg['plan_months']):
        refresh = 'due'
    else:
        refresh = 'ok'
    warranty, left = expiry(rec.get('warranty_end'), now_day, cfg['warn_days'])
    cost = rec.get('cost') if rec.get('cost') is not None else cfg.get('cost_' + cls)
    age = round((now_day - since).days / 365.25, 1) if since else None
    return {'name': name, 'enrolled': bool(dev), 'kind': dev.get('kind') or '', 'os': dev.get('os') or '',
            'vendor': hw.get('vendor') or '', 'model': hw.get('model') or '', 'serial': hw.get('serial') or '',
            'class': cls, 'class_set': rec.get('class') in ('workstation', 'server'),
            'since': since.isoformat() if since else None, 'since_source': source,
            'firmware_date': firmware_date(hw).isoformat() if firmware_date(hw) else None,
            'age_years': max(age, 0.0) if age is not None else None, 'lifespan': life, 'lifespan_set': bool(rec.get('lifespan')),
            'replace_by': replace_by.isoformat() if replace_by else None, 'refresh': refresh,
            'warranty_end': rec.get('warranty_end'), 'warranty': warranty, 'warranty_days': left,
            'coverage': rec.get('coverage') or '', 'supplier': rec.get('supplier') or '', 'order_ref': rec.get('order_ref') or '',
            'purchased': rec.get('purchased'), 'cost': cost, 'cost_set': rec.get('cost') is not None, 'notes': rec.get('notes') or '',
            'recorded': bool(rec), 'updated': rec.get('updated'), 'updated_by': rec.get('updated_by') or ''}


def license_row(lic, counts, cfg, now_day):
    if lic['kind'] == 'perpetual' and not lic.get('expires'):
        status, left = 'perpetual', None
    else:
        status, left = expiry(lic.get('expires'), now_day, cfg['warn_days'])
    installed = (counts or {}).get(lic['match']) if lic.get('match') and counts is not None else None
    used = installed if installed is not None else (len(lic['devices']) if lic['devices'] else None)
    over = bool(lic.get('seats') and used is not None and used > lic['seats'])
    return {**lic, 'status': status, 'days_left': left, 'installed': installed, 'in_use': used, 'over': over}


def overview(now=None, devices=None):
    """Everything the Asset lifecycle page shows: devices, licenses, the refresh plan, settings and totals."""
    now_day = today(now)
    devices = known_devices() if devices is None else devices
    with db() as c:
        cfg = settings(c)
        recs = {r['host']: _asset(r) for r in c.execute('SELECT * FROM assets')}
        lics = [_license(r) for r in c.execute('SELECT * FROM licenses ORDER BY name COLLATE NOCASE, id')]
    rows = [device_row(n, devices.get(n), recs.get(n), cfg, now_day) for n in sorted(set(devices) | set(recs))]
    counts = installs([l['match'] for l in lics])
    lrows = [license_row(l, counts, cfg, now_day) for l in lics]
    return {'schema': 1, 'today': now_day.isoformat(), 'settings': cfg, 'devices': rows, 'licenses': lrows,
            'plan': plan(rows, cfg, now_day), 'summary': summary(rows, lrows),
            'license_kinds': [{'key': k, 'title': v} for k, v in LICENSE_KINDS.items()], 'inventory_readable': counts is not None}


def device(name, now=None):
    """One device's record and the licenses assigned to it (Lifecycle tab)."""
    name = host(name)
    now_day = today(now)
    dev = known_devices().get(name)
    with db() as c:
        cfg = settings(c)
        r = c.execute('SELECT * FROM assets WHERE host=?', (name,)).fetchone()
        lics = [_license(x) for x in c.execute('SELECT * FROM licenses ORDER BY name COLLATE NOCASE')]
    mine = [license_row(l, None, cfg, now_day) for l in lics if name in l['devices']]
    return {'host': name, 'device': device_row(name, dev, _asset(r) if r else None, cfg, now_day), 'licenses': mine,
            'settings': cfg, 'today': now_day.isoformat()}


def summary(rows, lrows):
    ages = [r['age_years'] for r in rows if r['age_years'] is not None]
    count = lambda xs, k, v: sum(1 for x in xs if x[k] == v)
    return {'devices': len(rows), 'recorded': sum(r['recorded'] for r in rows),
            'warranty_expired': count(rows, 'warranty', 'expired'), 'warranty_expiring': count(rows, 'warranty', 'expiring'),
            'warranty_active': count(rows, 'warranty', 'active'), 'warranty_unknown': count(rows, 'warranty', 'unknown'),
            'refresh_overdue': count(rows, 'refresh', 'overdue'), 'refresh_due': count(rows, 'refresh', 'due'),
            'age_unknown': count(rows, 'refresh', 'unknown'), 'age_estimated': sum(r['since_source'] == 'firmware' for r in rows),
            'average_age': round(sum(ages) / len(ages), 1) if ages else None,
            'licenses': len(lrows), 'licenses_expired': count(lrows, 'status', 'expired'),
            'licenses_expiring': count(lrows, 'status', 'expiring'), 'licenses_over': sum(l['over'] for l in lrows)}


def plan(rows, cfg, now_day, years=5):
    """Replacements per calendar year: overdue first, then this year and the next `years - 1`, then later."""
    buckets = [{'key': 'overdue', 'label': 'Overdue', 'devices': [], 'cost': 0.0, 'unpriced': 0}]
    buckets += [{'key': str(y), 'label': str(y), 'devices': [], 'cost': 0.0, 'unpriced': 0} for y in range(now_day.year, now_day.year + years)]
    buckets.append({'key': 'later', 'label': 'Later', 'devices': [], 'cost': 0.0, 'unpriced': 0})
    by = {b['key']: b for b in buckets}
    window = {'devices': 0, 'cost': 0.0, 'unpriced': 0, 'until': add_months(now_day, cfg['plan_months']).isoformat()}
    for r in rows:
        if not r['replace_by']:
            continue
        d = datetime.date.fromisoformat(r['replace_by'])
        b = by['overdue'] if r['refresh'] == 'overdue' else by.get(str(d.year), by['later'])
        b['devices'].append(r['name'])
        if r['cost'] is None:
            b['unpriced'] += 1
        else:
            b['cost'] += r['cost']
        if r['refresh'] in ('overdue', 'due'):
            window['devices'] += 1
            if r['cost'] is None:
                window['unpriced'] += 1
            else:
                window['cost'] += r['cost']
    for b in buckets:
        b['cost'] = round(b['cost'], 2)
    window['cost'] = round(window['cost'], 2)
    return {'years': buckets, 'window': window}


# ---------------------------------------------------------------- changes

def _asset_fields(d):
    cls = d.get('class', 'auto') or 'auto'
    need(cls in CLASSES, 'Choose workstation, server or automatic')
    purchased = day(d.get('purchased'), 'Purchase date')
    warranty_end = day(d.get('warranty_end'), 'Warranty end')
    if purchased and warranty_end:
        need(warranty_end >= purchased, 'The warranty cannot end before the purchase date')
    if purchased:
        need(purchased <= add_years(today(), 1).isoformat(), 'The purchase date is more than a year in the future')
    return dict(class_=cls, purchased=purchased, warranty_end=warranty_end,
                coverage=line(d.get('coverage'), 120, 'Coverage'), supplier=line(d.get('supplier'), 120, 'Supplier'),
                order_ref=line(d.get('order_ref'), 80, 'Order reference'), cost=money(d.get('cost'), 'Replacement cost'),
                lifespan=whole(d.get('lifespan'), 1, 15, 'Lifespan (years)', empty=True), notes=block(d.get('notes'), 2000, 'Notes'))


def _license_fields(d):
    kind = d.get('kind', 'subscription')
    need(kind in LICENSE_KINDS, 'Choose the kind of license')
    expires = day(d.get('expires'), 'Expiry date')
    need(expires or kind == 'perpetual', 'Give the expiry or renewal date (only a perpetual license has none)')
    devices = d.get('devices') or []
    if isinstance(devices, str):
        devices = [x for x in re.split(r'[\s,;]+', devices) if x]
    need(isinstance(devices, list) and len(devices) <= MAX_DEVICES, 'Assign up to %d devices' % MAX_DEVICES)
    devices = sorted(dict.fromkeys(host(x) for x in devices))
    return dict(name=line(d.get('name'), 120, 'Name', empty=False), vendor=line(d.get('vendor'), 120, 'Vendor'), kind=kind,
                seats=whole(d.get('seats'), 1, 1_000_000, 'Seats', empty=True), expires=expires, cost=money(d.get('cost'), 'Renewal cost'),
                auto_renew=int(d.get('auto_renew') is True), match=line(d.get('match'), 80, 'Software name'),
                devices=json.dumps(devices), notes=block(d.get('notes'), 2000, 'Notes'))


def _settings_fields(d):
    need(isinstance(d.get('settings'), dict), 'Invalid settings')
    s = d['settings']
    out = {}
    for k, (lo, hi) in LIMITS.items():
        if k in s:
            out[k] = whole(s[k], lo, hi, {'lifespan_workstation': 'Workstation lifespan', 'lifespan_server': 'Server lifespan',
                                          'warn_days': 'Warning days', 'plan_months': 'Planning window'}[k])
    for k in ('cost_workstation', 'cost_server'):
        if k in s:
            out[k] = money(s[k], 'Default replacement cost')
    if 'currency' in s:
        cur = line(s['currency'], 3, 'Currency').upper()
        need(cur == '' or CURRENCY.fullmatch(cur), 'Use a three-letter currency code such as USD or EUR, or leave it empty')
        out['currency'] = cur
    need(out, 'Nothing to save')
    return out


def apply(action, d, actor):
    """Make one change from the dashboard. d is the request body; returns a short result."""
    need(isinstance(d, dict), 'Invalid request')
    actor = line(actor, 200, 'Operator', empty=False)
    now = time.time()
    with db(write=True) as c:
        if action == 'asset_save':
            name = host(d.get('host'))
            f = _asset_fields(d)
            c.execute('INSERT INTO assets(host, class, purchased, warranty_end, coverage, supplier, order_ref, cost, lifespan, notes, updated, updated_by) '
                      'VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(host) DO UPDATE SET class=excluded.class, purchased=excluded.purchased, '
                      'warranty_end=excluded.warranty_end, coverage=excluded.coverage, supplier=excluded.supplier, order_ref=excluded.order_ref, '
                      'cost=excluded.cost, lifespan=excluded.lifespan, notes=excluded.notes, updated=excluded.updated, updated_by=excluded.updated_by',
                      (name, f['class_'], f['purchased'], f['warranty_end'], f['coverage'], f['supplier'], f['order_ref'], f['cost'],
                       f['lifespan'], f['notes'], now, actor))
            return {'ok': True, 'host': name}
        if action == 'asset_forget':
            name = host(d.get('host'))
            need(c.execute('DELETE FROM assets WHERE host=?', (name,)).rowcount == 1, 'This device has no lifecycle record')
            c.execute("DELETE FROM reminders WHERE key LIKE ?", ('w:%s:%%' % name,))
            return {'ok': True}
        if action == 'license_save':
            f = _license_fields(d)
            lid = d.get('id')
            if lid is None:
                need(c.execute('SELECT count(*) FROM licenses').fetchone()[0] < MAX_LICENSES, 'There are already %d licenses' % MAX_LICENSES)
                lid = c.execute('INSERT INTO licenses(name, vendor, kind, seats, expires, cost, auto_renew, match, devices, notes, created, created_by, '
                                'updated, updated_by) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                                (f['name'], f['vendor'], f['kind'], f['seats'], f['expires'], f['cost'], f['auto_renew'], f['match'],
                                 f['devices'], f['notes'], now, actor, now, actor)).lastrowid
            else:
                need(type(lid) is int and c.execute(
                    'UPDATE licenses SET name=?, vendor=?, kind=?, seats=?, expires=?, cost=?, auto_renew=?, match=?, devices=?, notes=?, '
                    'updated=?, updated_by=? WHERE id=?', (f['name'], f['vendor'], f['kind'], f['seats'], f['expires'], f['cost'], f['auto_renew'],
                                                           f['match'], f['devices'], f['notes'], now, actor, lid)).rowcount == 1,
                     'License not found (someone may have deleted it)')
            return {'ok': True, 'id': lid}
        if action == 'license_delete':
            lid = d.get('id')
            need(type(lid) is int and c.execute('DELETE FROM licenses WHERE id=?', (lid,)).rowcount == 1, 'License not found')
            c.execute("DELETE FROM reminders WHERE key LIKE ?", ('l:%d:%%' % lid,))
            return {'ok': True}
        if action == 'settings_save':
            for k, v in _settings_fields(d).items():
                c.execute('INSERT INTO settings(key, value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value', (k, json.dumps(v)))
            return {'ok': True}
    raise Error('Unknown action')


# ---------------------------------------------------------------- reminders

def _due_items(now_day, cfg, rows, lrows):
    """[(key, band, text)] for every warranty and license that is expiring or expired."""
    out = []
    for r in rows:
        if r['warranty'] in ('expiring', 'expired'):
            out.append(('w:%s:%s' % (r['name'], r['warranty_end']), r['warranty'],
                        '%s: warranty %s %s' % (r['name'], 'ended' if r['warranty'] == 'expired' else 'ends', r['warranty_end'])))
    for l in lrows:
        if l['status'] in ('expiring', 'expired'):
            out.append(('l:%d:%s' % (l['id'], l['expires']), l['status'],
                        '%s%s: %s %s%s' % (l['name'], ' (' + l['vendor'] + ')' if l['vendor'] else '',
                                           'expired' if l['status'] == 'expired' else 'expires', l['expires'],
                                           ', renews automatically' if l['auto_renew'] else '')))
    return out


def remind(now=None, send=None, force=False):
    """Send one notification listing warranties and licenses that entered the warning window or expired since the
    last reminder. At most once per day unless force. Returns a short outcome, or '' when there was nothing to send."""
    now = time.time() if now is None else now
    if not DB.exists():
        return ''
    stamp = today(now).isoformat()
    with db() as c:
        last = c.execute("SELECT band FROM reminders WHERE key='last_run'").fetchone()
    if last and last['band'] == stamp and not force:
        return ''
    o = overview(now)
    items = _due_items(today(now), o['settings'], o['devices'], o['licenses'])
    with db() as c:
        seen = {r['key']: r['band'] for r in c.execute("SELECT key, band FROM reminders WHERE key != 'last_run'")}
    fresh = [i for i in items if seen.get(i[0]) != i[1]]
    outcome = ''
    sent = True
    if fresh:
        if send is None:
            import hxnotify
            send = hxnotify.send
        expired = [t for _, b, t in fresh if b == 'expired']
        expiring = [t for _, b, t in fresh if b == 'expiring']
        lines = []
        if expired:
            lines += ['Expired:'] + ['  ' + t for t in expired] + ['']
        if expiring:
            lines += ['Ending within %d days:' % o['settings']['warn_days']] + ['  ' + t for t in expiring] + ['']
        try:
            import hxsettings
            lines.append('Open HyperX RMM: ' + hxsettings.OPS_URL + '/#lifecycle')
        except Exception:
            pass
        subject = 'HyperX RMM: %d warrant%s and license%s need%s attention' % (
            len(fresh), 'y' if len(fresh) == 1 else 'ies', '' if len(fresh) == 1 else 's', 's' if len(fresh) == 1 else '')
        outcome = send(subject, '\n'.join(lines), severity='critical' if expired else 'warning') or ''
        sent = not str(outcome).startswith(('No notification channels', 'Notification error'))
    with db(write=True) as c:
        if sent:
            for key, band, _ in fresh:
                c.execute('INSERT INTO reminders(key, band, ts) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET band=excluded.band, ts=excluded.ts',
                          (key, band, now))
            current = {i[0] for i in items}
            for k in [k for k in seen if k not in current]:
                c.execute('DELETE FROM reminders WHERE key=?', (k,))
        c.execute("INSERT INTO reminders(key, band, ts) VALUES('last_run',?,?) ON CONFLICT(key) DO UPDATE SET band=excluded.band, ts=excluded.ts",
                  (stamp, now))
    return outcome


# ---------------------------------------------------------------- scheduled reports (called by hxreports)

def _money(v, cur, cents=True):
    if v is None:
        return ''
    n = format(v, ',.2f' if cents else ',.0f')
    return '%s %s' % (cur, n) if cur else n


def _in_scope(scope, lic):
    return scope.names is None or any(scope.has(h) for h in lic['devices'])


def warranties_report(scope, start, end, tz, now):
    import hxreports as R
    s = R._section('lifecycle')
    o = overview(now)
    cfg, cur = o['settings'], o['settings']['currency']
    rows = [r for r in o['devices'] if scope.has(r['name']) and (r['enrolled'] or r['recorded'])]
    lics = [l for l in o['licenses'] if _in_scope(scope, l)]
    count = lambda xs, k, v: sum(1 for x in xs if x[k] == v)
    we, wx, lu = count(rows, 'warranty', 'expired'), count(rows, 'warranty', 'expiring'), count(rows, 'warranty', 'unknown')
    le, lx = count(lics, 'status', 'expired'), count(lics, 'status', 'expiring')
    over = sum(l['over'] for l in lics)
    s['tiles'] = [('Devices', str(len(rows))), ('Under warranty', str(count(rows, 'warranty', 'active') + wx), 'healthy' if rows and not we and not lu else None),
                  ('Warranty expired', str(we), 'critical' if we else None), (f"Ending within {cfg['warn_days']} days", str(wx), 'warning' if wx else None),
                  ('No warranty recorded', str(lu), 'warning' if lu else None), ('Licenses', str(len(lics))),
                  ('Licenses expired', str(le), 'critical' if le else None), ('Licenses ending soon', str(lx), 'warning' if lx else None),
                  ('Over-allocated', str(over), 'warning' if over else None)]
    s['notes'].append(f"Expiring means ending within {cfg['warn_days']} days (Protection > Asset lifecycle > Settings). "
                      'Warranty dates are entered on the Lifecycle tab of each device.')
    if scope.names is not None:
        s['notes'].append('Licenses are included when at least one of their assigned devices is in this report.')
    order = {'expired': 0, 'expiring': 1, 'unknown': 2, 'active': 3, 'perpetual': 4}
    rows.sort(key=lambda r: (order[r['warranty']], r['warranty_end'] or '9999', r['name']))
    left = lambda n: '' if n is None else str(n)
    s['tables'].append(R._table('Warranties', ['Device', 'Model', 'Serial', 'Warranty until', 'Days left', 'Coverage', 'Supplier', 'Status'],
                                [[r['name'], ' '.join(x for x in (r['vendor'], r['model']) if x), r['serial'], r['warranty_end'] or '',
                                  left(r['warranty_days']), r['coverage'], r['supplier'], STATUS_TEXT[r['warranty']]] for r in rows],
                                [1.2, 2.0, 1.2, 1.0, 0.7, 1.6, 1.3, 1.1], empty='No devices to report.'))
    lics.sort(key=lambda l: (order[l['status']], l['expires'] or '9999', l['name'].lower()))
    seats = lambda l: '' if not l['seats'] else str(l['seats'])
    used = lambda l: '' if l['in_use'] is None else str(l['in_use']) + (' (over)' if l['over'] else '')
    s['tables'].append(R._table('Licenses', ['License', 'Vendor', 'Kind', 'Seats', 'In use', 'Expires', 'Days left', 'Renewal cost', 'Status'],
                                [[l['name'], l['vendor'], LICENSE_KINDS[l['kind']], seats(l), used(l), l['expires'] or '', left(l['days_left']),
                                  _money(l['cost'], cur), STATUS_TEXT[l['status']] + (', auto-renews' if l['auto_renew'] and l['status'] != 'perpetual' else '')]
                                 for l in lics], [1.8, 1.1, 1.0, 0.6, 0.8, 0.9, 0.7, 1.0, 1.6], empty='No licenses recorded.'))
    s['csv'] = (['type', 'name', 'vendor_or_model', 'serial_or_kind', 'ends', 'days_left', 'status', 'coverage_or_seats', 'supplier_or_in_use', 'cost', 'currency'],
                [['warranty', r['name'], ' '.join(x for x in (r['vendor'], r['model']) if x), r['serial'], r['warranty_end'], r['warranty_days'],
                  r['warranty'], r['coverage'], r['supplier'], None, cur] for r in rows] +
                [['license', l['name'], l['vendor'], l['kind'], l['expires'], l['days_left'], l['status'], l['seats'], l['in_use'], l['cost'], cur]
                 for l in lics])
    return s


AGE_BANDS = ((1, 'Under 1 year'), (2, '1 to 2 years'), (3, '2 to 3 years'), (4, '3 to 4 years'), (5, '4 to 5 years'), (6, '5 to 6 years'), (None, '6 years or more'))


def refresh_report(scope, start, end, tz, now):
    import hxreports as R
    s = R._section('refresh')
    o = overview(now)
    cfg, cur = o['settings'], o['settings']['currency']
    rows = [r for r in o['devices'] if scope.has(r['name']) and (r['enrolled'] or r['recorded'])]
    p = plan(rows, cfg, today(now))
    ages = [r['age_years'] for r in rows if r['age_years'] is not None]
    overdue = sum(r['refresh'] == 'overdue' for r in rows)
    due = sum(r['refresh'] == 'due' for r in rows)
    unknown = sum(r['refresh'] == 'unknown' for r in rows)
    w = p['window']
    s['tiles'] = [('Devices', str(len(rows))), ('Average age', '-' if not ages else f'{sum(ages) / len(ages):.1f} years'),
                  ('Past their lifespan', str(overdue), 'critical' if overdue else None),
                  (f"Due within {cfg['plan_months']} months", str(due), 'warning' if due else None),
                  ('Age unknown', str(unknown), 'warning' if unknown else None),
                  ('Estimated cost to refresh', _money(w['cost'], cur, cents=False) or '-' if w['devices'] else '-')]
    s['notes'].append(f"Lifespans: workstations {cfg['lifespan_workstation']} years, servers {cfg['lifespan_server']} years, unless a device "
                      'has its own. Age counts from the purchase date; without one it is estimated from the firmware release date, which '
                      'a firmware update moves forward, so an estimated age is a lower bound.')
    if w['unpriced']:
        s['notes'].append(f"{w['unpriced']} of the devices due have no replacement cost; set one on the device or a default in the settings.")
    s['tables'].append(R._table('Refresh plan', ['When', 'Devices', 'Estimated cost', 'Without a cost'],
                                [[b['label'], len(b['devices']), _money(b['cost'], cur) if b['devices'] else '', b['unpriced'] or '']
                                 for b in p['years']], [2, 1, 1.6, 1.2], empty='No device has a known age.'))
    bands = []
    for hi, label in AGE_BANDS:
        lo = 0 if not bands else AGE_BANDS[len(bands) - 1][0]
        n = sum(1 for a in ages if a >= lo and (hi is None or a < hi))
        bands.append([label, n])
    s['tables'].append(R._table('Age distribution', ['Age', 'Devices'], bands + [['Unknown', unknown]], [3, 1]))
    order = {'overdue': 0, 'due': 1, 'ok': 2, 'unknown': 3}
    rows.sort(key=lambda r: (order[r['refresh']], r['replace_by'] or '9999', r['name']))
    since = lambda r: '' if not r['since'] else r['since'] + (' (firmware)' if r['since_source'] == 'firmware' else '')
    age = lambda r: '' if r['age_years'] is None else ('at least ' if r['since_source'] == 'firmware' else '') + f"{r['age_years']:.1f}"
    s['tables'].append(R._table('Devices', ['Device', 'Class', 'Model', 'In service since', 'Age (years)', 'Lifespan', 'Replace by', 'Status', 'Cost'],
                                [[r['name'], r['class'].title(), ' '.join(x for x in (r['vendor'], r['model']) if x), since(r), age(r), r['lifespan'],
                                  r['replace_by'] or '', STATUS_TEXT[r['refresh']], _money(r['cost'], cur)] for r in rows],
                                [1.2, 0.9, 2.0, 1.3, 0.9, 0.6, 0.9, 1.2, 1.0], empty='No devices to report.'))
    s['csv'] = (['device', 'class', 'vendor', 'model', 'serial', 'in_service_since', 'since_source', 'age_years', 'lifespan_years',
                 'replace_by', 'status', 'replacement_cost', 'currency', 'warranty_end'],
                [[r['name'], r['class'], r['vendor'], r['model'], r['serial'], r['since'], r['since_source'], r['age_years'], r['lifespan'],
                  r['replace_by'], r['refresh'], r['cost'], cur, r['warranty_end']] for r in rows])
    return s


# ---------------------------------------------------------------- command line

def main(argv):
    if argv == ['list']:
        for r in overview()['devices']:
            print('%-24s %-11s age %-6s replace by %-10s %-17s warranty %-10s %s' % (
                r['name'], r['class'], '-' if r['age_years'] is None else '%.1f' % r['age_years'], r['replace_by'] or '-',
                STATUS_TEXT[r['refresh']], r['warranty_end'] or '-', STATUS_TEXT[r['warranty']]))
        return 0
    if argv == ['licenses']:
        for l in overview()['licenses']:
            print('%-40s %-14s seats %-6s in use %-6s expires %-10s %s' % (
                l['name'][:40], LICENSE_KINDS[l['kind']], l['seats'] or '-', '-' if l['in_use'] is None else l['in_use'],
                l['expires'] or '-', STATUS_TEXT[l['status']]))
        return 0
    if argv == ['remind']:
        print(remind(force=True) or 'Nothing new to remind about.')
        return 0
    print(__doc__.split('Command line')[1].strip(), file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
