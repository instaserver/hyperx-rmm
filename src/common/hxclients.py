#!/usr/bin/env python3
"""HyperX RMM clients and sites: one server, many customers, each seeing only their own devices.

A client is a customer (or a department) and a site is one of its locations. Every device belongs to exactly one
client and at most one of its sites. Devices nobody assigned belong to the Default client (id 1), so a server with
one customer never has to think about clients at all.

The tables live in the device groups database (/var/lib/hyperx-rmm/groups/groups.sqlite3), which every service
that checks roles already reads:

  clients          id, name, notes
  sites            id, client, name, notes
  client_devices   host -> client and site
  client_field_values   client custom fields (HX CUSTOM FIELDS 1.1; defined in hxgroups, filled in here)

Who sees what
  A custom role (Users > Roles) may be limited to clients. A person with such a role sees only those clients'
  devices on every page and in every API answer, and may act only on them; pages that show the whole server
  (Proxmox, Settings, integrations) are refused. Administrators and Read-only users see every client, and can narrow
  the console to one client with the client switcher in the header (a view filter, not a permission).

Services use it in three calls:

    import hxclients
    view = hxclients.view(session, headers)      # who may see which devices, and which client is selected
    if view.denied(path, SCOPED_ROUTES): ...      # a client-limited role on a whole-server page: refuse
    data = hxclients.restrict(data, view, kind)   # drop other clients' devices from a JSON answer

Command line (run as root on the server):

    hxclients.py list                 clients with their sites and device counts
    hxclients.py device HOST          the client and site of one device
"""
import json, os, sqlite3, sys, time
from http.cookies import SimpleCookie

import hxgroups
from hxgroups import Error, need, label

DEFAULT = 1
COOKIE = '__Host-hxclient'
MAX_CLIENTS, MAX_SITES = 500, 2000
# Keys that name a device in the JSON the services answer with.
HOST_KEYS = ('host', 'name', 'hostname', 'device', 'node_name')
# Lists of devices inside an item (a CVE's affected devices, a check's failing devices): when every device in them
# belongs to another client, the item itself is about other clients and is dropped too.
MEMBER_KEYS = ('hosts', 'failed', 'accepted', 'members', 'devices', 'affected')

SCHEMA = '''
CREATE TABLE IF NOT EXISTS clients(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  notes TEXT NOT NULL DEFAULT '', created REAL, actor TEXT);
CREATE TABLE IF NOT EXISTS sites(id INTEGER PRIMARY KEY, client INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  name TEXT NOT NULL COLLATE NOCASE, notes TEXT NOT NULL DEFAULT '', created REAL, actor TEXT, UNIQUE(client, name));
CREATE TABLE IF NOT EXISTS client_devices(host TEXT PRIMARY KEY, client INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  site INTEGER REFERENCES sites(id) ON DELETE SET NULL, updated REAL, actor TEXT);
'''


class _DB:
    """hxgroups.db() plus the client tables, and the Default client on a new database."""
    def __init__(self, write=False):
        self.cm = hxgroups.db(write)

    def __enter__(self):
        c = self.c = self.cm.__enter__()
        for stmt in SCHEMA.strip().split(';\n'):
            if stmt.strip():
                c.execute(stmt)
        if not c.execute('SELECT 1 FROM clients WHERE id=?', (DEFAULT,)).fetchone():
            try:
                c.execute("INSERT OR IGNORE INTO clients(id, name, notes, created, actor) VALUES(?, 'Default', '', ?, 'HyperX RMM')",
                          (DEFAULT, time.time()))
            except sqlite3.OperationalError:   # a service that only reads the database: Default is implied
                pass
        return c

    def __exit__(self, *exc):
        return self.cm.__exit__(*exc)


def db(write=False):
    return _DB(write)


# ---------------------------------------------------------------- reading

def mapping(c=None):
    """{HOST: (client, site)} for every assigned device (upper-case names)."""
    if c is None:
        with db() as c:
            return mapping(c)
    return {r['host'].upper(): (r['client'], r['site']) for r in c.execute('SELECT host, client, site FROM client_devices')}


def client_of(host, m=None):
    """The client id of a device; Default when nobody assigned it."""
    m = mapping() if m is None else m
    return m.get(str(host).upper(), (DEFAULT, None))[0]


def hosts_of(clients, devs=None, m=None):
    """Upper-case names of the fleet devices (and assigned devices not enrolled yet) in these clients."""
    m = mapping() if m is None else m
    devs = hxgroups.devices() if devs is None else devs
    want = set(clients)
    names = {d['name'].upper() for d in devs} | set(m)
    return {h for h in names if m.get(h, (DEFAULT, None))[0] in want}


def snapshot(devs=None, only=None):
    """Clients with their sites and device counts, and every device's client and site. only: client ids to show
    (None: all)."""
    devs = hxgroups.devices() if devs is None else devs
    with db() as c:
        m = mapping(c)
        clients = [dict(r) for r in c.execute('SELECT id, name, notes FROM clients ORDER BY id != 1, name COLLATE NOCASE')]
        if not any(cl['id'] == DEFAULT for cl in clients):
            clients.insert(0, {'id': DEFAULT, 'name': 'Default', 'notes': ''})
        sites = [dict(r) for r in c.execute('SELECT id, client, name, notes FROM sites ORDER BY name COLLATE NOCASE')]
        changes = [dict(r) for r in c.execute("SELECT ts, actor, summary FROM changes WHERE summary LIKE 'Client%' OR summary LIKE 'Site%' "
                                              "OR summary LIKE 'Moved%' ORDER BY id DESC LIMIT 25")]
        fields = hxgroups.field_defs(c, 'client')   # HX CUSTOM FIELDS 1.1
        values = hxgroups.client_values(c)
    known = sorted({d['name'] for d in devs} | {h for h in m}, key=str.upper)
    devices = {}
    for h in known:
        cl, st = m.get(h.upper(), (DEFAULT, None))
        devices[h] = {'client': cl, 'site': st, 'enrolled': any(d['name'].upper() == h.upper() for d in devs)}
    for cl in clients:
        cl['fields'] = values.get(cl['id'], {})
        cl['devices'] = sum(1 for v in devices.values() if v['client'] == cl['id'])
        cl['sites'] = [dict(s, devices=sum(1 for v in devices.values() if v['site'] == s['id'])) for s in sites if s['client'] == cl['id']]
    if only is not None:
        clients = [cl for cl in clients if cl['id'] in only]
        devices = {h: v for h, v in devices.items() if v['client'] in only}
        changes = []
    return {'schema': 1, 'default': DEFAULT, 'clients': clients, 'devices': devices, 'changes': changes, 'fields': fields}


def names():
    """{id: name} of every client."""
    with db() as c:
        return {DEFAULT: 'Default', **{r['id']: r['name'] for r in c.execute('SELECT id, name FROM clients')}}


# ---------------------------------------------------------------- changes

def _client(c, ref):
    need(type(ref) is int or isinstance(ref, str) and ref.isdigit(), 'Choose a client')
    r = c.execute('SELECT * FROM clients WHERE id=?', (int(ref),)).fetchone()
    need(r, 'Unknown client')
    return r


def _site(c, ref, client):
    if ref in (None, '', 0):
        return None
    need(type(ref) is int or isinstance(ref, str) and ref.isdigit(), 'Choose a site')
    r = c.execute('SELECT * FROM sites WHERE id=?', (int(ref),)).fetchone()
    need(r and r['client'] == client, 'That site belongs to another client')
    return r['id']


def apply(action, d, actor):
    """One change from the Clients page (Administrators only). Returns a short result."""
    need(isinstance(d, dict), 'Invalid request')
    actor = label(actor, 120, 'Operator')
    with db(write=True) as c:
        if action == 'client_save':
            name = label(d.get('name'), 60, 'Client name')
            notes = label(d.get('notes') or '', 300, 'Notes', empty=True)
            clash = c.execute('SELECT id FROM clients WHERE name=?', (name,)).fetchone()
            if d.get('id'):
                cl = _client(c, d.get('id'))
                need(not clash or clash['id'] == cl['id'], 'A client with that name exists')
                c.execute('UPDATE clients SET name=?, notes=? WHERE id=?', (name, notes, cl['id']))
                hxgroups.log(c, actor, 'Client %s changed' % (cl['name'] if cl['name'] == name else cl['name'] + ' renamed ' + name))
                return {'id': cl['id']}
            need(not clash, 'A client with that name exists')
            need(c.execute('SELECT count(*) FROM clients').fetchone()[0] < MAX_CLIENTS, 'Client limit reached (%d)' % MAX_CLIENTS)
            cid = c.execute('INSERT INTO clients(name, notes, created, actor) VALUES(?,?,?,?)', (name, notes, time.time(), actor)).lastrowid
            hxgroups.log(c, actor, 'Client %s created' % name)
            return {'id': cid}
        if action == 'client_delete':
            cl = _client(c, d.get('id'))
            need(cl['id'] != DEFAULT, 'The Default client holds every unassigned device and cannot be deleted')
            need(d.get('confirm') == cl['name'], 'Type the client name to confirm')
            n = c.execute('SELECT count(*) FROM client_devices WHERE client=?', (cl['id'],)).fetchone()[0]
            c.execute('DELETE FROM client_devices WHERE client=?', (cl['id'],))   # its devices fall back to Default
            c.execute('DELETE FROM client_field_values WHERE client=?', (cl['id'],))
            c.execute('DELETE FROM clients WHERE id=?', (cl['id'],))
            hxgroups.log(c, actor, 'Client %s deleted; %d devices moved to Default' % (cl['name'], n))
            return {'ok': True, 'moved': n}
        if action == 'fields_set':   # HX CUSTOM FIELDS 1.1: the client's own custom field values
            cl = _client(c, d.get('id'))
            hxgroups.set_values(c, 'client', cl['id'], d.get('values'), actor)
            hxgroups.log(c, actor, 'Client %s: custom fields changed' % cl['name'])
            return {'ok': True}
        if action == 'site_save':
            name = label(d.get('name'), 60, 'Site name')
            notes = label(d.get('notes') or '', 300, 'Notes', empty=True)
            if d.get('id'):
                s = c.execute('SELECT * FROM sites WHERE id=?', (d.get('id'),)).fetchone()
                need(s, 'Unknown site')
                clash = c.execute('SELECT id FROM sites WHERE client=? AND name=?', (s['client'], name)).fetchone()
                need(not clash or clash['id'] == s['id'], 'That client has a site with that name')
                c.execute('UPDATE sites SET name=?, notes=? WHERE id=?', (name, notes, s['id']))
                hxgroups.log(c, actor, 'Site %s changed' % name)
                return {'id': s['id']}
            cl = _client(c, d.get('client'))
            need(not c.execute('SELECT 1 FROM sites WHERE client=? AND name=?', (cl['id'], name)).fetchone(), 'That client has a site with that name')
            need(c.execute('SELECT count(*) FROM sites').fetchone()[0] < MAX_SITES, 'Site limit reached (%d)' % MAX_SITES)
            sid = c.execute('INSERT INTO sites(client, name, notes, created, actor) VALUES(?,?,?,?,?)', (cl['id'], name, notes, time.time(), actor)).lastrowid
            hxgroups.log(c, actor, 'Site %s added to %s' % (name, cl['name']))
            return {'id': sid}
        if action == 'site_delete':
            s = c.execute('SELECT * FROM sites WHERE id=?', (d.get('id'),)).fetchone()
            need(s, 'Unknown site')
            c.execute('DELETE FROM sites WHERE id=?', (s['id'],))
            hxgroups.log(c, actor, 'Site %s deleted' % s['name'])
            return {'ok': True}
        if action in ('assign', 'assign_group'):
            cl = _client(c, d.get('client'))
            site = _site(c, d.get('site'), cl['id'])
            if action == 'assign':
                hs = hxgroups.hosts(d.get('hosts'))
            else:
                g = hxgroups._find(c, d.get('group'))
                need(g, 'Unknown group')
                hs = hxgroups._group_row(c, g, hxgroups.devices())['members']
            need(hs, 'Pick at least one device')
            now = time.time()
            if cl['id'] == DEFAULT and site is None:
                c.executemany('DELETE FROM client_devices WHERE host=?', [(h.upper(),) for h in hs])
            else:
                c.executemany('INSERT INTO client_devices(host, client, site, updated, actor) VALUES(?,?,?,?,?) '
                              'ON CONFLICT(host) DO UPDATE SET client=excluded.client, site=excluded.site, updated=excluded.updated, actor=excluded.actor',
                              [(h.upper(), cl['id'], site, now, actor) for h in hs])
            hxgroups.log(c, actor, 'Moved %d device%s to %s' % (len(hs), '' if len(hs) == 1 else 's', cl['name']) + (
                ' (%s)' % c.execute('SELECT name FROM sites WHERE id=?', (site,)).fetchone()[0] if site else ''))
            return {'moved': len(hs)}
    raise Error('Unknown action')


# ---------------------------------------------------------------- who sees what

class View:
    """Which devices a request may see. allowed: None (every device) or a set of upper-case names. limited: True when
    the limit comes from the person's role (a permission), not only from the client switcher."""
    def __init__(self, allowed=None, limited=False, clients=None, selected=None, known=None):
        self.allowed, self.limited, self.clients, self.selected, self.known = allowed, limited, clients, selected, known or set()

    @property
    def all(self):
        return self.allowed is None

    def sees(self, host):
        return self.allowed is None or (isinstance(host, str) and host.upper() in self.allowed)

    def denied(self, path, routes):
        """True when a client-limited role asks for a route outside routes (prefixes ending in '*', or exact paths)."""
        if not self.limited:
            return False
        return not any(path.startswith(r[:-1]) if r.endswith('*') else path == r for r in routes)


def selected(headers):
    """The client picked in the header switcher (an id), or None."""
    try:
        raw = headers.get('Cookie', '') or ''
        if COOKIE + '=' not in raw or len(raw) > 8192:
            return None
        c = SimpleCookie(); c.load(raw)
        v = c[COOKIE].value
        return int(v) if v.isdigit() and 0 < int(v) < 10 ** 9 else None
    except Exception:
        return None


def role_clients(session):
    """The client ids a session's role is limited to, or None for every client."""
    import hxrbac
    return hxrbac.role_of(session).get('clients')


def view(session, headers=None, devs=None):
    """The View for a signed-in session (and the switcher cookie in headers). Unreadable state fails closed for
    client-limited roles (they see nothing) and open for everyone else (the switcher is only a convenience)."""
    try:
        limit = role_clients(session)
    except Exception:
        return View(set(), True, [])
    pick = selected(headers) if headers is not None else None
    if limit is None and pick is None:
        return View()
    try:
        devs = hxgroups.devices() if devs is None else devs
        m = mapping()
        known = {d['name'].upper() for d in devs} | set(m)
        ids = set(limit) if limit is not None else set(names())
        if pick is not None and pick in ids:
            ids = {pick}
        elif limit is None:   # an unknown or deleted client in the switcher: show everything
            return View()
        return View(hosts_of(ids, devs, m), limit is not None, sorted(ids), pick if pick in ids else None, known)
    except Exception:
        return View(set(), True, []) if limit is not None else View()


# ---------------------------------------------------------------- filtering JSON answers

def _drop(v, view):
    return isinstance(v, str) and v.upper() in view.known and v.upper() not in view.allowed


def _walk(obj, view):
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if _drop(k, view):
                continue
            nv = _walk(v, view)
            out[k] = nv
        return out
    if isinstance(obj, list):
        out = []
        for item in obj:
            if _drop(item, view):
                continue
            if isinstance(item, dict):
                if any(_drop(item.get(k), view) for k in HOST_KEYS):
                    continue
                nv = _walk(item, view)
                emptied = any(isinstance(item.get(k), list) and item[k] and nv.get(k) == [] for k in MEMBER_KEYS
                              if k in ('hosts', 'members', 'devices', 'affected'))
                if emptied:
                    continue
                out.append(nv)
            else:
                out.append(_walk(item, view))
        return out
    return obj


def restrict(data, view, kind=None):
    """data without other clients' devices. kind names a known answer whose totals are counted again: 'fleet',
    'status', 'vulnerabilities', 'checks', 'posture'. Anything else is filtered by device names only."""
    if view is None or view.allowed is None or not isinstance(data, (dict, list)):
        return data
    out = _walk(data, view)
    if isinstance(out, dict):
        try:
            fix = RECOUNT.get(kind)
            if fix:
                fix(out, view)
        except Exception:
            pass
        out['client_view'] = {'clients': view.clients, 'selected': view.selected, 'limited': view.limited}
    return out


def _fleet(d, view):
    rows = d.get('agents') or []
    counts = d.get('counts') or {}
    for s in [k for k in counts if k not in ('total', 'expected', 'enrolled', 'online', 'outstanding')]:
        counts[s] = sum(r.get('status') == s for r in rows)
    counts.update(total=len(rows), enrolled=sum(bool(r.get('enrolled')) for r in rows), online=sum(bool(r.get('online')) for r in rows),
                  outstanding=len(rows) - counts.get('current', 0))
    if 'expected' in counts:
        counts['expected'] = len(rows)


# Whole-server parts of the overview a client-limited role does not see.
STATUS_SERVER = ('cluster', 'ha', 'pom', 'npm', 'storage', 'guests', 'containers', 'ups', 'hosts', 'replication',
                 'replication_counts', 'events', 'compliance', 'summary')


def _status(d, view):
    if view.limited:
        for k in STATUS_SERVER:
            if k in d:
                d[k] = [] if isinstance(d[k], list) else ({} if isinstance(d[k], dict) else None)
    if isinstance(d.get('fleet'), dict):
        _fleet(d['fleet'], view)


def _vulns(d, view):
    o = [c for c in d.get('cves') or [] if any(not h.get('accepted') for h in c.get('hosts') or [])]
    rows = d.get('cves') or []
    if view.limited:
        d.pop('nas', None)
    if isinstance(d.get('summary'), dict):
        d['summary'].update(
            cves=len(o), findings=sum(sum(not h.get('accepted') for h in c['hosts']) for c in o),
            critical=sum(c.get('level') == 'critical' for c in o), high=sum(c.get('level') == 'high' for c in o),
            medium=sum(c.get('level') == 'medium' for c in o), low=sum(c.get('level') in ('low', 'none') for c in o),
            kev=sum(bool(c.get('kev')) for c in o), no_fix=sum(bool(c.get('no_fix')) for c in o), fixable=sum(not c.get('no_fix') for c in o),
            fixable_critical=sum(c.get('level') == 'critical' and not c.get('no_fix') for c in o),
            fixable_high=sum(c.get('level') == 'high' and not c.get('no_fix') for c in o),
            overdue=sum(bool(c.get('overdue')) for c in o), overdue_findings=sum(bool(h.get('overdue')) for c in o for h in c['hosts']),
            accepted=sum(h.get('accepted') is not None for c in rows for h in c.get('hosts') or []),
            hosts_affected=len(d.get('hosts') or {}),
            hosts_high_risk=sum(isinstance(h, dict) and h.get('risk') in ('critical', 'high') for h in (d.get('hosts') or {}).values()), resolved_30d=len(d.get('resolved') or []), mttr_days=None)


def _checks(d, view):
    hosts = d.get('hosts') or []
    by = {}
    for h in hosts:
        for cid, r in (h.get('checks') or {}).items():
            by.setdefault(cid, []).append(r.get('result'))
    for c in d.get('checks') or []:
        res = by.get(c.get('id'), [])
        c.update(passed=res.count('pass'), unknown=res.count('unknown'), na=res.count('na'))
    current = [h for h in hosts if h.get('score') is not None]
    checks = d.get('checks') or []
    if isinstance(d.get('summary'), dict):
        d['summary'].update(devices=len(hosts), reporting=len(current), waiting=sum(h.get('state') == 'waiting' for h in hosts),
                            score=round(sum(h['score'] for h in current) / len(current)) if current else None,
                            failing_high=sum(1 for c in checks if c.get('failed') and c.get('severity') == 'high' and not c.get('disabled')),
                            failures=sum(len(c.get('failed') or []) for c in checks if not c.get('disabled')),
                            accepted=sum(len(c.get('accepted') or []) for c in checks))
    if 'compliance' in d:   # the evidence again, from this client's devices only (none when it cannot be counted)
        d['compliance'] = None
        import pathlib
        here = pathlib.Path(__file__).resolve().parent.parent / 'ops' / 'sentinel'   # /opt/hyperx-rmm/ops/sentinel, src/ops/sentinel
        if str(here) not in sys.path:
            sys.path.append(str(here))
        import hxchecks

        def load(name):
            try:
                return restrict(json.loads((pathlib.Path(os.environ.get('HX_OPS_ROOT', '/var/lib/hyperx-rmm/ops')) / name).read_text()), view)
            except (OSError, ValueError):
                return None
        d['compliance'] = hxchecks.compliance(hosts, load('posture.json'), load('vulnerabilities.json'), d.get('sampled') or time.time())


def _posture(d, view):
    hosts = d.get('hosts') or []
    counts = {}
    for c, levels in (d.get('counts') or {}).items():
        counts[c] = {lev: 0 for lev in levels}
    for h in hosts:
        for c, v in (h.get('checks') or {}).items():
            counts.setdefault(c, {})
            counts[c][v.get('level')] = counts[c].get(v.get('level'), 0) + 1
    d['counts'] = counts
    d['waiting'] = sum(h.get('state') == 'waiting' for h in hosts)
    d['stale'] = sum(h.get('state') == 'stale' for h in hosts)


RECOUNT = {'fleet': _fleet, 'status': _status, 'vulnerabilities': _vulns, 'checks': _checks, 'posture': _posture}


# ---------------------------------------------------------------- command line

def main(argv):
    if argv[:1] == ['list']:
        for cl in snapshot()['clients']:
            print('%4d  %-40s %5d devices' % (cl['id'], cl['name'], cl['devices']))
            for s in cl['sites']:
                print('        site %-33s %5d devices' % (s['name'], s['devices']))
        return 0
    if argv[:1] == ['device'] and len(argv) == 2:
        snap = snapshot()
        d = snap['devices'].get(argv[1]) or next((v for h, v in snap['devices'].items() if h.upper() == argv[1].upper()), None)
        cl = d['client'] if d else DEFAULT
        names_ = {c['id']: c for c in snap['clients']}
        site = next((s['name'] for s in names_[cl]['sites'] if d and s['id'] == d['site']), '')
        print('%s: %s%s' % (argv[1], names_[cl]['name'], ' / ' + site if site else ''))
        return 0
    print(__doc__.split('Command line')[1].split('\n', 2)[2].rstrip())
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
