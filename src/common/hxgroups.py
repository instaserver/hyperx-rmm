#!/usr/bin/env python3
"""HyperX RMM device groups, tags and custom fields.

One SQLite file (/var/lib/hyperx-rmm/groups/groups.sqlite3) holds:

  tags          a name and a colour; any number of tags per device
  groups        static (a list of devices) or dynamic (rules on operating system, platform, tag, name pattern or
                custom field, matched against the current device list)
  fields        custom field definitions (text, number, date, yes/no or a fixed list of choices), each for devices
                or for clients (HX CUSTOM FIELDS 1.1), and whether Script Library scripts may write it
  field values  one value per device and device field; client field values: one value per client and client field

Other features (CVE, patching, scripts) resolve a group to device names with

    import hxgroups
    hxgroups.resolve('Domain controllers')      # -> ['DC01', 'DC02']
    hxgroups.resolve(4)                          # by id
    hxgroups.groups_of('FS01')                   # -> [{'id': 4, 'name': ...}, ...]
    hxgroups.values_for('FS01')                  # -> {'device': {'site': 'Branch'}, 'client': {'contract': 'Gold'}}

The device list is the agent fleet snapshot (/var/lib/hyperx-rmm/ops/agent-fleet.json): every enrolled or expected
device with its platform (windows / linux) and operating system name. Nothing here changes a device or sends it work.

Command line (run as root on the server):

    hxgroups.py list                 groups with their device counts
    hxgroups.py members GROUP        device names in a group (name or id)
    hxgroups.py device HOST          tags, groups and custom fields of one device
"""
from contextlib import contextmanager
import fnmatch, json, os, pathlib, re, sqlite3, sys, time
import hxshared

DB = pathlib.Path(os.environ.get('HX_GROUPS_DB', '/var/lib/hyperx-rmm/groups/groups.sqlite3'))
FLEET = pathlib.Path(os.environ.get('HX_GROUPS_FLEET', '/var/lib/hyperx-rmm/ops/agent-fleet.json'))

HOST = re.compile(r'[A-Z0-9][A-Z0-9-]{0,62}\Z')
TAG = re.compile(r'[A-Za-z0-9][A-Za-z0-9 _.:-]{0,31}\Z')
KEY = re.compile(r'[a-z][a-z0-9_]{0,31}\Z')
COLORS = ('slate', 'blue', 'cyan', 'green', 'amber', 'orange', 'red', 'purple')
FIELD_TYPES = ('text', 'number', 'date', 'yesno', 'choice')
SCOPES = ('device', 'client')   # HX CUSTOM FIELDS 1.1: a field holds one value per device, or one per client
KINDS = ('static', 'dynamic')
MAX_TAGS, MAX_GROUPS, MAX_FIELDS, MAX_CONDITIONS, MAX_HOSTS = 200, 200, 50, 20, 5000

# Rule conditions. 'field' names what is compared; 'op' how. Custom fields use 'field:<key>'.
OPS = {
    'platform': ('is', 'is_not'),                                   # windows / linux
    'os': ('contains', 'not_contains', 'is', 'is_not'),             # 'Windows Server 2022', 'Debian 13'
    'name': ('matches', 'not_matches'),                             # glob, case-insensitive: 'FS*', 'DC0?'
    'tag': ('has', 'lacks'),
    'field': ('is', 'is_not', 'contains', 'empty', 'not_empty', 'gt', 'lt'),
    'client_field': ('is', 'is_not', 'contains', 'empty', 'not_empty', 'gt', 'lt'),   # the device's client's value
}
DEFAULT_CLIENT = 1   # devices nobody assigned belong to the Default client (hxclients.DEFAULT)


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


def host(v):
    need(isinstance(v, str) and HOST.fullmatch(v), 'Invalid device name')
    return v


def hosts(v):
    need(isinstance(v, list) and len(v) <= MAX_HOSTS, 'Invalid device list')
    return sorted({host(h) for h in v})


# ---------------------------------------------------------------- storage

SCHEMA = '''
CREATE TABLE IF NOT EXISTS tags(name TEXT PRIMARY KEY COLLATE NOCASE, color TEXT NOT NULL, created REAL, actor TEXT);
CREATE TABLE IF NOT EXISTS device_tags(host TEXT NOT NULL, tag TEXT NOT NULL COLLATE NOCASE
  REFERENCES tags(name) ON DELETE CASCADE ON UPDATE CASCADE, PRIMARY KEY(host, tag));
CREATE TABLE IF NOT EXISTS groups(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  kind TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', rules TEXT, created REAL, updated REAL, actor TEXT);
CREATE TABLE IF NOT EXISTS group_members(group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
  host TEXT NOT NULL, PRIMARY KEY(group_id, host));
CREATE TABLE IF NOT EXISTS fields(key TEXT PRIMARY KEY, label TEXT NOT NULL, type TEXT NOT NULL, choices TEXT,
  position INTEGER NOT NULL DEFAULT 0, created REAL, actor TEXT);
CREATE TABLE IF NOT EXISTS field_values(host TEXT NOT NULL, key TEXT NOT NULL REFERENCES fields(key) ON DELETE CASCADE,
  value TEXT NOT NULL, updated REAL, actor TEXT, PRIMARY KEY(host, key));
CREATE TABLE IF NOT EXISTS changes(id INTEGER PRIMARY KEY, ts REAL NOT NULL, actor TEXT NOT NULL, summary TEXT NOT NULL);
'''
# HX CUSTOM FIELDS 1.1: client fields and script writes. Added to an existing database by the first service that may
# write it; a service that only reads it sees every field as a device field nobody's scripts write until then.
MIGRATIONS = (
    "ALTER TABLE fields ADD COLUMN scope TEXT NOT NULL DEFAULT 'device'",
    "ALTER TABLE fields ADD COLUMN scripts_write INTEGER NOT NULL DEFAULT 0",
    'CREATE TABLE IF NOT EXISTS client_field_values(client INTEGER NOT NULL, key TEXT NOT NULL REFERENCES fields(key) ON DELETE CASCADE,'
    ' value TEXT NOT NULL, updated REAL, actor TEXT, PRIMARY KEY(client, key))',
)


def _migrate(c):
    cols = {r[1] for r in c.execute('PRAGMA table_info(fields)')}
    for m in MIGRATIONS:
        if m.startswith('ALTER') and m.split()[5] in cols:
            continue
        try:
            c.execute(m)
        except sqlite3.OperationalError:   # read-only: the writer adds it
            pass


def _has(c, table):
    return bool(c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone())


def _field_def(r):
    keys = r.keys()
    return {'key': r['key'], 'label': r['label'], 'type': r['type'], 'choices': json.loads(r['choices']) if r['choices'] else [],
            'scope': r['scope'] if 'scope' in keys else 'device', 'scripts_write': bool(r['scripts_write']) if 'scripts_write' in keys else False}


@contextmanager
def db(write=False):
    if not write and not DB.exists():
        # Nothing saved yet: an empty in-memory store answers every read.
        c = sqlite3.connect(':memory:')
    else:
        old = os.umask(0o007)   # the folder is shared with the hxops-groups group (setgid)
        try:
            DB.parent.mkdir(parents=True, exist_ok=True)
            c = sqlite3.connect(DB, timeout=5, isolation_level=None)
            hxshared.group_writable(DB)   # SQLite makes it 0640: the other service of the group must write too
        finally:
            os.umask(old)
    c.row_factory = sqlite3.Row
    try:
        c.execute('PRAGMA foreign_keys=ON')
        c.executescript(SCHEMA)
        _migrate(c)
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


def log(c, actor, summary):
    c.execute('INSERT INTO changes(ts, actor, summary) VALUES(?,?,?)', (time.time(), actor, summary[:300]))
    c.execute('DELETE FROM changes WHERE id <= (SELECT max(id) FROM changes) - 1000')


# ---------------------------------------------------------------- devices

def devices(path=None):
    """The current device list: [{'name', 'platform', 'os'}]. Empty when the fleet snapshot is missing."""
    try:
        d = json.loads((path or FLEET).read_text())
        rows = d.get('agents') if isinstance(d, dict) else None
    except (OSError, ValueError):
        return []
    out = []
    for a in rows if isinstance(rows, list) else []:
        if isinstance(a, dict) and isinstance(a.get('name'), str) and HOST.fullmatch(a['name']):
            out.append({'name': a['name'], 'platform': a.get('kind') if a.get('kind') in ('windows', 'linux', 'macos') else '',
                        'os': a.get('os') if isinstance(a.get('os'), str) else '',
                        'os_detail': a.get('os_detail') if isinstance(a.get('os_detail'), str) else ''})
    return out


def facts(c, names):
    """Tags and custom field values per device name. Client field values are in the same dict as 'client:<key>'."""
    tags, values = {n: set() for n in names}, {n: {} for n in names}
    for r in c.execute('SELECT host, tag FROM device_tags'):
        tags.setdefault(r['host'], set()).add(r['tag'].lower())
    for r in c.execute('SELECT host, key, value FROM field_values'):
        values.setdefault(r['host'], {})[r['key']] = r['value']
    if _has(c, 'client_field_values'):
        per = {}
        for r in c.execute('SELECT client, key, value FROM client_field_values'):
            per.setdefault(r['client'], {})['client:' + r['key']] = r['value']
        if per:
            owner = client_map(c)
            for n in names:
                values.setdefault(n, {}).update(per.get(owner.get(n.upper(), DEFAULT_CLIENT), {}))
    return tags, values


def client_map(c):
    """{HOST: client id} of every assigned device (hxclients keeps the table; unassigned devices are in Default)."""
    if not _has(c, 'client_devices'):
        return {}
    return {r['host'].upper(): r['client'] for r in c.execute('SELECT host, client FROM client_devices')}


def field_defs(c, scope=None):
    rows = [_field_def(r) for r in c.execute('SELECT * FROM fields ORDER BY position, label COLLATE NOCASE')]
    return [f for f in rows if scope is None or f['scope'] == scope]


def client_values(c=None):
    """{client id: {key: value}} of every client field value."""
    if c is None:
        with db() as c:
            return client_values(c)
    out = {}
    if _has(c, 'client_field_values'):
        for r in c.execute('SELECT client, key, value FROM client_field_values'):
            out.setdefault(r['client'], {})[r['key']] = r['value']
    return out


def values_for(name):
    """The custom field values a device has: {'device': {key: value}, 'client': {key: value}} (its client's values).
    Scripts (hxfields), reports and the API read fields through this."""
    name = host(str(name).upper())
    with db() as c:
        dev = {r['key']: r['value'] for r in c.execute('SELECT key, value FROM field_values WHERE host=?', (name,))}
        cid = client_map(c).get(name, DEFAULT_CLIENT)
        return {'device': dev, 'client': client_values(c).get(cid, {}), 'client_id': cid}


# ---------------------------------------------------------------- rules

def clean_rules(rules, field_types):
    need(isinstance(rules, dict), 'Rules are missing')
    match = rules.get('match', 'all')
    need(match in ('all', 'any'), 'Match must be all or any')
    conds = rules.get('conditions')
    need(isinstance(conds, list) and 1 <= len(conds) <= MAX_CONDITIONS,
         'A dynamic group needs between 1 and %d conditions' % MAX_CONDITIONS)
    out = []
    for x in conds:
        need(isinstance(x, dict), 'Invalid condition')
        f, op, v = x.get('field'), x.get('op'), x.get('value', '')
        need(isinstance(f, str), 'Invalid condition')
        base = 'field' if f.startswith('field:') else 'client_field' if f.startswith('client_field:') else f
        need(base in OPS and op in OPS[base], 'Unknown condition: %s %s' % (f, op))
        if base == 'field':
            need(field_types.get(f[6:], ('', 'device'))[1] == 'device' and f[6:] in field_types, 'Unknown custom field in a condition')
        if base == 'client_field':
            need(field_types.get(f[13:], ('', 'device'))[1] == 'client', 'Unknown client field in a condition')
        if op in ('empty', 'not_empty'):
            v = ''
        else:
            v = label(v, 120, 'Condition value')
        if base == 'platform':
            need(v in ('windows', 'linux', 'macos'), 'Platform must be windows, linux or macos')
        if op in ('gt', 'lt'):
            try:
                float(v)
            except ValueError:
                raise Error('Greater than and less than need a number') from None
        out.append({'field': f, 'op': op, 'value': v})
    return {'match': match, 'conditions': out}


def test(cond, dev, tags, values):
    f, op, v = cond['field'], cond['op'], cond['value']
    lv = v.lower()
    if f == 'platform':
        return (dev['platform'] == v) == (op == 'is')
    if f == 'os':
        short, detail = dev.get('os', '').lower(), dev.get('os_detail', '').lower()
        hit = (lv in short or lv in detail) if op in ('contains', 'not_contains') else short == lv
        return hit if op in ('contains', 'is') else not hit
    if f == 'name':
        hit = fnmatch.fnmatchcase(dev['name'].upper(), v.upper())
        return hit if op == 'matches' else not hit
    if f == 'tag':
        return (lv in tags) == (op == 'has')
    if f.startswith('field:') or f.startswith('client_field:'):
        have = values.get(f[6:], '') if f.startswith('field:') else values.get('client:' + f[13:], '')
        if op == 'empty':
            return have == ''
        if op == 'not_empty':
            return have != ''
        if op in ('gt', 'lt'):
            try:
                a, b = float(have), float(v)
            except ValueError:
                return False
            return a > b if op == 'gt' else a < b
        if op == 'contains':
            return lv in have.lower()
        return (have.lower() == lv) == (op == 'is')
    return False


def matches(rules, dev, tags, values):
    results = (test(x, dev, tags, values) for x in rules['conditions'])
    return all(results) if rules['match'] == 'all' else any(results)


def evaluate(c, rules, devs):
    names = [d['name'] for d in devs]
    tags, values = facts(c, names)
    return sorted(d['name'] for d in devs if matches(rules, d, tags.get(d['name'], set()), values.get(d['name'], {})))


# ---------------------------------------------------------------- reading

def _group_row(c, g, devs):
    rules = json.loads(g['rules']) if g['rules'] else None
    if g['kind'] == 'dynamic':
        members = evaluate(c, rules, devs) if rules else []
        missing = []
    else:
        listed = [r['host'] for r in c.execute('SELECT host FROM group_members WHERE group_id=? ORDER BY host', (g['id'],))]
        known = {d['name'] for d in devs}
        members = [h for h in listed if h in known] if devs else listed
        missing = [h for h in listed if h not in known] if devs else []
    return {'id': g['id'], 'name': g['name'], 'kind': g['kind'], 'description': g['description'], 'rules': rules,
            'members': members, 'missing': missing, 'updated': g['updated'], 'actor': g['actor']}


def _find(c, ref):
    if isinstance(ref, int) and not isinstance(ref, bool):
        return c.execute('SELECT * FROM groups WHERE id=?', (ref,)).fetchone()
    if isinstance(ref, str):
        if ref.isdigit():
            return c.execute('SELECT * FROM groups WHERE id=?', (int(ref),)).fetchone()
        return c.execute('SELECT * FROM groups WHERE name=?', (' '.join(ref.split()),)).fetchone()
    return None


def resolve(ref, devs=None):
    """Device names in a group (by id or name), sorted. Static groups list only devices still in the fleet.
    Raises Error for an unknown group."""
    devs = devices() if devs is None else devs
    with db() as c:
        g = _find(c, ref)
        need(g, 'Unknown group')
        return _group_row(c, g, devs)['members']


def groups_of(name, devs=None):
    """The groups a device belongs to: [{'id', 'name', 'kind'}]."""
    devs = devices() if devs is None else devs
    with db() as c:
        return [{'id': g['id'], 'name': g['name'], 'kind': g['kind']}
                for g in (_group_row(c, r, devs) for r in c.execute('SELECT * FROM groups ORDER BY name'))
                if name in g['members']]


def snapshot(devs=None):
    """Everything the console shows: tags, groups with members, field definitions, and per-device data."""
    devs = devices() if devs is None else devs
    with db() as c:
        groups = [_group_row(c, g, devs) for g in c.execute('SELECT * FROM groups ORDER BY name COLLATE NOCASE')]
        defs = field_defs(c)
        fields = [f for f in defs if f['scope'] == 'device']
        client_fields = [f for f in defs if f['scope'] == 'client']
        per = {}
        for r in c.execute('SELECT host, tag FROM device_tags ORDER BY tag COLLATE NOCASE'):
            per.setdefault(r['host'], {'tags': [], 'groups': [], 'fields': {}})['tags'].append(r['tag'])
        for r in c.execute('SELECT host, key, value FROM field_values'):
            per.setdefault(r['host'], {'tags': [], 'groups': [], 'fields': {}})['fields'][r['key']] = r['value']
        for g in groups:
            for h in g['members']:
                per.setdefault(h, {'tags': [], 'groups': [], 'fields': {}})['groups'].append(g['id'])
        counts = {r['tag'].lower(): r['n'] for r in c.execute('SELECT tag, count(*) AS n FROM device_tags GROUP BY tag COLLATE NOCASE')}
        tags = [{'name': r['name'], 'color': r['color'], 'count': counts.get(r['name'].lower(), 0)}
                for r in c.execute('SELECT * FROM tags ORDER BY name COLLATE NOCASE')]
        changes = [dict(r) for r in c.execute('SELECT ts, actor, summary FROM changes ORDER BY id DESC LIMIT 25')]
    return {'schema': 1, 'tags': tags, 'groups': groups, 'fields': fields, 'client_fields': client_fields, 'devices': per,
            'known': [d['name'] for d in devs], 'changes': changes}


def preview(rules, devs=None):
    devs = devices() if devs is None else devs
    with db() as c:
        types = {f['key']: (f['type'], f['scope']) for f in field_defs(c)}
        return evaluate(c, clean_rules(rules, types), devs)


# ---------------------------------------------------------------- changes

def _tag_name(c, name, create=False, actor=''):
    name = label(name, 32, 'Tag')
    need(TAG.fullmatch(name), 'A tag uses letters, digits, spaces and . _ : - (up to 32)')
    row = c.execute('SELECT name FROM tags WHERE name=?', (name,)).fetchone()
    if row:
        return row['name']
    need(create, 'Unknown tag: ' + name)
    need(c.execute('SELECT count(*) FROM tags').fetchone()[0] < MAX_TAGS, 'Tag limit reached (%d)' % MAX_TAGS)
    c.execute('INSERT INTO tags VALUES(?,?,?,?)', (name, 'slate', time.time(), actor))
    return name


def _field_value(f, v):
    if v is None or v == '':
        return ''
    need(isinstance(v, (str, int, float)) and not isinstance(v, bool), 'Invalid value for ' + f['label'])
    v = label(str(v), 500, f['label'], empty=True)
    t = f['type']
    if t == 'number':
        try:
            float(v)
        except ValueError:
            raise Error(f['label'] + ' must be a number') from None
    elif t == 'date':
        need(re.fullmatch(r'\d{4}-\d{2}-\d{2}', v), f['label'] + ' must be a date (YYYY-MM-DD)')
    elif t == 'yesno':
        need(v in ('yes', 'no'), f['label'] + ' must be yes or no')
    elif t == 'choice':
        choices = f['choices'] if isinstance(f['choices'], list) else json.loads(f['choices'] or '[]')
        need(v in choices, f['label'] + ': pick one of the listed choices')
    return v


def apply(action, d, actor):
    """Make one change requested by an administrator. d is the request body; returns a short result."""
    need(isinstance(d, dict), 'Invalid request')
    actor = label(actor, 120, 'Operator')
    with db(write=True) as c:
        if action == 'tag_save':
            old = d.get('old')
            name = label(d.get('name'), 32, 'Tag')
            need(TAG.fullmatch(name), 'A tag uses letters, digits, spaces and . _ : - (up to 32)')
            color = d.get('color', 'slate')
            need(color in COLORS, 'Unknown colour')
            if old:
                old = _tag_name(c, old)
                clash = c.execute('SELECT name FROM tags WHERE name=?', (name,)).fetchone()
                need(not clash or clash['name'].lower() == old.lower(), 'A tag with that name exists')
                c.execute('UPDATE tags SET name=?, color=? WHERE name=?', (name, color, old))
                c.execute('UPDATE device_tags SET tag=? WHERE tag=?', (name, old))
                _rename_rules(c, 'tag', old, name)
                log(c, actor, 'Changed tag %s' % (old if old == name else old + ' to ' + name))
            else:
                need(not c.execute('SELECT 1 FROM tags WHERE name=?', (name,)).fetchone(), 'A tag with that name exists')
                need(c.execute('SELECT count(*) FROM tags').fetchone()[0] < MAX_TAGS, 'Tag limit reached (%d)' % MAX_TAGS)
                c.execute('INSERT INTO tags VALUES(?,?,?,?)', (name, color, time.time(), actor))
                log(c, actor, 'Created tag ' + name)
            return {'name': name}
        if action == 'tag_delete':
            name = _tag_name(c, d.get('name'))
            used = _rule_users(c, 'tag', name)
            need(not used, 'Used by dynamic group rules: ' + ', '.join(used[:5]))
            c.execute('DELETE FROM device_tags WHERE tag=?', (name,))
            c.execute('DELETE FROM tags WHERE name=?', (name,))
            log(c, actor, 'Deleted tag ' + name)
            return {'ok': True}
        if action in ('tag_add', 'tag_remove'):
            hs = hosts(d.get('hosts'))
            need(hs, 'Pick at least one device')
            name = _tag_name(c, d.get('tag'), create=action == 'tag_add', actor=actor)
            if action == 'tag_add':
                c.executemany('INSERT OR IGNORE INTO device_tags VALUES(?,?)', [(h, name) for h in hs])
            else:
                c.executemany('DELETE FROM device_tags WHERE host=? AND tag=?', [(h, name) for h in hs])
            log(c, actor, '%s tag %s %s %s' % ('Added' if action == 'tag_add' else 'Removed', name,
                                               'to' if action == 'tag_add' else 'from', ', '.join(hs[:10]) + (' …' if len(hs) > 10 else '')))
            return {'ok': True}
        if action == 'group_save':
            gid = d.get('id')
            name = label(d.get('name'), 48, 'Group name')
            desc = label(d.get('description', ''), 200, 'Description', empty=True)
            kind = d.get('kind')
            need(kind in KINDS, 'A group is static or dynamic')
            types = {f['key']: (f['type'], f['scope']) for f in field_defs(c)}
            rules = clean_rules(d.get('rules'), types) if kind == 'dynamic' else None
            members = hosts(d.get('members', [])) if kind == 'static' else []
            clash = c.execute('SELECT id FROM groups WHERE name=?', (name,)).fetchone()
            now = time.time()
            if gid is not None:
                need(type(gid) is int and c.execute('SELECT 1 FROM groups WHERE id=?', (gid,)).fetchone(), 'Unknown group')
                need(not clash or clash['id'] == gid, 'A group with that name exists')
                c.execute('UPDATE groups SET name=?, kind=?, description=?, rules=?, updated=?, actor=? WHERE id=?',
                          (name, kind, desc, json.dumps(rules) if rules else None, now, actor, gid))
                log(c, actor, 'Changed group ' + name)
            else:
                need(not clash, 'A group with that name exists')
                need(c.execute('SELECT count(*) FROM groups').fetchone()[0] < MAX_GROUPS, 'Group limit reached (%d)' % MAX_GROUPS)
                gid = c.execute('INSERT INTO groups(name, kind, description, rules, created, updated, actor) VALUES(?,?,?,?,?,?,?)',
                                (name, kind, desc, json.dumps(rules) if rules else None, now, now, actor)).lastrowid
                log(c, actor, 'Created %s group %s' % (kind, name))
            c.execute('DELETE FROM group_members WHERE group_id=?', (gid,))
            c.executemany('INSERT INTO group_members VALUES(?,?)', [(gid, h) for h in members])
            return {'id': gid}
        if action == 'group_delete':
            g = _find(c, d.get('id'))
            need(g, 'Unknown group')
            c.execute('DELETE FROM groups WHERE id=?', (g['id'],))
            log(c, actor, 'Deleted group ' + g['name'])
            return {'ok': True}
        if action in ('group_add', 'group_remove'):
            g = _find(c, d.get('id'))
            need(g and g['kind'] == 'static', 'Only static groups take devices by hand')
            hs = hosts(d.get('hosts'))
            need(hs, 'Pick at least one device')
            if action == 'group_add':
                c.executemany('INSERT OR IGNORE INTO group_members VALUES(?,?)', [(g['id'], h) for h in hs])
            else:
                c.executemany('DELETE FROM group_members WHERE group_id=? AND host=?', [(g['id'], h) for h in hs])
            c.execute('UPDATE groups SET updated=?, actor=? WHERE id=?', (time.time(), actor, g['id']))
            log(c, actor, '%s %s %s group %s' % ('Added' if action == 'group_add' else 'Removed', ', '.join(hs[:10]),
                                                'to' if action == 'group_add' else 'from', g['name']))
            return {'ok': True}
        if action == 'field_save':
            key = d.get('key')
            need(isinstance(key, str) and KEY.fullmatch(key), 'A field key uses lower-case letters, digits and _ (up to 32)')
            lab = label(d.get('label'), 48, 'Field name')
            t = d.get('type')
            need(t in FIELD_TYPES, 'Unknown field type')
            choices = []
            if t == 'choice':
                raw = d.get('choices')
                need(isinstance(raw, list) and 1 <= len(raw) <= 40, 'A choice field needs between 1 and 40 choices')
                for x in raw:
                    x = label(x, 60, 'Choice')
                    if x not in choices:
                        choices.append(x)
            scope = d.get('scope', 'device')
            need(scope in SCOPES, 'A field is for devices or for clients')
            write = d.get('scripts_write', False)
            need(isinstance(write, bool), 'Invalid script setting')
            old = c.execute('SELECT * FROM fields WHERE key=?', (key,)).fetchone()
            if old:
                old = _field_def(old)
                need(old['type'] == t, 'The type of a field cannot change; make a new field instead')
                need(old['scope'] == scope, 'A device field cannot become a client field (or the other way); make a new field instead')
                c.execute('UPDATE fields SET label=?, choices=?, scripts_write=? WHERE key=?', (lab, json.dumps(choices) if choices else None, int(write), key))
                if t == 'choice':
                    table, who = ('field_values', 'host') if scope == 'device' else ('client_field_values', 'client')
                    gone = [r[0] for r in c.execute('SELECT %s, value FROM %s WHERE key=?' % (who, table), (key,)) if r[1] not in choices]
                    c.executemany('DELETE FROM %s WHERE %s=? AND key=?' % (table, who), [(h, key) for h in gone])
                log(c, actor, 'Changed %s field %s' % ('custom' if scope == 'device' else 'client', lab))
            else:
                need(c.execute('SELECT count(*) FROM fields').fetchone()[0] < MAX_FIELDS, 'Field limit reached (%d)' % MAX_FIELDS)
                pos = c.execute('SELECT coalesce(max(position), 0) + 1 FROM fields').fetchone()[0]
                c.execute('INSERT INTO fields(key, label, type, choices, position, created, actor, scope, scripts_write) VALUES(?,?,?,?,?,?,?,?,?)',
                          (key, lab, t, json.dumps(choices) if choices else None, pos, time.time(), actor, scope, int(write)))
                log(c, actor, 'Created %s field %s' % ('custom' if scope == 'device' else 'client', lab))
            return {'key': key}
        if action == 'field_delete':
            key = d.get('key')
            row = c.execute('SELECT * FROM fields WHERE key=?', (key,)).fetchone() if isinstance(key, str) else None
            need(row, 'Unknown field')
            used = _rule_users(c, 'field:' + key) + _rule_users(c, 'client_field:' + key)
            need(not used, 'Used by dynamic group rules: ' + ', '.join(used[:5]))
            c.execute('DELETE FROM fields WHERE key=?', (key,))
            log(c, actor, 'Deleted custom field ' + row['label'])
            return {'ok': True}
        if action == 'values_set':
            h = host(d.get('host'))
            set_values(c, 'device', h, d.get('values'), actor)
            log(c, actor, 'Changed custom fields of ' + h)
            return {'ok': True}
        if action == 'device_forget':
            # A device that left the fleet: drop its tags, values and static memberships.
            h = host(d.get('host'))
            for t in ('device_tags', 'field_values', 'group_members'):
                c.execute('DELETE FROM %s WHERE host=?' % t, (h,))
            log(c, actor, 'Removed ' + h + ' from groups, tags and custom fields')
            return {'ok': True}
    raise Error('Unknown action')


def set_values(c, scope, target, vals, actor, script=False):
    """Save field values of one device (target: its name) or one client (target: its id) inside a write transaction.
    An empty value clears the field. script=True: only fields that scripts may write. Returns the keys saved."""
    need(isinstance(vals, dict) and len(vals) <= MAX_FIELDS, 'Invalid values')
    defs = {f['key']: f for f in field_defs(c)}
    table, who = ('field_values', 'host') if scope == 'device' else ('client_field_values', 'client')
    now = time.time()
    for k, v in vals.items():
        f = defs.get(k)
        need(f and f['scope'] == scope, 'Unknown %s field: %s' % ('custom' if scope == 'device' else 'client', str(k)[:40]))
        need(not script or f['scripts_write'], f['label'] + ' cannot be written by scripts (Groups & tags > Custom fields)')
        v = _field_value(f, v)
        if v == '':
            c.execute('DELETE FROM %s WHERE %s=? AND key=?' % (table, who), (target, k))
        else:
            c.execute('INSERT INTO %s VALUES(?,?,?,?,?) ON CONFLICT(%s, key) DO UPDATE SET value=excluded.value, '
                      'updated=excluded.updated, actor=excluded.actor' % (table, who), (target, k, v, now, actor))
    return list(vals)


def _rule_users(c, field, value=None):
    """Names of dynamic groups with a condition on field (and, when given, that value)."""
    out = []
    for g in c.execute('SELECT name, rules FROM groups WHERE kind=?', ('dynamic',)):
        conds = json.loads(g['rules'] or '{"conditions": []}')['conditions']
        if any(x['field'] == field and (value is None or x['value'].lower() == value.lower()) for x in conds):
            out.append(g['name'])
    return out


def _rename_rules(c, base, old, new):
    for g in c.execute('SELECT id, rules FROM groups WHERE kind=?', ('dynamic',)).fetchall():
        r = json.loads(g['rules'] or 'null')
        if not r:
            continue
        hit = False
        for x in r['conditions']:
            if x['field'] == base and x['value'].lower() == old.lower():
                x['value'] = new
                hit = True
        if hit:
            c.execute('UPDATE groups SET rules=? WHERE id=?', (json.dumps(r), g['id']))


# ---------------------------------------------------------------- command line

def main(argv):
    if len(argv) >= 1 and argv[0] == 'list':
        for g in snapshot()['groups']:
            print('%4d  %-8s %4d  %s' % (g['id'], g['kind'], len(g['members']), g['name']))
        return 0
    if len(argv) == 2 and argv[0] == 'members':
        try:
            print('\n'.join(resolve(argv[1])))
        except Error as e:
            print(e, file=sys.stderr)
            return 1
        return 0
    if len(argv) == 2 and argv[0] == 'device':
        s = snapshot()
        d = s['devices'].get(argv[1].upper(), {'tags': [], 'groups': [], 'fields': {}})
        names = {g['id']: g['name'] for g in s['groups']}
        print('Tags:   ', ', '.join(d['tags']) or '—')
        print('Groups: ', ', '.join(names[i] for i in d['groups']) or '—')
        for f in s['fields']:
            print('%-8s %s' % (f['label'] + ':', d['fields'].get(f['key'], '—')))
        if s['client_fields']:
            cv = values_for(argv[1].upper())['client']
            for f in s['client_fields']:
                print('%-8s %s' % (f['label'] + ' (client):', cv.get(f['key'], '—')))
        return 0
    print(__doc__.split('Command line')[1].strip(), file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
