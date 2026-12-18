#!/usr/bin/env python3
"""HyperX RMM IT documentation (HX IT DOCS 1.0): knowledge base, client documents, checklists and a password vault.

Workspace > IT documentation keeps what technicians need to know about each client next to the devices they manage:

  Articles     The knowledge base (shared by every client: how-tos, standards, procedures) and client documents
               (one client: network layout, contacts, line-of-business apps, onboarding notes). Plain text with a few
               formatting marks (# headings, - lists, 1. steps, ``` code blocks), pinned and organised in folders, with
               tags and the last 20 earlier versions kept for restore.
  Checklists   Templates (shared or for one client) with up to 100 steps. Starting one makes a run for a client, and
               optionally a device: every tick is saved with who ticked it and when, so onboarding, offboarding or a
               server build can be handed over half-way.
  Passwords    Accounts per client (and optionally per device): title, user name, address, notes and the password,
               encrypted at rest. A password is shown only on request, to someone whose role allows it, and every
               reveal is written to the audit log before the value leaves the server. A rotation period marks
               passwords that are due for a change.

This vault is separate from the Script Library's secrets vault (hxvault): those secrets are used by scripts and can
never be read back by a person; these passwords exist to be read by technicians.

Who may do what (hxrbac, all device permissions so that a role limited to clients works its own clients' items)
  Reading articles, checklists and the password list (never the values): everyone who signs in, limited to their
  clients when their role is limited to clients. Shared items (no client) are visible to every role, except shared
  passwords, which only roles that cover every client see.
  IT documentation: write articles and checklists, start and tick checklist runs.
  Reveal passwords: show and copy a password (four-eyes approval can be required for it on Users > Roles).
  Manage passwords: add, change and delete passwords.
  Shared items (no client) can be changed only by roles that cover every client. A role limited to device groups
  works only on items tied to one of its devices.

Storage
  /var/lib/hyperx-rmm/itdocs/itdocs.sqlite3   (group hxops-itdocs, written by the dashboard)
  /etc/hyperx-rmm/itdocs/itdocs.key           (root:hxops-itdocs 0640, 32 random bytes in hex, made at install)
  Each password is encrypted with AES-256-CTR by openssl under its own key derived from the vault key and a random
  salt, and sealed with HMAC-SHA256 over its id, salt and ciphertext (hxvault.seal), so a changed, damaged or swapped
  value is refused. The store records which key it was made with. Both files are in the nightly self-backup, so anyone
  holding a backup archive and the backup key can read the passwords: guard the backup key accordingly.

Command line (run as root on the server; never shows a password):

    hxitdocs.py status       key present, key matches the store, number of items
    hxitdocs.py list         passwords: client, title, user name, last reveal (never values)
    hxitdocs.py check        decrypt every password and check its seal (exit code 1 when one fails)
"""
import contextlib, hashlib, json, os, pathlib, re, sqlite3, sys, time, urllib.parse
import hxshared

VERSION = '1.0.0'
DB = pathlib.Path(os.environ.get('HX_ITDOCS_DB', '/var/lib/hyperx-rmm/itdocs/itdocs.sqlite3'))
KEY = pathlib.Path(os.environ.get('HX_ITDOCS_KEY', '/etc/hyperx-rmm/itdocs/itdocs.key'))

HOST = re.compile(r'[A-Za-z0-9][A-Za-z0-9-]{0,62}\Z')
TAG = re.compile(r'[a-z0-9][a-z0-9._-]{0,31}\Z')
MAX_TITLE, MAX_BODY, MAX_FOLDER, MAX_TAGS = 160, 100000, 60, 12
MAX_ARTICLES, MAX_REVISIONS = 5000, 20
MAX_TEMPLATES, MAX_STEPS, MAX_STEP = 500, 100, 300
MAX_RUNS, MAX_OPEN_RUNS = 5000, 1000
MAX_PASSWORDS, MAX_SECRET, MAX_NOTES, MAX_URL = 10000, 1024, 4000, 2000

# Which permission each change needs (hxrbac.classify reads these).
REVEAL_ACTIONS = ('password_reveal',)
PASSWORD_ACTIONS = ('password_save', 'password_delete')
DOC_ACTIONS = ('article_save', 'article_delete', 'article_pin', 'article_restore', 'template_save', 'template_delete',
               'run_start', 'run_tick', 'run_delete')

SCHEMA = '''
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS articles(id INTEGER PRIMARY KEY, client INTEGER, folder TEXT NOT NULL DEFAULT '', title TEXT NOT NULL,
  body TEXT NOT NULL DEFAULT '', tags TEXT NOT NULL DEFAULT '[]', pinned INTEGER NOT NULL DEFAULT 0, created REAL NOT NULL,
  created_by TEXT NOT NULL, updated REAL NOT NULL, updated_by TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS articles_client ON articles(client);
CREATE TABLE IF NOT EXISTS revisions(id INTEGER PRIMARY KEY, article INTEGER NOT NULL REFERENCES articles(id) ON DELETE CASCADE,
  at REAL NOT NULL, actor TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS revisions_article ON revisions(article);
CREATE TABLE IF NOT EXISTS templates(id INTEGER PRIMARY KEY, client INTEGER, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
  steps TEXT NOT NULL, updated REAL NOT NULL, updated_by TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS runs(id INTEGER PRIMARY KEY, template INTEGER, client INTEGER NOT NULL, device TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL, steps TEXT NOT NULL, started REAL NOT NULL, started_by TEXT NOT NULL, updated REAL NOT NULL, finished REAL);
CREATE INDEX IF NOT EXISTS runs_client ON runs(client, finished);
CREATE TABLE IF NOT EXISTS passwords(id INTEGER PRIMARY KEY, client INTEGER, device TEXT NOT NULL DEFAULT '', title TEXT NOT NULL,
  username TEXT NOT NULL DEFAULT '', url TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '', salt BLOB, ct BLOB, mac BLOB,
  rotate_days INTEGER NOT NULL DEFAULT 0, changed REAL, created REAL NOT NULL, created_by TEXT NOT NULL, updated REAL NOT NULL,
  updated_by TEXT NOT NULL, revealed REAL, revealed_by TEXT, reveals INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS passwords_client ON passwords(client);
'''


class Error(ValueError):
    """A request that cannot be done; the message is safe to show to the person."""


def need(ok, message):
    if not ok:
        raise Error(message)


# ---------------------------------------------------------------- checking input

def line(v, limit, what, empty=False):
    need(isinstance(v, str), what + ' must be text')
    v = ' '.join(v.split())
    need(empty or v, what + ' is required')
    need(len(v) <= limit and v.isprintable(), what + ' is too long or has characters that are not allowed')
    return v


def block(v, limit, what):
    """Multi-line text: tabs and line breaks allowed, no other control characters."""
    need(isinstance(v, str), what + ' must be text')
    v = v.replace('\r\n', '\n').replace('\r', '\n').strip('\n')
    need(len(v) <= limit, '%s is longer than %d characters' % (what, limit))
    need(all(c in '\n\t' or (ord(c) >= 32 and ord(c) != 127 and not 0xD800 <= ord(c) <= 0xDFFF) for c in v),
         what + ' has characters that are not allowed')
    return v


def device_of(v):
    v = v or ''
    need(isinstance(v, str) and (not v or HOST.fullmatch(v)), 'Invalid device name')
    return v.upper()


def tags_of(v):
    if v in (None, ''):
        return []
    if isinstance(v, str):
        v = [t for t in re.split(r'[\s,]+', v) if t]
    need(isinstance(v, list) and all(isinstance(t, str) for t in v), 'Tags must be text')
    out = sorted({t.lower() for t in v})
    need(len(out) <= MAX_TAGS, 'Up to %d tags' % MAX_TAGS)
    need(all(TAG.fullmatch(t) for t in out), 'A tag uses letters, digits, . _ and - (up to 32)')
    return out


def url_of(v):
    v = (v or '').strip()
    if not v:
        return ''
    need(isinstance(v, str) and len(v) <= MAX_URL, 'The address is too long')
    need(not any(ord(c) < 33 or ord(c) == 127 for c in v) and '\\' not in v, 'The address has spaces or characters that are not allowed')
    try:
        u = urllib.parse.urlsplit(v)
    except ValueError:
        raise Error('Not a valid address') from None
    need(u.scheme in ('http', 'https', 'ssh', 'rdp') and u.hostname, 'Use an http://, https://, ssh:// or rdp:// address')
    need(u.username is None and u.password is None, 'Put the user name in its own field, not in the address')
    return v


def secret_of(v):
    need(isinstance(v, str) and 0 < len(v) <= MAX_SECRET, 'The password must be 1 to %d characters' % MAX_SECRET)
    need('\x00' not in v and '\n' not in v and '\r' not in v, 'The password has a character that is not allowed')
    return v


def ident(v, what):
    need(type(v) is int and v > 0, 'Unknown ' + what)
    return v


# ---------------------------------------------------------------- storage

@contextlib.contextmanager
def db(write=False):
    if not write and not DB.exists():
        c = sqlite3.connect(':memory:')   # nothing saved yet: an empty store answers every read
    else:
        old = os.umask(0o007)   # the folder is shared with the hxops-itdocs group (setgid)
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


# ---------------------------------------------------------------- the key and the cipher (hxvault's seal)

def load_key(path=None):
    path = pathlib.Path(path or KEY)
    try:
        raw = path.read_text().strip()
    except FileNotFoundError:
        raise Error('The password vault key is missing (%s). Restore it from a backup; see docs/IT-DOCS.md.' % path) from None
    except PermissionError:
        raise Error('The password vault key cannot be read by this service (%s)' % path) from None
    need(re.fullmatch(r'[0-9a-f]{64}', raw), 'The password vault key (%s) is damaged' % path)
    return bytes.fromhex(raw)


def key_id(key):
    return hashlib.sha256(b'hxitdocs-key-id\n' + key).hexdigest()[:16]


def _key_for(c, write=False):
    key = load_key()
    row = c.execute("SELECT value FROM meta WHERE key='key_id'").fetchone()
    if row:
        need(row['value'] == key_id(key), 'The password vault key does not belong to this store (was it restored without '
                                          'its key?). See docs/IT-DOCS.md.')
    elif write:
        c.execute("INSERT INTO meta VALUES('key_id', ?)", (key_id(key),))
    return key


def _label(pid):
    return 'itdocs-password-%d' % pid


def _seal(key, pid, value):
    import hxvault
    try:
        return hxvault.seal(key, _label(pid), value)
    except hxvault.Error as e:
        raise Error(str(e)) from None


def _unseal(key, row):
    import hxvault
    try:
        return hxvault.unseal(key, _label(row['id']), row['salt'], row['ct'], row['mac'])
    except hxvault.Error:
        raise Error('The stored password of "%s" is damaged or was changed outside HyperX RMM' % row['title']) from None


def pair_problem(key_path=None, db_path=None):
    """'' when the store at db_path opens with the key at key_path (or holds no password yet), else why not. Used by
    the self-backup after a restore."""
    db_path = pathlib.Path(db_path or DB)
    if not db_path.exists():
        return ''
    c = sqlite3.connect('file:%s?mode=ro' % db_path, uri=True, timeout=10)
    try:
        n = c.execute('SELECT count(*) FROM passwords WHERE ct IS NOT NULL').fetchone()[0]
        row = c.execute("SELECT value FROM meta WHERE key='key_id'").fetchone()
    except sqlite3.Error:
        return 'IT documentation: the store cannot be read'
    finally:
        c.close()
    if not n or not row:
        return ''
    try:
        key = load_key(key_path)
    except Error as e:
        return 'IT documentation: ' + str(e)
    return '' if row[0] == key_id(key) else 'IT documentation: the password vault key does not belong to the restored store'


# ---------------------------------------------------------------- who may change what

class Scope:
    """What a person may change. clients: ids (None: every client). device_ok: a check for named devices. groups:
    True for a role limited to device groups (it works only on items tied to one of its devices)."""
    def __init__(self, clients=None, device_ok=None, groups=False):
        self.clients, self.device_ok, self.groups = clients, device_ok or (lambda h: True), groups

    @property
    def whole(self):
        return self.clients is None and not self.groups

    def allows(self, client, device=''):
        try:
            self.check(client, device)
            return True
        except Error:
            return False

    def check(self, client, device=''):
        if client is None:
            need(self.whole, 'Shared items (no client) can be changed only by a role that covers every client')
            return
        need(self.clients is None or client in self.clients, 'Your role does not cover this client')
        if self.groups:
            need(device and self.device_ok(device), 'Your role is limited to device groups: it works only on items tied to one of its devices')
        elif device:
            need(self.device_ok(device), 'Your role does not cover the device %s' % device)


def scope_of(session):
    """The Scope of a signed-in session (hxrbac roles: a client limit and a device-group scope both apply)."""
    import hxrbac
    role = hxrbac.role_of(session)
    clients, groups = role.get('clients'), role.get('groups')
    ok = (lambda h: hxrbac.in_scope(role, [h])) if (groups is not None or clients is not None) else None
    return Scope(set(clients) if clients is not None else None, ok, groups is not None)


# ---------------------------------------------------------------- reading

def _clients():
    try:
        import hxclients
        snap = hxclients.snapshot()
        return {cl['id']: cl['name'] for cl in snap['clients']}, {h.upper(): v['client'] for h, v in snap['devices'].items()}
    except Exception:
        return {1: 'Default'}, {}


def _visible(client, clients, shared=True):
    """clients: ids the person sees (None: every client). Shared items (client None) are shown when shared is True."""
    if client is None:
        return shared
    return clients is None or client in clients


def _article(r, full=False):
    a = dict(r)
    a['tags'] = json.loads(a['tags'] or '[]')
    a['pinned'] = bool(a['pinned'])
    a['size'] = len(a['body'])
    if not full:
        a['excerpt'] = plain(a['body'][:600])[:240]
        del a['body']
    return a


def plain(text):
    """The text without its formatting marks (# headings, list markers, ``` fences, ** and backticks), on one line."""
    lines = [re.sub(r'^\s*(#{1,3}\s+|[-*]\s+|\d+[.)]\s+)', '', l) for l in text.split('\n') if not l.strip().startswith('```')]
    return ' '.join(' '.join(lines).replace('**', '').replace('`', '').split())


def _steps(raw):
    try:
        v = json.loads(raw)
        return v if isinstance(v, list) else []
    except ValueError:
        return []


def _run(r):
    d = dict(r)
    d['steps'] = _steps(d['steps'])
    d['done'] = sum(1 for s in d['steps'] if s.get('done'))
    d['total'] = len(d['steps'])
    return d


def _password(r, now):
    p = {k: r[k] for k in ('id', 'client', 'device', 'title', 'username', 'url', 'notes', 'rotate_days', 'changed', 'created',
                           'created_by', 'updated', 'updated_by', 'revealed', 'revealed_by', 'reveals')}
    p['has_password'] = r['ct'] is not None
    p['due'] = bool(p['rotate_days'] and p['changed'] and now - p['changed'] > p['rotate_days'] * 86400)
    return p


def snapshot(clients=None, article=None, run=None, reveal=None, edit=None, docs=None, now=None):
    """Everything the IT documentation page shows (never a password). clients: ids the person sees (None: every
    client). article / run: also return that article's body and versions / that run's steps. reveal, edit, docs: the
    person's Scope for each permission (None: not held), used to mark what they may do with each item."""
    now = now or time.time()
    names, devices = _clients()
    mark = lambda s, cl, dev='': bool(s) and s.allows(cl, dev)
    with db() as c:
        arts = [_article(r) for r in c.execute('SELECT * FROM articles ORDER BY pinned DESC, folder COLLATE NOCASE, title COLLATE NOCASE')
                if _visible(r['client'], clients)]
        for a in arts:
            a['can_edit'] = mark(docs, a['client'])
        tpls = []
        for r in c.execute('SELECT * FROM templates ORDER BY name COLLATE NOCASE'):
            if _visible(r['client'], clients):
                t = dict(r, steps=_steps(r['steps']))
                t['can_edit'] = mark(docs, t['client'])
                tpls.append(t)
        runs = []
        for r in c.execute('SELECT * FROM runs ORDER BY finished IS NOT NULL, updated DESC LIMIT %d' % MAX_OPEN_RUNS):
            if _visible(r['client'], clients, shared=False):
                x = _run(r)
                x['can_work'] = mark(docs, x['client'], x['device'])
                if run != x['id']:
                    x.pop('steps')
                runs.append(x)
        pws = []
        for r in c.execute('SELECT * FROM passwords ORDER BY title COLLATE NOCASE'):
            if _visible(r['client'], clients, shared=clients is None):
                p = _password(r, now)
                p['can_reveal'] = mark(reveal, p['client'], p['device']) and p['has_password']
                p['can_edit'] = mark(edit, p['client'], p['device'])
                pws.append(p)
        out = {'schema': 1, 'version': VERSION, 'now': now, 'articles': arts, 'templates': tpls, 'runs': runs, 'passwords': pws,
               'clients': [{'id': k, 'name': v} for k, v in names.items() if clients is None or k in clients],
               'devices': {h: cl for h, cl in devices.items() if clients is None or cl in clients},
               'folders': sorted({a['folder'] for a in arts if a['folder']}, key=str.lower),
               'counts': {'articles': len(arts), 'templates': len(tpls), 'open_runs': sum(1 for x in runs if not x['finished']),
                          'passwords': len(pws), 'due': sum(1 for p in pws if p['due'])}}
        if article is not None:
            r = c.execute('SELECT * FROM articles WHERE id=?', (article,)).fetchone()
            if r and _visible(r['client'], clients):
                a = _article(r, full=True)
                a['can_edit'] = mark(docs, a['client'])
                a['revisions'] = [dict(x) for x in c.execute('SELECT id, at, actor, title, length(body) size FROM revisions WHERE article=? '
                                                               'ORDER BY at DESC, id DESC', (article,))]
                out['article'] = a
        if run is not None:
            r = c.execute('SELECT * FROM runs WHERE id=?', (run,)).fetchone()
            if r and _visible(r['client'], clients, shared=False):
                x = _run(r)
                x['can_work'] = mark(docs, x['client'], x['device'])
                out['run'] = x
    return out


def search(q, clients=None, limit=50):
    """Articles whose title, folder, tags or text contain every word of q (case-insensitive)."""
    words = [w.lower() for w in str(q or '').split()][:8]
    if not words:
        return []
    out = []
    with db() as c:
        for r in c.execute('SELECT * FROM articles ORDER BY updated DESC'):
            if not _visible(r['client'], clients):
                continue
            hay = ' '.join((r['title'], r['folder'], r['tags'], r['body'])).lower()
            if all(w in hay for w in words):
                a = _article(r)
                i = r['body'].lower().find(words[0])
                if i > 80:
                    a['excerpt'] = '…' + plain(r['body'][i - 60:i + 180])
                out.append(a)
                if len(out) >= limit:
                    break
    return out


# ---------------------------------------------------------------- changing

def _client_ref(v, names, shared_ok=True):
    if v in (None, '') and shared_ok:
        return None
    need(type(v) is int and v in names, 'Choose a client' if v in (None, '') else 'Unknown client')
    return v


def _row(c, table, rid, what):
    r = c.execute('SELECT * FROM %s WHERE id=?' % table, (ident(rid, what),)).fetchone()
    need(r, 'Unknown ' + what)
    return r


def _device_client(device, client, devices):
    if device:
        need(client is not None, 'A shared item cannot be tied to a device; choose the device\'s client')
        need(devices.get(device, 1) == client, 'The device %s belongs to another client' % device)


def _steps_from(v):
    if isinstance(v, str):
        v = [s for s in v.split('\n')]
    need(isinstance(v, list), 'Steps must be a list')
    out = [line(s, MAX_STEP, 'A step') for s in v if isinstance(s, str) and s.strip()]
    need(len(out) == len([s for s in v if not isinstance(s, str) or s.strip()]), 'Every step must be text')
    need(1 <= len(out) <= MAX_STEPS, 'A checklist has 1 to %d steps' % MAX_STEPS)
    return out


def apply(action, d, actor, scope=None, now=None, audit=None):
    """One change from the IT documentation page. scope: what the person may touch (Scope; None: everything).
    audit(password_row) must confirm the reveal record before a password is returned (default: hxaudit)."""
    need(isinstance(d, dict), 'Invalid request')
    actor = line(actor, 160, 'Operator')
    scope = scope or Scope()
    now = now or time.time()
    names, devices = _clients()
    if action == 'password_reveal':
        # Read and decrypt outside a write transaction: the audit record below may take a few seconds.
        with db() as c:
            r = _row(c, 'passwords', d.get('id'), 'password')
            scope.check(r['client'], r['device'])
            need(r['ct'] is not None, 'No password is stored for "%s"' % r['title'])
            value = _unseal(_key_for(c), r)
            row = dict(r)
        # The audit log must confirm the record before the value leaves the server.
        need((audit or _audit)(actor, row, names), 'The audit log did not confirm the reveal, so the password was not shown. '
                                                   'Check hxaudit.service.')
        with db(write=True) as c:
            c.execute('UPDATE passwords SET revealed=?, revealed_by=?, reveals=reveals+1 WHERE id=?', (now, actor, row['id']))
        return {'id': row['id'], 'password': value}
    with db(write=True) as c:
        # ---- articles
        if action == 'article_save':
            client = _client_ref(d.get('client'), names)
            scope.check(client)
            title = line(d.get('title'), MAX_TITLE, 'Title')
            body = block(d.get('body') or '', MAX_BODY, 'Text')
            folder = line(d.get('folder') or '', MAX_FOLDER, 'Folder', empty=True)
            tags = json.dumps(tags_of(d.get('tags')))
            if d.get('id') is None:
                need(c.execute('SELECT count(*) FROM articles').fetchone()[0] < MAX_ARTICLES, 'The knowledge base is full (%d articles)' % MAX_ARTICLES)
                aid = c.execute('INSERT INTO articles(client, folder, title, body, tags, pinned, created, created_by, updated, updated_by) '
                                'VALUES(?,?,?,?,?,?,?,?,?,?)', (client, folder, title, body, tags, int(bool(d.get('pinned'))), now, actor, now, actor)).lastrowid
                return {'id': aid}
            r = _row(c, 'articles', d.get('id'), 'article')
            scope.check(r['client'])
            if r['title'] != title or r['body'] != body:
                c.execute('INSERT INTO revisions(article, at, actor, title, body) VALUES(?,?,?,?,?)', (r['id'], r['updated'], r['updated_by'], r['title'], r['body']))
                c.execute('DELETE FROM revisions WHERE article=? AND id NOT IN (SELECT id FROM revisions WHERE article=? ORDER BY at DESC, id DESC LIMIT ?)',
                          (r['id'], r['id'], MAX_REVISIONS))
            c.execute('UPDATE articles SET client=?, folder=?, title=?, body=?, tags=?, updated=?, updated_by=? WHERE id=?',
                      (client, folder, title, body, tags, now, actor, r['id']))
            return {'id': r['id']}
        if action == 'article_pin':
            r = _row(c, 'articles', d.get('id'), 'article')
            scope.check(r['client'])
            c.execute('UPDATE articles SET pinned=? WHERE id=?', (int(bool(d.get('pinned'))), r['id']))
            return {'id': r['id']}
        if action == 'article_restore':
            r = _row(c, 'articles', d.get('id'), 'article')
            scope.check(r['client'])
            v = c.execute('SELECT * FROM revisions WHERE id=? AND article=?', (ident(d.get('revision'), 'version'), r['id'])).fetchone()
            need(v, 'Unknown version')
            c.execute('INSERT INTO revisions(article, at, actor, title, body) VALUES(?,?,?,?,?)', (r['id'], r['updated'], r['updated_by'], r['title'], r['body']))
            c.execute('UPDATE articles SET title=?, body=?, updated=?, updated_by=? WHERE id=?', (v['title'], v['body'], now, actor, r['id']))
            c.execute('DELETE FROM revisions WHERE article=? AND id NOT IN (SELECT id FROM revisions WHERE article=? ORDER BY at DESC, id DESC LIMIT ?)',
                      (r['id'], r['id'], MAX_REVISIONS))
            return {'id': r['id']}
        if action == 'article_delete':
            r = _row(c, 'articles', d.get('id'), 'article')
            scope.check(r['client'])
            c.execute('DELETE FROM articles WHERE id=?', (r['id'],))
            return {'ok': True}
        # ---- checklist templates
        if action == 'template_save':
            client = _client_ref(d.get('client'), names)
            scope.check(client)
            name = line(d.get('name'), MAX_TITLE, 'Checklist name')
            desc = line(d.get('description') or '', 500, 'Description', empty=True)
            steps = json.dumps(_steps_from(d.get('steps')))
            if d.get('id') is None:
                need(c.execute('SELECT count(*) FROM templates').fetchone()[0] < MAX_TEMPLATES, 'Up to %d checklists' % MAX_TEMPLATES)
                return {'id': c.execute('INSERT INTO templates(client, name, description, steps, updated, updated_by) VALUES(?,?,?,?,?,?)',
                                        (client, name, desc, steps, now, actor)).lastrowid}
            r = _row(c, 'templates', d.get('id'), 'checklist')
            scope.check(r['client'])
            c.execute('UPDATE templates SET client=?, name=?, description=?, steps=?, updated=?, updated_by=? WHERE id=?',
                      (client, name, desc, steps, now, actor, r['id']))
            return {'id': r['id']}
        if action == 'template_delete':
            r = _row(c, 'templates', d.get('id'), 'checklist')
            scope.check(r['client'])
            c.execute('DELETE FROM templates WHERE id=?', (r['id'],))   # runs keep their own copy of the steps
            return {'ok': True}
        # ---- checklist runs
        if action == 'run_start':
            t = _row(c, 'templates', d.get('template'), 'checklist')
            device = device_of(d.get('device'))
            client = d.get('client')
            if client in (None, '') and device:
                client = devices.get(device, 1)
            client = _client_ref(client, names, shared_ok=False)
            need(t['client'] is None or t['client'] == client, 'That checklist belongs to another client')
            _device_client(device, client, devices)
            scope.check(client, device)
            title = line(d.get('title') or t['name'], MAX_TITLE, 'Title')
            steps = json.dumps([{'text': s, 'done': False, 'by': '', 'at': None} for s in _steps(t['steps'])])
            # Keep the store bounded: the oldest finished runs go first.
            n = c.execute('SELECT count(*) FROM runs').fetchone()[0]
            if n >= MAX_RUNS:
                c.execute('DELETE FROM runs WHERE id IN (SELECT id FROM runs WHERE finished IS NOT NULL ORDER BY finished LIMIT ?)', (n - MAX_RUNS + 1,))
                need(c.execute('SELECT count(*) FROM runs').fetchone()[0] < MAX_RUNS, 'Too many open checklists; finish or delete some first')
            rid = c.execute('INSERT INTO runs(template, client, device, title, steps, started, started_by, updated) VALUES(?,?,?,?,?,?,?,?)',
                            (t['id'], client, device, title, steps, now, actor, now)).lastrowid
            return {'id': rid}
        if action == 'run_tick':
            r = _row(c, 'runs', d.get('id'), 'checklist run')
            scope.check(r['client'], r['device'])
            steps = _steps(r['steps'])
            i = d.get('step')
            need(type(i) is int and 0 <= i < len(steps), 'Unknown step')
            done = bool(d.get('done'))
            steps[i] = {'text': steps[i].get('text', ''), 'done': done, 'by': actor if done else '', 'at': now if done else None}
            finished = now if all(s.get('done') for s in steps) else None
            c.execute('UPDATE runs SET steps=?, updated=?, finished=? WHERE id=?', (json.dumps(steps), now, finished, r['id']))
            return {'id': r['id'], 'finished': finished}
        if action == 'run_delete':
            r = _row(c, 'runs', d.get('id'), 'checklist run')
            scope.check(r['client'], r['device'])
            c.execute('DELETE FROM runs WHERE id=?', (r['id'],))
            return {'ok': True}
        # ---- passwords
        if action == 'password_save':
            client = _client_ref(d.get('client'), names)
            device = device_of(d.get('device'))
            _device_client(device, client, devices)
            scope.check(client, device)
            title = line(d.get('title'), MAX_TITLE, 'Title')
            user = line(d.get('username') or '', 200, 'User name', empty=True)
            url = url_of(d.get('url'))
            notes = block(d.get('notes') or '', MAX_NOTES, 'Notes')
            rotate = d.get('rotate_days') or 0
            need(type(rotate) is int and 0 <= rotate <= 3650, 'Rotation is 0 (never) to 3650 days')
            value = d.get('password')
            value = None if value in (None, '') else secret_of(value)
            if d.get('id') is None:
                need(value is not None, 'Enter the password')
                need(c.execute('SELECT count(*) FROM passwords').fetchone()[0] < MAX_PASSWORDS, 'The vault is full (%d passwords)' % MAX_PASSWORDS)
                key = _key_for(c, True)
                pid = c.execute('INSERT INTO passwords(client, device, title, username, url, notes, rotate_days, changed, created, created_by, '
                                'updated, updated_by) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',
                                (client, device, title, user, url, notes, rotate, now, now, actor, now, actor)).lastrowid
                salt, ct, mac = _seal(key, pid, value)
                c.execute('UPDATE passwords SET salt=?, ct=?, mac=? WHERE id=?', (salt, ct, mac, pid))
                return {'id': pid, 'created': True}
            r = _row(c, 'passwords', d.get('id'), 'password')
            scope.check(r['client'], r['device'])
            c.execute('UPDATE passwords SET client=?, device=?, title=?, username=?, url=?, notes=?, rotate_days=?, updated=?, updated_by=? WHERE id=?',
                      (client, device, title, user, url, notes, rotate, now, actor, r['id']))
            if value is not None:
                salt, ct, mac = _seal(_key_for(c, True), r['id'], value)
                c.execute('UPDATE passwords SET salt=?, ct=?, mac=?, changed=? WHERE id=?', (salt, ct, mac, now, r['id']))
            return {'id': r['id'], 'created': False, 'changed': value is not None}
        if action == 'password_delete':
            r = _row(c, 'passwords', d.get('id'), 'password')
            scope.check(r['client'], r['device'])
            c.execute('DELETE FROM passwords WHERE id=?', (r['id'],))
            return {'ok': True}
    raise Error('Unknown action')


def _audit(actor, row, names):
    import hxaudit
    user, _, client = actor.partition(' @ ')
    detail = {'id': row['id'], 'client': names.get(row['client'], 'shared' if row['client'] is None else '#%s' % row['client']),
              'device': row['device'], 'username': row['username']}
    return isinstance(hxaudit.record('ops', 'itdocs.password_reveal', user, client, row['title'], 'ok', detail, wait=True), int)


# ---------------------------------------------------------------- command line

def status():
    out = {'key': False, 'matches': None, 'articles': 0, 'templates': 0, 'runs': 0, 'passwords': 0, 'problem': ''}
    try:
        key = load_key()
        out['key'] = True
    except Error as e:
        key = None
        out['problem'] = str(e)
    with db() as c:
        for t in ('articles', 'templates', 'runs', 'passwords'):
            out[t] = c.execute('SELECT count(*) FROM %s' % t).fetchone()[0]
        row = c.execute("SELECT value FROM meta WHERE key='key_id'").fetchone()
    if key and row:
        out['matches'] = row['value'] == key_id(key)
        if not out['matches']:
            out['problem'] = 'The password vault key does not belong to this store (restored without its key?)'
    return out


def check():
    """[(id, title, problem)] for every password that cannot be decrypted."""
    bad = []
    with db() as c:
        rows = c.execute('SELECT * FROM passwords WHERE ct IS NOT NULL ORDER BY id').fetchall()
        if not rows:
            return bad
        key = _key_for(c)
        for r in rows:
            try:
                _unseal(key, r)
            except Error as e:
                bad.append((r['id'], r['title'], str(e)))
    return bad


def main(argv):
    here = str(pathlib.Path(__file__).resolve().parent)   # python3 -I leaves the script's folder out: hxvault, hxclients
    if here not in sys.path:
        sys.path.append(here)
    cmd = argv[1] if len(argv) > 1 else 'status'
    if cmd == 'status':
        s = status()
        print('Key:        %s' % ('present' if s['key'] else 'MISSING'))
        print('Key match:  %s' % {None: 'nothing encrypted yet', True: 'yes', False: 'NO'}[s['matches']])
        print('Articles: %d  Checklists: %d  Runs: %d  Passwords: %d' % (s['articles'], s['templates'], s['runs'], s['passwords']))
        if s['problem']:
            print('Problem:    ' + s['problem'])
        return 1 if s['problem'] else 0
    if cmd == 'list':
        names, _ = _clients()
        with db() as c:
            for r in c.execute('SELECT * FROM passwords ORDER BY client, title COLLATE NOCASE'):
                cl = 'shared' if r['client'] is None else names.get(r['client'], '#%d' % r['client'])
                seen = time.strftime('%Y-%m-%d %H:%M', time.localtime(r['revealed'])) + ' by ' + r['revealed_by'] if r['revealed'] else 'never revealed'
                print('%5d  %-20s %-40s %-24s %s' % (r['id'], cl[:20], r['title'][:40], r['username'][:24], seen))
        return 0
    if cmd == 'check':
        try:
            bad = check()
        except Error as e:
            print(e)
            return 1
        for pid, title, why in bad:
            print('%d %s: %s' % (pid, title, why))
        print('All passwords decrypt and their seals hold.' if not bad else '%d password(s) failed' % len(bad))
        return 1 if bad else 0
    print(__doc__.split('Command line')[1].strip())
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
