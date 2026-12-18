#!/usr/bin/env python3
"""HyperX RMM device documentation: notes, runbooks, links and attachments per device.

One SQLite file (/var/lib/hyperx-rmm/docs/docs.sqlite3, folder shared with the dashboard through group hxops-docs)
holds, for each device name:

  entries      a note (free text), a runbook (numbered steps) or a link (http or https address)
  attachments  files up to 10 MB each (configuration exports, diagrams, warranty PDFs, ...)

The dashboard shows them on the device page (Documentation tab). Administrators change them; Read-only users can read
them and download attachments. Every change is written to the audit log by the dashboard. Text is always shown as
text (never as HTML) and attachments are always downloaded, never opened in the console, so a document cannot run
code in an administrator's browser.

Command line (run as root on the server):

    hxdocs.py list HOST          entries and attachments of one device
    hxdocs.py hosts              devices that have documentation
"""
from contextlib import contextmanager
import hashlib, json, os, pathlib, re, sqlite3, sys, time, urllib.parse
import hxshared

DB = pathlib.Path(os.environ.get('HX_DOCS_DB', '/var/lib/hyperx-rmm/docs/docs.sqlite3'))

HOST = re.compile(r'[A-Z0-9][A-Z0-9-]{0,62}\Z')
KINDS = ('note', 'runbook', 'link')
MAX_TITLE, MAX_BODY, MAX_STEP, MAX_STEPS, MAX_URL = 120, 20000, 1000, 60, 2000
MAX_ENTRIES = 200                       # per device
MAX_FILE = 10 * 1024 * 1024             # per attachment
MAX_FILES = 50                          # per device
MAX_TOTAL = 1024 * 1024 * 1024          # all attachments on the server
FILENAME = re.compile(r'[^\\/:*?"<>|\x00-\x1f\x7f]{1,120}\Z')


class Error(ValueError):
    """A request that cannot be saved; the message is safe to show to the person."""


def need(ok, message):
    if not ok:
        raise Error(message)


def host(v):
    need(isinstance(v, str) and HOST.fullmatch(v), 'Invalid device name')
    return v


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


def url(v):
    need(isinstance(v, str) and 0 < len(v.strip()) <= MAX_URL, 'Address is required (up to %d characters)' % MAX_URL)
    v = v.strip()
    need(not any(ord(c) < 33 or ord(c) == 127 for c in v) and '\\' not in v, 'The address has spaces or characters that are not allowed')
    try:
        u = urllib.parse.urlsplit(v)
    except ValueError:
        raise Error('Not a valid address') from None
    need(u.scheme in ('http', 'https') and u.hostname, 'Use an http:// or https:// address')
    need(not u.username and not u.password, 'Do not put a user name or password in a link; keep them in the secrets vault')
    return v


def filename(v):
    need(isinstance(v, str), 'A file name is required')
    v = v.strip().rsplit('/', 1)[-1].rsplit('\\', 1)[-1].strip()
    need(v not in ('', '.', '..') and FILENAME.fullmatch(v), 'File names use up to 120 characters, without \\ / : * ? " < > |')
    return v


# ---------------------------------------------------------------- storage

SCHEMA = '''
CREATE TABLE IF NOT EXISTS entries(id INTEGER PRIMARY KEY, host TEXT NOT NULL, kind TEXT NOT NULL, title TEXT NOT NULL,
  body TEXT NOT NULL DEFAULT '', url TEXT NOT NULL DEFAULT '', pinned INTEGER NOT NULL DEFAULT 0,
  created REAL NOT NULL, created_by TEXT NOT NULL, updated REAL NOT NULL, updated_by TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS entries_host ON entries(host);
CREATE TABLE IF NOT EXISTS attachments(id INTEGER PRIMARY KEY, host TEXT NOT NULL, name TEXT NOT NULL, size INTEGER NOT NULL,
  sha256 TEXT NOT NULL, note TEXT NOT NULL DEFAULT '', data BLOB NOT NULL, created REAL NOT NULL, created_by TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS attachments_host ON attachments(host);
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


def _entry(r):
    d = {k: r[k] for k in ('id', 'kind', 'title', 'created', 'created_by', 'updated', 'updated_by')}
    d['pinned'] = bool(r['pinned'])
    if r['kind'] == 'runbook':
        d['steps'] = json.loads(r['body'] or '[]')
    elif r['kind'] == 'link':
        d['url'] = r['url']
        d['body'] = r['body']
    else:
        d['body'] = r['body']
    return d


# ---------------------------------------------------------------- reading

def device(name):
    """Everything on one device page: entries (pinned first, newest first) and attachment details (no data)."""
    name = host(name)
    with db() as c:
        entries = [_entry(r) for r in c.execute('SELECT * FROM entries WHERE host=? ORDER BY pinned DESC, updated DESC', (name,))]
        files = [dict(r) for r in c.execute('SELECT id, name, size, sha256, note, created, created_by FROM attachments '
                                            'WHERE host=? ORDER BY created DESC', (name,))]
    return {'host': name, 'entries': entries, 'attachments': files,
            'limits': {'file': MAX_FILE, 'files': MAX_FILES, 'body': MAX_BODY, 'steps': MAX_STEPS}}


def counts():
    """{host: number of entries and attachments}, for the All devices list."""
    out = {}
    with db() as c:
        for t in ('entries', 'attachments'):
            for r in c.execute('SELECT host, count(*) AS n FROM %s GROUP BY host' % t):
                out[r['host']] = out.get(r['host'], 0) + r['n']
    return out


def attachment(name, aid):
    """(file name, bytes) of one attachment."""
    name = host(name)
    need(type(aid) is int and aid > 0, 'Invalid attachment')
    with db() as c:
        r = c.execute('SELECT name, data FROM attachments WHERE host=? AND id=?', (name, aid)).fetchone()
    need(r, 'Attachment not found')
    return r['name'], bytes(r['data'])


# ---------------------------------------------------------------- changes

def _fields(kind, d):
    title = line(d.get('title'), MAX_TITLE, 'Title')
    body, link = '', ''
    if kind == 'note':
        body = block(d.get('body', ''), MAX_BODY, 'Note')
        need(body.strip(), 'The note is empty')
    elif kind == 'runbook':
        steps = d.get('steps')
        need(isinstance(steps, list) and 1 <= len(steps) <= MAX_STEPS, 'A runbook needs between 1 and %d steps' % MAX_STEPS)
        steps = [block(s, MAX_STEP, 'Step %d' % (i + 1)) for i, s in enumerate(steps)]
        steps = [s for s in steps if s.strip()]
        need(steps, 'A runbook needs at least one step')
        body = json.dumps(steps, ensure_ascii=False)
    else:
        link = url(d.get('url'))
        body = line(d.get('body', ''), 300, 'Description', empty=True)
    return title, body, link


def apply(action, d, actor):
    """Make one change requested by an administrator. d is the request body; returns a short result."""
    need(isinstance(d, dict), 'Invalid request')
    actor = line(actor, 120, 'Operator')
    name = host(d.get('host'))
    now = time.time()
    with db(write=True) as c:
        if action == 'entry_save':
            eid = d.get('id')
            if eid is None:
                kind = d.get('kind')
                need(kind in KINDS, 'Choose a note, a runbook or a link')
                need(c.execute('SELECT count(*) FROM entries WHERE host=?', (name,)).fetchone()[0] < MAX_ENTRIES,
                     'This device already has %d documents' % MAX_ENTRIES)
                title, body, link = _fields(kind, d)
                eid = c.execute('INSERT INTO entries(host, kind, title, body, url, pinned, created, created_by, updated, updated_by) '
                                'VALUES(?,?,?,?,?,?,?,?,?,?)', (name, kind, title, body, link, int(d.get('pinned') is True),
                                                               now, actor, now, actor)).lastrowid
            else:
                need(type(eid) is int, 'Invalid document')
                row = c.execute('SELECT kind FROM entries WHERE id=? AND host=?', (eid, name)).fetchone()
                need(row, 'Document not found (someone may have deleted it)')
                title, body, link = _fields(row['kind'], d)
                c.execute('UPDATE entries SET title=?, body=?, url=?, pinned=?, updated=?, updated_by=? WHERE id=?',
                          (title, body, link, int(d.get('pinned') is True), now, actor, eid))
            return {'id': eid}
        if action == 'entry_pin':
            eid = d.get('id')
            need(type(eid) is int and c.execute('UPDATE entries SET pinned=? WHERE id=? AND host=?',
                                                (int(d.get('pinned') is True), eid, name)).rowcount == 1, 'Document not found')
            return {'ok': True}
        if action == 'entry_delete':
            eid = d.get('id')
            need(type(eid) is int and c.execute('DELETE FROM entries WHERE id=? AND host=?', (eid, name)).rowcount == 1,
                 'Document not found')
            return {'ok': True}
        if action == 'attachment_delete':
            aid = d.get('id')
            need(type(aid) is int and c.execute('DELETE FROM attachments WHERE id=? AND host=?', (aid, name)).rowcount == 1,
                 'Attachment not found')
            return {'ok': True}
        if action == 'device_forget':
            c.execute('DELETE FROM entries WHERE host=?', (name,))
            c.execute('DELETE FROM attachments WHERE host=?', (name,))
            return {'ok': True}
    raise Error('Unknown action')


def upload(name, fname, data, actor, note=''):
    """Store one attachment; returns its id."""
    name, fname = host(name), filename(fname)
    actor = line(actor, 120, 'Operator')
    note = line(note, 200, 'Description', empty=True)
    need(isinstance(data, (bytes, bytearray)) and data, 'The file is empty')
    need(len(data) <= MAX_FILE, 'Attachments can be up to %d MB' % (MAX_FILE // (1024 * 1024)))
    with db(write=True) as c:
        need(c.execute('SELECT count(*) FROM attachments WHERE host=?', (name,)).fetchone()[0] < MAX_FILES,
             'This device already has %d attachments' % MAX_FILES)
        total = c.execute('SELECT coalesce(sum(size), 0) FROM attachments').fetchone()[0]
        need(total + len(data) <= MAX_TOTAL, 'Attachment storage is full (1 GB); delete old attachments first')
        return c.execute('INSERT INTO attachments(host, name, size, sha256, note, data, created, created_by) VALUES(?,?,?,?,?,?,?,?)',
                         (name, fname, len(data), hashlib.sha256(data).hexdigest(), note, bytes(data), time.time(), actor)).lastrowid


# ---------------------------------------------------------------- command line

def main(argv):
    if argv == ['hosts']:
        for h, n in sorted(counts().items()):
            print('%-40s %d' % (h, n))
        return 0
    if len(argv) == 2 and argv[0] == 'list':
        try:
            d = device(argv[1].upper())
        except Error as e:
            print(e, file=sys.stderr)
            return 1
        for e in d['entries']:
            print('%-8s %s%s' % (e['kind'], e['title'], '  (pinned)' if e['pinned'] else ''))
        for a in d['attachments']:
            print('%-8s %s  %d bytes  sha256 %s' % ('file', a['name'], a['size'], a['sha256'][:16]))
        return 0
    print(__doc__.split('Command line')[1].strip(), file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
