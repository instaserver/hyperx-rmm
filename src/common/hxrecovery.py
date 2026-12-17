#!/usr/bin/env python3
"""HX ENDPOINT SECURITY 1.0.0: disk encryption recovery keys (BitLocker, FileVault, LUKS), kept encrypted on the server.

What it keeps
  * BitLocker recovery passwords, read from Windows devices by the Remote service (endpoint_security.py) over the
    agent's signed PowerShell channel: by hand from the device page, and by itself once a day for every Windows
    device that reports BitLocker on and has no current key here (Settings: endpoint-security.json).
  * FileVault personal recovery keys and LUKS passphrases or recovery keys, typed in by an administrator.
  A key that is no longer on the device (the protector was removed or rotated) is kept as "previous": an old backup
  image or a disk swapped from another machine may still need it. Only an Administrator can delete a key.

Who sees a key
  Listing shows the device, volume, kind, protector ID and dates, never the key. Revealing one key needs the
  "Show recovery keys" permission (four-eyes approvable) on that device, and is written to the audit log
  (remote/security.keys.reveal) before the key is released; when the audit log does not confirm it, the key is not
  released.

Storage
  The secrets vault's key (/etc/hyperx-rmm/vault/vault.key, hxremote-native, 0600) and cipher (hxvault.seal: AES-256-CTR
  by openssl under a per-key derived key, HMAC-SHA256 seal), in /var/lib/hyperx-rmm/remote/vault/recovery.sqlite3.
  Each key is sealed together with its device, kind, volume and protector ID, so a key moved to another device or
  volume in the database is refused. The self-backup carries both files, like the secrets vault.

Command line (root on the server; never prints a key):

    hxrecovery.py status       key present and matching, number of keys
    hxrecovery.py list         device, kind, volume, protector, state and dates
    hxrecovery.py check        decrypt every key and check its seal (exit code 1 when one fails)
"""
from contextlib import contextmanager
import hashlib, hmac, os, pathlib, re, sqlite3, sys, time
import hxvault

DB = pathlib.Path(os.environ.get('HX_RECOVERY_DB', '/var/lib/hyperx-rmm/remote/vault/recovery.sqlite3'))
KINDS = {'bitlocker': 'BitLocker', 'filevault': 'FileVault', 'luks': 'LUKS', 'other': 'Other'}
HOST = re.compile(r'[A-Z0-9][A-Z0-9-]{0,62}\Z')
BITLOCKER = re.compile(r'\d{6}(-\d{6}){7}\Z')
FILEVAULT = re.compile(r'[A-Z0-9]{4}(-[A-Z0-9]{4}){5}\Z')
PROTECTOR = re.compile(r'\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}\Z')
MAX_KEYS_PER_HOST = 200
MAX_KEY = 1024

Error = hxvault.Error
need = hxvault.need


# ---------------------------------------------------------------- checks

def host_of(v):
    need(isinstance(v, str) and HOST.fullmatch(v.upper()), 'Invalid device')
    return v.upper()


def kind_of(v):
    need(v in KINDS, 'Choose BitLocker, FileVault, LUKS or Other')
    return v


def _label(v, n, what):
    v = ' '.join(v.split()) if isinstance(v, str) else None
    need(v is not None and len(v) <= n and v.isprintable(), what + ' is too long or has characters that are not allowed')
    return v


def key_of(kind, v):
    """The key in its usual form, checked for its kind."""
    need(isinstance(v, str), 'Enter the recovery key')
    v = v.strip()
    if kind == 'bitlocker':
        v = re.sub(r'\s+', '', v)
        need(BITLOCKER.fullmatch(v), 'A BitLocker recovery password is 48 digits in 8 groups of 6, for example 123456-123456-…')
        need(all(int(g) % 11 == 0 and int(g) < 720896 for g in v.split('-')), 'This is not a valid BitLocker recovery password (a group fails its check)')
    elif kind == 'filevault':
        v = re.sub(r'\s+', '', v).upper()
        need(FILEVAULT.fullmatch(v), 'A FileVault personal recovery key is 24 letters and digits in 6 groups of 4, for example ABCD-EFGH-…')
    need(0 < len(v) <= MAX_KEY and '\x00' not in v, 'The key must be 1 to %d characters' % MAX_KEY)
    return v


def protector_of(v):
    if v in (None, ''):
        return ''
    need(isinstance(v, str) and PROTECTOR.fullmatch(v.strip()), 'Invalid protector ID (it looks like {XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX})')
    return v.strip().upper()


def _name(host, kind, volume, protector):
    """What a key is sealed to: moving it to another device, kind, volume or protector breaks the seal."""
    return 'recovery\n%s\n%s\n%s\n%s' % (host, kind, volume, protector)


def _fingerprint(key, value):
    return hmac.new(hxvault._sub(key, b'recovery-fp', b''), value.encode(), hashlib.sha256).hexdigest()


# ---------------------------------------------------------------- storage

SCHEMA = '''
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS keys(id INTEGER PRIMARY KEY AUTOINCREMENT, host TEXT NOT NULL, kind TEXT NOT NULL,
  volume TEXT NOT NULL DEFAULT '', protector TEXT NOT NULL DEFAULT '', label TEXT NOT NULL DEFAULT '',
  fp TEXT NOT NULL, salt BLOB NOT NULL, ct BLOB NOT NULL, mac BLOB NOT NULL, source TEXT NOT NULL,
  current INTEGER NOT NULL DEFAULT 1, created REAL NOT NULL, created_by TEXT NOT NULL, seen REAL NOT NULL,
  retired REAL, reveals INTEGER NOT NULL DEFAULT 0, last_revealed REAL, last_revealed_by TEXT);
CREATE INDEX IF NOT EXISTS keys_host ON keys(host);
CREATE TABLE IF NOT EXISTS escrow(host TEXT PRIMARY KEY, tried REAL NOT NULL, ok INTEGER NOT NULL, message TEXT NOT NULL DEFAULT '');
'''
PUBLIC = ('id', 'host', 'kind', 'volume', 'protector', 'label', 'source', 'current', 'created', 'created_by', 'seen', 'retired',
          'reveals', 'last_revealed', 'last_revealed_by')


@contextmanager
def db(write=False):
    if not write and not DB.exists():
        c = sqlite3.connect(':memory:')
    else:
        old = os.umask(0o077)
        try:
            DB.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            c = sqlite3.connect(DB, timeout=10, isolation_level=None)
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


def _key_for(c, write=False):
    key = hxvault.load_key()
    row = c.execute("SELECT value FROM meta WHERE key='key_id'").fetchone()
    if row:
        need(row['value'] == hxvault.key_id(key), 'The vault key does not belong to the recovery key store (was it restored without '
                                                  'its key?). See docs/ENDPOINT-SECURITY.md.')
    elif write:
        c.execute("INSERT INTO meta VALUES('key_id', ?)", (hxvault.key_id(key),))
    return key


def _public(r):
    d = {k: r[k] for k in PUBLIC}
    d['current'] = bool(d['current'])
    return d


# ---------------------------------------------------------------- reading (never keys)

def listing(hosts=None):
    """Keys without their values, newest first. hosts: limit to these devices (upper case)."""
    with db() as c:
        rows = [_public(r) for r in c.execute('SELECT * FROM keys ORDER BY host, current DESC, created DESC')]
    if hosts is not None:
        hosts = {h.upper() for h in hosts}
        rows = [r for r in rows if r['host'] in hosts]
    return rows


def summary():
    """{host: {'current': n, 'previous': n, 'kinds': [...], 'newest': ts}} and the last automatic escrow per host."""
    out = {}
    with db() as c:
        for r in c.execute('SELECT host, kind, current, created FROM keys'):
            s = out.setdefault(r['host'], {'current': 0, 'previous': 0, 'kinds': [], 'newest': 0})
            s['current' if r['current'] else 'previous'] += 1
            if r['kind'] not in s['kinds']:
                s['kinds'].append(r['kind'])
            s['newest'] = max(s['newest'], r['created'])
        escrow = {r['host']: {'tried': r['tried'], 'ok': bool(r['ok']), 'message': r['message']} for r in c.execute('SELECT * FROM escrow')}
    return out, escrow


def status():
    out = {'key': False, 'matches': None, 'keys': 0, 'problem': ''}
    try:
        key = hxvault.load_key()
        out['key'] = True
    except Error as e:
        key = None
        out['problem'] = str(e)
    with db() as c:
        out['keys'] = c.execute('SELECT count(*) FROM keys').fetchone()[0]
        row = c.execute("SELECT value FROM meta WHERE key='key_id'").fetchone()
    if key and row:
        out['matches'] = row['value'] == hxvault.key_id(key)
        if not out['matches']:
            out['problem'] = 'The vault key does not belong to the recovery key store (restored without its key?)'
    return out


def pair_problem(key_path=None, db_path=None):
    """'' when the store at db_path opens with the key at key_path (or holds nothing yet), else why not."""
    db_path = pathlib.Path(db_path or DB)
    if not db_path.exists():
        return ''
    c = sqlite3.connect('file:%s?mode=ro' % db_path, uri=True, timeout=10)
    try:
        n = c.execute('SELECT count(*) FROM keys').fetchone()[0]
        row = c.execute("SELECT value FROM meta WHERE key='key_id'").fetchone()
    except sqlite3.Error:
        return 'Recovery keys: the store cannot be read'
    finally:
        c.close()
    if not n or not row:
        return ''
    try:
        key = hxvault.load_key(key_path)
    except Error as e:
        return 'Recovery keys: ' + str(e)
    return '' if row[0] == hxvault.key_id(key) else 'Recovery keys: the vault key does not belong to the restored store'


def escrow_due(host, days, now=None):
    """True when the automatic escrow should try this device again (never tried, or its last try is older than days)."""
    now = now or time.time()
    with db() as c:
        r = c.execute('SELECT tried, ok FROM escrow WHERE host=?', (host_of(host),)).fetchone()
        cur = c.execute('SELECT count(*) FROM keys WHERE host=? AND kind=? AND current=1', (host_of(host), 'bitlocker')).fetchone()[0]
    if not r:
        return True
    # A device with a current key is checked again every `days`; one whose last try failed, every 6 hours.
    return now - r['tried'] >= (days * 86400 if r['ok'] and cur else 6 * 3600)


# ---------------------------------------------------------------- changes

def _insert(c, key, host, kind, volume, protector, label, value, source, actor, now):
    need(c.execute('SELECT count(*) FROM keys WHERE host=?', (host,)).fetchone()[0] < MAX_KEYS_PER_HOST,
         'This device already has %d recovery keys; delete old ones first' % MAX_KEYS_PER_HOST)
    salt, ct, mac = hxvault.seal(key, _name(host, kind, volume, protector), value)
    cur = c.execute('INSERT INTO keys(host, kind, volume, protector, label, fp, salt, ct, mac, source, current, created, created_by, seen) '
                    'VALUES(?,?,?,?,?,?,?,?,?,?,1,?,?,?)',
                    (host, kind, volume, protector, label, _fingerprint(key, value), salt, ct, mac, source, now, actor, now))
    return cur.lastrowid


def add(host, kind, volume, protector, label, value, actor):
    """A key typed in by an administrator. The same key for the same device and volume is not stored twice."""
    host, kind = host_of(host), kind_of(kind)
    volume = _label(volume or '', 120, 'Volume')
    label = _label(label or '', 200, 'Note')
    protector = protector_of(protector)
    value = key_of(kind, value)
    now = time.time()
    with db(write=True) as c:
        key = _key_for(c, True)
        fp = _fingerprint(key, value)
        same = c.execute('SELECT id FROM keys WHERE host=? AND kind=? AND volume=? AND fp=?', (host, kind, volume, fp)).fetchone()
        if same:
            c.execute('UPDATE keys SET current=1, retired=NULL, seen=?, label=CASE WHEN ?<>\'\' THEN ? ELSE label END WHERE id=?',
                      (now, label, label, same['id']))
            return {'id': same['id'], 'created': False}
        return {'id': _insert(c, key, host, kind, volume, protector, label, value, 'manual', actor, now), 'created': True}


def escrow(host, found, actor, now=None, volumes=None):
    """Store what a device reported: [{'volume', 'protector', 'key', 'label'}] BitLocker recovery passwords. Keys still
    on the device stay current; keys from the device that are no longer there become previous. volumes: the answer
    covers only these volumes (a rotation), so keys of other volumes are left as they are. Returns counts."""
    host = host_of(host)
    now = now or time.time()
    rows = []
    for f in found:
        need(isinstance(f, dict), 'Invalid answer from the device')
        rows.append((_label(f.get('volume') or '', 120, 'Volume'), protector_of(f.get('protector')), key_of('bitlocker', f.get('key')),
                     _label(f.get('label') or '', 200, 'Note')))
    new = kept = retired = 0
    with db(write=True) as c:
        key = _key_for(c, True)
        seen_ids = set()
        for volume, protector, value, label in rows:
            fp = _fingerprint(key, value)
            same = c.execute('SELECT id FROM keys WHERE host=? AND kind=? AND protector=? AND fp=?', (host, 'bitlocker', protector, fp)).fetchone()
            if same:
                c.execute('UPDATE keys SET current=1, retired=NULL, seen=?, volume=volume WHERE id=?', (now, same['id']))
                seen_ids.add(same['id']); kept += 1
            else:
                seen_ids.add(_insert(c, key, host, 'bitlocker', volume, protector, label, value, 'device', actor, now)); new += 1
        only = {v.upper() for v in volumes} if volumes is not None else None
        for r in c.execute("SELECT id, volume FROM keys WHERE host=? AND kind='bitlocker' AND source='device' AND current=1", (host,)).fetchall():
            if r['id'] not in seen_ids and (only is None or r['volume'].upper() in only):
                c.execute('UPDATE keys SET current=0, retired=? WHERE id=?', (now, r['id'])); retired += 1
        if volumes is None:
            c.execute('INSERT OR REPLACE INTO escrow(host, tried, ok, message) VALUES(?,?,1,?)', (host, now, '%d key(s)' % len(rows)))
    return {'new': new, 'kept': kept, 'retired': retired, 'found': len(rows)}


def escrow_failed(host, message, now=None):
    with db(write=True) as c:
        c.execute('INSERT OR REPLACE INTO escrow(host, tried, ok, message) VALUES(?,?,0,?)', (host_of(host), now or time.time(), str(message)[:300]))


def stored(host, protector, value):
    """True when exactly this key is stored as current for this device and protector (checked before an old
    protector is removed during a rotation)."""
    host, protector = host_of(host), protector_of(protector)
    with db() as c:
        key = _key_for(c)
        return c.execute('SELECT count(*) FROM keys WHERE host=? AND protector=? AND fp=? AND current=1',
                         (host, protector, _fingerprint(key, value))).fetchone()[0] > 0


def retire(host, kid):
    with db(write=True) as c:
        need(c.execute('UPDATE keys SET current=0, retired=? WHERE id=? AND host=?', (time.time(), kid, host_of(host))).rowcount == 1, 'Recovery key not found')
    return {'ok': True}


def delete(host, kid):
    need(type(kid) is int, 'Invalid key')
    with db(write=True) as c:
        need(c.execute('DELETE FROM keys WHERE id=? AND host=?', (kid, host_of(host))).rowcount == 1, 'Recovery key not found')
    return {'ok': True}


def _audit(actor, client, host, detail):
    import hxaudit
    return isinstance(hxaudit.record('remote', 'security.keys.reveal', actor, client, host, 'ok', detail, wait=True), int)


def reveal(host, kid, actor, client, audit=None):
    """One key, for one person. Written to the audit log first; not released when the audit log does not confirm it."""
    audit = audit or _audit
    host = host_of(host)
    need(type(kid) is int, 'Invalid key')
    with db(write=True) as c:
        r = c.execute('SELECT * FROM keys WHERE id=? AND host=?', (kid, host)).fetchone()
        need(r, 'Recovery key not found')
        key = _key_for(c)
        detail = {'id': kid, 'kind': r['kind'], 'volume': r['volume'], 'protector': r['protector']}
        need(audit(actor, client, host, detail), 'The audit log did not confirm the request, so the key was not shown')
        value = hxvault.unseal(key, _name(host, r['kind'], r['volume'], r['protector']), r['salt'], r['ct'], r['mac'])
        c.execute('UPDATE keys SET reveals=reveals+1, last_revealed=?, last_revealed_by=? WHERE id=?', (time.time(), actor, kid))
    return dict(_public(r), key=value)


def check():
    bad = []
    with db() as c:
        try:
            key = _key_for(c)
        except Error as e:
            n = c.execute('SELECT count(*) FROM keys').fetchone()[0]
            return [('*', str(e))] if n else []
        for r in c.execute('SELECT * FROM keys ORDER BY host, id'):
            try:
                hxvault.unseal(key, _name(r['host'], r['kind'], r['volume'], r['protector']), r['salt'], r['ct'], r['mac'])
            except Error as e:
                bad.append(('%s #%d' % (r['host'], r['id']), str(e)))
    return bad


def main(argv):
    def when(t):
        return time.strftime('%Y-%m-%d %H:%M', time.localtime(t)) if t else '-'
    if argv == ['status']:
        s = status()
        print('Key:      ' + ('present' if s['key'] else 'MISSING'))
        print('Matches:  ' + {True: 'yes', False: 'NO', None: '(no keys saved yet)'}[s['matches']])
        print('Keys:     %d' % s['keys'])
        if s['problem']:
            print('Problem:  ' + s['problem'])
        return 0 if not s['problem'] or not s['keys'] else 1
    if argv == ['list']:
        for r in listing():
            print('%-20s %-9s %-10s %-40s %-8s %s' % (r['host'], KINDS.get(r['kind'], r['kind']), r['volume'] or '-', r['protector'] or '-',
                                                    'current' if r['current'] else 'previous', when(r['created'])))
        return 0
    if argv == ['check']:
        bad = check()
        for n, why in bad:
            print('%s: %s' % (n, why))
        print('Recovery keys OK' if not bad else '%d problem(s)' % len(bad))
        return 1 if bad else 0
    print(__doc__.split('Command line')[1].strip(), file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
