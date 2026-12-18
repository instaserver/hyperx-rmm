#!/usr/bin/env python3
"""HX LOCAL ADMIN PASSWORDS 1.0.0: a unique local administrator password for every Windows and Linux device, changed
on a schedule and kept encrypted in the secrets vault (LAPS-style).

What it keeps
  One current password per device and account, plus the earlier ones as "previous" (an old disk image or a restored
  virtual machine may still need them). Every password is made here, on the server, from the operating system's
  random source, and is stored before the device is asked to use it:
    pending      stored, the device has not confirmed the change yet
    current      the device confirmed it: this is the password now
    unconfirmed  the device was asked but its answer never came back (timeout, connection lost). It may or may not be
                 the password now; it is kept and can be shown until a later change is confirmed
    previous     an earlier password
  When the device says plainly that the change failed, the new password is dropped and the old one stays current.

Who sees a password
  Listing shows the device, account, state and dates, never the password. Showing one needs the "Show local admin
  passwords" permission on that device (four-eyes approvable) and is written to the audit log (remote/laps.reveal)
  before the password is released; when the audit log does not confirm it, the password is not released.

Policy
  Kept in this store (Administrators change it on Security > Local admin passwords):
    enabled             change passwords by schedule (off until an Administrator turns it on)
    days                age at which a password is changed again (1 to 365)
    length              password length (14 to 64)
    platforms           ['windows', 'linux'] which devices the schedule covers
    groups              device group ids; empty: every device of those platforms
    windows_account     '' for the built-in Administrator (found by its SID, so a renamed one is found), or a name
    linux_account       account name on Linux (default root)
    create_account      create the named account when it is missing (Windows: in Administrators; Linux: in sudo or wheel)
    after_reveal_hours  0, or change the password again this many hours after it was shown (1 to 168)
    per_round           devices changed in one 10-minute round (1 to 50)

Storage
  The secrets vault's key (/etc/hyperx-rmm/vault/vault.key, hxremote-native, 0600) and cipher (hxvault.seal: AES-256-CTR
  by openssl under a per-value derived key, HMAC-SHA256 seal), in /var/lib/hyperx-rmm/remote/vault/laps.sqlite3. Each
  password is sealed to its device and its row, so a value moved to another device or row in the database is refused.
  The self-backup carries both files, like the secrets vault and the recovery keys.

Command line (root on the server; never prints a password):

    hxlaps.py status       key present and matching, number of devices and passwords
    hxlaps.py list         device, account, state and dates
    hxlaps.py check        decrypt every password and check its seal (exit code 1 when one fails)
"""
from contextlib import contextmanager
import json, os, pathlib, re, secrets, sqlite3, string, sys, time
import hxvault

DB = pathlib.Path(os.environ.get('HX_LAPS_DB', '/var/lib/hyperx-rmm/remote/vault/laps.sqlite3'))
HOST = re.compile(r'[A-Z0-9][A-Z0-9-]{0,62}\Z')
WINDOWS_ACCOUNT = re.compile(r'[A-Za-z0-9][A-Za-z0-9 ._-]{0,19}\Z')     # a local SAM name: 20 characters at most
LINUX_ACCOUNT = re.compile(r'[a-z_][a-z0-9_-]{0,31}\Z')
STATES = ('pending', 'current', 'unconfirmed', 'previous')
REASONS = {'first': 'First password', 'schedule': 'Scheduled', 'manual': 'Changed by hand', 'after_reveal': 'After it was shown'}
PLATFORMS = ('windows', 'linux')
DEFAULTS = {'enabled': False, 'days': 30, 'length': 20, 'platforms': ['windows', 'linux'], 'groups': [], 'windows_account': '',
            'linux_account': 'root', 'create_account': False, 'after_reveal_hours': 0, 'per_round': 5}
MAX_PER_HOST = 100        # kept rows per device; the oldest previous passwords go first
RETRY_FAILED = 6 * 3600   # a device whose last change failed is tried again after this long
RETRY_SKIPPED = 7 * 86400  # a device that cannot have a managed account (a domain controller) is asked again weekly
# No characters that are easy to misread (0 O o 1 l I) and none that break a typed command line or a chpasswd line.
LOWER = 'abcdefghijkmnpqrstuvwxyz'
UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ'
DIGITS = '23456789'
SYMBOLS = '!#%+-=?@_.'

Error = hxvault.Error
need = hxvault.need


# ---------------------------------------------------------------- checks

def host_of(v):
    need(isinstance(v, str) and HOST.fullmatch(v.upper()), 'Invalid device')
    return v.upper()


def account_of(kind, v):
    """The account a policy names for a platform. Windows '' means the built-in Administrator."""
    need(isinstance(v, str), 'Invalid account name')
    v = v.strip()
    if kind == 'windows':
        need(v == '' or (WINDOWS_ACCOUNT.fullmatch(v) and not v.endswith(('.', ' '))),
             'A Windows account name is 1 to 20 letters, digits, spaces, dots, dashes or underscores (leave it empty for the built-in Administrator)')
    else:
        need(LINUX_ACCOUNT.fullmatch(v), 'A Linux account name is 1 to 32 lower-case letters, digits, dashes or underscores, starting with a letter or _')
    return v


def generate(length=20):
    """A random password with upper and lower case letters, digits and symbols (every class at least once)."""
    need(type(length) is int and 14 <= length <= 64, 'Password length must be 14 to 64')
    pool = LOWER + UPPER + DIGITS + SYMBOLS
    while True:
        pw = ''.join(secrets.choice(pool) for _ in range(length))
        if all(any(c in cls for c in pw) for cls in (LOWER, UPPER, DIGITS, SYMBOLS)) and pw[0] not in SYMBOLS:
            return pw


def policy_of(d):
    """A complete, checked policy from what an Administrator sent. Unknown fields are refused."""
    need(isinstance(d, dict), 'Invalid policy')
    d = {k: v for k, v in d.items() if k not in ('saved', 'saved_by')}   # kept with the saved policy, not part of it
    need(set(d) <= set(DEFAULTS), 'Unknown policy field: ' + ', '.join(sorted(set(d) - set(DEFAULTS)))[:80])
    out = dict(DEFAULTS, **d)
    need(isinstance(out['enabled'], bool) and isinstance(out['create_account'], bool), 'Invalid policy')
    for k, lo, hi, what in (('days', 1, 365, 'Change every'), ('length', 14, 64, 'Password length'), ('per_round', 1, 50, 'Devices per round'),
                            ('after_reveal_hours', 0, 168, 'Change after it was shown')):
        need(type(out[k]) is int and lo <= out[k] <= hi, '%s must be %d to %d' % (what, lo, hi))
    need(isinstance(out['platforms'], list) and set(out['platforms']) <= set(PLATFORMS), 'Choose Windows, Linux or both')
    out['platforms'] = [p for p in PLATFORMS if p in out['platforms']]
    need(isinstance(out['groups'], list) and len(out['groups']) <= 50 and all(type(g) is int and g > 0 for g in out['groups']), 'Invalid device groups')
    out['groups'] = sorted(set(out['groups']))
    out['windows_account'] = account_of('windows', out['windows_account'])
    out['linux_account'] = account_of('linux', out['linux_account'])
    return out


def account_for(policy, kind):
    return policy['windows_account'] if kind == 'windows' else policy['linux_account']


def _name(host, rid):
    """What a password is sealed to: moving it to another device or row breaks the seal."""
    return 'laps\n%s\n%d' % (host, rid)


# ---------------------------------------------------------------- storage

SCHEMA = '''
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS passwords(id INTEGER PRIMARY KEY AUTOINCREMENT, host TEXT NOT NULL, platform TEXT NOT NULL,
  account TEXT NOT NULL, salt BLOB, ct BLOB, mac BLOB, state TEXT NOT NULL, reason TEXT NOT NULL, created REAL NOT NULL,
  created_by TEXT NOT NULL, confirmed REAL, retired REAL, reveals INTEGER NOT NULL DEFAULT 0, last_revealed REAL,
  last_revealed_by TEXT);
CREATE INDEX IF NOT EXISTS passwords_host ON passwords(host);
CREATE TABLE IF NOT EXISTS devices(host TEXT PRIMARY KEY, platform TEXT NOT NULL DEFAULT '', tried REAL NOT NULL,
  ok INTEGER NOT NULL, skipped INTEGER NOT NULL DEFAULT 0, message TEXT NOT NULL DEFAULT '');
'''
PUBLIC = ('id', 'host', 'platform', 'account', 'state', 'reason', 'created', 'created_by', 'confirmed', 'retired', 'reveals',
          'last_revealed', 'last_revealed_by')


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
        need(row['value'] == hxvault.key_id(key), 'The vault key does not belong to the local admin password store (was it restored '
                                                  'without its key?). See docs/LOCAL-ADMIN-PASSWORDS.md.')
    elif write:
        c.execute("INSERT INTO meta VALUES('key_id', ?)", (hxvault.key_id(key),))
    return key


def _public(r):
    return {k: r[k] for k in PUBLIC}


# ---------------------------------------------------------------- policy

def policy():
    with db() as c:
        row = c.execute("SELECT value FROM meta WHERE key='policy'").fetchone()
    try:
        return policy_of(json.loads(row['value'])) if row else dict(DEFAULTS)
    except (ValueError, Error):
        return dict(DEFAULTS)


def save_policy(d, actor):
    p = policy_of(d)
    with db(write=True) as c:
        c.execute("INSERT OR REPLACE INTO meta VALUES('policy', ?)", (json.dumps(dict(p, saved=time.time(), saved_by=str(actor)[:120])),))
    return p


def policy_saved():
    with db() as c:
        row = c.execute("SELECT value FROM meta WHERE key='policy'").fetchone()
    try:
        d = json.loads(row['value']) if row else {}
    except ValueError:
        d = {}
    return {'saved': d.get('saved'), 'saved_by': d.get('saved_by')}


# ---------------------------------------------------------------- reading (never passwords)

def listing(hosts=None):
    """Passwords without their values: current first, then newest. hosts: limit to these devices (upper case)."""
    order = "CASE state WHEN 'current' THEN 0 WHEN 'unconfirmed' THEN 1 WHEN 'pending' THEN 2 ELSE 3 END"
    with db() as c:
        rows = [_public(r) for r in c.execute('SELECT * FROM passwords ORDER BY host, %s, created DESC' % order)]
    if hosts is not None:
        hosts = {h.upper() for h in hosts}
        rows = [r for r in rows if r['host'] in hosts]
    return rows


def devices(hosts=None):
    """{host: {'tried', 'ok', 'skipped', 'message', 'platform'}}: the last change tried on each device."""
    with db() as c:
        out = {r['host']: {'tried': r['tried'], 'ok': bool(r['ok']), 'skipped': bool(r['skipped']), 'message': r['message'], 'platform': r['platform']}
               for r in c.execute('SELECT * FROM devices')}
    if hosts is not None:
        hosts = {h.upper() for h in hosts}
        out = {h: v for h, v in out.items() if h in hosts}
    return out


def current(host):
    """The current password's details (no value), or None."""
    with db() as c:
        r = c.execute("SELECT * FROM passwords WHERE host=? AND state='current' ORDER BY confirmed DESC LIMIT 1", (host_of(host),)).fetchone()
    return _public(r) if r else None


def due(host, pol, now=None, managed=True):
    """Why the device should get a new password now ('first', 'schedule', 'after_reveal'), or None.
    managed: the schedule covers this device (after_reveal applies to every device with a current password)."""
    now = now or time.time()
    host = host_of(host)
    with db() as c:
        cur = c.execute("SELECT * FROM passwords WHERE host=? AND state='current' ORDER BY confirmed DESC LIMIT 1", (host,)).fetchone()
        dev = c.execute('SELECT * FROM devices WHERE host=?', (host,)).fetchone()
    if dev and not dev['ok'] and now - dev['tried'] < (RETRY_SKIPPED if dev['skipped'] else RETRY_FAILED):
        return None
    if cur and pol['after_reveal_hours'] and cur['last_revealed'] and cur['last_revealed'] >= (cur['confirmed'] or 0) \
            and now - cur['last_revealed'] >= pol['after_reveal_hours'] * 3600:
        return 'after_reveal'
    if not managed or not pol['enabled']:
        return None
    if not cur:
        return 'first'
    if now - (cur['confirmed'] or cur['created']) >= pol['days'] * 86400:
        return 'schedule'
    return None


def status():
    out = {'key': False, 'matches': None, 'passwords': 0, 'devices': 0, 'problem': ''}
    try:
        key = hxvault.load_key()
        out['key'] = True
    except Error as e:
        key = None
        out['problem'] = str(e)
    with db() as c:
        out['passwords'] = c.execute('SELECT count(*) FROM passwords WHERE ct IS NOT NULL').fetchone()[0]
        out['devices'] = c.execute("SELECT count(DISTINCT host) FROM passwords WHERE state='current'").fetchone()[0]
        row = c.execute("SELECT value FROM meta WHERE key='key_id'").fetchone()
    if key and row:
        out['matches'] = row['value'] == hxvault.key_id(key)
        if not out['matches']:
            out['problem'] = 'The vault key does not belong to the local admin password store (restored without its key?)'
    return out


def pair_problem(key_path=None, db_path=None):
    """'' when the store at db_path opens with the key at key_path (or holds nothing yet), else why not."""
    db_path = pathlib.Path(db_path or DB)
    if not db_path.exists():
        return ''
    c = sqlite3.connect('file:%s?mode=ro' % db_path, uri=True, timeout=10)
    try:
        n = c.execute('SELECT count(*) FROM passwords WHERE ct IS NOT NULL').fetchone()[0]
        row = c.execute("SELECT value FROM meta WHERE key='key_id'").fetchone()
    except sqlite3.Error:
        return 'Local admin passwords: the store cannot be read'
    finally:
        c.close()
    if not n or not row:
        return ''
    try:
        key = hxvault.load_key(key_path)
    except Error as e:
        return 'Local admin passwords: ' + str(e)
    return '' if row[0] == hxvault.key_id(key) else 'Local admin passwords: the vault key does not belong to the restored store'


# ---------------------------------------------------------------- changes

def begin(host, platform, account, value, actor, reason, now=None):
    """Store a new password as pending, before the device is asked to use it. Returns its id."""
    host = host_of(host)
    need(platform in PLATFORMS, 'Local admin passwords are managed on Windows and Linux devices')
    account = account_of(platform, account)
    need(reason in REASONS, 'Invalid reason')
    need(isinstance(value, str) and 14 <= len(value) <= 64, 'Invalid password')
    now = now or time.time()
    with db(write=True) as c:
        key = _key_for(c, True)
        busy = c.execute("SELECT count(*) FROM passwords WHERE host=? AND state='pending'", (host,)).fetchone()[0]
        need(not busy, 'A password change is already running for this device')
        rid = c.execute('INSERT INTO passwords(host, platform, account, state, reason, created, created_by) VALUES(?,?,?,?,?,?,?)',
                        (host, platform, account, 'pending', reason, now, str(actor)[:120])).lastrowid
        salt, ct, mac = hxvault.seal(key, _name(host, rid), value)
        c.execute('UPDATE passwords SET salt=?, ct=?, mac=? WHERE id=?', (salt, ct, mac, rid))
    return rid


def confirm(host, rid, account=None, now=None):
    """The device changed the password: it becomes current; the one before it, and any unconfirmed ones, previous."""
    host = host_of(host)
    now = now or time.time()
    with db(write=True) as c:
        r = c.execute("SELECT * FROM passwords WHERE id=? AND host=? AND state='pending'", (rid, host)).fetchone()
        need(r, 'The password change was not found')
        if isinstance(account, str) and account and len(account) <= 64 and account.isprintable():
            c.execute('UPDATE passwords SET account=? WHERE id=?', (account, rid))
        c.execute("UPDATE passwords SET state='previous', retired=? WHERE host=? AND state IN ('current', 'unconfirmed') AND id<>?", (now, host, rid))
        c.execute("UPDATE passwords SET state='current', confirmed=? WHERE id=?", (now, rid))
        c.execute('INSERT OR REPLACE INTO devices(host, platform, tried, ok, skipped, message) VALUES(?,?,?,1,0,?)',
                  (host, r['platform'], now, 'Changed'))
        _trim(c, host)
    return {'ok': True}


def unconfirmed(host, rid, message, now=None):
    """The device was asked, but did not answer: keep the password, marked as possibly in use."""
    host = host_of(host)
    now = now or time.time()
    with db(write=True) as c:
        r = c.execute("SELECT * FROM passwords WHERE id=? AND host=? AND state='pending'", (rid, host)).fetchone()
        need(r, 'The password change was not found')
        c.execute("UPDATE passwords SET state='unconfirmed' WHERE id=?", (rid,))
        c.execute('INSERT OR REPLACE INTO devices(host, platform, tried, ok, skipped, message) VALUES(?,?,?,0,0,?)',
                  (host, r['platform'], now, ('No answer from the device: ' + str(message))[:300]))
    return {'ok': True}


def failed(host, rid, message, skipped=False, platform='', now=None):
    """The device said the change did not happen: drop the new password (the old one stays current).
    rid None: nothing was stored yet (the device was offline); only the try is recorded."""
    host = host_of(host)
    now = now or time.time()
    with db(write=True) as c:
        if rid is not None:
            r = c.execute("SELECT platform FROM passwords WHERE id=? AND host=? AND state='pending'", (rid, host)).fetchone()
            if r:
                platform = r['platform']
                c.execute('DELETE FROM passwords WHERE id=?', (rid,))
        c.execute('INSERT OR REPLACE INTO devices(host, platform, tried, ok, skipped, message) VALUES(?,?,?,0,?,?)',
                  (host, platform or '', now, 1 if skipped else 0, str(message)[:300]))
    return {'ok': True}


def recover():
    """At start-up: a change that was pending when the service stopped may or may not have reached the device."""
    if not DB.exists():   # nothing stored yet: do not create the store just to look
        return 0
    with db(write=True) as c:
        return c.execute("UPDATE passwords SET state='unconfirmed' WHERE state='pending'").rowcount


def _trim(c, host):
    n = c.execute('SELECT count(*) FROM passwords WHERE host=?', (host,)).fetchone()[0]
    if n > MAX_PER_HOST:
        c.execute("DELETE FROM passwords WHERE id IN (SELECT id FROM passwords WHERE host=? AND state='previous' ORDER BY created LIMIT ?)",
                  (host, n - MAX_PER_HOST))


def delete(host, rid):
    """An earlier password, for good (Administrators). The current one cannot be deleted."""
    need(type(rid) is int, 'Invalid password')
    with db(write=True) as c:
        r = c.execute('SELECT state FROM passwords WHERE id=? AND host=?', (rid, host_of(host))).fetchone()
        need(r, 'Password not found')
        need(r['state'] in ('previous', 'unconfirmed'), 'The current password cannot be deleted; change it instead')
        c.execute('DELETE FROM passwords WHERE id=?', (rid,))
    return {'ok': True}


def forget(host):
    """Every stored password and the try record of a device that was removed (Administrators)."""
    host = host_of(host)
    with db(write=True) as c:
        n = c.execute('DELETE FROM passwords WHERE host=?', (host,)).rowcount
        c.execute('DELETE FROM devices WHERE host=?', (host,))
    return {'ok': True, 'deleted': n}


def _audit(actor, client, host, detail):
    import hxaudit
    return isinstance(hxaudit.record('remote', 'laps.reveal', actor, client, host, 'ok', detail, wait=True), int)


def reveal(host, rid, actor, client, audit=None, now=None):
    """One password, for one person. Written to the audit log first; not released when the audit log does not confirm it."""
    audit = audit or _audit
    host = host_of(host)
    need(type(rid) is int, 'Invalid password')
    with db(write=True) as c:
        r = c.execute('SELECT * FROM passwords WHERE id=? AND host=? AND ct IS NOT NULL', (rid, host)).fetchone()
        need(r, 'Password not found')
        key = _key_for(c)
        detail = {'id': rid, 'account': r['account'], 'state': r['state']}
        need(audit(actor, client, host, detail), 'The audit log did not confirm the request, so the password was not shown')
        value = hxvault.unseal(key, _name(host, rid), r['salt'], r['ct'], r['mac'])
        c.execute('UPDATE passwords SET reveals=reveals+1, last_revealed=?, last_revealed_by=? WHERE id=?', (now or time.time(), actor, rid))
        r = c.execute('SELECT * FROM passwords WHERE id=?', (rid,)).fetchone()
    return dict(_public(r), password=value)


def value_of(host, rid):
    """The value of a pending password, for the device program that sets it (never for a person)."""
    host = host_of(host)
    with db() as c:
        r = c.execute("SELECT * FROM passwords WHERE id=? AND host=? AND state='pending'", (rid, host)).fetchone()
        need(r, 'The password change was not found')
        key = _key_for(c)
        return hxvault.unseal(key, _name(host, rid), r['salt'], r['ct'], r['mac'])


def check():
    bad = []
    with db() as c:
        try:
            key = _key_for(c)
        except Error as e:
            n = c.execute('SELECT count(*) FROM passwords WHERE ct IS NOT NULL').fetchone()[0]
            return [('*', str(e))] if n else []
        for r in c.execute('SELECT * FROM passwords WHERE ct IS NOT NULL ORDER BY host, id'):
            try:
                hxvault.unseal(key, _name(r['host'], r['id']), r['salt'], r['ct'], r['mac'])
            except Error as e:
                bad.append(('%s #%d' % (r['host'], r['id']), str(e)))
    return bad


def main(argv):
    def when(t):
        return time.strftime('%Y-%m-%d %H:%M', time.localtime(t)) if t else '-'
    if argv == ['status']:
        s = status()
        print('Key:        ' + ('present' if s['key'] else 'MISSING'))
        print('Matches:    ' + {True: 'yes', False: 'NO', None: '(no passwords saved yet)'}[s['matches']])
        print('Devices:    %d with a current password' % s['devices'])
        print('Passwords:  %d (current and earlier)' % s['passwords'])
        p = policy()
        print('Schedule:   ' + ('every %d days (%s)' % (p['days'], ', '.join(p['platforms']) or 'no platform') if p['enabled'] else 'off'))
        if s['problem']:
            print('Problem:    ' + s['problem'])
        return 0 if not s['problem'] or not s['passwords'] else 1
    if argv == ['list']:
        for r in listing():
            print('%-20s %-8s %-20s %-12s %-16s %s' % (r['host'], r['platform'], r['account'] or 'Administrator (built-in)', r['state'],
                                                     when(r['confirmed'] or r['created']), REASONS.get(r['reason'], r['reason'])))
        return 0
    if argv == ['check']:
        bad = check()
        for n, why in bad:
            print('%s: %s' % (n, why))
        print('Local admin passwords OK' if not bad else '%d problem(s)' % len(bad))
        return 1 if bad else 0
    print(__doc__.split('Command line')[1].strip(), file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
