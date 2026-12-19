#!/usr/bin/env python3
"""HyperX RMM secrets vault: passwords, API keys and other values that scripts need, kept encrypted.

How it works
  * Administrators add a secret on Remote Management > Script Library > Secrets: a name such as DB_PASSWORD, the value
    and a description. The value is never shown again, to anyone: the console only lists names and descriptions,
    and a value can only be replaced or deleted.
  * A script uses a secret by its variable: $HX_SECRET_DB_PASSWORD in Bash, $env:HX_SECRET_DB_PASSWORD in PowerShell.
    When the script runs, the Remote broker finds the names the script mentions, decrypts only those, and puts them
    in front of the script as variables for that run on that device. The saved script and the run history keep the
    script as written, without the values, and the values are masked in the output that is kept.
  * Every read of a value (one per secret, per device, per run) is written to the audit log first: who ran which
    script on which device and which secret it used. If the audit log cannot take the record, the value is not
    released and that device's run fails.

Storage
  key     /etc/hyperx-rmm/vault/vault.key (hxremote-native, 0600): 32 random bytes in hex, made at install
  values  /var/lib/hyperx-rmm/remote/vault/vault.sqlite3 (hxremote-native, 0700 folder)
  Each value is encrypted with AES-256-CTR by openssl (as the self-backup does) under a key derived for that value
  (HMAC-SHA256 of the vault key and a random salt), and sealed with HMAC-SHA256 over its name, salt and ciphertext,
  so a changed, swapped or damaged value is refused. The vault records which key it belongs to (a key id), so a vault
  restored without its key says so plainly instead of failing at run time.

The self-backup carries both the key and the vault (they are inside the encrypted archive), so a restored server
runs scripts with their secrets straight away. Anyone holding a backup archive and the backup key can therefore read
the vault: guard the backup key as you guard the vault.

Command line (root on the server; read-only):

    hxvault.py status        key present, key matches the vault, number of secrets
    hxvault.py list          secret names, descriptions, last use (never values)
    hxvault.py check         decrypt every value and check its seal (exit code 1 when one fails)
"""
from contextlib import contextmanager
import base64, hashlib, hmac, os, pathlib, re, secrets, sqlite3, subprocess, sys, time

KEY = pathlib.Path(os.environ.get('HX_VAULT_KEY', '/etc/hyperx-rmm/vault/vault.key'))
DB = pathlib.Path(os.environ.get('HX_VAULT_DB', '/var/lib/hyperx-rmm/remote/vault/vault.sqlite3'))
OPENSSL = os.environ.get('HX_OPENSSL', '/usr/bin/openssl')
CIPHER = ['-aes-256-ctr', '-pbkdf2', '-iter', '10000', '-md', 'sha256']
VERSION = b'hxvault-1'

NAME = re.compile(r'[A-Z][A-Z0-9_]{0,47}\Z')
REF = re.compile(r'HX_SECRET_([A-Z][A-Z0-9_]{0,47})(?![A-Za-z0-9_])')
MAX_VALUE = 8192
MAX_SECRETS = 500
MASK_MIN = 4            # values shorter than this are not masked in output (they would mask ordinary text)


class Error(ValueError):
    """A request that cannot be done; the message is safe to show to the person."""


def need(ok, message):
    if not ok:
        raise Error(message)


def name_of(v):
    need(isinstance(v, str) and NAME.fullmatch(v), 'A secret name uses capital letters, digits and _ and starts with a '
                                                    'letter (up to 48), for example DB_PASSWORD')
    return v


def value_of(v):
    need(isinstance(v, str) and 0 < len(v) <= MAX_VALUE, 'The value must be 1 to %d characters' % MAX_VALUE)
    need('\x00' not in v, 'The value has a character that is not allowed')
    return v


def description_of(v):
    need(isinstance(v, str), 'Description must be text')
    v = ' '.join(v.split())
    need(len(v) <= 300 and v.isprintable(), 'Description is too long or has characters that are not allowed')
    return v


# ---------------------------------------------------------------- the key and the cipher

def load_key(path=None):
    path = pathlib.Path(path or KEY)
    try:
        raw = path.read_text().strip()
    except FileNotFoundError:
        raise Error('The vault key is missing (%s). Restore it from a backup, or see docs/VAULT.md.' % path) from None
    except PermissionError:
        raise Error('The vault key cannot be read by this service (%s)' % path) from None
    need(re.fullmatch(r'[0-9a-f]{64}', raw), 'The vault key (%s) is damaged' % path)
    return bytes.fromhex(raw)


def key_id(key):
    return hashlib.sha256(b'hxvault-key-id\n' + key).hexdigest()[:16]


def _sub(key, label, salt):
    return hmac.new(key, label + salt, hashlib.sha256).digest()


def _openssl(mode, passphrase, data):
    r, w = os.pipe()
    try:
        os.write(w, passphrase.encode() + b'\n')
    finally:
        os.close(w)
    try:
        p = subprocess.run([OPENSSL, 'enc', mode, *CIPHER, '-pass', 'fd:%d' % r], input=data, capture_output=True,
                           pass_fds=(r,), timeout=30, env={'PATH': '/usr/bin:/bin', 'LANG': 'C'})
    finally:
        os.close(r)
    need(p.returncode == 0, 'Encryption failed (openssl)')
    return p.stdout


def _mac(key, name, salt, ct):
    return hmac.new(_sub(key, b'mac', salt), VERSION + b'\n' + name.encode() + b'\n' + salt + ct, hashlib.sha256).digest()


def seal(key, name, value):
    """(salt, ciphertext, mac) for one value."""
    salt = secrets.token_bytes(16)
    ct = _openssl('-e', _sub(key, b'enc', salt).hex(), value.encode())
    return salt, ct, _mac(key, name, salt, ct)


def unseal(key, name, salt, ct, mac):
    need(hmac.compare_digest(_mac(key, name, bytes(salt), bytes(ct)), bytes(mac)),
         'The stored value of %s is damaged or was changed outside HyperX RMM' % name)
    return _openssl('-d', _sub(key, b'enc', bytes(salt)).hex(), bytes(ct)).decode()


# ---------------------------------------------------------------- storage

SCHEMA = '''
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS secrets(name TEXT PRIMARY KEY, description TEXT NOT NULL DEFAULT '', salt BLOB NOT NULL,
  ct BLOB NOT NULL, mac BLOB NOT NULL, created REAL NOT NULL, created_by TEXT NOT NULL, updated REAL NOT NULL,
  updated_by TEXT NOT NULL, last_used REAL, last_used_by TEXT, uses INTEGER NOT NULL DEFAULT 0);
'''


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
    """The vault key, checked against the key id the vault was made with (recorded on first write)."""
    key = load_key()
    row = c.execute("SELECT value FROM meta WHERE key='key_id'").fetchone()
    if row:
        need(row['value'] == key_id(key), 'The vault key does not belong to this vault (was the vault restored without '
                                          'its key?). See docs/VAULT.md.')
    elif write:
        c.execute("INSERT INTO meta VALUES('key_id', ?)", (key_id(key),))
    return key


# ---------------------------------------------------------------- reading (never values)

def status():
    out = {'key': False, 'matches': None, 'secrets': 0, 'problem': ''}
    try:
        key = load_key()
        out['key'] = True
    except Error as e:
        key = None
        out['problem'] = str(e)
    with db() as c:
        out['secrets'] = c.execute('SELECT count(*) FROM secrets').fetchone()[0]
        row = c.execute("SELECT value FROM meta WHERE key='key_id'").fetchone()
    if key and row:
        out['matches'] = row['value'] == key_id(key)
        if not out['matches']:
            out['problem'] = 'The vault key does not belong to this vault (restored without its key?)'
    return out


def pair_problem(key_path=None, db_path=None):
    """'' when the vault at db_path can be opened with the key at key_path (or holds nothing yet), else why not.
    Used by the self-backup after a restore."""
    db_path = pathlib.Path(db_path or DB)
    if not db_path.exists():
        return ''
    c = sqlite3.connect('file:%s?mode=ro' % db_path, uri=True, timeout=10)
    try:
        n = c.execute('SELECT count(*) FROM secrets').fetchone()[0]
        row = c.execute("SELECT value FROM meta WHERE key='key_id'").fetchone()
    except sqlite3.Error:
        return 'Secrets vault: the vault file cannot be read'
    finally:
        c.close()
    if not n or not row:
        return ''
    try:
        key = load_key(key_path)
    except Error as e:
        return 'Secrets vault: ' + str(e)
    return '' if row[0] == key_id(key) else 'Secrets vault: the vault key does not belong to the restored vault'


def listing():
    with db() as c:
        return [dict(r) for r in c.execute('SELECT name, description, created, created_by, updated, updated_by, last_used, '
                                           'last_used_by, uses FROM secrets ORDER BY name')]


def references(body):
    """Secret names a script mentions (HX_SECRET_<NAME>), sorted."""
    return sorted(set(REF.findall(body or '')))


# ---------------------------------------------------------------- changes

def put(name, value, description, actor):
    """Create a secret, or replace its value and/or description. value None keeps the current value."""
    name, description = name_of(name), description_of(description or '')
    now = time.time()
    with db(write=True) as c:
        old = c.execute('SELECT name FROM secrets WHERE name=?', (name,)).fetchone()
        if value is None:
            need(old, 'Enter a value for the new secret')
            c.execute('UPDATE secrets SET description=?, updated=?, updated_by=? WHERE name=?', (description, now, actor, name))
            return {'name': name, 'created': False}
        salt, ct, mac = seal(_key_for(c, True), name, value_of(value))
        if old:
            c.execute('UPDATE secrets SET description=?, salt=?, ct=?, mac=?, updated=?, updated_by=? WHERE name=?',
                      (description, salt, ct, mac, now, actor, name))
        else:
            need(c.execute('SELECT count(*) FROM secrets').fetchone()[0] < MAX_SECRETS, 'The vault is full (%d secrets)' % MAX_SECRETS)
            c.execute('INSERT INTO secrets(name, description, salt, ct, mac, created, created_by, updated, updated_by) '
                      'VALUES(?,?,?,?,?,?,?,?,?)', (name, description, salt, ct, mac, now, actor, now, actor))
        return {'name': name, 'created': not old}


def delete(name):
    name = name_of(name)
    with db(write=True) as c:
        need(c.execute('DELETE FROM secrets WHERE name=?', (name,)).rowcount == 1, 'Secret not found')
    return {'ok': True}


def _audit(actor, client, name, detail):
    import hxaudit
    return isinstance(hxaudit.record('remote', 'vault.read', actor, client, name, 'ok', detail, wait=True), int)


def release(names, actor, client, device, script, run, audit=None):
    """Decrypt the named secrets for one script run on one device. Each read is written to the audit log first; a
    read the audit log does not confirm is not released. Raises Error (safe to show) when anything is missing."""
    audit = audit or _audit
    names = [name_of(n) for n in names]
    out = {}
    with db(write=True) as c:
        rows = {r['name']: r for r in c.execute('SELECT * FROM secrets WHERE name IN (%s)' % ','.join('?' * len(names)), names)} if names else {}
        missing = [n for n in names if n not in rows]
        need(not missing, 'The script uses secrets that are not in the vault: ' + ', '.join('HX_SECRET_' + n for n in missing))
        key = _key_for(c) if names else None
        for n in names:
            detail = {'device': device, 'script': script, 'run': run}
            need(audit(actor, client, n, detail), 'The audit log did not confirm the read of %s, so it was not released' % n)
            r = rows[n]
            out[n] = unseal(key, n, r['salt'], r['ct'], r['mac'])
            c.execute('UPDATE secrets SET last_used=?, last_used_by=?, uses=uses+1 WHERE name=?', (time.time(), actor, n))
    return out


# ---------------------------------------------------------------- handing values to a script

def _ps_skip_header(body):
    """Index after leading blank lines, comments and #Requires lines of a PowerShell script."""
    i, n = 0, len(body)
    while i < n:
        rest = body[i:]
        stripped = rest.lstrip()
        if not stripped:
            return n
        i += len(rest) - len(stripped)
        if stripped.startswith('<#'):
            end = body.find('#>', i)
            i = n if end < 0 else end + 2
        elif stripped.startswith('#'):
            end = body.find('\n', i)
            i = n if end < 0 else end + 1
        else:
            return i
    return n


def environment(values):
    """The values as environment variables for a PowerShell script ({'HX_SECRET_NAME': value}). The Remote broker hands
    them over sealed (src/remote/win_seal.py): on Windows they never become script text, which Script Block Logging
    would copy into the event log."""
    return {'HX_SECRET_' + n: v for n, v in sorted(values.items())}


def prepare(shell, body, values):
    """The script to send: the values as variables in front of the script as written. Bash only in the broker (the
    script goes over SSH or the macOS script stream as input, not into a log); PowerShell uses environment()."""
    if not values:
        return body
    if shell == 'bash':
        lines = ["export HX_SECRET_%s='%s'" % (n, v.replace("'", "'\\''")) for n, v in sorted(values.items())]
        return '\n'.join(lines) + '\n' + body
    lines = ["$env:HX_SECRET_%s = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('%s'))"
             % (n, base64.b64encode(v.encode()).decode()) for n, v in sorted(values.items())]
    pre = '\r\n'.join(lines) + '\r\n'
    start = _ps_skip_header(body)
    if re.match(r'(\[CmdletBinding[^\]]*\]\s*)?param\s*\(', body[start:], re.I):
        # A script that starts with param(...) must keep it first: run it as a script block after the variables.
        return pre + '& {\r\n' + body + '\r\n}\r\nexit $LASTEXITCODE\r\n'
    return pre + body


def masker(values):
    """A function that replaces the values in output (bytes) with [secret NAME]."""
    pairs = sorted(((v.encode(), ('[secret %s]' % n).encode()) for n, v in values.items() if len(v) >= MASK_MIN),
                   key=lambda p: -len(p[0]))
    if not pairs:
        return lambda b: b

    def mask(data):
        data = bytes(data)
        for v, label in pairs:
            data = data.replace(v, label)
        return data
    return mask


# ---------------------------------------------------------------- command line

def check():
    """[(name, problem)] for every value that cannot be opened."""
    bad = []
    with db() as c:
        try:
            key = _key_for(c)
        except Error as e:
            n = c.execute('SELECT count(*) FROM secrets').fetchone()[0]
            return [('*', str(e))] if n else []
        for r in c.execute('SELECT * FROM secrets ORDER BY name'):
            try:
                unseal(key, r['name'], r['salt'], r['ct'], r['mac'])
            except Error as e:
                bad.append((r['name'], str(e)))
    return bad


def main(argv):
    def when(t):
        return time.strftime('%Y-%m-%d %H:%M', time.localtime(t)) if t else 'never'
    if argv == ['status']:
        s = status()
        print('Key:      ' + ('present' if s['key'] else 'MISSING'))
        print('Matches:  ' + {True: 'yes', False: 'NO', None: '(no secrets saved yet)'}[s['matches']])
        print('Secrets:  %d' % s['secrets'])
        if s['problem']:
            print('Problem:  ' + s['problem'])
        return 0 if not s['problem'] or not s['secrets'] else 1
    if argv == ['list']:
        for r in listing():
            print('%-30s used %-5d last %-16s %s' % (r['name'], r['uses'], when(r['last_used']), r['description']))
        return 0
    if argv == ['check']:
        bad = check()
        for n, why in bad:
            print('%s: %s' % (n, why))
        print('Vault OK' if not bad else '%d problem(s)' % len(bad))
        return 1 if bad else 0
    print(__doc__.split('Command line')[1].strip(), file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
