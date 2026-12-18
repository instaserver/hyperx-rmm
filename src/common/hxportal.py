#!/usr/bin/env python3
"""HyperX RMM client portal (HX PORTAL 1.0): the people at a client sign in and see their own devices and tickets.

A portal account belongs to exactly one client (hxclients). It is not a HyperX RMM user: it has no role, cannot reach
the console, Command, Remote or any agent, and its session cookie (__Host-hxportal) is checked only by the portal
service (hxportal.service, /portal/). Administrators create accounts on the dashboard's Client portal page; the
person gets a one-time invitation link, chooses a password and sets up an authenticator app (two-factor sign-in is
always on). What a portal account sees:

  Overview   its client's devices online and offline, devices that need attention, open tickets
  Devices    name, site, operating system, online, last seen, the state of its update check and open alert subjects
  Tickets    tickets it opened in the portal and tickets with a note a technician shared (hxpsa); with "may open
             tickets", it opens tickets and replies. Time, rates, assignees and internal notes never reach it.

Storage: /var/lib/hyperx-rmm/portal/portal.sqlite3 (group hxops-portal: the portal service and the dashboard), in the
nightly self-backup. Passwords: PBKDF2-SHA256 (600,000 rounds), like local console accounts. Invitation tokens and
session tokens are kept as SHA-256 hashes only.

Command line (run as root on the server):

    hxportal.py list                     portal accounts with their client and last sign-in
    hxportal.py invite EMAIL             a new invitation link for an account (resets its password and two-factor)
    hxportal.py disable EMAIL            turn an account off and end its sessions
"""
import contextlib, hashlib, hmac, json, os, pathlib, re, secrets, sqlite3, sys, time
import hxshared

VERSION = '1.0.0'
DB = pathlib.Path(os.environ.get('HX_PORTAL_DB', '/var/lib/hyperx-rmm/portal/portal.sqlite3'))
OPS = pathlib.Path(os.environ.get('HX_OPS_ROOT', '/var/lib/hyperx-rmm/ops'))
TTL = 8 * 3600                 # a session lasts 8 hours
INVITE_TTL = 72 * 3600         # an invitation link works for 3 days
ROUNDS = 600000
PASSWORD_MIN, PASSWORD_MAX = 12, 256
FAIL_LIMIT, LOCK = 5, 15 * 60  # five wrong passwords or codes lock an account for 15 minutes
MAX_ACCOUNTS, MAX_SESSIONS, MAX_PER_ACCOUNT = 2000, 4000, 10
EMAIL = re.compile(r'[A-Za-z0-9.!#$%&\'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+\Z')
TOKEN = re.compile(r'[A-Za-z0-9_-]{43}\Z')
SETTINGS = {'enabled': False, 'title': 'Client portal', 'welcome': '', 'phone': '', 'email': '', 'hours': '', 'tickets': True}

SCHEMA = '''
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS accounts(id INTEGER PRIMARY KEY, client INTEGER NOT NULL, email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  name TEXT NOT NULL, tickets INTEGER NOT NULL DEFAULT 1, enabled INTEGER NOT NULL DEFAULT 1, salt TEXT, hash TEXT, totp TEXT,
  invite TEXT, invite_expires REAL, invite_secret TEXT, failed INTEGER NOT NULL DEFAULT 0, locked_until REAL NOT NULL DEFAULT 0,
  created REAL NOT NULL, actor TEXT NOT NULL, last_login REAL);
CREATE TABLE IF NOT EXISTS sessions(hash TEXT PRIMARY KEY, account INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  created REAL NOT NULL, expires REAL NOT NULL, address TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS sessions_account ON sessions(account);
'''


class Error(ValueError):
    """A request that cannot be done; the message is safe to show to the person."""


def need(ok, message):
    if not ok:
        raise Error(message)


def _totp():
    try:
        import hx_totp
    except ImportError:   # installed: /opt/hyperx-rmm/identity; source tree: src/identity
        sys.path.append(str(pathlib.Path(__file__).resolve().parent.parent / 'identity'))
        import hx_totp
    return hx_totp


@contextlib.contextmanager
def db(write=False):
    old = os.umask(0o007)   # the folder is shared with the hxops-portal group (setgid)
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


def label(v, limit, what, empty=False):
    need(isinstance(v, str), what + ' must be text')
    v = ' '.join(v.split())
    need(empty or v, what + ' is required')
    need(len(v) <= limit and v.isprintable(), what + ' is too long or has unprintable characters')
    return v


def email(v):
    v = label(v, 254, 'E-mail address').lower()
    need(EMAIL.fullmatch(v), 'Enter an e-mail address such as jane@example.com')
    return v


def sha(t):
    return hashlib.sha256(t.encode()).hexdigest()


def hash_password(p, salt):
    return hashlib.pbkdf2_hmac('sha256', p.encode(), bytes.fromhex(salt), ROUNDS).hex()


def password_ok(p):
    need(isinstance(p, str) and PASSWORD_MIN <= len(p) <= PASSWORD_MAX, 'The password needs %d to %d characters' % (PASSWORD_MIN, PASSWORD_MAX))
    need(len(set(p)) >= 5, 'Choose a password with more different characters')
    return p


# ---------------------------------------------------------------- settings

def settings(c=None):
    if c is None:
        with db() as c:
            return settings(c)
    out = dict(SETTINGS)
    for r in c.execute('SELECT key, value FROM settings'):
        if r['key'] in out:
            try:
                out[r['key']] = json.loads(r['value'])
            except ValueError:
                pass
    return out


def _clean_settings(d):
    need(isinstance(d, dict), 'Invalid settings')
    out = {'enabled': d.get('enabled') is True, 'tickets': d.get('tickets') is not False,
           'title': label(d.get('title') or SETTINGS['title'], 60, 'Portal title'),
           'welcome': label(d.get('welcome') or '', 600, 'Welcome text', empty=True),
           'phone': label(d.get('phone') or '', 40, 'Support phone', empty=True),
           'email': label(d.get('email') or '', 254, 'Support e-mail', empty=True),
           'hours': label(d.get('hours') or '', 120, 'Support hours', empty=True)}
    if out['email']:
        need(EMAIL.fullmatch(out['email']), 'Support e-mail: enter an address such as support@example.com')
    return out


# ---------------------------------------------------------------- administrators (dashboard)

def _client_names():
    try:
        import hxclients
        return hxclients.names()
    except Exception:
        return {1: 'Default'}


def _public(r, names, now):
    t = json.loads(r['totp']) if r['totp'] else None
    state = 'disabled' if not r['enabled'] else 'active' if r['hash'] and t else 'invited' if r['invite'] and (r['invite_expires'] or 0) > now else 'invite expired'
    return {'id': r['id'], 'client': r['client'], 'client_name': names.get(r['client'], '#%d' % r['client']), 'email': r['email'], 'name': r['name'],
            'tickets': bool(r['tickets']), 'enabled': bool(r['enabled']), 'state': state, 'two_factor': bool(t),
            'invite_expires': r['invite_expires'] if state == 'invited' else None, 'created': r['created'], 'last_login': r['last_login'],
            'locked': (r['locked_until'] or 0) > now}


def admin_view(now=None):
    """The dashboard's Client portal page: settings and every account (never a password, secret or token)."""
    now = now or time.time()
    names = _client_names()
    with db() as c:
        rows = c.execute('SELECT * FROM accounts ORDER BY client, email').fetchall()
        sessions = {r['account']: r['n'] for r in c.execute('SELECT account, count(*) n FROM sessions WHERE expires>? GROUP BY account', (now,))}
        out = {'schema': 1, 'version': VERSION, 'settings': settings(c),
               'accounts': [dict(_public(r, names, now), sessions=sessions.get(r['id'], 0)) for r in rows],
               'clients': [{'id': k, 'name': v} for k, v in sorted(names.items(), key=lambda x: (x[0] != 1, x[1].lower()))]}
    try:
        import hxsettings as HXS
        out['url'] = HXS.OPS_URL + '/portal/'
        out['mobile_url'] = HXS.OPS_URL + '/m/'
        out['networks'] = list(HXS.S.get('portal_networks') or [])
        out['admin_networks'] = list(HXS.S.get('admin_networks') or [])
    except Exception:
        pass
    return out


def _invite(c, aid, now):
    """A new invitation for an account: the token is shown once; the password, two-factor and sessions are cleared."""
    token = secrets.token_urlsafe(32)
    c.execute('UPDATE accounts SET invite=?, invite_expires=?, invite_secret=NULL, salt=NULL, hash=NULL, totp=NULL, failed=0, locked_until=0 WHERE id=?',
              (sha(token), now + INVITE_TTL, aid))
    c.execute('DELETE FROM sessions WHERE account=?', (aid,))
    return token


def _account(c, ref):
    need(type(ref) is int, 'Unknown portal account')
    r = c.execute('SELECT * FROM accounts WHERE id=?', (ref,)).fetchone()
    need(r, 'Unknown portal account')
    return r


def apply(action, d, actor, now=None):
    """One change from the dashboard (Administrators only). Returns a short result; an invitation link's token is in
    'invite' and is never stored or shown again."""
    need(isinstance(d, dict), 'Invalid request')
    actor = label(actor, 160, 'Operator')
    now = now or time.time()
    names = _client_names()
    with db(write=True) as c:
        if action == 'settings':
            new = _clean_settings(d.get('settings'))
            for k, v in new.items():
                c.execute('INSERT INTO settings(key, value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value', (k, json.dumps(v)))
            if not new['enabled']:
                c.execute('DELETE FROM sessions')   # turning the portal off signs everybody out
            return {'ok': True, 'summary': 'Client portal %s' % ('on' if new['enabled'] else 'off')}
        if action == 'create':
            client = d.get('client')
            need(type(client) is int and client in names, 'Pick a client')
            addr = email(d.get('email'))
            need(not c.execute('SELECT 1 FROM accounts WHERE email=?', (addr,)).fetchone(), 'A portal account with that e-mail address exists')
            need(c.execute('SELECT count(*) FROM accounts').fetchone()[0] < MAX_ACCOUNTS, 'Portal account limit reached (%d)' % MAX_ACCOUNTS)
            name = label(d.get('name'), 80, 'Name')
            aid = c.execute('INSERT INTO accounts(client, email, name, tickets, enabled, created, actor) VALUES(?,?,?,?,1,?,?)',
                            (client, addr, name, 1 if d.get('tickets') is not False else 0, now, actor)).lastrowid
            return {'id': aid, 'invite': _invite(c, aid, now), 'expires': now + INVITE_TTL, 'email': addr,
                    'summary': 'Portal account %s created for %s' % (addr, names[client])}
        r = _account(c, d.get('id'))
        if action == 'update':
            client = d.get('client', r['client'])
            need(type(client) is int and client in names, 'Pick a client')
            name = label(d.get('name', r['name']), 80, 'Name')
            tickets = 1 if d.get('tickets', bool(r['tickets'])) else 0
            c.execute('UPDATE accounts SET client=?, name=?, tickets=? WHERE id=?', (client, name, tickets, r['id']))
            if client != r['client']:
                c.execute('DELETE FROM sessions WHERE account=?', (r['id'],))   # it now sees another client: sign in again
            return {'ok': True, 'summary': 'Portal account %s changed' % r['email']}
        if action == 'invite':
            return {'id': r['id'], 'invite': _invite(c, r['id'], now), 'expires': now + INVITE_TTL, 'email': r['email'],
                    'summary': 'New invitation for %s (password and two-factor reset)' % r['email']}
        if action in ('disable', 'enable'):
            c.execute('UPDATE accounts SET enabled=?, failed=0, locked_until=0 WHERE id=?', (1 if action == 'enable' else 0, r['id']))
            if action == 'disable':
                c.execute('DELETE FROM sessions WHERE account=?', (r['id'],))
            return {'ok': True, 'summary': 'Portal account %s %sd' % (r['email'], action)}
        if action == 'signout':
            n = c.execute('DELETE FROM sessions WHERE account=?', (r['id'],)).rowcount
            return {'ok': True, 'ended': n, 'summary': 'Sessions of %s ended' % r['email']}
        if action == 'delete':
            need(d.get('confirm') == r['email'], 'Type the e-mail address to confirm')
            c.execute('DELETE FROM accounts WHERE id=?', (r['id'],))
            return {'ok': True, 'summary': 'Portal account %s deleted' % r['email']}
    raise Error('Unknown action')


# ---------------------------------------------------------------- sign-in (portal service)

def _row(c, aid):
    r = c.execute('SELECT * FROM accounts WHERE id=?', (aid,)).fetchone()
    return dict(r) if r else None


def invitation(token, now=None):
    """Open an invitation link: the account and a new authenticator secret to scan (kept until activation)."""
    now = now or time.time()
    need(isinstance(token, str) and TOKEN.fullmatch(token), 'This invitation link is not valid. Ask your IT team for a new one.')
    with db(write=True) as c:
        need(settings(c)['enabled'], 'The client portal is turned off')
        r = c.execute('SELECT * FROM accounts WHERE invite=?', (sha(token),)).fetchone()
        need(r and r['enabled'] and (r['invite_expires'] or 0) > now, 'This invitation link is not valid or has expired. Ask your IT team for a new one.')
        secret = r['invite_secret'] or _totp().new_secret()
        c.execute('UPDATE accounts SET invite_secret=? WHERE id=?', (secret, r['id']))
        title = settings(c)['title']
    return {'email': r['email'], 'name': r['name'], 'client': _client_names().get(r['client'], ''), 'secret': secret,
            'uri': _totp().uri(secret, r['email'], issuer=title[:40] or 'HyperX RMM')}


def activate(token, password, code, now=None):
    """Finish an invitation: the password and the first authenticator code. Returns (account, recovery codes)."""
    now = now or time.time()
    need(isinstance(token, str) and TOKEN.fullmatch(token), 'This invitation link is not valid')
    password_ok(password)
    hx_totp = _totp()
    with db(write=True) as c:
        need(settings(c)['enabled'], 'The client portal is turned off')
        r = c.execute('SELECT * FROM accounts WHERE invite=?', (sha(token),)).fetchone()
        need(r and r['enabled'] and (r['invite_expires'] or 0) > now and r['invite_secret'], 'This invitation link is not valid or has expired')
        step = hx_totp.match(r['invite_secret'], code, now=now)
        need(step is not None, 'That code did not match. Check that the phone clock is set automatically and enter the newest code.')
        codes, hashes = hx_totp.new_recovery()
        salt = secrets.token_hex(32)
        c.execute('UPDATE accounts SET salt=?, hash=?, totp=?, invite=NULL, invite_expires=NULL, invite_secret=NULL, failed=0, locked_until=0 WHERE id=?',
                  (salt, hash_password(password, salt), json.dumps({'secret': r['invite_secret'], 'last': step, 'recovery': hashes}), r['id']))
        return _row(c, r['id']), codes


FALLBACK_SALT = '00' * 32


def login(address, password, code, now=None):
    """Check a sign-in. Returns ('code', None) when the password is right and the code is still missing, ('ok', account)
    when both are right. Wrong details raise Error with one message for every reason, so nobody learns which accounts
    exist; five failures lock the account for 15 minutes."""
    now = now or time.time()
    bad = 'Wrong e-mail address, password or code'
    try:
        addr = email(address)
    except Error:
        addr = None
    with db() as c:
        on = settings(c)['enabled']
        r = c.execute('SELECT * FROM accounts WHERE email=?', (addr,)).fetchone() if addr else None
    need(on, 'The client portal is turned off')
    ok = isinstance(password, str) and 1 <= len(password) <= PASSWORD_MAX
    digest = hash_password(password if ok else 'x', r['salt'] if r and r['salt'] else FALLBACK_SALT)   # same work either way
    if not (r and r['enabled'] and r['hash'] and r['totp']):
        raise Error(bad)
    if (r['locked_until'] or 0) > now:
        raise Error('Too many wrong attempts. Wait 15 minutes, then try again.')
    if not ok or not hmac.compare_digest(digest, r['hash']):
        _failed(r['id'], now)
        raise Error(bad)
    if code in (None, ''):
        return 'code', None
    hx_totp = _totp()
    t = json.loads(r['totp'])
    step = hx_totp.match(t['secret'], code, t.get('last', -1), now=now)
    used = 'code'
    if step is None:
        rest = hx_totp.use_recovery(t.get('recovery', []), code)
        if rest is None:
            _failed(r['id'], now)
            raise Error('That code did not work. Enter the newest 6-digit code from your authenticator app.')
        t['recovery'] = rest
        used = 'recovery code'
    else:
        t['last'] = step
    with db(write=True) as c:
        c.execute('UPDATE accounts SET totp=?, failed=0, locked_until=0, last_login=? WHERE id=?', (json.dumps(t), now, r['id']))
        out = _row(c, r['id'])
    out['used'] = used
    out['recovery_left'] = len(t.get('recovery', []))
    return 'ok', out


def known(address):
    """True when address is a portal account (the audit log names only real accounts: a password typed into the
    e-mail box must never reach it)."""
    try:
        addr = email(address)
        with db() as c:
            return bool(c.execute('SELECT 1 FROM accounts WHERE email=?', (addr,)).fetchone())
    except (Error, sqlite3.Error):
        return False


def _failed(aid, now):
    with db(write=True) as c:
        n = (c.execute('SELECT failed FROM accounts WHERE id=?', (aid,)).fetchone() or [0])[0] + 1
        c.execute('UPDATE accounts SET failed=?, locked_until=? WHERE id=?', (0 if n >= FAIL_LIMIT else n, now + LOCK if n >= FAIL_LIMIT else 0, aid))


def new_session(account, address='', now=None):
    """A session token for a signed-in account (the cookie value); only its hash is stored."""
    now = now or time.time()
    token = secrets.token_urlsafe(32)
    with db(write=True) as c:
        c.execute('DELETE FROM sessions WHERE expires<=?', (now,))
        need(c.execute('SELECT count(*) FROM sessions').fetchone()[0] < MAX_SESSIONS, 'Too many people are signed in. Try again later.')
        mine = [r['hash'] for r in c.execute('SELECT hash FROM sessions WHERE account=? ORDER BY created', (account,))]
        for h in mine[:max(0, len(mine) - MAX_PER_ACCOUNT + 1)]:
            c.execute('DELETE FROM sessions WHERE hash=?', (h,))
        c.execute('INSERT INTO sessions(hash, account, created, expires, address) VALUES(?,?,?,?,?)', (sha(token), account, now, now + TTL, str(address)[:64]))
    return token


def session(token, now=None):
    """The account behind a session token, or None (expired, signed out, disabled, or the portal is off)."""
    now = now or time.time()
    if not isinstance(token, str) or not TOKEN.fullmatch(token):
        return None
    try:
        with db() as c:
            if not settings(c)['enabled']:
                return None
            r = c.execute('SELECT a.*, s.expires session_expires FROM sessions s JOIN accounts a ON a.id=s.account WHERE s.hash=? AND s.expires>?',
                          (sha(token), now)).fetchone()
    except sqlite3.Error:
        return None
    return dict(r) if r and r['enabled'] and r['hash'] and r['totp'] else None


def end_session(token):
    if isinstance(token, str) and TOKEN.fullmatch(token):
        with db(write=True) as c:
            c.execute('DELETE FROM sessions WHERE hash=?', (sha(token),))


def change_password(account, current, new, now=None):
    """A signed-in person changes their own password; their other sessions end."""
    password_ok(new)
    with db(write=True) as c:
        r = c.execute('SELECT * FROM accounts WHERE id=?', (account['id'],)).fetchone()
        need(r and r['hash'] and isinstance(current, str) and len(current) <= PASSWORD_MAX
             and hmac.compare_digest(hash_password(current, r['salt']), r['hash']), 'Your current password is not right')
        salt = secrets.token_hex(32)
        c.execute('UPDATE accounts SET salt=?, hash=? WHERE id=?', (salt, hash_password(new, salt), r['id']))
        c.execute('DELETE FROM sessions WHERE account=?', (r['id'],))   # every session ends; the caller starts a new one
    return {'ok': True}


# ---------------------------------------------------------------- what an account sees

def _json(name, default):
    try:
        d = json.loads((OPS / name).read_text())
        return d if isinstance(d, dict) else default
    except (OSError, ValueError):
        return default


def client_hosts(client):
    """Upper-case names of the client's devices, and {HOST: site name}."""
    import hxclients
    snap = hxclients.snapshot()
    sites = {s['id']: s['name'] for cl in snap['clients'] for s in cl.get('sites', [])}
    mine = {h.upper(): sites.get(v['site'], '') for h, v in snap['devices'].items() if v['client'] == client}
    return set(mine), mine


def devices(client):
    """The client's devices for the portal: no addresses, versions of agents, or anything about other clients."""
    hosts, sites = client_hosts(client)
    fleet = _json('agent-fleet.json', {})
    alerts = {}
    try:
        import hxcorrelate
        names = {h for h in hosts}
        for i in _json('sentinel.json', {}).get('incidents') or []:
            if isinstance(i, dict) and i.get('state', 'open') != 'resolved':
                dev = hxcorrelate.device(i.get('key', ''), names)
                if dev and dev.upper() in hosts:
                    alerts.setdefault(dev.upper(), []).append({'subject': str(i.get('subject') or '')[:160], 'level': i.get('level')})
    except Exception:
        pass
    rows = []
    for a in fleet.get('agents') or []:
        if not isinstance(a, dict) or str(a.get('name', '')).upper() not in hosts:
            continue
        n = a['name'].upper()
        rows.append({'name': a['name'], 'site': sites.get(n, ''), 'kind': a.get('kind'), 'os': a.get('os') or '', 'online': a.get('online') is True,
                     'last_seen': a.get('last_seen'), 'patch_status': a.get('patch_status'), 'alerts': alerts.get(n, [])})
    rows.sort(key=lambda r: (not r['alerts'], r['online'], r['name'].upper()))
    return {'sampled': fleet.get('sampled'), 'devices': rows}


def overview(client):
    d = devices(client)
    rows = d['devices']
    try:
        import hxpsa
        tickets = hxpsa.portal_tickets(client)
    except Exception:
        tickets = []
    open_ = [t for t in tickets if t['status'] not in ('resolved', 'closed')]
    return {'sampled': d['sampled'], 'devices': len(rows), 'online': sum(r['online'] for r in rows), 'offline': sum(not r['online'] for r in rows),
            'attention': sum(bool(r['alerts']) for r in rows), 'update_checks_failing': sum(r['patch_status'] in ('failed', 'stale') for r in rows),
            'tickets_open': len(open_), 'tickets_waiting': sum(t['status'] == 'waiting' for t in open_),
            'recent_tickets': tickets[:5], 'attention_devices': [r for r in rows if r['alerts']][:10]}


# ---------------------------------------------------------------- command line

def main(argv):
    if argv[:1] == ['list']:
        v = admin_view()
        for a in v['accounts']:
            print('%-40s %-24s %-14s last sign-in %s' % (a['email'], a['client_name'][:24], a['state'],
                                                         time.strftime('%Y-%m-%d %H:%M', time.localtime(a['last_login'])) if a['last_login'] else 'never'))
        print('Client portal is %s' % ('on' if v['settings']['enabled'] else 'off'))
        return 0
    if argv[:1] in (['invite'], ['disable']) and len(argv) == 2:
        with db() as c:
            r = c.execute('SELECT id FROM accounts WHERE email=?', (argv[1].lower(),)).fetchone()
        if not r:
            print('No portal account', argv[1], file=sys.stderr)
            return 2
        out = apply(argv[0], {'id': r['id']}, 'root (console)')
        try:
            import hxaudit
            hxaudit.record('portal', 'account.' + argv[0], 'root (console)', '', argv[1].lower(), 'ok', {}, wait=True)
        except Exception:
            pass
        if argv[0] == 'invite':
            try:
                import hxsettings as HXS
                base = HXS.OPS_URL
            except Exception:
                base = 'https://<HyperX RMM address>'
            print('Invitation link (works once, for 3 days): %s/portal/#invite=%s' % (base, out['invite']))
        else:
            print(out['summary'])
        return 0
    print(__doc__.split('Command line')[1].split('\n', 2)[2].rstrip())
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
