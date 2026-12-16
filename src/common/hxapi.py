#!/usr/bin/env python3
"""HyperX RMM REST API: scoped access tokens and the approval requests made through them.

One SQLite file, /var/lib/hyperx-rmm/api/api.sqlite3 (folder root:hxapi 2770). Two programs use it:

  * the API service (ops/api/hxapi_server.py, group hxapi) checks tokens and records approval requests;
  * HyperX Command (root) creates and revokes tokens and lets an administrator approve or reject requests.

Tokens
  hxr_<id>_<secret>. Only the SHA-256 of the whole token is stored, so a token is shown once, when it is made, and
  cannot be shown again. Every token has
    role      read     read endpoints only
              request  read endpoints, and it may ask for an action an administrator then approves or rejects
    scope     every device, the devices of one or more device groups, or the devices of one or more clients
              (resolved on every call, so a device that joins or leaves a group or client is in or out of the
              token's view at once)
    networks  the client addresses it may be used from (default: the administrator networks)
    expires   1 to 365 days after it was made
  A token never acts by itself. Nothing reachable through it changes a device, a setting or an approval: the most it
  can do is ask (role request), and an administrator decides in Administration > API & webhooks.

Approval requests (role request)
  patch.approve   approve updates in Patch management           {"ids": [update ids]}
  patch.install   install approved updates on devices           {"hosts": [...], "updates": [ids] or null,
                                                                  "reboot": "ring" | "if_required" | "never"}
  patch.reboot    restart a device through Patch management    {"host": "FS01"}
  These are the actions that already need an administrator's confirmation in the console. A request waits as
  pending for 7 days, then expires. An approved request runs as the administrator who approved it.

  hxapi.py tokens        list tokens (never their secrets)
  hxapi.py revoke ID     revoke a token now
"""
from contextlib import contextmanager
import hashlib, hmac, ipaddress, json, os, pathlib, re, secrets, sqlite3, sys, time

DB = pathlib.Path(os.environ.get('HX_API_DB', '/var/lib/hyperx-rmm/api/api.sqlite3'))
PATCHES = pathlib.Path(os.environ.get('HX_API_PATCHES', '/var/lib/hyperx-rmm/api/patches.json'))

ROLES = ('read', 'request')
KINDS = ('patch.approve', 'patch.install', 'patch.reboot')
STATES = ('pending', 'approved', 'rejected', 'expired', 'canceled', 'failed')
TOKEN = re.compile(r'hxr_([0-9a-f]{12})_([A-Za-z0-9_-]{43})\Z')
ID = re.compile(r'[0-9a-f]{12}\Z')
REQUEST_ID = re.compile(r'[0-9a-f]{16}\Z')
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9 ._()-]{0,47}\Z')
HOST = re.compile(r'[A-Z0-9][A-Z0-9-]{0,62}\Z')
UPDATE = re.compile(r'[0-9a-f]{32}\Z')
MAX_TOKENS, MAX_PENDING, MAX_NETWORKS, MAX_GROUPS = 50, 50, 16, 20
REQUEST_DAYS = 7
USED_EVERY = 60          # seconds between last-used updates of one token

SCHEMA = '''
CREATE TABLE IF NOT EXISTS tokens(id TEXT PRIMARY KEY, name TEXT NOT NULL, hash TEXT NOT NULL, role TEXT NOT NULL,
  scope TEXT NOT NULL, networks TEXT NOT NULL, created REAL NOT NULL, created_by TEXT NOT NULL, expires REAL NOT NULL,
  revoked REAL, revoked_by TEXT, last_used REAL, last_client TEXT, uses INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS requests(id TEXT PRIMARY KEY, token TEXT NOT NULL, token_name TEXT NOT NULL, kind TEXT NOT NULL,
  params TEXT NOT NULL, hosts TEXT NOT NULL, reason TEXT NOT NULL, client TEXT NOT NULL, state TEXT NOT NULL,
  created REAL NOT NULL, expires REAL NOT NULL, decided REAL, decided_by TEXT, note TEXT, result TEXT);
CREATE INDEX IF NOT EXISTS requests_state ON requests(state, created);
CREATE INDEX IF NOT EXISTS requests_token ON requests(token, created);
'''


class Error(ValueError):
    """A request that cannot be accepted; the message is safe to show."""


def need(ok, msg):
    if not ok:
        raise Error(msg)


# ---------------------------------------------------------------------------------------------- storage

@contextmanager
def db(write=False):
    # The folder is shared with the API service (group hxapi, setgid): the file must be group-writable. The process
    # umask is changed only while the file is first made, since it applies to every thread.
    old = os.umask(0o007) if not DB.exists() else None
    try:
        DB.parent.mkdir(parents=True, exist_ok=True)
        c = sqlite3.connect(str(DB), timeout=10, isolation_level=None)
    finally:
        if old is not None:
            os.umask(old)
    c.row_factory = sqlite3.Row
    try:
        c.executescript(SCHEMA)
        try:
            if os.stat(DB).st_uid == os.geteuid():
                os.chmod(DB, 0o660)
        except OSError:
            pass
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


def _hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


# ---------------------------------------------------------------------------------------------- scope

def clean_scope(v):
    """{'all': True}, {'groups': [group ids]} or {'clients': [client ids]} (HX CLIENTS 1.0)."""
    need(isinstance(v, dict), 'Choose which devices the token can see')
    if v.get('all') is True:
        return {'all': True}
    if 'clients' in v:
        cl = v.get('clients')
        need(isinstance(cl, list) and 1 <= len(cl) <= MAX_GROUPS and all(type(x) is int and x > 0 for x in cl),
             'Choose every device or 1 to %d clients' % MAX_GROUPS)
        return {'clients': sorted(set(cl))}
    g = v.get('groups')
    need(isinstance(g, list) and 1 <= len(g) <= MAX_GROUPS and all(type(x) is int and x > 0 for x in g),
         'Choose every device or 1 to %d device groups' % MAX_GROUPS)
    return {'groups': sorted(set(g))}


def clean_networks(v, default):
    if v in (None, [], ''):
        v = list(default)
    if isinstance(v, str):
        v = [x for x in re.split(r'[\s,]+', v) if x]
    need(isinstance(v, list) and 1 <= len(v) <= MAX_NETWORKS, 'Give 1 to %d networks' % MAX_NETWORKS)
    out = []
    for n in v:
        try:
            out.append(str(ipaddress.ip_network(str(n).strip(), strict=False)))
        except ValueError:
            raise Error('Not a network: ' + str(n)[:60])
    return sorted(set(out))


def scope_hosts(scope, resolve=None, devices=None):
    """Device names a scope covers, or None for every device."""
    if scope.get('all'):
        return None
    if 'clients' in scope:   # HX CLIENTS 1.0: a deleted client covers nothing; a damaged store covers nothing
        try:
            import hxclients
            return hxclients.hosts_of(scope.get('clients') or [], devs=devices)
        except Exception:
            return set()
    if resolve is None:
        import hxgroups
        devs = hxgroups.devices() if devices is None else devices

        def resolve(gid):
            return hxgroups.resolve(gid, devs)
    out = set()
    for gid in scope.get('groups', []):
        try:
            out.update(resolve(gid))
        except ValueError:
            pass   # a deleted group covers nothing
    return out


def in_scope(hosts_allowed, host):
    return hosts_allowed is None or host in hosts_allowed


def describe_scope(scope, names=None):
    if scope.get('all'):
        return 'Every device'
    names = names or {}
    if 'clients' in scope:
        return 'Clients: ' + ', '.join('#%d' % c for c in scope['clients'])
    return 'Groups: ' + ', '.join(names.get(g, '#%d' % g) for g in scope['groups'])


# ---------------------------------------------------------------------------------------------- tokens

def public_token(r, now=None):
    now = time.time() if now is None else now
    state = 'revoked' if r['revoked'] else 'expired' if r['expires'] <= now else 'active'
    return {'id': r['id'], 'name': r['name'], 'role': r['role'], 'scope': json.loads(r['scope']),
            'networks': json.loads(r['networks']), 'created': r['created'], 'created_by': r['created_by'],
            'expires': r['expires'], 'revoked': r['revoked'], 'revoked_by': r['revoked_by'], 'last_used': r['last_used'],
            'last_client': r['last_client'], 'uses': r['uses'], 'state': state, 'prefix': 'hxr_' + r['id']}


def create_token(d, actor, default_networks, now=None):
    """Make a token. Returns (public row, secret token). The secret is never stored or shown again."""
    now = time.time() if now is None else now
    need(isinstance(d, dict), 'Invalid token')
    name = d.get('name')
    need(isinstance(name, str) and NAME.fullmatch(name.strip()), 'Name: 1 to 48 letters, digits, spaces and . _ ( ) -')
    name = name.strip()
    role = d.get('role')
    need(role in ROLES, 'Choose Read or Read and request approval')
    days = d.get('days')
    need(type(days) is int and 1 <= days <= 365, 'The token must expire in 1 to 365 days')
    scope = clean_scope(d.get('scope'))
    nets = clean_networks(d.get('networks'), default_networks)
    with db(True) as c:
        live = c.execute('SELECT count(*) FROM tokens WHERE revoked IS NULL AND expires>?', (now,)).fetchone()[0]
        need(live < MAX_TOKENS, 'At most %d active tokens' % MAX_TOKENS)
        need(not c.execute('SELECT 1 FROM tokens WHERE name=? AND revoked IS NULL AND expires>?', (name, now)).fetchone(),
             'An active token has that name')
        tid = secrets.token_hex(6)
        token = 'hxr_%s_%s' % (tid, secrets.token_urlsafe(32))
        c.execute('INSERT INTO tokens(id,name,hash,role,scope,networks,created,created_by,expires) VALUES(?,?,?,?,?,?,?,?,?)',
                  (tid, name, _hash(token), role, json.dumps(scope), json.dumps(nets), now, actor, now + days * 86400))
        row = c.execute('SELECT * FROM tokens WHERE id=?', (tid,)).fetchone()
    return public_token(row, now), token


def revoke_token(tid, actor, now=None):
    now = time.time() if now is None else now
    need(isinstance(tid, str) and ID.fullmatch(tid), 'Invalid token')
    with db(True) as c:
        r = c.execute('SELECT * FROM tokens WHERE id=?', (tid,)).fetchone()
        need(r, 'Unknown token')
        if not r['revoked']:
            c.execute('UPDATE tokens SET revoked=?, revoked_by=? WHERE id=?', (now, actor, tid))
        n = c.execute("UPDATE requests SET state='canceled', decided=?, decided_by=?, note='Token revoked' WHERE token=? AND state='pending'",
                      (now, actor, tid)).rowcount
        return {'name': r['name'], 'canceled_requests': n}


def tokens(now=None):
    with db() as c:
        return [public_token(r, now) for r in c.execute('SELECT * FROM tokens ORDER BY revoked IS NOT NULL, created DESC LIMIT 500')]


def authenticate(header, client, now=None):
    """The token behind an Authorization header, or (None, reason). Checks the secret, expiry, revocation and network."""
    now = time.time() if now is None else now
    if not isinstance(header, str) or not header.startswith('Bearer ') or len(header) > 200:
        return None, 'missing'
    m = TOKEN.fullmatch(header[7:].strip())
    if not m:
        return None, 'malformed'
    with db() as c:
        r = c.execute('SELECT * FROM tokens WHERE id=?', (m.group(1),)).fetchone()
    if not r or not hmac.compare_digest(r['hash'], _hash(header[7:].strip())):
        return None, 'unknown'
    if r['revoked']:
        return None, 'revoked'
    if r['expires'] <= now:
        return None, 'expired'
    try:
        a = ipaddress.ip_address(client)
        if not any(a in ipaddress.ip_network(n) for n in json.loads(r['networks'])):
            return None, 'network'
    except ValueError:
        return None, 'network'
    t = public_token(r, now)
    if not r['last_used'] or now - r['last_used'] >= USED_EVERY or r['last_client'] != client:
        try:
            with db(True) as c:
                c.execute('UPDATE tokens SET last_used=?, last_client=?, uses=uses+1 WHERE id=?', (now, client, r['id']))
        except sqlite3.Error:
            pass
    return t, None


# ---------------------------------------------------------------------------------------------- patches view

def patches(path=None):
    """The Patch management summary HyperX Command writes for the API (empty when it has not written one yet)."""
    try:
        d = json.loads((path or PATCHES).read_text())
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


# ---------------------------------------------------------------------------------------------- requests

def clean_request(d, allowed, patch_view):
    """Validate an approval request from a token. allowed: device names in the token's scope (None: every device).
    Returns (kind, params, hosts)."""
    need(isinstance(d, dict), 'Send a JSON object')
    kind = d.get('kind')
    need(kind in KINDS, 'kind must be one of ' + ', '.join(KINDS))
    p = d.get('params') if isinstance(d.get('params'), dict) else {}

    def host_ok(h):
        need(isinstance(h, str) and HOST.fullmatch(h), 'Invalid device name')
        need(in_scope(allowed, h), h + ' is not in this token\'s devices')
        return h

    if kind == 'patch.approve':
        ids = p.get('ids')
        need(isinstance(ids, list) and 1 <= len(ids) <= 200 and all(isinstance(i, str) and UPDATE.fullmatch(i) for i in ids)
             and len(set(ids)) == len(ids), 'params.ids: 1 to 200 update ids')
        ups = {u.get('id'): u for u in patch_view.get('updates', []) if isinstance(u, dict)}
        hosts = set()
        for i in ids:
            u = ups.get(i)
            need(u, 'Unknown or no longer pending update: ' + i)
            mine = [h for h in u.get('hosts', []) if in_scope(allowed, h)]
            need(mine, 'Update ' + i + ' is not pending on any of this token\'s devices')
            hosts.update(mine)
        return kind, {'ids': ids}, sorted(hosts)
    if kind == 'patch.install':
        hl = p.get('hosts')
        need(isinstance(hl, list) and 1 <= len(hl) <= 50 and len(set(hl)) == len(hl), 'params.hosts: 1 to 50 devices')
        hl = [host_ok(h) for h in hl]
        only = p.get('updates')
        need(only is None or (isinstance(only, list) and 1 <= len(only) <= 100 and all(isinstance(i, str) and UPDATE.fullmatch(i) for i in only)),
             'params.updates: null for every approved update, or 1 to 100 update ids')
        reboot = p.get('reboot', 'ring')
        need(reboot in ('ring', 'if_required', 'never'), 'params.reboot: ring, if_required or never')
        return kind, {'hosts': hl, 'updates': only, 'reboot': reboot}, sorted(hl)
    h = host_ok(p.get('host'))
    return kind, {'host': h}, [h]


def create_request(token, d, client, allowed, patch_view, now=None):
    now = time.time() if now is None else now
    need(token['role'] == 'request', 'This token can only read. Make a token with "Read and request approval".')
    kind, params, hosts = clean_request(d, allowed, patch_view)
    reason = d.get('reason', '')
    need(isinstance(reason, str) and len(reason) <= 300 and reason.isprintable(), 'reason: up to 300 characters of text')
    with db(True) as c:
        n = c.execute("SELECT count(*) FROM requests WHERE token=? AND state='pending'", (token['id'],)).fetchone()[0]
        need(n < MAX_PENDING, 'This token has %d requests waiting; wait for an administrator to decide' % n)
        rid = secrets.token_hex(8)
        c.execute('INSERT INTO requests(id,token,token_name,kind,params,hosts,reason,client,state,created,expires) VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                  (rid, token['id'], token['name'], kind, json.dumps(params), json.dumps(hosts), reason.strip(), client, 'pending', now,
                   now + REQUEST_DAYS * 86400))
        return public_request(c.execute('SELECT * FROM requests WHERE id=?', (rid,)).fetchone())


def public_request(r):
    return {'id': r['id'], 'token': r['token'], 'token_name': r['token_name'], 'kind': r['kind'], 'params': json.loads(r['params']),
            'hosts': json.loads(r['hosts']), 'reason': r['reason'], 'client': r['client'], 'state': r['state'], 'created': r['created'],
            'expires': r['expires'], 'decided': r['decided'], 'decided_by': r['decided_by'], 'note': r['note'],
            'result': json.loads(r['result']) if r['result'] else None}


def expire(c, now):
    c.execute("UPDATE requests SET state='expired', decided=? WHERE state='pending' AND expires<=?", (now, now))
    c.execute('DELETE FROM requests WHERE created<?', (now - 180 * 86400,))


def requests(token=None, state=None, limit=200, now=None):
    now = time.time() if now is None else now
    with db(True) as c:
        expire(c, now)
        sql, args = 'SELECT * FROM requests', []
        cond = []
        if token:
            cond.append('token=?'); args.append(token)
        if state:
            cond.append('state=?'); args.append(state)
        if cond:
            sql += ' WHERE ' + ' AND '.join(cond)
        rows = c.execute(sql + ' ORDER BY created DESC LIMIT ?', args + [max(1, min(int(limit), 1000))]).fetchall()
        return [public_request(r) for r in rows]


def get_request(rid, token=None):
    need(isinstance(rid, str) and REQUEST_ID.fullmatch(rid), 'Invalid request id')
    with db(True) as c:
        expire(c, time.time())
        r = c.execute('SELECT * FROM requests WHERE id=?', (rid,)).fetchone()
    need(r and (token is None or r['token'] == token), 'Unknown request')
    return public_request(r)


def decide(rid, approve, actor, run, note='', now=None):
    """An administrator's decision. run(kind, params, actor) performs an approved request and returns its result
    (it raises ValueError when the action is refused). The request is claimed first, so it runs at most once."""
    now = time.time() if now is None else now
    need(isinstance(rid, str) and REQUEST_ID.fullmatch(rid), 'Invalid request')
    need(isinstance(note, str) and len(note) <= 300, 'Note: up to 300 characters')
    with db(True) as c:
        expire(c, now)
        r = c.execute('SELECT * FROM requests WHERE id=?', (rid,)).fetchone()
        need(r, 'Unknown request')
        need(r['state'] == 'pending', 'This request is already ' + r['state'])
        t = c.execute('SELECT * FROM tokens WHERE id=?', (r['token'],)).fetchone()
        if approve:
            need(t and not t['revoked'] and t['expires'] > now, 'The token that asked is revoked or expired; reject the request')
        c.execute("UPDATE requests SET state=?, decided=?, decided_by=?, note=? WHERE id=?",
                  ('approved' if approve else 'rejected', now, actor, note.strip(), rid))
    if not approve:
        return get_request(rid)
    req = public_request(r)
    allowed = scope_hosts(json.loads(t['scope']))
    try:
        for h in req['hosts']:
            need(in_scope(allowed, h), h + ' is no longer in the token\'s devices')
        result, state = run(req['kind'], req['params'], actor + ' (API request ' + rid[:8] + ', token ' + r['token_name'] + ')'), 'approved'
    except ValueError as e:
        result, state = {'error': str(e)[:300]}, 'failed'
    with db(True) as c:
        c.execute('UPDATE requests SET state=?, result=? WHERE id=?', (state, json.dumps(result)[:4000], rid))
    return get_request(rid)


def pending_count():
    try:
        with db(True) as c:
            expire(c, time.time())
            return c.execute("SELECT count(*) FROM requests WHERE state='pending'").fetchone()[0]
    except sqlite3.Error:
        return 0


def main(argv):
    if argv[:1] == ['tokens']:
        for t in tokens():
            print('%s  %-24s %-8s %-8s expires %s  %s' % (t['prefix'], t['name'], t['role'], t['state'],
                                                       time.strftime('%Y-%m-%d', time.localtime(t['expires'])),
                                                       describe_scope(t['scope'])))
        return 0
    if len(argv) == 2 and argv[0] == 'revoke':
        r = revoke_token(argv[1].replace('hxr_', '')[:12], 'root (console)')
        print('Revoked %s; %d waiting request(s) canceled.' % (r['name'], r['canceled_requests']))
        try:
            import hxaudit
            hxaudit.record('api', 'token.revoke', 'root (console)', '', r['name'], 'ok', {'id': argv[1]}, wait=True)
        except Exception:
            pass
        return 0
    print(__doc__)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
