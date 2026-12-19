#!/usr/bin/env python3
"""HX RMM outbound webhooks: signed JSON events for incidents, vulnerability findings and patch runs.

Administration > API & webhooks adds receivers (through HX Command, root). Everything lives in one root-only
SQLite file, /var/lib/hxrmm/webhooks/webhooks.sqlite3 (folder 0700): the receivers with their signing secrets,
and an outbox of events waiting to be delivered.

Events
  incident.opened, incident.changed, incident.resolved     Sentinel incidents (two checks in a row, as on the page)
  alert.acknowledged                                       a person acknowledged an open alert on the Alerts page
  device.offline, device.online                            an agent stopped reporting, or reports again (its
                                                           "agent:<name>" incident opened or resolved)
  device.enrolled, device.removed                          a device joined HX RMM, or was removed from it
  finding.opened, finding.resolved                         Vulnerability Intelligence findings (one per device and CVE)
  patch_run.queued, patch_run.finished                     Patch management install and restart runs
  approval.requested                                       an API token asked for an action (see hxapi.py); queued by
                                                           HX Command within a minute of the request
  help.requested                                           a person sent a help request from the HX Help app
  certificate.expiring, certificate.renewed,               Certificate Management (hxcerts.py alerts): a certificate
  certificate.deployed, certificate.failed                 expires soon, was issued or renewed, installed, or failed
  av.detection                                             HX Anti-Virus found malware or suspicious behaviour on a
                                                           device (hxav.py)
  ping                                                     the Test button
A receiver subscribes to some of them and to every device or to device groups. An event about devices outside a
receiver's groups is not sent to it; an event about no device (a cluster incident, an approval request) goes only to
receivers that cover every device.

Delivery
  POST <url> with a JSON body {"id", "event", "created", "server", "data"} and the headers
    X-HX-Event       the event name
    X-HX-Delivery    the event id (the same on every retry: use it to drop duplicates)
    X-HX-Timestamp   Unix time of this attempt
    X-HX-Signature   "sha256=" + hex HMAC-SHA256(secret, timestamp + "." + raw body)
  Each is also sent under its HyperX RMM 1.x name (X-HyperX-Event, ...) for receivers set up before HX RMM 2.0.
  Receivers should check the signature and reject a timestamp more than five minutes old. This is the same signature
  as the notification webhook (hxnotify), so one receiver can check both.
  Only https:// addresses; redirects are not followed; the address must not resolve to a loopback, link-local,
  multicast, unspecified or cloud metadata address (checked on every attempt, and the connection goes to the address
  that was checked). Answers other than 2xx are retried with a growing pause for 24 hours. The answer's body is never
  read into HX RMM or shown.

Sending services call emit(); it never raises and never waits for the network. Every event is also kept for seven
days in a journal that automation workflows read (journal()), whether or not a receiver wants it. hxrmm-webhooks.timer runs
"hxwebhooks.py deliver" every minute.

  hxwebhooks.py deliver      send what is due (run by hxrmm-webhooks.timer)
  hxwebhooks.py status       receivers and the outbox
"""
from contextlib import contextmanager
import hashlib, hmac, http.client, ipaddress, json, os, pathlib, re, secrets, socket, sqlite3, ssl, sys, time, urllib.parse

DB = pathlib.Path(os.environ.get('HX_WEBHOOKS_DB', '/var/lib/hxrmm/webhooks/webhooks.sqlite3'))
EVENTS = ('incident.opened', 'incident.changed', 'incident.resolved', 'alert.acknowledged', 'device.offline', 'device.online',
          'device.enrolled', 'device.removed', 'finding.opened', 'finding.resolved', 'patch_run.queued', 'patch_run.finished',
          'approval.requested', 'help.requested', 'certificate.expiring', 'certificate.renewed', 'certificate.deployed',
          'certificate.failed', 'av.detection')
SEEN_DAYS = 30           # how long emit_once() remembers an event it queued
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9 ._()-]{0,47}\Z')
ID = re.compile(r'[0-9a-f]{12}\Z')
MAX_HOOKS, MAX_OUTBOX, MAX_BODY, MAX_ATTEMPTS, GIVE_UP = 20, 2000, 256 * 1024, 14, 24 * 3600
TIMEOUT = 10
USER_AGENT = 'HX-RMM-Webhooks/1.0'
METADATA = {ipaddress.ip_address('169.254.169.254'), ipaddress.ip_address('fd00:ec2::254')}

SCHEMA = '''
CREATE TABLE IF NOT EXISTS hooks(id TEXT PRIMARY KEY, name TEXT NOT NULL, url TEXT NOT NULL, secret TEXT NOT NULL,
  events TEXT NOT NULL, scope TEXT NOT NULL, enabled INTEGER NOT NULL, created REAL NOT NULL, created_by TEXT NOT NULL,
  updated REAL NOT NULL, updated_by TEXT NOT NULL, last_at REAL, last_status TEXT, last_ok REAL, failures INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS outbox(id TEXT PRIMARY KEY, hook TEXT NOT NULL, event TEXT NOT NULL, body TEXT NOT NULL,
  created REAL NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, next_at REAL NOT NULL, state TEXT NOT NULL, last_status TEXT);
CREATE INDEX IF NOT EXISTS outbox_due ON outbox(state, next_at);
CREATE TABLE IF NOT EXISTS seen(key TEXT PRIMARY KEY, at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS devices(name TEXT PRIMARY KEY, first REAL NOT NULL);
CREATE TABLE IF NOT EXISTS journal(seq INTEGER PRIMARY KEY AUTOINCREMENT, event TEXT NOT NULL, created REAL NOT NULL,
  hosts TEXT NOT NULL, data TEXT NOT NULL);
'''
JOURNAL_DAYS, JOURNAL_MAX = 7, 20000   # HX AUTOMATION 1.1: every event, for workflow triggers, receivers or not


class Error(ValueError):
    """A setting that cannot be saved; the message is safe to show."""


def need(ok, msg):
    if not ok:
        raise Error(msg)


@contextmanager
def db(write=False):
    old = os.umask(0o077)
    try:
        DB.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        c = sqlite3.connect(str(DB), timeout=10, isolation_level=None)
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


# ---------------------------------------------------------------------------------------------- addresses

def clean_url(v):
    need(isinstance(v, str) and 0 < len(v.strip()) <= 500, 'Enter the receiver address, for example https://hooks.example.com/hyperx')
    v = v.strip()
    try:
        u = urllib.parse.urlsplit(v)
        port = u.port
    except ValueError:
        raise Error('Invalid address')
    need(u.scheme == 'https', 'The address must start with https://')
    need(u.hostname and not u.username and not u.password and not u.fragment and not any(ord(ch) < 33 for ch in v) and '\\' not in v,
         'Enter a plain https:// address without a user name or password')
    need(port is None or 0 < port < 65536, 'Invalid port')
    try:
        literal = ipaddress.ip_address(u.hostname)
    except ValueError:
        literal = None
    if literal is not None:
        need(not blocked(literal), 'That address is loopback, link-local, multicast or a cloud metadata address')
    return v


def blocked(a):
    """Addresses a webhook may never reach: this server, link-local (cloud metadata), multicast, unspecified."""
    if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped:
        a = a.ipv4_mapped
    return a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified or a.is_reserved or a in METADATA


def resolve_safe(host, port):
    """The first address of host that is allowed. Raises OSError when there is none."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    addrs = [ipaddress.ip_address(i[4][0].split('%')[0]) for i in infos]
    if not addrs:
        raise OSError('name not found')
    if any(blocked(a) for a in addrs):
        raise OSError('address not allowed (loopback, link-local, multicast or metadata)')
    return str(addrs[0])


class PinnedHTTPS(http.client.HTTPSConnection):
    """HTTPS to an address checked by resolve_safe(), with the host name for SNI and certificate checks."""
    def __init__(self, host, port, address, **kw):
        super().__init__(host, port, **kw)
        self._address = address

    def connect(self):
        sock = socket.create_connection((self._address, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def sign(secret, timestamp, body):
    """hex HMAC-SHA256 of "<timestamp>.<raw body>" with the shared secret (the same as hxnotify.sign)."""
    return 'sha256=' + hmac.new(secret.encode(), str(timestamp).encode() + b'.' + body, hashlib.sha256).hexdigest()


def legacy_headers(signed):
    """The X-HX-* headers, and each again under its HyperX RMM 1.x name (X-HyperX-*) for receivers set up before 2.0."""
    return {**signed, **{'X-HyperX-' + k[len('X-HX-'):]: v for k, v in signed.items() if k.startswith('X-HX-')}}


def post(url, secret, event, delivery, body, now=None, connect=None):
    """One attempt. Returns (ok, short status). The answer's body is not read beyond a small bounded drain."""
    now = int(time.time() if now is None else now)
    u = urllib.parse.urlsplit(url)
    port = u.port or 443
    path = (u.path or '/') + ('?' + u.query if u.query else '')
    signed = {'X-HX-Event': event, 'X-HX-Delivery': delivery, 'X-HX-Timestamp': str(now), 'X-HX-Signature': sign(secret, now, body)}
    headers = {'Content-Type': 'application/json', 'User-Agent': USER_AGENT, **legacy_headers(signed)}
    try:
        if connect is None:
            address = resolve_safe(u.hostname, port)
            c = PinnedHTTPS(u.hostname, port, address, timeout=TIMEOUT, context=ssl.create_default_context())
        else:
            c = connect(u.hostname, port)
        try:
            c.request('POST', path, body=body, headers=headers)
            r = c.getresponse()
            r.read(4096)
            status = r.status
        finally:
            c.close()
    except ssl.SSLCertVerificationError:
        return False, 'certificate not trusted'
    except (OSError, http.client.HTTPException, ssl.SSLError) as e:
        msg = str(e)
        return False, ('not allowed' if 'not allowed' in msg else 'timed out' if 'timed out' in msg
                       else 'name not found' if 'name' in msg.lower() and 'not' in msg.lower() else type(e).__name__)[:80]
    if 200 <= status < 300:
        return True, 'HTTP %d' % status
    return False, 'HTTP %d' % status + (' (redirects are not followed)' if 300 <= status < 400 else '')


# ---------------------------------------------------------------------------------------------- receivers

def clean_hook(d, existing=None):
    need(isinstance(d, dict), 'Invalid receiver')
    name = d.get('name')
    need(isinstance(name, str) and NAME.fullmatch(name.strip()), 'Name: 1 to 48 letters, digits, spaces and . _ ( ) -')
    ev = d.get('events')
    need(isinstance(ev, list) and ev and all(e in EVENTS for e in ev), 'Choose at least one event')
    import hxapi
    try:
        scope = hxapi.clean_scope(d.get('scope'))
    except hxapi.Error as e:
        raise Error(str(e))
    url = d.get('url')
    if existing is not None and (url in (None, '')):
        url = existing['url']   # the address is a secret: the browser leaves it blank to keep it
    return {'name': name.strip(), 'url': clean_url(url), 'events': sorted(set(ev)), 'scope': scope,
            'enabled': d.get('enabled') is not False}


def public_hook(r):
    u = urllib.parse.urlsplit(r['url'])
    return {'id': r['id'], 'name': r['name'], 'host': u.hostname + (':%d' % u.port if u.port else ''), 'events': json.loads(r['events']),
            'scope': json.loads(r['scope']), 'enabled': bool(r['enabled']), 'created': r['created'], 'created_by': r['created_by'],
            'updated': r['updated'], 'updated_by': r['updated_by'], 'last_at': r['last_at'], 'last_status': r['last_status'],
            'last_ok': r['last_ok'], 'failures': r['failures']}


def save_hook(d, actor, now=None):
    """Add (no id) or change a receiver. Returns (public row, secret or None). A new receiver gets a new secret, shown once."""
    now = time.time() if now is None else now
    hid = d.get('id') if isinstance(d, dict) else None
    with db(True) as c:
        old = None
        if hid is not None:
            need(isinstance(hid, str) and ID.fullmatch(hid), 'Invalid receiver')
            old = c.execute('SELECT * FROM hooks WHERE id=?', (hid,)).fetchone()
            need(old, 'Unknown receiver')
        h = clean_hook(d, old)
        clash = c.execute('SELECT id FROM hooks WHERE name=?', (h['name'],)).fetchone()
        need(not clash or clash['id'] == hid, 'A receiver has that name')
        secret = None
        if old is None:
            need(c.execute('SELECT count(*) FROM hooks').fetchone()[0] < MAX_HOOKS, 'At most %d receivers' % MAX_HOOKS)
            hid, secret = secrets.token_hex(6), 'whsec_' + secrets.token_urlsafe(32)
            c.execute('INSERT INTO hooks(id,name,url,secret,events,scope,enabled,created,created_by,updated,updated_by) VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                      (hid, h['name'], h['url'], secret, json.dumps(h['events']), json.dumps(h['scope']), int(h['enabled']), now, actor, now, actor))
        else:
            if d.get('rotate') is True:
                secret = 'whsec_' + secrets.token_urlsafe(32)
                c.execute('UPDATE hooks SET secret=? WHERE id=?', (secret, hid))
            c.execute('UPDATE hooks SET name=?, url=?, events=?, scope=?, enabled=?, updated=?, updated_by=? WHERE id=?',
                      (h['name'], h['url'], json.dumps(h['events']), json.dumps(h['scope']), int(h['enabled']), now, actor, hid))
            if not h['enabled']:
                c.execute("DELETE FROM outbox WHERE hook=? AND state='pending'", (hid,))
        return public_hook(c.execute('SELECT * FROM hooks WHERE id=?', (hid,)).fetchone()), secret


def delete_hook(hid):
    need(isinstance(hid, str) and ID.fullmatch(hid), 'Invalid receiver')
    with db(True) as c:
        r = c.execute('SELECT name FROM hooks WHERE id=?', (hid,)).fetchone()
        need(r, 'Unknown receiver')
        c.execute('DELETE FROM outbox WHERE hook=?', (hid,))
        c.execute('DELETE FROM hooks WHERE id=?', (hid,))
        return r['name']


def hooks():
    with db() as c:
        out = [public_hook(r) for r in c.execute('SELECT * FROM hooks ORDER BY name COLLATE NOCASE')]
        waiting = {r['hook']: r['n'] for r in c.execute("SELECT hook, count(*) AS n FROM outbox WHERE state='pending' GROUP BY hook")}
        failed = {r['hook']: r['n'] for r in c.execute("SELECT hook, count(*) AS n FROM outbox WHERE state='failed' GROUP BY hook")}
    for h in out:
        h['waiting'] = waiting.get(h['id'], 0)
        h['failed'] = failed.get(h['id'], 0)
    return out


def test_hook(hid, actor, post_fn=None):
    need(isinstance(hid, str) and ID.fullmatch(hid), 'Invalid receiver')
    with db() as c:
        r = c.execute('SELECT * FROM hooks WHERE id=?', (hid,)).fetchone()
    need(r, 'Unknown receiver')
    did = secrets.token_hex(16)
    body = envelope(did, 'ping', time.time(), {'message': 'Test from HX RMM', 'requested_by': actor})
    ok, status = (post_fn or post)(r['url'], r['secret'], 'ping', did, body)
    with db(True) as c:
        c.execute('UPDATE hooks SET last_at=?, last_status=?' + (', last_ok=?' if ok else '') + ' WHERE id=?',
                  ((time.time(), 'Test: ' + status, time.time(), hid) if ok else (time.time(), 'Test: ' + status, hid)))
    return {'ok': ok, 'status': status}


# ---------------------------------------------------------------------------------------------- events

def envelope(did, event, now, data):
    try:
        import hxsettings
        server = hxsettings.OPS_URL
    except Exception:
        server = ''
    return json.dumps({'id': did, 'event': event, 'created': int(now), 'server': server, 'data': data},
                      separators=(',', ':'), ensure_ascii=False, allow_nan=False, default=str).encode()


def _covers(scope, hosts, cache):
    if scope.get('all'):
        return True
    if not hosts:
        return False
    import hxapi
    key = json.dumps(scope, sort_keys=True)
    if key not in cache:
        cache[key] = hxapi.scope_hosts(scope)
    return bool(set(hosts) & cache[key])


def _journal(c, event, data, hosts, now):
    body = json.dumps(data, separators=(',', ':'), default=str)
    if len(body) > MAX_BODY:
        return
    seq = c.execute('INSERT INTO journal(event, created, hosts, data) VALUES(?,?,?,?)', (event, now, json.dumps(hosts[:50]), body)).lastrowid
    if seq % 200 == 0:
        c.execute('DELETE FROM journal WHERE created < ? OR seq <= ?', (now - JOURNAL_DAYS * 86400, seq - JOURNAL_MAX))


def journal(after=0, limit=500):
    """Events queued after sequence number 'after', oldest first: [{seq, event, created, hosts, data}]. For automation
    workflows (hxautomation), which read every event whether or not a receiver wants it."""
    if not DB.exists():
        return []
    with db() as c:
        rows = c.execute('SELECT seq, event, created, hosts, data FROM journal WHERE seq > ? ORDER BY seq LIMIT ?', (int(after), int(limit))).fetchall()
    out = []
    for r in rows:
        try:
            out.append(dict(seq=r['seq'], event=r['event'], created=r['created'], hosts=json.loads(r['hosts']), data=json.loads(r['data'])))
        except ValueError:
            continue
    return out


def journal_head():
    """The newest sequence number (0 when there is none yet). Makes the database when it is missing, so that services
    journal their events from then on even before a receiver is added (automation calls it, as root)."""
    with db() as c:
        return c.execute('SELECT coalesce(max(seq), 0) FROM journal').fetchone()[0]


def _queue(c, event, data, hosts, now):
    _journal(c, event, data, hosts, now)
    n, cache = 0, {}
    for r in c.execute('SELECT id, events, scope FROM hooks WHERE enabled=1').fetchall():
        if event not in json.loads(r['events']) or not _covers(json.loads(r['scope']), hosts, cache):
            continue
        did = secrets.token_hex(16)
        body = envelope(did, event, now, data)
        if len(body) > MAX_BODY:
            continue
        c.execute("INSERT INTO outbox(id,hook,event,body,created,next_at,state) VALUES(?,?,?,?,?,?,'pending')",
                  (did, r['id'], event, body.decode(), now, now))
        n += 1
        over = c.execute("SELECT count(*) FROM outbox WHERE hook=? AND state='pending'", (r['id'],)).fetchone()[0] - MAX_OUTBOX
        if over > 0:   # the oldest go first when a receiver has been down for a long time
            c.execute("DELETE FROM outbox WHERE id IN (SELECT id FROM outbox WHERE hook=? AND state='pending' ORDER BY created LIMIT ?)",
                      (r['id'], over))
    return n


def _failed(event, e):
    try:
        sys.stderr.write('Webhook event %s not queued: %s\n' % (event, type(e).__name__))
    except Exception:
        pass
    return 0


def emit(event, data, hosts=(), now=None):
    """Queue an event for every enabled receiver that wants it. Never raises; returns how many were queued."""
    try:
        if event not in EVENTS or not DB.exists():
            return 0
        now = time.time() if now is None else now
        with db(True) as c:
            return _queue(c, event, data, [h for h in hosts if isinstance(h, str)], now)
    except Exception as e:
        return _failed(event, e)


def emit_once(key, event, data, hosts=(), now=None):
    """emit(), but at most once per key (remembered for SEEN_DAYS), for sources that are read again on every run
    (approval requests, acknowledgements). Never raises; returns how many were queued."""
    try:
        if event not in EVENTS or not DB.exists() or not isinstance(key, str) or not 0 < len(key) <= 300:
            return 0
        now = time.time() if now is None else now
        with db(True) as c:
            c.execute("DELETE FROM seen WHERE at < ? AND key != 'devices:seeded'", (now - SEEN_DAYS * 86400,))
            if c.execute('SELECT 1 FROM seen WHERE key=?', (key,)).fetchone():
                return 0
            c.execute('INSERT INTO seen VALUES(?,?)', (key, now))
            return _queue(c, event, data, [h for h in hosts if isinstance(h, str)], now)
    except Exception as e:
        return _failed(event, e)


def device_changes(names, now=None):
    """Compare the enrolled devices with the last call: (enrolled, removed), sorted. The first call only remembers
    them, and an empty list is taken as "could not be read", so neither floods receivers with events."""
    names = {n for n in names if isinstance(n, str) and HOSTNAME.fullmatch(n)}
    if not names or not DB.exists():
        return [], []
    now = time.time() if now is None else now
    with db(True) as c:
        known = {r[0] for r in c.execute('SELECT name FROM devices')}
        first = not known and not c.execute("SELECT 1 FROM seen WHERE key='devices:seeded'").fetchone()
        added, removed = sorted(names - known), sorted(known - names)
        c.executemany('INSERT INTO devices VALUES(?,?)', [(n, now) for n in added])
        c.executemany('DELETE FROM devices WHERE name=?', [(n,) for n in removed])
        c.execute("INSERT OR IGNORE INTO seen VALUES('devices:seeded', ?)", (now,))
    return ([], []) if first else (added, removed)


def backoff(attempts):
    return min(30 * 2 ** max(attempts - 1, 0), 3 * 3600)


def deliver(now=None, post_fn=None, limit=200):
    """Send what is due. Returns (delivered, failed attempts)."""
    now = time.time() if now is None else now
    if not DB.exists():
        return 0, 0
    with db() as c:
        due = c.execute("SELECT o.*, h.url, h.secret FROM outbox o JOIN hooks h ON h.id=o.hook WHERE o.state='pending' AND o.next_at<=? AND h.enabled=1 "
                        'ORDER BY o.created LIMIT ?', (now, limit)).fetchall()
    sent = bad = 0
    down = set()
    for r in due:
        if r['hook'] in down:   # one failure per receiver per run; the rest wait for the next try
            continue
        ok, status = (post_fn or post)(r['url'], r['secret'], r['event'], r['id'], r['body'].encode())
        at = time.time()
        with db(True) as c:
            if ok:
                sent += 1
                c.execute("UPDATE outbox SET state='delivered', attempts=attempts+1, last_status=? WHERE id=?", (status, r['id']))
                c.execute('UPDATE hooks SET last_at=?, last_status=?, last_ok=?, failures=0 WHERE id=?', (at, status, at, r['hook']))
            else:
                bad += 1
                down.add(r['hook'])
                attempts = r['attempts'] + 1
                final = attempts >= MAX_ATTEMPTS or at - r['created'] >= GIVE_UP
                c.execute('UPDATE outbox SET state=?, attempts=?, next_at=?, last_status=? WHERE id=?',
                          ('failed' if final else 'pending', attempts, at + backoff(attempts), status, r['id']))
                c.execute('UPDATE hooks SET last_at=?, last_status=?, failures=failures+1 WHERE id=?', (at, status, r['hook']))
    with db(True) as c:
        c.execute("DELETE FROM outbox WHERE state<>'pending' AND created<?", (now - 7 * 86400,))
    return sent, bad


def recent(limit=50):
    with db() as c:
        return [{'id': r['id'], 'hook': r['hook'], 'event': r['event'], 'created': r['created'], 'attempts': r['attempts'],
                 'state': r['state'], 'last_status': r['last_status'], 'next_at': r['next_at']}
                for r in c.execute('SELECT id,hook,event,created,attempts,state,last_status,next_at FROM outbox ORDER BY created DESC LIMIT ?', (limit,))]



def retry(did=None, hook=None, now=None):
    """HX WEBHOOKS 1.2: send failed deliveries again (one delivery, or every failed one of a receiver). The retry starts
    a fresh attempt budget, so the clock for giving up starts now. Returns how many were queued again."""
    now = time.time() if now is None else now
    need(did is None or (isinstance(did, str) and re.fullmatch(r'[0-9a-f]{32}', did)), 'Invalid delivery')
    need(hook is None or (isinstance(hook, str) and ID.fullmatch(hook)), 'Invalid receiver')
    need((did is None) != (hook is None), 'Name one delivery or one receiver')
    with db(True) as c:
        n = c.execute("UPDATE outbox SET state='pending', attempts=0, next_at=?, created=? WHERE state='failed' AND " +
                      ('id=?' if did else 'hook=?'), (now, now, did or hook)).rowcount
    need(n or hook, 'That delivery is not a failed one')
    return n

# ---------------------------------------------------------------------------------------------- event helpers

INCIDENT_PREFIXES = ('collector', 'cluster', 'rep', 'storage', 'ops', 'tls', 'backup', 'https', 'rmm', 'probe')
HOSTNAME = re.compile(r'[A-Z0-9][A-Z0-9-]{0,62}\Z')


def incident_host(key):
    """The device a Sentinel incident key is about, or None (cluster, storage, probes, certificates...)."""
    head, _, rest = str(key).partition(':')
    if head in ('agent', 'patch'):
        return rest if HOSTNAME.fullmatch(rest) else None
    if head in INCIDENT_PREFIXES:
        return None
    return head if HOSTNAME.fullmatch(head) else None


def incident_event(message):
    m = str(message)
    return 'incident.opened' if m.startswith('Opened') else 'incident.resolved' if m.startswith('Resolved') else 'incident.changed'


def device_event(key, message):
    """device.offline / device.online for a change of an agent's own incident ("agent:FS01"), else None."""
    head, _, rest = str(key).partition(':')
    if head != 'agent' or not HOSTNAME.fullmatch(rest):
        return None
    m = str(message)
    return 'device.offline' if m.startswith('Opened') else 'device.online' if m.startswith('Resolved') else None


def main(argv):
    if argv[:1] == ['deliver']:
        sent, bad = deliver()
        if sent or bad:
            print('Webhooks: %d delivered, %d failed attempts' % (sent, bad))
        return 0
    if argv[:1] == ['status']:
        for h in hooks():
            print('%-24s %-8s %-30s waiting %-4d last %s' % (h['name'], 'on' if h['enabled'] else 'off', h['host'], h['waiting'], h['last_status'] or '-'))
        return 0
    print(__doc__)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
