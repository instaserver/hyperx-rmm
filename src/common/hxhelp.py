#!/usr/bin/env python3
"""HyperX RMM help requests and the HyperX Help app (end-user tray app and self-service portal).

The person signed in on a managed device opens HyperX Help (the tray icon on Windows, "Request IT help" in the
application menu on Linux), describes the problem, can add a screenshot, and sends it. The agent takes the request
from a drop folder only the person's own account can write to, names that account from the file's owner, and sends
it over its enrolled SSH identity (mode "help"). The Sentinel receiver keeps it in /var/lib/hxsentinel/inbox/help.

hyperx-rmm-help.timer (root, every 30 seconds) runs "hxhelp.py sync", which:
  1. takes new requests into the help store, one SQLite file in /var/lib/hyperx-rmm/help (folder shared with the
     dashboard through group hxops-help), screenshots included;
  2. sends a notice on the notification channels (hxnotify), queues the "help.requested" webhook event, and opens a
     ticket in the ticketing integration (or on Workspace › Tickets when none is set up) when "Open a ticket for every
     request" is on;
  3. writes, for each enrolled device, what the app there may show: the end-user settings and that device's requests
     with the replies meant for the person (never internal notes) to /var/lib/hxsentinel/help/<DEVICE>.json. The
     agent fetches it (mode "help_status") and gives each account only its own requests.

The dashboard (Service desk > Help requests) lists the requests, shows screenshots, and lets people with the Help
requests permission reply, add internal notes, take a request, change its state and ask for a ticket. Settings
(turn the app on, the company name and contact details shown in the app, screenshots, tickets, retention) need the
Settings permission. Nothing on a device changes: the app only sends text and a picture the person chose to send.

Command line (root):

    hxhelp.py sync              take new requests, notify, publish what the apps show (run by the timer)
    hxhelp.py list              open requests
    hxhelp.py show ID           one request with its conversation
"""
from contextlib import contextmanager
import base64, json, os, pathlib, re, sqlite3, sys, time
import hxshared

DB = pathlib.Path(os.environ.get('HX_HELP_DB', '/var/lib/hyperx-rmm/help/help.sqlite3'))
SENTINEL = pathlib.Path(os.environ.get('HX_HELP_SENTINEL', '/var/lib/hxsentinel'))
INBOX = SENTINEL / 'inbox' / 'help'
OUT = SENTINEL / 'help'
AUTH = SENTINEL / '.ssh' / 'authorized_keys'

HOST = re.compile(r'[A-Z0-9][A-Z0-9-]{0,62}\Z')
RID = re.compile(r'[0-9a-f]{32}\Z')
STATES = ('new', 'open', 'waiting', 'resolved')
STATE_LABEL = {'new': 'New', 'open': 'In progress', 'waiting': 'Waiting for the user', 'resolved': 'Resolved'}
USER_STATE = {'new': 'Sent', 'open': 'In progress', 'waiting': 'Waiting for you', 'resolved': 'Resolved'}
URGENCY = ('low', 'normal', 'high')
URGENCY_LABEL = {'low': 'Low', 'normal': 'Normal', 'high': 'High: I cannot work'}
SEVERITY = {'low': 'info', 'normal': 'warning', 'high': 'critical'}   # notification severity per urgency
MAX_REPLY = 4000
MAX_SHOWN = 30            # requests per device in the app (newest first)
NOTIFY_PER_HOUR = 10      # notices per device per hour; more requests are kept but not announced one by one
INGEST_PER_RUN = 200
DEFAULTS = {
    'enabled': False,                 # the app appears on devices only after an administrator turns it on
    'company': '',                    # shown in the app's title ("<company> IT support"); empty: "IT support"
    'welcome': 'Tell us what is wrong and we will get back to you.',
    'phone': '', 'email': '', 'url': '', 'hours': '',
    'screenshots': True,              # the app offers "Include a screenshot" (always the person's choice)
    'ticket': False,                  # open a ticket (ticketing integration, else Workspace › Tickets) for every new request
    'retention_days': 180,            # resolved requests are deleted this long after their last change
    'screenshot_days': 30,            # screenshots are deleted this long after the request arrived
}
LIMITS = {'company': 60, 'welcome': 300, 'phone': 40, 'email': 120, 'url': 300, 'hours': 120}


class Error(ValueError):
    """A request that cannot be saved; the message is safe to show to the person."""


def need(ok, message):
    if not ok:
        raise Error(message)


def host(v):
    need(isinstance(v, str) and HOST.fullmatch(v), 'Invalid device name')
    return v


def rid(v):
    need(isinstance(v, str) and RID.fullmatch(v), 'Invalid help request')
    return v


def line(v, limit, what, empty=False):
    need(isinstance(v, str), what + ' must be text')
    v = ' '.join(v.split())
    need(empty or v, what + ' is required')
    need(len(v) <= limit and v.isprintable(), what + ' is too long or has characters that are not allowed')
    return v


def block(v, limit, what):
    need(isinstance(v, str), what + ' must be text')
    v = v.replace('\r\n', '\n').replace('\r', '\n').strip()
    need(v, what + ' is empty')
    need(len(v) <= limit, '%s is longer than %d characters' % (what, limit))
    need(all(c in '\n\t' or (ord(c) >= 32 and ord(c) != 127 and not 0xD800 <= ord(c) <= 0xDFFF) for c in v),
         what + ' has characters that are not allowed')
    return v


# ---------------------------------------------------------------- storage

SCHEMA = '''
CREATE TABLE IF NOT EXISTS requests(id TEXT PRIMARY KEY, host TEXT NOT NULL, kind TEXT NOT NULL, user TEXT NOT NULL,
  sid TEXT NOT NULL, subject TEXT NOT NULL, message TEXT NOT NULL, urgency TEXT NOT NULL, contact TEXT NOT NULL,
  device TEXT NOT NULL, created REAL NOT NULL, received REAL NOT NULL, state TEXT NOT NULL, assignee TEXT NOT NULL DEFAULT '',
  updated REAL NOT NULL, shot BLOB, shot_type TEXT NOT NULL DEFAULT '', notified INTEGER NOT NULL DEFAULT 0,
  ticket TEXT NOT NULL DEFAULT '', ticket_wanted INTEGER NOT NULL DEFAULT 0, ticket_error TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS requests_host ON requests(host);
CREATE INDEX IF NOT EXISTS requests_state ON requests(state, updated);
CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY, request TEXT NOT NULL, at REAL NOT NULL, by TEXT NOT NULL,
  kind TEXT NOT NULL, text TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS messages_request ON messages(request);
CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT NOT NULL);
'''
MESSAGE_KINDS = ('reply', 'note', 'event')   # reply: seen by the person; note: technicians only; event: state changes


@contextmanager
def db(write=False):
    if not write and not DB.exists():
        c = sqlite3.connect(':memory:')     # nothing saved yet: an empty store answers every read
    else:
        old = os.umask(0o007)               # the folder is shared with the hxops-help group (setgid)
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


def _settings(c):
    out = dict(DEFAULTS)
    for r in c.execute('SELECT k, v FROM settings'):
        if r['k'] in DEFAULTS:
            try:
                v = json.loads(r['v'])
            except ValueError:
                continue
            if type(v) is type(DEFAULTS[r['k']]):
                out[r['k']] = v
    return out


def settings():
    with db() as c:
        return _settings(c)


def _status(c):
    try:
        return json.loads(c.execute("SELECT v FROM settings WHERE k='_status'").fetchone()['v'])
    except (TypeError, ValueError):
        return {}


def clean_settings(d, old):
    need(isinstance(d, dict), 'Invalid settings')
    out = dict(old)
    for k, v in d.items():
        if k not in DEFAULTS:
            continue
        if isinstance(DEFAULTS[k], bool):
            need(type(v) is bool, 'Invalid value for ' + k)
        elif isinstance(DEFAULTS[k], int):
            lo, hi = (7, 3650) if k == 'retention_days' else (0, 365)
            need(type(v) is int and lo <= v <= hi, '%s must be a whole number from %d to %d' % (k.replace('_', ' ').capitalize(), lo, hi))
        else:
            v = line(v, LIMITS[k], k.capitalize(), empty=True)
            if k == 'email' and v:
                need(re.fullmatch(r'[^@\s]{1,64}@[A-Za-z0-9.-]{1,120}', v), 'The support e-mail address is not valid')
            if k == 'url' and v:
                need(re.fullmatch(r'https://[^\s"\'<>]{3,290}', v), 'The support page must be an https:// address')
        out[k] = v
    out['screenshot_days'] = min(out['screenshot_days'], out['retention_days'])
    return out


# ---------------------------------------------------------------- reading

def _row(r, messages=()):
    d = {k: r[k] for k in ('id', 'host', 'kind', 'user', 'subject', 'message', 'urgency', 'created', 'received', 'state',
                           'assignee', 'updated')}
    d['contact'] = json.loads(r['contact'] or '{}')
    d['device'] = json.loads(r['device'] or '{}')
    d['screenshot'] = r['shot_type'] or None
    d['ticket'] = json.loads(r['ticket']) if r['ticket'] else None
    d['ticket_wanted'] = bool(r['ticket_wanted'])
    d['ticket_error'] = r['ticket_error'] or ''
    d['messages'] = [dict(m) for m in messages]
    return d


def snapshot(limit=500):
    """The Help requests page: settings, the newest requests with their conversations (no screenshot bytes)."""
    with db() as c:
        rows = c.execute('SELECT * FROM requests ORDER BY (state=\'resolved\'), updated DESC LIMIT ?', (limit,)).fetchall()
        msgs = {}
        if rows:
            ids = [r['id'] for r in rows]
            for m in c.execute('SELECT id, request, at, by, kind, text FROM messages WHERE request IN (%s) ORDER BY at, id'
                               % ','.join('?' * len(ids)), ids):
                msgs.setdefault(m['request'], []).append(m)
        out = {'settings': _settings(c), 'status': _status(c),
               'requests': [_row(r, [{k: m[k] for k in ('id', 'at', 'by', 'kind', 'text')} for m in msgs.get(r['id'], [])]) for r in rows]}
    out.update(states=[{'key': s, 'label': STATE_LABEL[s]} for s in STATES],
               urgency=[{'key': u, 'label': URGENCY_LABEL[u]} for u in URGENCY])
    return out


def screenshot(request, name):
    """(mime type, bytes) of one request's screenshot. name: the device the page asked for (must match)."""
    request = rid(request)
    name = host(name)
    with db() as c:
        r = c.execute('SELECT shot, shot_type FROM requests WHERE id=? AND host=?', (request, name)).fetchone()
    need(r and r['shot'] is not None and r['shot_type'] in ('jpeg', 'png'), 'No screenshot')
    return 'image/' + r['shot_type'], bytes(r['shot'])


def request_host(request):
    """The device a request came from (for the role check), or None."""
    try:
        with db() as c:
            r = c.execute('SELECT host FROM requests WHERE id=?', (rid(request),)).fetchone()
        return r['host'] if r else None
    except (Error, sqlite3.Error):
        return None


# ---------------------------------------------------------------- changes (dashboard)

def _event(c, request, by, text, now, kind='event'):
    c.execute('INSERT INTO messages(request, at, by, kind, text) VALUES(?,?,?,?,?)', (request, now, by, kind, text))


def apply(action, d, actor, now=None):
    """One change from the dashboard. d is the request body. Returns a short result."""
    need(isinstance(d, dict), 'Invalid request')
    actor = line(actor, 160, 'Operator')
    who = actor.split(' @ ', 1)[0]
    now = time.time() if now is None else now
    if action == 'settings':
        with db(True) as c:
            new = clean_settings(d.get('settings'), _settings(c))
            for k, v in new.items():
                c.execute('INSERT OR REPLACE INTO settings(k, v) VALUES(?,?)', (k, json.dumps(v)))
        return {'ok': True, 'settings': new}
    request = rid(d.get('id'))
    with db(True) as c:
        r = c.execute('SELECT * FROM requests WHERE id=?', (request,)).fetchone()
        need(r, 'That help request no longer exists')
        if action in ('reply', 'note'):
            text = block(d.get('text'), MAX_REPLY, 'Reply' if action == 'reply' else 'Note')
            _event(c, request, who, text, now, action)
            state = r['state']
            if action == 'reply' and state in ('new', 'resolved'):
                state = 'open'
            if action == 'reply' and d.get('state') in STATES:
                state = d['state']
            c.execute('UPDATE requests SET updated=?, state=?, assignee=CASE WHEN assignee=\'\' THEN ? ELSE assignee END WHERE id=?',
                      (now, state, who, request))
            if state != r['state']:
                _event(c, request, who, 'State: ' + STATE_LABEL[state], now)
            return {'ok': True}
        if action == 'state':
            state = d.get('state')
            need(state in STATES, 'Choose a state')
            if state != r['state']:
                c.execute('UPDATE requests SET state=?, updated=? WHERE id=?', (state, now, request))
                _event(c, request, who, 'State: ' + STATE_LABEL[state], now)
            return {'ok': True}
        if action == 'assign':
            to = d.get('to')
            need(to in ('me', ''), 'Invalid assignee')
            name = who if to == 'me' else ''
            if name != r['assignee']:
                c.execute('UPDATE requests SET assignee=?, updated=?, state=CASE WHEN state=\'new\' AND ?<>\'\' THEN \'open\' ELSE state END WHERE id=?',
                          (name, now, name, request))
                _event(c, request, who, ('Taken by ' + name) if name else 'Released', now)
            return {'ok': True}
        if action == 'ticket':
            need(not r['ticket'], 'A ticket is already open for this request')
            c.execute('UPDATE requests SET ticket_wanted=1, ticket_error=\'\', updated=? WHERE id=?', (now, request))
            _event(c, request, who, 'Ticket requested', now)
            return {'ok': True}
        if action == 'delete_screenshot':
            c.execute('UPDATE requests SET shot=NULL, shot_type=\'\', updated=? WHERE id=?', (now, request))
            _event(c, request, who, 'Screenshot deleted', now)
            return {'ok': True}
        if action == 'delete':
            c.execute('DELETE FROM messages WHERE request=?', (request,))
            c.execute('DELETE FROM requests WHERE id=?', (request,))
            return {'ok': True}
    raise Error('Unknown action')


# ---------------------------------------------------------------- sync (root, hyperx-rmm-help.timer)

def _enrolled():
    """{host: kind} from the Sentinel registry."""
    out = {}
    try:
        for line_ in AUTH.read_text().splitlines():
            m = re.search(r' report ([A-Z0-9][A-Z0-9-]*) (linux|windows)" ssh-ed25519 ', line_)
            if m:
                out[m[1]] = m[2]
    except OSError:
        pass
    return out


def _load_inbox_file(p):
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as f:
        raw = f.read(2 * 1048576 + 1)
    need(len(raw) <= 2 * 1048576, 'Too large')
    d = json.loads(raw)
    need(isinstance(d, dict) and d.get('mode') == 'help' and RID.fullmatch(str(d.get('id'))) and HOST.fullmatch(str(d.get('host'))), 'Invalid')
    need(p.name == d['host'] + '.' + d['id'] + '.json', 'Name mismatch')
    return d


def ingest(now=None):
    """New requests from the inbox into the store. Returns their ids."""
    now = time.time() if now is None else now
    new = []
    files = sorted(INBOX.glob('*.json'))[:INGEST_PER_RUN] if INBOX.is_dir() else []
    for p in files:
        try:
            d = _load_inbox_file(p)
        except (OSError, ValueError, TypeError) as e:
            print('Help request file dropped:', p.name, type(e).__name__, file=sys.stderr)
            p.unlink(missing_ok=True)
            continue
        shot, shot_type = None, ''
        if isinstance(d.get('screenshot'), dict):
            try:
                shot, shot_type = base64.b64decode(d['screenshot']['data'], validate=True), d['screenshot']['type']
            except (ValueError, KeyError, TypeError):
                shot = None
        with db(True) as c:
            if not c.execute('SELECT 1 FROM requests WHERE id=?', (d['id'],)).fetchone():
                c.execute('INSERT INTO requests(id, host, kind, user, sid, subject, message, urgency, contact, device, created, received,'
                          ' state, updated, shot, shot_type) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                          (d['id'], d['host'], d['kind'], d['user'], d['sid'], d['subject'], d.get('message', ''),
                           d['urgency'] if d.get('urgency') in URGENCY else 'normal', json.dumps(d.get('contact') or {}),
                           json.dumps(d.get('device') or {}), float(d.get('sampled') or now), float(d.get('received') or now),
                           'new', now, shot, shot_type if shot is not None else ''))
                _event(c, d['id'], d['user'], 'Sent from ' + d['host'], now)
                new.append(d['id'])
        p.unlink(missing_ok=True)
    return new


def _notice(r, cfg):
    lines = ['%s on %s asks for help (%s).' % (r['user'], r['host'], URGENCY_LABEL.get(r['urgency'], r['urgency'])), '',
             'Subject: ' + r['subject']]
    if r['message']:
        lines += ['', r['message'][:2000]]
    contact = json.loads(r['contact'] or '{}')
    if contact:
        lines += ['', 'Contact: ' + ', '.join(contact[k] for k in ('phone', 'email') if contact.get(k))]
    if r['shot_type']:
        lines += ['', 'A screenshot is attached to the request in HyperX RMM.']
    try:
        import hxsettings
        lines += ['', 'Open in HyperX RMM: ' + hxsettings.OPS_URL + '/#help']
    except Exception:
        pass
    return '\n'.join(lines)


def announce(now=None, send=None, emit=None, ticket=None):
    """Notices, webhook events and automatic tickets for requests not yet announced; requested tickets. Never raises."""
    now = time.time() if now is None else now
    with db() as c:
        cfg = _settings(c)
        rows = c.execute('SELECT * FROM requests WHERE notified=0 ORDER BY received').fetchall()
        recent = {}
        for r in c.execute('SELECT host, count(*) AS n FROM requests WHERE notified=1 AND received>? GROUP BY host', (now - 3600,)):
            recent[r['host']] = r['n']
        wanted = c.execute('SELECT * FROM requests WHERE ticket_wanted=1 AND ticket=\'\'').fetchall()
    for r in rows:
        quiet = recent.get(r['host'], 0) >= NOTIFY_PER_HOUR
        if not quiet:
            body = _notice(r, cfg)
            try:
                (send or _send)('Help request from %s on %s: %s' % (r['user'], r['host'], r['subject']), body, SEVERITY.get(r['urgency'], 'warning'))
            except Exception as e:
                print('Help notice not sent:', type(e).__name__, file=sys.stderr)
            try:
                (emit or _emit)('help.requested', {k: r[k] for k in ('id', 'host', 'user', 'subject', 'urgency', 'received')} | {'screenshot': bool(r['shot_type'])}, [r['host']])
            except Exception as e:
                print('Help webhook not queued:', type(e).__name__, file=sys.stderr)
        recent[r['host']] = recent.get(r['host'], 0) + 1
        with db(True) as c:
            c.execute('UPDATE requests SET notified=1, ticket_wanted=CASE WHEN ? THEN 1 ELSE ticket_wanted END WHERE id=?',
                      (1 if cfg['ticket'] and not quiet else 0, r['id']))
    if cfg['ticket']:
        with db() as c:
            wanted = c.execute('SELECT * FROM requests WHERE ticket_wanted=1 AND ticket=\'\'').fetchall()
    for r in wanted[:10]:
        try:
            t = (ticket or _ticket)(r, _notice(r, cfg))
            with db(True) as c:
                c.execute('UPDATE requests SET ticket=?, ticket_wanted=0, ticket_error=\'\' WHERE id=?', (json.dumps(t), r['id']))
                _event(c, r['id'], 'HyperX RMM', 'Ticket opened: ' + str(t.get('id')), now)
        except Exception as e:
            msg = str(e)[:200] if isinstance(e, ValueError) else 'Ticketing failed: ' + type(e).__name__
            with db(True) as c:
                c.execute('UPDATE requests SET ticket_wanted=0, ticket_error=? WHERE id=?', (msg, r['id']))


def _send(subject, body, severity):
    import hxnotify
    print('Help notice:', hxnotify.send(subject, body, severity=severity))


def _emit(event, data, hosts):
    import hxwebhooks
    hxwebhooks.emit(event, data, hosts)


def _ticket(r, body):
    """HX HELP 1.1: the ticketing integration when one is set up, otherwise a ticket on Workspace › Tickets."""
    sys.path.insert(0, '/opt/hyperx-rmm/command')
    try:
        import ticketing
        cfg = ticketing.settings()
    except ImportError:
        cfg = None
    if cfg:
        return ticketing.create(cfg, {'ref': 'help:' + r['id'], 'kind': 'help', 'severity': SEVERITY.get(r['urgency'], 'warning'),
                                      'title': ('[HyperX RMM] Help: %s (%s on %s)' % (r['subject'], r['user'], r['host']))[:250],
                                      'body': body, 'device': r['host']})
    return _psa_ticket(r, body)


def _psa_ticket(r, body):
    import hxpsa
    try:
        t = hxpsa.apply('ticket_open', {'device': r['host'], 'subject': ' '.join(('Help: %s (%s)' % (r['subject'], r['user'])).split())[:160],
                                        'description': body[:8000], 'priority': r['urgency'] if r['urgency'] in hxpsa.PRIORITIES else 'normal'},
                        'HyperX Help')
    except hxpsa.Error as e:
        raise Error('Ticket not opened: ' + str(e))
    return {'id': 'Ticket %s' % t['id'], 'url': '#tickets', 'builtin': True}


def portal(c, name, cfg, now):
    """What the HyperX Help app on one device may show."""
    out = {'schema': 1, 'enabled': bool(cfg['enabled']), 'published': int(now)}
    if not cfg['enabled']:
        return out
    out['settings'] = {k: cfg[k] for k in ('company', 'welcome', 'phone', 'email', 'url', 'hours', 'screenshots')}
    rows = c.execute('SELECT id, sid, subject, urgency, state, created, updated FROM requests WHERE host=? ORDER BY created DESC LIMIT ?',
                     (name, MAX_SHOWN)).fetchall()
    reqs = []
    for r in rows:
        replies = [{'at': int(m['at']), 'by': m['by'], 'text': m['text'][:MAX_REPLY]} for m in
                   c.execute("SELECT at, by, text FROM messages WHERE request=? AND kind='reply' ORDER BY at DESC, id DESC LIMIT 20", (r['id'],))][::-1]
        reqs.append({'id': r['id'], 'sid': r['sid'], 'subject': r['subject'], 'urgency': r['urgency'], 'state': r['state'],
                     'state_label': USER_STATE.get(r['state'], r['state']), 'created': int(r['created']), 'updated': int(r['updated']),
                     'replies': replies})
    out['requests'] = reqs
    raw = json.dumps(out, separators=(',', ':'), ensure_ascii=False)
    while len(raw.encode()) > 60000 and out['requests']:   # the receiver answers at most 64 KB
        out['requests'].pop()
        raw = json.dumps(out, separators=(',', ':'), ensure_ascii=False)
    return out


def publish(now=None):
    """Write each enrolled device's app view for the receiver (owned by hxsentinel, 0600)."""
    now = time.time() if now is None else now
    hosts = _enrolled()
    owner = None
    try:
        import pwd
        u = pwd.getpwnam('hxsentinel')
        owner = (u.pw_uid, u.pw_gid)
    except (KeyError, ImportError):
        pass
    OUT.mkdir(mode=0o700, exist_ok=True)
    with db() as c:
        cfg = _settings(c)
        for name in hosts:
            data = json.dumps(portal(c, name, cfg, now), separators=(',', ':'), ensure_ascii=False).encode()
            path = OUT / (name + '.json')
            try:
                if path.read_bytes() == data:
                    continue
            except OSError:
                pass
            tmp = OUT / ('.' + name + '.tmp')
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'wb') as f:
                f.write(data)
                if owner and os.geteuid() == 0:
                    os.fchown(f.fileno(), *owner)
            os.replace(tmp, path)
    for p in OUT.glob('*.json'):
        if p.stem not in hosts:
            p.unlink(missing_ok=True)
    return len(hosts)


def expire(now=None):
    now = time.time() if now is None else now
    with db() as c:
        cfg = _settings(c)
    if not DB.exists():
        return
    with db(True) as c:
        c.execute('UPDATE requests SET shot=NULL, shot_type=\'\' WHERE shot IS NOT NULL AND received<?', (now - cfg['screenshot_days'] * 86400,))
        old = [r['id'] for r in c.execute("SELECT id FROM requests WHERE state='resolved' AND updated<?", (now - cfg['retention_days'] * 86400,))]
        for x in old:
            c.execute('DELETE FROM messages WHERE request=?', (x,))
            c.execute('DELETE FROM requests WHERE id=?', (x,))


def sync(now=None):
    now = time.time() if now is None else now
    new = ingest(now)
    if new or DB.exists():
        announce(now)
        expire(now)
    n = publish(now)
    if DB.exists() or new:
        ticketing = False
        try:
            ticketing = pathlib.Path('/etc/hyperx-rmm/integrations/ticketing.json').exists()
        except OSError:
            pass
        with db(True) as c:
            c.execute("INSERT OR REPLACE INTO settings(k, v) VALUES('_status', ?)",
                      (json.dumps({'synced': int(now), 'devices': n, 'ticketing': ticketing}),))
    return new


def main(argv):
    cmd = argv[1] if len(argv) > 1 else ''
    if cmd == 'sync':
        new = sync()
        if new:
            print('Help requests received:', len(new))
    elif cmd == 'list':
        for r in snapshot()['requests']:
            if r['state'] != 'resolved':
                print('%s  %-8s %-14s %-20s %s' % (r['id'], r['state'], r['host'], r['user'][:20], r['subject']))
    elif cmd == 'show' and len(argv) == 3:
        r = next((x for x in snapshot(5000)['requests'] if x['id'] == argv[2]), None)
        if not r:
            raise SystemExit('No such request')
        print(json.dumps(r, indent=2, ensure_ascii=False))
    else:
        raise SystemExit(__doc__)


if __name__ == '__main__':
    main(sys.argv)
