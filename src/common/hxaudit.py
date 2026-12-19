#!/usr/bin/env python3
"""HyperX RMM audit log: one tamper-evident record of every administrator action, from every service.

Every service sends its records to one writer, hxaudit.service (user hxaudit), over a local socket
(/run/hyperx-audit/audit.sock, group hxaudit). The writer is the only process that can change the database
(/var/lib/hyperx-rmm/audit/audit.db, mode 0600), so a service can add records but never edit or remove one. The
kernel tells the writer which system account sent each record ("recorded by"), so a service cannot pose as another.

Tamper evidence
  * Each record carries the SHA-256 of the record before it (a hash chain): changing, removing or re-ordering any
    record breaks every hash after it.
  * The database refuses UPDATE and DELETE (triggers), so a mistake or a careless script cannot rewrite history.
  * The writer prints a checkpoint (record number and hash) to the journal every CHECKPOINT_EVERY records and when it
    starts. `verify` compares the chain with them, which also catches records cut off the end of the log or a log
    rebuilt from scratch, unless the journal was rewritten too. `head` prints the newest hash to keep elsewhere.
  Someone with root on the server can still destroy the log; what they cannot do is change it unnoticed.

What is recorded: who (HyperX RMM user), from which workstation, which service, what action, on what, the result,
and a few request fields. Passwords, tokens, keys and codes are never recorded (see summarize()).

  hyperx-rmm-audit verify [--json]     check the hash chain and the journal checkpoints (exit code 1 if broken)
  hyperx-rmm-audit verify --notify     the same, and a critical notification when it is broken (run daily by
                                       hyperx-rmm-audit-verify.timer)
  hyperx-rmm-audit head                the newest record's number and hash
  hyperx-rmm-audit show [--last N]     print the newest records
  hyperx-rmm-audit serve               run the writer (hxaudit.service)

Services call record(); it never raises and never blocks a request. When the writer cannot be reached the record
goes to the journal of the calling service as an "HXAUDIT-UNSENT" line (root callers append to the database directly).
"""
import atexit, hashlib, json, logging, os, pathlib, pwd, queue, re, socket, socketserver, sqlite3, struct, subprocess, sys
import threading, time

DB = pathlib.Path(os.environ.get('HX_AUDIT_DB', '/var/lib/hyperx-rmm/audit/audit.db'))
SOCKET = os.environ.get('HX_AUDIT_SOCKET', '/run/hyperx-audit/audit.sock')
UNIT = 'hxaudit.service'
GENESIS = '0' * 64
MAX_MESSAGE = 16384
CHECKPOINT_EVERY = 50
FIELDS = ('seq', 'ts', 'service', 'origin', 'actor', 'client', 'action', 'target', 'result', 'detail')
RESULTS = ('ok', 'failed', 'refused', 'error')
LOG = logging.getLogger('hyperx-audit')

SCHEMA = """
CREATE TABLE IF NOT EXISTS events(
  seq INTEGER PRIMARY KEY, ts INTEGER NOT NULL, service TEXT NOT NULL, origin TEXT NOT NULL, actor TEXT NOT NULL,
  client TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL, result TEXT NOT NULL, detail TEXT NOT NULL,
  prev TEXT NOT NULL, hash TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
CREATE TRIGGER IF NOT EXISTS events_no_update BEFORE UPDATE ON events BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS events_no_delete BEFORE DELETE ON events BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;
"""

# ---- record contents ---------------------------------------------------------------------------------------------

SECRET = re.compile(r'pass|secret|token|key|code|cert|cred|auth|cookie|otp|private|pin\b|recovery|signature', re.I)
CONTROL = re.compile(r'[\x00-\x1f\x7f]+')
CONTENT = re.compile(r'body|content|text|script_body|template|config|output', re.I)
URL_LOGIN = re.compile(r'//[^/@\s]*@')   # user:password@ in a URL


def text(v, n):
    """A single line of at most n characters (no control characters, so logs and CSV stay one line per record)."""
    return CONTROL.sub(' ', v if isinstance(v, str) else '' if v is None else str(v)).strip()[:n]


def summarize(d, depth=0):
    """The request fields worth keeping: short scalars and lists, never anything that looks like a secret."""
    if not isinstance(d, dict):
        return {}
    out = {}
    for k, v in list(d.items())[:40]:
        k = text(k, 40)
        if not k or SECRET.search(k):
            continue
        if isinstance(v, bool) or v is None or isinstance(v, (int, float)):
            out[k] = v
        elif isinstance(v, str) and (CONTENT.fullmatch(k) or len(v) > 200):
            # Script bodies and other long text: a fingerprint shows what ran without copying it into the log.
            out[k] = 'sha256:%s (%d characters)' % (hashlib.sha256(v.encode()).hexdigest()[:16], len(v))
        elif isinstance(v, str):
            out[k] = text(URL_LOGIN.sub('//', v), 200)
        elif isinstance(v, list):
            items = [x if isinstance(x, (bool, int, float)) else text(URL_LOGIN.sub('//', x), 80) for x in v[:20] if isinstance(x, (str, bool, int, float))]
            out[k] = items + (['…%d more' % (len(v) - 20)] if len(v) > 20 else [])
        elif isinstance(v, dict) and depth == 0:
            out[k] = summarize(v, 1)
    return out


def target_of(d):
    """The thing an action was about, from the usual request fields."""
    if not isinstance(d, dict):
        return ''
    for k in ('host', 'hostname', 'username', 'name', 'vmid', 'id', 'backup', 'version', 'source'):
        if isinstance(d.get(k), (str, int)) and not isinstance(d.get(k), bool) and str(d[k]):
            return text(d[k], 200)
    if isinstance(d.get('hosts'), list) and d['hosts']:
        h = [text(x, 64) for x in d['hosts'] if isinstance(x, str)]
        return ', '.join(h[:5]) + (' and %d more' % (len(h) - 5) if len(h) > 5 else '')
    return ''


def clean(ev):
    """Validate a record from a service; returns the stored fields (without seq, ts and origin)."""
    if not isinstance(ev, dict):
        raise ValueError('record must be an object')
    service = text(ev.get('service'), 32).lower()
    action = text(ev.get('action'), 80).lower()
    if not re.fullmatch(r'[a-z][a-z0-9-]{0,31}', service):
        raise ValueError('invalid service')
    if not re.fullmatch(r'[a-z0-9][a-z0-9._-]{0,79}', action):
        raise ValueError('invalid action')
    result = text(ev.get('result') or 'ok', 16).lower()
    detail = ev.get('detail') if isinstance(ev.get('detail'), dict) else {}
    raw = json.dumps(summarize(detail), sort_keys=True, separators=(',', ':'), ensure_ascii=False)
    if len(raw) > 4000:
        raw = json.dumps({'note': 'details too long to keep'}, separators=(',', ':'))
    return {'service': service, 'actor': text(ev.get('actor'), 64) or 'system', 'client': text(ev.get('client'), 45),
            'action': action, 'target': text(ev.get('target'), 200), 'result': result if result in RESULTS else 'ok',
            'detail': raw}


def digest(prev, row):
    """SHA-256 over the previous hash and this record's fields, in a fixed order."""
    body = json.dumps([row[f] for f in FIELDS], separators=(',', ':'), ensure_ascii=False)
    return hashlib.sha256((prev + '\n' + body).encode()).hexdigest()


# ---- the database --------------------------------------------------------------------------------------------------

def connect(path=None, write=False):
    path = pathlib.Path(path or DB)
    if write:
        c = sqlite3.connect(str(path), timeout=10, isolation_level=None, check_same_thread=False)  # callers hold a lock
        c.executescript(SCHEMA)
    else:
        c = sqlite3.connect('file:' + str(path) + '?mode=ro', uri=True, timeout=10, isolation_level=None)
    c.row_factory = sqlite3.Row
    return c


def append(c, ev, origin):
    """Add one record at the end of the chain. Returns (seq, hash)."""
    row = clean(ev)
    c.execute('BEGIN IMMEDIATE')
    try:
        last = c.execute('SELECT seq, hash FROM events ORDER BY seq DESC LIMIT 1').fetchone()
        row.update(seq=(last['seq'] if last else 0) + 1, ts=int(time.time() * 1000), origin=text(origin, 32) or 'unknown')
        prev = last['hash'] if last else GENESIS
        h = digest(prev, row)
        c.execute('INSERT INTO events(seq, ts, service, origin, actor, client, action, target, result, detail, prev, hash) '
                  'VALUES (?,?,?,?,?,?,?,?,?,?,?,?)', [row[f] for f in FIELDS] + [prev, h])
        c.execute('COMMIT')
    except BaseException:
        c.execute('ROLLBACK')
        raise
    return row['seq'], h


def head(c):
    r = c.execute('SELECT seq, hash, ts FROM events ORDER BY seq DESC LIMIT 1').fetchone()
    return {'seq': r['seq'], 'hash': r['hash'], 'ts': r['ts']} if r else {'seq': 0, 'hash': GENESIS, 'ts': None}


def verify(c, checkpoints=None):
    """Walk the whole chain. Reports the first broken record and how the chain compares with the checkpoints."""
    prev, n, problem, hashes = GENESIS, 0, None, {}
    want = {seq: h for seq, h in (checkpoints or [])}
    for r in c.execute('SELECT * FROM events ORDER BY seq'):
        n += 1
        row = {f: r[f] for f in FIELDS}
        if r['seq'] != n:
            problem = {'seq': n, 'reason': 'record %d is missing (the next one is %d)' % (n, r['seq'])}
            break
        if r['prev'] != prev:
            problem = {'seq': n, 'reason': 'record %d does not follow record %d' % (n, n - 1)}
            break
        if digest(prev, row) != r['hash']:
            problem = {'seq': n, 'reason': 'record %d was changed after it was written' % n}
            break
        prev = r['hash']
        if n in want:
            hashes[n] = prev
    count = n - 1 if problem else n
    cp = {'found': len(want), 'matched': 0, 'problems': []}
    for seq, h in sorted(want.items()):
        if problem and seq >= problem['seq']:
            continue
        if seq > count:
            cp['problems'].append('the journal saw record %d, but the log ends at %d: records were removed from the end' % (seq, count))
        elif hashes.get(seq) != h:
            cp['problems'].append('record %d differs from the checkpoint in the journal: the log was rewritten' % seq)
        else:
            cp['matched'] += 1
    last = head(c)
    return {'ok': problem is None and not cp['problems'], 'records': count, 'problem': problem, 'checkpoints': cp,
            'head': last, 'checked_at': int(time.time())}


CHECKPOINT = re.compile(r'HXAUDIT checkpoint seq=(\d+) hash=([0-9a-f]{64})')


def journal_checkpoints():
    """Checkpoints the writer printed to the journal (empty when journalctl is not available)."""
    try:
        out = subprocess.run(['journalctl', '-u', UNIT, '-o', 'cat', '--no-pager', '-q'], capture_output=True, text=True,
                             timeout=60).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    return [(int(m.group(1)), m.group(2)) for m in CHECKPOINT.finditer(out)]


def where(f):
    """SQL filter for the Audit log page: since/until (ms), service, actor, result, free text q."""
    sql, args = [], []
    for k, op in (('since', '>='), ('until', '<')):
        if f.get(k) not in (None, ''):
            sql.append('ts ' + op + ' ?'); args.append(int(f[k]))
    if f.get('before') not in (None, ''):
        sql.append('seq < ?'); args.append(int(f['before']))
    for k in ('service', 'actor', 'result'):
        if f.get(k):
            sql.append(k + ' = ?'); args.append(text(f[k], 64))
    q = text(f.get('q'), 100)
    if q:
        like = '%' + q.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_') + '%'
        sql.append('(' + ' OR '.join(c + " LIKE ? ESCAPE '\\'" for c in ('action', 'target', 'actor', 'client', 'detail', 'origin')) + ')')
        args += [like] * 6
    return (' WHERE ' + ' AND '.join(sql) if sql else ''), args


def public(r):
    d = {k: r[k] for k in FIELDS + ('hash',)}
    try:
        d['detail'] = json.loads(r['detail'])
    except ValueError:
        d['detail'] = {}
    return d


def query(c, f, limit=200):
    w, a = where(f)
    rows = [public(r) for r in c.execute('SELECT * FROM events' + w + ' ORDER BY seq DESC LIMIT ?', a + [max(1, min(int(limit), 100000))])]
    total = c.execute('SELECT COUNT(*) FROM events' + w, a).fetchone()[0] if not f.get('before') else None
    return rows, total


def facets(c):
    pick = lambda col: [r[0] for r in c.execute('SELECT DISTINCT ' + col + ' FROM events ORDER BY 1 LIMIT 500')]
    return {'services': pick('service'), 'actors': pick('actor')}


def csv_rows(rows):
    """CSV text for the given records (oldest first), safe to open in a spreadsheet."""
    def esc(v):
        v = '' if v is None else str(v)
        if re.match(r'[=+\-@\t\r]', v):
            v = "'" + v
        return '"' + v.replace('"', '""') + '"' if re.search(r'[",\r\n]', v) else v
    head_ = ['seq', 'time_utc', 'service', 'recorded_by', 'user', 'workstation', 'action', 'target', 'result', 'details', 'sha256']
    out = [','.join(head_)]
    for r in rows:
        when = time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(r['ts'] / 1000)) + '.%03dZ' % (r['ts'] % 1000)
        out.append(','.join(esc(x) for x in (r['seq'], when, r['service'], r['origin'], r['actor'], r['client'], r['action'],
                                              r['target'], r['result'], json.dumps(r['detail'], ensure_ascii=False, sort_keys=True), r['hash'])))
    return '\r\n'.join(out) + '\r\n'


# ---- the client (used by every service) ---------------------------------------------------------------------------

_q = queue.Queue(maxsize=2000)
DIRECT = os.geteuid() == 0   # root callers (Command, Update Center, tools) may append directly when the writer is down
_started = threading.Lock()
_worker = []


def _send(ev):
    raw = json.dumps(ev, separators=(',', ':'), ensure_ascii=False).encode()
    if len(raw) > MAX_MESSAGE:
        ev = dict(ev, detail={'note': 'details too long to keep'}); raw = json.dumps(ev, separators=(',', ':')).encode()
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as s:
        s.settimeout(5)
        s.connect(SOCKET)
        s.send(raw)
        reply = json.loads(s.recv(4096) or b'{}')
    if not isinstance(reply, dict) or not isinstance(reply.get('seq'), int):
        raise OSError((reply or {}).get('error') or 'no answer from the audit writer')
    return reply['seq']


def _fallback(ev, why):
    if DIRECT and DB.exists():
        try:
            c = connect(write=True)
            try:
                return append(c, ev, 'root')[0]
            finally:
                c.close()
        except Exception as e:  # report below
            why = '%s; direct write failed: %s' % (why, type(e).__name__)
    try:
        sys.stderr.write('HXAUDIT-UNSENT (%s) %s\n' % (text(why, 120), json.dumps(ev, separators=(',', ':'), ensure_ascii=False)))
        sys.stderr.flush()
    except Exception:
        pass
    return None


def deliver(ev):
    """Send one record now; returns its number, or None when it went to the journal instead."""
    try:
        return _send(ev)
    except (OSError, ValueError) as e:
        return _fallback(ev, type(e).__name__ + ': ' + str(e)[:80])


def _run():
    while True:
        ev = _q.get()
        try:
            deliver(ev)
        except Exception:
            pass
        finally:
            _q.task_done()


def record(service, action, actor='', client='', target='', result='ok', detail=None, wait=False):
    """Queue one audit record (or send it now with wait=True). Never raises."""
    try:
        ev = {'service': service, 'action': action, 'actor': actor, 'client': client, 'target': target, 'result': result,
              'detail': summarize(detail) if isinstance(detail, dict) else {}}
        if wait:
            return deliver(ev)
        with _started:
            if not _worker:
                t = threading.Thread(target=_run, name='hx-audit', daemon=True); t.start(); _worker.append(t)
        try:
            _q.put_nowait(ev)
        except queue.Full:
            _fallback(ev, 'queue full')
    except Exception:
        pass
    return None


def flush(timeout=5.0):
    """Wait until queued records were sent (used at exit by short-lived tools)."""
    end = time.monotonic() + timeout
    while _q.unfinished_tasks and time.monotonic() < end:
        time.sleep(0.02)


atexit.register(flush, 3.0)


def outcome(status):
    """Result word for an HTTP status."""
    if not isinstance(status, int):
        return 'error'
    return 'ok' if status < 400 else 'refused' if status in (401, 403) else 'failed' if status < 500 else 'error'


def action_name(path, prefix):
    """'/updates/command/patches/api/approve' with prefix '/updates/command/' -> 'patches.approve'."""
    p = path.split('?', 1)[0]
    p = p[len(prefix):] if p.startswith(prefix) else p
    parts = [x for x in re.split(r'[/]+', p.lower()) if x and x != 'api']
    return re.sub(r'[^a-z0-9._-]+', '-', '.'.join(parts))[:80].strip('.-') or 'request'


def web_request(service, handler, actor, prefix, status=None, body=None):
    """Record a changing request (POST) handled by an http.server handler or seen by an aiohttp middleware."""
    try:
        h = handler.headers
        d = body if isinstance(body, dict) else getattr(handler, 'hx_body', None)
        d = d if isinstance(d, dict) else {}
        status = status if status is not None else getattr(handler, 'hx_status', None)
        path = getattr(handler, 'path', '') or ''
        user = actor.get('user', '') if isinstance(actor, dict) else (actor or '')
        detail = summarize(d)
        detail.pop('actor', None)
        detail['http_status'] = status
        action = action_name(path, prefix)
        if isinstance(d.get('action'), str) and re.fullmatch(r'[A-Za-z0-9_-]{1,40}', d['action']):
            action = (action + '.' + d['action'].lower())[:80]
        record(service, action, user or 'anonymous', h.get('X-HX-Client', ''), target_of(d), outcome(status), detail)
    except Exception:
        pass


# ---- the writer (hxaudit.service) ----------------------------------------------------------------------------------

class Writer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    socket_type = socket.SOCK_SEQPACKET
    daemon_threads = True
    request_queue_size = 64
    slots = threading.BoundedSemaphore(32)

    def __init__(self, path, db):
        self.lock = threading.Lock()
        self.db = connect(db, write=True)
        self.db_path = db
        last = head(self.db)
        self.since_checkpoint = 0
        print('HXAUDIT checkpoint seq=%d hash=%s' % (last['seq'], last['hash']), flush=True)
        # Each start is on record too: a gap between a stop and the next start is time nothing could be recorded.
        seq, h = append(self.db, {'service': 'audit', 'action': 'writer.start', 'actor': 'system',
                                  'detail': {'previous_records': last['seq']}}, me())
        print('HXAUDIT checkpoint seq=%d hash=%s' % (seq, h), flush=True)
        super().__init__(path, Handler)

    def process_request(self, request, address):
        if not self.slots.acquire(False):
            self.shutdown_request(request); return
        try:
            super().process_request(request, address)
        except Exception:
            self.slots.release(); raise

    def process_request_thread(self, *args):
        try:
            super().process_request_thread(*args)
        finally:
            self.slots.release()

    def add(self, ev, origin):
        with self.lock:
            seq, h = append(self.db, ev, origin)
            self.since_checkpoint += 1
            if seq % CHECKPOINT_EVERY == 0 or self.since_checkpoint >= CHECKPOINT_EVERY:
                self.since_checkpoint = 0
                print('HXAUDIT checkpoint seq=%d hash=%s' % (seq, h), flush=True)
        return seq


def me():
    try:
        return pwd.getpwuid(os.geteuid()).pw_name
    except KeyError:
        return 'uid %d' % os.geteuid()


def peer_name(sock):
    try:
        pid, uid, gid = struct.unpack('3i', sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i')))
    except OSError:
        return 'unknown'
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return 'uid %d' % uid


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        s = self.request
        s.settimeout(5)
        try:
            raw = s.recv(MAX_MESSAGE + 1)
            if not raw or len(raw) > MAX_MESSAGE:
                raise ValueError('record too large')
            seq = self.server.add(json.loads(raw), peer_name(s))
            s.send(json.dumps({'seq': seq}).encode())
        except (ValueError, TypeError) as e:
            self._error(str(e)[:120])
        except sqlite3.Error as e:
            print('Audit write failed:', type(e).__name__, str(e)[:120], flush=True)
            self._error('audit database error')
        except OSError:
            pass

    def _error(self, msg):
        try:
            self.request.send(json.dumps({'error': msg}).encode())
        except OSError:
            pass


def serve():
    os.umask(0o077)
    DB.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        os.unlink(SOCKET)
    except FileNotFoundError:
        pass
    with Writer(SOCKET, DB) as srv:
        os.chmod(SOCKET, 0o660)   # the group (hxaudit) may add records; nobody else may connect
        print('HyperX audit writer ready on', SOCKET, flush=True)
        srv.serve_forever()


# ---- command line -------------------------------------------------------------------------------------------------

def fmt(ms):
    return time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(ms / 1000)) if ms else '-'


def verify_notify(r, send=None):
    """HX AUDIT 1.1: the daily check. A broken chain is a critical notice on every channel (and in the journal)."""
    problems = ([r['problem']['reason']] if r.get('problem') else []) + list(r.get('checkpoints', {}).get('problems') or [])
    if r.get('ok'):
        print('Audit log verified: %d records, chain intact' % r.get('records', 0), flush=True); return 0
    body = ('The HyperX RMM audit log was changed: its hash chain no longer checks out.\n\n' + '\n'.join('- ' + p for p in problems[:10]) +
            '\n\nKeep a copy of %s and of the journal (journalctl -u %s) before anything else, then find out who had root '
            'access to the server. Check it again with: sudo hyperx-rmm-audit verify' % (DB, UNIT))
    try:
        if send is None:
            import hxnotify
            send = hxnotify.send
        print('Audit log BROKEN; notice: ' + str(send('HyperX RMM: the audit log was changed', body, severity='critical')), flush=True)
    except Exception as e:
        print('Audit log BROKEN; notice not sent: ' + type(e).__name__, flush=True)
    return 1


def main(argv):
    cmd = argv[:1]
    if cmd == ['serve']:
        serve(); return 0
    if not DB.exists():
        print('No audit log yet (' + str(DB) + ').'); return 0 if cmd == ['head'] else 1
    c = connect()
    if cmd == ['verify']:
        r = verify(c, journal_checkpoints())
        if '--notify' in argv:
            return verify_notify(r)
        if '--json' in argv:
            print(json.dumps(r, indent=2)); return 0 if r['ok'] else 1
        print('Audit log: %d records, newest #%d at %s' % (r['records'], r['head']['seq'], fmt(r['head']['ts'])))
        print('Newest hash: ' + r['head']['hash'])
        print('Journal checkpoints: %d found, %d match' % (r['checkpoints']['found'], r['checkpoints']['matched']))
        if r['problem']:
            print('BROKEN: ' + r['problem']['reason'])
        for p in r['checkpoints']['problems']:
            print('BROKEN: ' + p)
        print('OK: the hash chain is intact and matches the journal.' if r['ok'] else 'The audit log was changed. Keep a copy of ' + str(DB) + ' and the journal (journalctl -u ' + UNIT + ').')
        return 0 if r['ok'] else 1
    if cmd == ['head']:
        h = head(c); print('#%d %s %s' % (h['seq'], h['hash'], fmt(h['ts']))); return 0
    if cmd == ['show']:
        n = int(argv[argv.index('--last') + 1]) if '--last' in argv else 20
        rows, _ = query(c, {}, n)
        for r in reversed(rows):
            print('#%-6d %s  %-13s %-16s %-15s %-30s %-24s %s' % (r['seq'], fmt(r['ts']), r['service'], r['actor'], r['client'] or '-',
                                                              r['action'], r['target'] or '-', r['result']))
        return 0
    print(__doc__); return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
