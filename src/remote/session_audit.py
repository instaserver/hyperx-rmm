"""HX OPS SECURITY 3.1.0: remote session audit log.

One JSON line when a session starts and one when it ends: who (Ops user and workstation IP), which host,
what kind of session, when, how long and how it ended. Screen content and keystrokes are never recorded.
Kept in /var/lib/hyperx-rmm/remote/audit (rotates at 4 MB, 6 files, roughly 20,000 sessions).
Every event is also in the journal (journalctl -u hxremote-native), so a failed write never blocks a session.
HX RMM AUDIT 1.0.0: every start and end also goes to the tamper-evident audit log (Administration > Audit log).
"""
import json, logging, os, pathlib, threading, time
import hxaudit

DIR = pathlib.Path(os.environ.get('HX_AUDIT_DIR', '/var/lib/hyperx-rmm/remote/audit'))
ROTATE = 4 * 1024 * 1024
KEEP = 5
KINDS = {'ssh': 'Linux SSH terminal', 'powershell-ssh': 'Windows PowerShell (SSH)', 'powershell': 'Windows PowerShell', 'agent-bash': 'Linux terminal (agent)', 'desktop': 'Windows remote desktop', 'script': 'Script run'}
LOG = logging.getLogger('hyperx-remote')
_lock = threading.Lock()
_live = {}


def _file():
    return DIR / 'sessions.jsonl'


def _forward(rec):
    """The same session in the audit log: remote.session.start / remote.session.end."""
    result = {'failure': 'failed', 'refused': 'refused'}.get(rec.get('result'), 'ok')
    detail = {k: rec[k] for k in ('id', 'kind', 'duration', 'bytes', 'script', 'run', 'recorded', 'consent') if k in rec}
    detail['session'] = KINDS.get(rec.get('kind'), rec.get('kind'))
    if rec['event'] == 'end':
        detail['ended'] = rec.get('result')
    hxaudit.record('remote', 'session.' + rec['event'], rec.get('operator') or '', rec.get('client') or '', rec.get('host') or '', result, detail)


def _write(rec):
    try:
        _forward(rec)
    except Exception:  # the audit log never blocks a session either
        pass
    try:
        line = (json.dumps(rec, separators=(',', ':'), ensure_ascii=False) + '\n').encode()
        with _lock:
            DIR.mkdir(mode=0o700, exist_ok=True)
            f = _file()
            try:
                big = f.stat().st_size + len(line) > ROTATE
            except FileNotFoundError:
                big = False
            if big:
                for i in range(KEEP - 1, 0, -1):
                    a = DIR / f'sessions.{i}.jsonl'
                    if a.exists():
                        os.replace(a, DIR / f'sessions.{i + 1}.jsonl')
                os.replace(f, DIR / 'sessions.1.jsonl')
            fd = os.open(f, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            try:
                os.write(fd, line)
                os.fsync(fd)
            finally:
                os.close(fd)
    except Exception as e:  # never block or break a session because of the audit file
        LOG.error('Session audit write failed: %s %s', type(e).__name__, str(e)[:120])


def _client(r):
    v = r.headers.get('X-HX-Client', '') if r is not None else ''
    return v[:45]


def start(sid, kind, host, operator, r, **extra):
    s = _live.setdefault(sid, {})
    s.update(kind=kind, host=host, operator=operator, client=_client(r), start=time.time())
    _write({'event': 'start', 'id': sid, 'kind': kind, 'host': host, 'operator': operator, 'client': s['client'], 'start': round(s['start'], 3), **extra})


def fail(sid, result='failure'):
    _live.setdefault(sid, {})['result'] = result


def end(sid, kind, host, operator, r, duration, result=None, sent=None, **extra):
    s = _live.pop(sid, {})
    now = time.time()
    rec = {'event': 'end', 'id': sid, 'kind': kind, 'host': host, 'operator': operator, 'client': s.get('client') or _client(r),
           'start': round(s.get('start', now - duration), 3), 'end': round(now, 3), 'duration': int(round(duration)),
           'result': result or s.get('result') or 'ended'}
    rec.update(extra)  # HX SCRIPT LIBRARY 1.0.0
    if sent is not None:
        rec['bytes'] = int(sent)
    _write(rec)


def sessions(limit=5000):
    """Sessions newest first. A start without an end is 'open' while the broker still runs it, else 'interrupted'."""
    rows = {}
    for p in [DIR / f'sessions.{i}.jsonl' for i in range(KEEP, 0, -1)] + [_file()]:
        try:
            with p.open('rb') as f:
                data = f.read(ROTATE * 2)
        except OSError:
            continue
        for line in data.splitlines():
            try:
                d = json.loads(line)
            except ValueError:
                continue
            if isinstance(d, dict) and isinstance(d.get('id'), str) and d.get('event') in ('start', 'end'):
                rows.setdefault(d['id'], {}).update(d)
    out = []
    for sid, d in rows.items():
        if d.get('event') == 'start':
            d['result'] = 'open' if sid in _live else 'interrupted'
            if sid in _live:
                d['duration'] = int(time.time() - d.get('start', time.time()))
        d.pop('event', None)
        d['label'] = KINDS.get(d.get('kind'), d.get('kind')) + (': ' + str(d['script'])[:80] if d.get('script') else '')
        out.append(d)
    out.sort(key=lambda d: d.get('start') or 0, reverse=True)
    return out[:limit]
