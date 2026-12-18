"""HX REMOTE EXTRAS 1.0.0: opt-in remote session recordings (see session_policy.py).

One file per session in /var/lib/hyperx-rmm/remote/recordings, mode 0600, owned by the broker:

    <id>.hxrec   b'HXREC1\\n', one JSON header line, then records [ms u32][type u8][length u32][payload]
    <id>.json    written when the session ends: who, which device, when, how long, size, whether it was cut short

Desktop records keep what the operator saw: 1 screen info (JSON), 2 picture tile (x,y,w,h u16 + JPEG), 4 status
text. Terminal records keep what the operator saw: 64 output bytes, 65 terminal size (JSON). Keystrokes, clipboard
text and file contents are never written. A recording that reaches max_session_mb stops there and is marked cut
short; the session itself goes on. Retention (days, then total size, oldest first) runs when the broker starts and
every hour.

HX SESSION RECORDINGS 1.0: <id>.keep (JSON: who, when, why) keeps a recording for an audit or a dispute. Retention
skips it and it cannot be deleted until an administrator releases it. Sharing a recording with a client's portal
copies it out of this folder (hxrecshare.py), so the portal never reads it here.
"""
import json, logging, os, pathlib, re, struct, threading, time

DIR = pathlib.Path(os.environ.get('HX_RECORDING_DIR', '/var/lib/hyperx-rmm/remote/recordings'))
MAGIC = b'HXREC1\n'
ID = re.compile(r'[0-9a-f]{16}\Z')
DESKTOP_TYPES = (1, 2, 4)
OUTPUT, SIZE = 64, 65
LOG = logging.getLogger('hyperx-remote')
_live = set()
_lock = threading.Lock()


class Recorder:
    """Never raises after it opened: a failed write stops the recording, not the session."""

    def __init__(self, sid, kind, host, operator, limit_mb, directory=None):
        if not ID.fullmatch(sid) or kind not in ('desktop', 'terminal'):
            raise ValueError('Invalid recording')
        self.dir = pathlib.Path(directory or DIR)
        self.dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.sid, self.kind, self.host, self.operator = sid, kind, host, operator
        self.limit = int(limit_mb) * 1024 * 1024
        self.start = time.time()
        self.t0 = time.monotonic()
        self.size = 0
        self.truncated = False
        self.failed = False
        fd = os.open(self.dir / (sid + '.hxrec'), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        self.f = os.fdopen(fd, 'wb', buffering=256 * 1024)
        with _lock:
            _live.add(sid)
        head = json.dumps({'id': sid, 'kind': kind, 'host': host, 'operator': operator, 'start': round(self.start, 3)},
                          separators=(',', ':'), ensure_ascii=False).encode() + b'\n'
        self._raw(MAGIC + head)
        self.f.flush()  # the header is readable while the session runs

    def _raw(self, b):
        self.f.write(b)
        self.size += len(b)

    def add(self, typ, payload=b''):
        if self.f is None or self.truncated or self.failed:
            return
        if self.size + 9 + len(payload) > self.limit:
            self.truncated = True
            LOG.warning('Recording reached its size limit id=%s host=%s', self.sid, self.host)
            return
        try:
            ms = min(int((time.monotonic() - self.t0) * 1000), 2**32 - 1)
            self._raw(struct.pack('>IBI', ms, typ, len(payload)) + payload)
        except OSError as e:
            self.failed = True
            LOG.error('Recording write failed id=%s: %s', self.sid, e)

    def close(self, result='ended'):
        if self.f is None:
            return
        try:
            self.f.close()
        except OSError:
            self.failed = True
        self.f = None
        end = time.time()
        meta = {'id': self.sid, 'kind': self.kind, 'host': self.host, 'operator': self.operator, 'start': round(self.start, 3),
                'end': round(end, 3), 'duration': int(round(end - self.start)), 'bytes': self.size,
                'truncated': self.truncated or self.failed, 'result': result}
        try:
            tmp = self.dir / ('.' + self.sid + '.json')
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            with os.fdopen(fd, 'w') as f:
                json.dump(meta, f)
            os.replace(tmp, self.dir / (self.sid + '.json'))
        except OSError as e:
            LOG.error('Recording index write failed id=%s: %s', self.sid, e)
        finally:
            with _lock:
                _live.discard(self.sid)
        return meta


def start(sid, kind, host, operator, policy):
    """A Recorder when the policy asks for one, else None. Raises OSError when recording is required but impossible."""
    r = policy['recording']
    if r.get('enabled') is not True or r.get(kind) is not True:
        return None
    return Recorder(sid, kind, host, operator, r['max_session_mb'])


def _header(p):
    with p.open('rb') as f:
        if f.read(len(MAGIC)) != MAGIC:
            raise ValueError('not a recording')
        line = f.readline(4096)
    d = json.loads(line)
    if not isinstance(d, dict):
        raise ValueError('bad header')
    return d


def _kept(d, sid):
    try:
        k = json.loads((d / (sid + '.keep')).read_bytes())
        return k if isinstance(k, dict) else {}
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        return {}   # an unreadable marker still keeps the recording


def keep(sid, actor, reason='', directory=None):
    """Keep a finished recording until it is released: retention skips it and delete() refuses it."""
    d = pathlib.Path(directory or DIR)
    if not isinstance(sid, str) or not ID.fullmatch(sid) or not (d / (sid + '.hxrec')).is_file():
        return None
    k = {'by': str(actor or '')[:120], 'at': round(time.time(), 3), 'reason': str(reason or '').strip()[:300]}
    tmp = d / ('.' + sid + '.keep')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump(k, f)
    os.replace(tmp, d / (sid + '.keep'))
    return k


def release(sid, directory=None):
    """Let retention and delete() handle the recording again. False when it was not kept."""
    if not isinstance(sid, str) or not ID.fullmatch(sid):
        return False
    try:
        (pathlib.Path(directory or DIR) / (sid + '.keep')).unlink()
        return True
    except FileNotFoundError:
        return False


def kept(sid, directory=None):
    if not isinstance(sid, str) or not ID.fullmatch(sid):
        return None
    return _kept(pathlib.Path(directory or DIR), sid)


def info(sid, directory=None):
    """Metadata for one recording, or None."""
    if not isinstance(sid, str) or not ID.fullmatch(sid):
        return None
    d = pathlib.Path(directory or DIR)
    data = d / (sid + '.hxrec')
    try:
        st = data.stat()
    except OSError:
        return None
    try:
        meta = json.loads((d / (sid + '.json')).read_bytes())
    except (OSError, ValueError):
        try:
            meta = _header(data)
        except (OSError, ValueError):
            return None
        meta['result'] = 'recording' if sid in _live else 'interrupted'
        meta['duration'] = int(time.time() - meta.get('start', time.time())) if sid in _live else None
    meta['bytes'] = st.st_size
    meta['open'] = sid in _live
    meta['kept'] = _kept(d, sid)
    return meta


def listing(directory=None, limit=5000):
    d = pathlib.Path(directory or DIR)
    try:
        names = [p.name[:-6] for p in d.iterdir() if p.name.endswith('.hxrec')]
    except OSError:
        return []
    rows = [x for x in (info(n, d) for n in names) if x]
    rows.sort(key=lambda x: x.get('start') or 0, reverse=True)
    return rows[:limit]


def path(sid, directory=None):
    if not isinstance(sid, str) or not ID.fullmatch(sid):
        return None
    p = pathlib.Path(directory or DIR) / (sid + '.hxrec')
    return p if p.is_file() else None


def delete(sid, directory=None):
    """Remove one finished recording. False when it is unknown, still being written or kept."""
    if not isinstance(sid, str) or not ID.fullmatch(sid) or sid in _live:
        return False
    d = pathlib.Path(directory or DIR)
    if _kept(d, sid) is not None:
        return False
    found = False
    for name in (sid + '.hxrec', sid + '.json'):
        try:
            (d / name).unlink()
            found = True
        except FileNotFoundError:
            pass
    return found


def prune(policy, now=None, directory=None):
    """Apply retention: older than retention_days first, then oldest until under max_total_gb. Returns deleted ids."""
    r = policy['recording']
    now = time.time() if now is None else now
    rows = [x for x in listing(directory, 10**6) if not x.get('open') and x.get('kept') is None]
    gone = []
    remaining = []
    for x in rows:
        if (x.get('start') or 0) < now - r['retention_days'] * 86400:
            if delete(x['id'], directory):
                gone.append(x['id'])
        else:
            remaining.append(x)
    total = sum(x.get('bytes') or 0 for x in remaining) + sum(x.get('bytes') or 0 for x in listing(directory, 10**6) if x.get('open') or x.get('kept') is not None)
    cap = r['max_total_gb'] * 1024**3
    for x in sorted(remaining, key=lambda x: x.get('start') or 0):
        if total <= cap:
            break
        if delete(x['id'], directory):
            gone.append(x['id'])
            total -= x.get('bytes') or 0
    return gone
