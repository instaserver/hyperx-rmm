"""HX SESSION RECORDINGS 1.0: remote session recordings shared with a client's portal.

An administrator shares a finished recording from Security > Session recordings. The Remote broker (which owns the
recordings) copies it here, so the client portal never reads the recordings folder itself:

    /var/lib/hyperx-rmm/shared-recordings          hxremote-native:hxops-portal, 2750
        <id>.hxrec   a copy of the recording, 0640
        <id>.json    what the portal shows: device, kind, technician, when, how long, size, client, expiry, note

The portal lists the entries of the signed-in account's client that have not expired and whose device still belongs
to that client, and streams the copy to its player. Stopping a share, deleting the recording, the expiry date and the
device moving to another client all end it; the broker removes expired and orphaned copies every hour.
"""
import json, os, pathlib, re, shutil, time

DIR = pathlib.Path(os.environ.get('HX_SHARED_RECORDING_DIR', '/var/lib/hyperx-rmm/shared-recordings'))
ID = re.compile(r'[0-9a-f]{16}\Z')
DAYS = (1, 365)
DEFAULT_DAYS = 30
NOTE = 500
FIELDS = ('id', 'kind', 'host', 'operator', 'start', 'duration', 'bytes', 'truncated')


class Error(ValueError):
    """A share that cannot be made; the message is safe to show."""


def _ok(sid):
    return isinstance(sid, str) and bool(ID.fullmatch(sid))


def _write(path, raw):
    tmp = path.with_name('.' + path.name + '.tmp')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
    try:
        with os.fdopen(fd, 'wb') as f:
            os.fchmod(f.fileno(), 0o640)   # the broker runs with umask 0077; the portal reads through the group
            f.write(raw)
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink()


def share(meta, source, client, client_name, actor, days=DEFAULT_DAYS, note='', now=None, directory=None):
    """Copy a finished recording (meta from session_record.info, source its file) for the client's portal."""
    if not isinstance(meta, dict) or not _ok(meta.get('id')):
        raise Error('Unknown recording')
    if meta.get('open'):
        raise Error('The session is still being recorded. Share it after it ends.')
    if type(client) is not int or client < 1:
        raise Error('The device does not belong to a client')
    if type(days) is not int or not DAYS[0] <= days <= DAYS[1]:
        raise Error('Share for %d to %d days' % DAYS)
    note = str(note or '').strip()
    if len(note) > NOTE:
        raise Error('Keep the note under %d characters' % NOTE)
    now = time.time() if now is None else now
    d = pathlib.Path(directory or DIR)
    sid = meta['id']
    entry = {k: meta.get(k) for k in FIELDS}
    entry.update(bytes=os.stat(source).st_size, client=client, client_name=str(client_name or '')[:120],
                 shared_by=str(actor or '')[:120], shared_at=round(now, 3), expires=round(now + days * 86400, 3), note=note)
    # The entry goes first: prune() removes a copy without an entry, and the portal lists an entry only once its copy exists.
    _write(d / (sid + '.json'), json.dumps(entry, ensure_ascii=False).encode())
    copy = d / (sid + '.hxrec')
    if copy.is_file() and copy.stat().st_size == entry['bytes']:
        return entry   # shared before: only the expiry or the note changed
    tmp = d / ('.' + sid + '.hxrec.tmp')
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
        with os.fdopen(fd, 'wb') as out, open(source, 'rb') as src:
            os.fchmod(out.fileno(), 0o640)
            shutil.copyfileobj(src, out, 1024 * 1024)
        os.replace(tmp, copy)
    except OSError:
        unshare(sid, d)
        raise
    finally:
        if tmp.exists():
            tmp.unlink()
    return entry


def unshare(sid, directory=None):
    """Remove the portal copy. False when the recording was not shared."""
    if not _ok(sid):
        return False
    d = pathlib.Path(directory or DIR)
    found = False
    for name in (sid + '.json', sid + '.hxrec'):   # the entry first: the portal stops listing it at once
        try:
            (d / name).unlink()
            found = True
        except FileNotFoundError:
            pass
    return found


def get(sid, directory=None):
    """The share entry, expired or not, or None."""
    if not _ok(sid):
        return None
    try:
        e = json.loads((pathlib.Path(directory or DIR) / (sid + '.json')).read_bytes())
    except (OSError, ValueError):
        return None
    return e if isinstance(e, dict) and e.get('id') == sid else None


def entries(directory=None):
    d = pathlib.Path(directory or DIR)
    try:
        names = [p.name[:-5] for p in d.iterdir() if p.name.endswith('.json') and not p.name.startswith('.')]
    except OSError:
        return []
    return [e for e in (get(n, d) for n in names) if e]


def for_client(client, hosts, now=None, directory=None):
    """What a portal account of this client may play: not expired, and the device still belongs to the client."""
    now = time.time() if now is None else now
    hosts = {str(h).upper() for h in hosts}
    rows = [e for e in entries(directory) if e.get('client') == client and (e.get('expires') or 0) > now
            and str(e.get('host') or '').upper() in hosts and file(e['id'], directory)]
    rows.sort(key=lambda e: (e.get('start') or 0, e['id']), reverse=True)   # newest first; the id breaks ties
    return rows


def file(sid, directory=None):
    if not _ok(sid):
        return None
    p = pathlib.Path(directory or DIR) / (sid + '.hxrec')
    return p if p.is_file() else None


def prune(exists, now=None, directory=None):
    """Remove expired shares and shares whose recording is gone (exists(id) -> bool). Returns the removed ids."""
    now = time.time() if now is None else now
    d = pathlib.Path(directory or DIR)
    gone = []
    for e in entries(d):
        if (e.get('expires') or 0) <= now or not exists(e['id']):
            if unshare(e['id'], d):
                gone.append(e['id'])
    try:   # copies without an entry (an interrupted share)
        for p in d.iterdir():
            if p.name.endswith('.hxrec') and not p.name.startswith('.') and not (d / (p.name[:-6] + '.json')).exists():
                p.unlink()
    except OSError:
        pass
    return gone
