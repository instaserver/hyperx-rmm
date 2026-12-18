"""HyperX RMM data kept on this server (HX DATA 1.0): what takes disk space, how long each kind is kept, and where that
is set. Shown on Administration › Settings › Data kept on this server, from Update Center (root, read-only here).

Sizes are counted by walking the directories (no symlinks followed) with a file and time budget, so a huge tree is
reported as "at least" instead of stalling the page. Nothing here deletes anything: each kind keeps its own retention.
"""
import os, pathlib, shutil, time

BASE = pathlib.Path(os.environ.get('HX_DATA_BASE', '/var/lib/hyperx-rmm'))
BACKUPS = pathlib.Path(os.environ.get('HX_DATA_BACKUPS', '/var/backups/hyperx-rmm'))
MAX_FILES = 400000
BUDGET = 8.0          # seconds for one full count
CACHE_SECONDS = 600

# (key, label, directories under BASE (or absolute), how long it is kept, the page that sets it)
AREAS = (
    ('recordings', 'Session recordings', ('remote/recordings', 'shared-recordings'),
     'Session policy: 30 days and 50 GB in all by default, oldest first', 'recordings'),
    ('backups', 'Server backups', (str(BACKUPS),), 'The newest 14 nightly archives by default', 'backups'),
    ('history', 'Performance history, events and alerts', ('ops', 'sentinel-state'), 'Events and resolved alerts 90 days', 'history'),
    ('audit', 'Audit log', ('audit',), 'Kept for good (a hash chain; about 400 bytes a record)', 'audit'),
    ('scripts', 'Script runs and remote sessions', ('remote',), 'Run output 180 days', 'scripts'),
    ('av', 'Anti-Virus detections and quarantine list', ('av',), 'Resolved detections 180 days by default', 'antivirus'),
    ('help', 'Help requests and screenshots', ('help',), 'Resolved requests 180 days by default', 'help'),
    ('vuln', 'Vulnerability feeds and findings', ('vuln',), 'Feeds are replaced on each download', 'int-vuln'),
    ('webhooks', 'Webhook deliveries and event journal', ('webhooks',), '7 days', 'api'),
    ('releases', 'Agent builds and update downloads', ('agent-release', 'update-center'), 'The current builds and the last 3 uploads', 'updates'),
)


def _path(p):
    return pathlib.Path(p) if p.startswith('/') else BASE / p


def _walk(root, skip, budget):
    """(bytes, files, complete) of one tree, leaving out the directories in skip."""
    total = files = 0
    stack = [str(root)]
    while stack:
        d = stack.pop()
        if d in skip:
            continue
        try:
            it = os.scandir(d)
        except OSError:
            continue
        with it:
            for e in it:
                if files >= budget['files'] or time.monotonic() > budget['until']:
                    return total, files, False
                try:
                    if e.is_dir(follow_symlinks=False):
                        stack.append(e.path)
                    elif e.is_file(follow_symlinks=False):
                        total += e.stat(follow_symlinks=False).st_blocks * 512
                        files += 1; budget['files'] -= 1
                except OSError:
                    pass
    return total, files, True


def disk(path):
    try:
        u = shutil.disk_usage(path)
        return {'path': str(path), 'total': u.total, 'used': u.used, 'free': u.free}
    except OSError:
        return None


def report(now=None):
    now = time.time() if now is None else now
    budget = {'files': MAX_FILES, 'until': time.monotonic() + BUDGET}
    claimed = {str(_path(d)) for _, _, dirs, _, _ in AREAS for d in dirs}
    out, complete = [], True
    for key, label, dirs, kept, page in AREAS:
        size = n = 0
        for d in dirs:
            p = _path(d)
            nested = {c for c in claimed if c != str(p) and c.startswith(str(p) + '/')}   # counted on their own row
            b, f, ok = _walk(p, nested, budget)
            size += b; n += f; complete = complete and ok
        out.append({'key': key, 'label': label, 'bytes': size, 'files': n, 'kept': kept, 'page': page})
    other, f, ok = _walk(BASE, claimed, budget)
    complete = complete and ok
    out.append({'key': 'other', 'label': 'Everything else (settings, device data, tickets, documentation)', 'bytes': other,
                'files': f, 'kept': 'As long as it is in use', 'page': None})
    disks = [x for x in (disk(BASE), disk(BACKUPS) if BACKUPS.exists() else None) if x]
    if len(disks) == 2 and disks[0]['total'] == disks[1]['total'] and disks[0]['free'] == disks[1]['free']:
        disks = disks[:1]   # the same file system
    return {'checked': now, 'complete': complete, 'areas': out, 'disks': disks}


_cache = {}


def cached(now=None, fresh=False):
    now = time.time() if now is None else now
    if fresh or not _cache or now - _cache['checked'] > CACHE_SECONDS:
        _cache.clear(); _cache.update(report(now))
    return dict(_cache)


if __name__ == '__main__':
    import json
    print(json.dumps(report(), indent=1))
