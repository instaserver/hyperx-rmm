#!/usr/bin/env python3
"""HyperX RMM four-eyes approvals: a risky action waits until a second person approves it.

When a role needs approval for a permission (see hxrbac), the service that receives the request files it here instead
of running it. The request is bound to the requester, the service, the route and the exact request body (SHA-256 of
its canonical JSON). Someone else whose role holds the same permission on the same devices approves or declines it on
Users > Approvals. The requester then repeats the action: the service finds the approved request with the same
fingerprint, marks it used and runs it, once. Nothing ever runs automatically on approval.

  pending        waiting for a decision (expires after PENDING_TTL)
  approved       may be used once by the requester (expires APPROVED_TTL after the decision)
  declined       refused by the approver
  used           ran
  expired        nobody decided in time, or the approval was not used in time
  withdrawn      the requester took it back

Store: /var/lib/hyperx-rmm/approvals/approvals.sqlite3 (group hxapprovals, setgid folder). The services that run risky
actions (Command, Remote) file and use requests; the identity service decides them. Every step goes to the audit log.

Other features (mobile approvals, the API) can list and decide with pending() and decide().

  hxapprovals.py list      the newest requests
"""
from contextlib import contextmanager
import hashlib, json, os, pathlib, sqlite3, sys, time

DB = pathlib.Path(os.environ.get('HX_APPROVALS_DB', '/var/lib/hyperx-rmm/approvals/approvals.sqlite3'))
PENDING_TTL = 24 * 3600
APPROVED_TTL = 4 * 3600
KEEP = 2000
MAX_PENDING_PER_USER = 20
STATES = ('pending', 'approved', 'declined', 'used', 'expired', 'withdrawn')

SCHEMA = '''
CREATE TABLE IF NOT EXISTS requests(id INTEGER PRIMARY KEY, created REAL NOT NULL, requester TEXT NOT NULL,
  client TEXT NOT NULL, service TEXT NOT NULL, path TEXT NOT NULL, permission TEXT NOT NULL, hosts TEXT NOT NULL,
  summary TEXT NOT NULL, detail TEXT NOT NULL, fingerprint TEXT NOT NULL, state TEXT NOT NULL,
  decided_by TEXT, decided_at REAL, note TEXT, used_at REAL);
CREATE INDEX IF NOT EXISTS requests_fp ON requests(requester, fingerprint, state);
'''


class Error(ValueError):
    """A decision that cannot be made; the message is safe to show."""


def fingerprint(service, path, body):
    raw = json.dumps([service, (path or '').split('?', 1)[0], body if isinstance(body, dict) else {}],
                     sort_keys=True, separators=(',', ':'), ensure_ascii=False)
    return hashlib.sha256(raw.encode()).hexdigest()


@contextmanager
def db():
    new = not DB.exists()
    old = os.umask(0o007)
    try:
        DB.parent.mkdir(parents=True, exist_ok=True)
        c = sqlite3.connect(DB, timeout=10, isolation_level=None)
    finally:
        os.umask(old)
    try:
        if new:
            try:
                os.chmod(DB, 0o660)   # every member of hxapprovals files and uses requests
            except OSError:
                pass
        c.row_factory = sqlite3.Row
        c.execute('PRAGMA temp_store=MEMORY')
        c.executescript(SCHEMA)
        c.execute('BEGIN IMMEDIATE')
        try:
            expire(c)
            yield c
            c.execute('COMMIT')
        except BaseException:
            c.execute('ROLLBACK')
            raise
    finally:
        c.close()


def expire(c, now=None):
    now = now or time.time()
    c.execute("UPDATE requests SET state='expired' WHERE state='pending' AND created < ?", (now - PENDING_TTL,))
    c.execute("UPDATE requests SET state='expired' WHERE state='approved' AND decided_at < ?", (now - APPROVED_TTL,))
    c.execute('DELETE FROM requests WHERE id <= (SELECT max(id) FROM requests) - ?', (KEEP,))


def _audit(service, action, actor, target, result='ok', **detail):
    try:
        import hxaudit
        hxaudit.record(service, action, actor, detail.pop('client', ''), target, result, detail)
    except Exception:
        pass


def public(r):
    d = dict(r)
    d['hosts'] = json.loads(d['hosts'])
    d['detail'] = json.loads(d['detail'])
    d.pop('fingerprint', None)
    return d


def _summary(service, path, perm, hosts, body):
    try:
        import hxrbac
        label = hxrbac.PERMISSIONS[perm][0]
    except Exception:
        label = perm
    action = (path or '').split('?', 1)[0].rstrip('/').rsplit('/api/', 1)[-1] or 'request'
    what = body.get('action') if isinstance(body, dict) and isinstance(body.get('action'), str) else ''
    on = ', '.join(hosts[:5]) + (' and %d more' % (len(hosts) - 5) if len(hosts) > 5 else '')
    return ('%s: %s%s%s' % (label, action, ' ' + what if what else '', ' on ' + on if on else ''))[:300]


def request(user, client, service, path, body, perm, hosts):
    """File a request (or return the open one for the same user and body). Returns the request."""
    fp = fingerprint(service, path, body)
    now = time.time()
    with db() as c:
        r = c.execute("SELECT * FROM requests WHERE requester=? AND fingerprint=? AND state IN ('pending','approved') "
                      'ORDER BY id DESC LIMIT 1', (user, fp)).fetchone()
        if r:
            return public(r)
        if c.execute("SELECT count(*) FROM requests WHERE requester=? AND state='pending'", (user,)).fetchone()[0] >= MAX_PENDING_PER_USER:
            raise Error('You have %d requests waiting for approval; withdraw some first' % MAX_PENDING_PER_USER)
        try:
            import hxaudit
            detail = hxaudit.summarize(body)
        except Exception:
            detail = {}
        hosts = sorted({h for h in hosts if isinstance(h, str)})[:200]
        cur = c.execute('INSERT INTO requests(created, requester, client, service, path, permission, hosts, summary, detail, '
                        "fingerprint, state) VALUES(?,?,?,?,?,?,?,?,?,?,'pending')",
                        (now, user, (client or '')[:45], service, (path or '').split('?', 1)[0][:200], perm, json.dumps(hosts),
                         _summary(service, path, perm, hosts, body), json.dumps(detail, ensure_ascii=False)[:4000], fp))
        r = c.execute('SELECT * FROM requests WHERE id=?', (cur.lastrowid,)).fetchone()
    _audit(service, 'approval.request', user, '#%d %s' % (r['id'], r['summary']), client=client, permission=perm, hosts=hosts)
    # Browser push for the new request is sent by HyperX Command (approvals.Notifier): only root can read the push keys.
    return public(r)


def use(user, service, path, body, perm, hosts):
    """Use up the requester's approved request for exactly this body. Returns its id, or None."""
    fp = fingerprint(service, path, body)
    with db() as c:
        r = c.execute("SELECT * FROM requests WHERE requester=? AND fingerprint=? AND state='approved' AND permission=? "
                      'ORDER BY id LIMIT 1', (user, fp, perm)).fetchone()
        if not r or sorted(json.loads(r['hosts'])) != sorted({h for h in hosts if isinstance(h, str)})[:200]:
            return None
        c.execute("UPDATE requests SET state='used', used_at=? WHERE id=? AND state='approved'", (time.time(), r['id']))
    _audit(service, 'approval.use', user, '#%d %s' % (r['id'], r['summary']), approved_by=r['decided_by'])
    return r['id']


def decide(rid, decision, session, note='', can=None):
    """Approve or decline a pending request. session: the deciding person's session. can(session, perm, hosts): the
    permission check (hxrbac.can by default). Raises Error when the decision is not allowed."""
    if decision not in ('approve', 'decline', 'withdraw'):
        raise Error('Unknown decision')
    if type(rid) is not int:
        raise Error('Unknown request')
    who = session.get('user') if isinstance(session, dict) else None
    if not who:
        raise Error('Sign in to HyperX RMM')
    if can is None:
        import hxrbac
        can = hxrbac.can
    note = ' '.join(str(note or '').split())[:200]
    with db() as c:
        r = c.execute('SELECT * FROM requests WHERE id=?', (rid,)).fetchone()
        if not r:
            raise Error('Unknown request')
        if r['state'] != 'pending':
            raise Error('Request #%d is already %s' % (rid, r['state']))
        if decision == 'withdraw':
            if r['requester'] != who:
                raise Error('Only the person who asked can withdraw a request')
            state = 'withdrawn'
        else:
            if r['requester'] == who:
                raise Error('Someone else must decide on your own request: that is the point of four-eyes approval')
            if not can(session, r['permission'], json.loads(r['hosts'])):
                raise Error('Your role does not allow this action on these devices, so you cannot approve it')
            state = 'approved' if decision == 'approve' else 'declined'
        c.execute('UPDATE requests SET state=?, decided_by=?, decided_at=?, note=? WHERE id=?', (state, who, time.time(), note, rid))
        r = c.execute('SELECT * FROM requests WHERE id=?', (rid,)).fetchone()
    _audit('identity', 'approval.' + decision, who, '#%d %s' % (rid, r['summary']), requester=r['requester'], note=note)
    return public(r)


def pending():
    with db() as c:
        return [public(r) for r in c.execute("SELECT * FROM requests WHERE state='pending' ORDER BY id")]


def listing(limit=100, user=None):
    """Pending requests and the newest decided ones (optionally only one requester's)."""
    with db() as c:
        sql, args = 'SELECT * FROM requests', []
        if user:
            sql += ' WHERE requester=?'; args.append(user)
        rows = c.execute(sql + ' ORDER BY id DESC LIMIT ?', args + [max(1, min(int(limit), 500))]).fetchall()
    return [public(r) for r in rows]


def notify(req):
    """Tell the people who can approve (best effort; push notifications when the server has them)."""
    try:
        import hxwebpush
        hxwebpush.notify_approval('Approval needed: request #%d' % req['id'], '%s asks: %s' % (req['requester'], req['summary']),
                                  '/#approvals')  # the Approvals page lists these next to Patch Center's
    except Exception:
        pass


def main(argv):
    if argv[:1] == ['list']:
        for r in reversed(listing(50)):
            print('#%-5d %-9s %-16s %-16s %s' % (r['id'], r['state'], r['requester'], r['decided_by'] or '-', r['summary']))
        return 0
    print(__doc__)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
