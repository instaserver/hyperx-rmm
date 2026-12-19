"""HyperX RMM alert grouping: related incidents, flapping and outage storms, so one problem is one notice.

Sentinel opens an incident after two bad checks in a row and resolves it after two good ones. That alone still lets
some problems turn into a stream of notices. This module, called by the Sentinel collector on every run, adds:

  Grouping     every open incident gets a group: its device (FS01) or, for incidents that are not about one device, a
               category (Backups, Certificates, Network devices ...). The Incident center lists incidents by group and
               a notice lists its changes by group.
  Root cause   an incident of a device whose agent is offline, or of a network device that does not answer, points
               at that incident (cause). When both change in the same run, the notice shows the cause once with
               "+N related" instead of every line (smart.group_related).
  Flapping     an incident that opened smart.flap_count times within smart.flap_minutes is flapping. Its opens and
               resolves stop producing notices: one notice says it is flapping, one more says when it is stable
               again (no new opens in the window and no change for 10 minutes) and in which state.
  Storms       when smart.storm_devices agents or more go offline in the same run (a site, a switch or a host lost
               power), the notice says so in one line with their names instead of one line per agent.

  Acknowledge  a person can acknowledge an open incident (POST /api/incidents on the dashboard). Its further changes
               are held from notices until it resolves; the resolve itself is still sent. An acknowledgement covers
               that occurrence only (the incident's "first" time), so the next time it opens it alerts again.
               A snooze (HX ALERTS 1.1) is an acknowledgement with an end: after `until` it lapses by itself and the
               incident notifies and shows as unacknowledged again.

Webhooks and the audit trail still get every single change; only the notification channels get the grouped notice.
State: the table flapping in Sentinel's history database; acknowledgements in the automation store (table acks,
written by the dashboard, read-only for Sentinel).
"""
import re

HOST = re.compile(r'[A-Z0-9][A-Z0-9-]{0,62}\Z')
STABLE = 600          # seconds without a change before a flapping incident counts as stable again
MAX_LINES = 40
CATEGORY = {'collector': 'HyperX RMM', 'rmm': 'HyperX RMM', 'ops': 'HyperX RMM', 'cluster': 'Cluster', 'rep': 'Replication',
            'storage': 'Storage', 'tls': 'Certificates', 'backup': 'Backups', 'https': 'Endpoints', 'probe': 'Uptime probes',
            'netdev': 'Network devices', 'automation': 'Automation'}
SCHEMA = 'CREATE TABLE IF NOT EXISTS flapping(key TEXT PRIMARY KEY, subject TEXT, since REAL, opens INTEGER)'


def device(key, hosts=()):
    """The device an incident key is about, or None."""
    head, _, rest = str(key).partition(':')
    if head in ('agent', 'patch'):
        return rest if HOST.fullmatch(rest) else None
    if head == 'automation':
        last = rest.rsplit(':', 1)[-1]
        return last if HOST.fullmatch(last) else None
    if head in CATEGORY:
        return None
    return head if HOST.fullmatch(head) and (not hosts or head in hosts) else None


def group(key, hosts=()):
    dev = device(key, hosts)
    return dev or CATEGORY.get(str(key).split(':', 1)[0], 'Other')


def cause(key, open_keys, hosts=()):
    """The open incident that explains this one (agent offline, network device not answering), or None."""
    key = str(key)
    if key.startswith('netdev:'):
        parts = key.split(':')
        root = ':'.join(parts[:2])
        return root if len(parts) > 2 and root in open_keys else None
    if key.startswith('agent:'):
        return None
    dev = device(key, hosts)
    return 'agent:' + dev if dev and 'agent:' + dev in open_keys else None


def opens(con, now, minutes):
    """{key: number of opens in the last `minutes`}."""
    return {k: n for k, n in con.execute("SELECT key, count(*) FROM events WHERE ts>=? AND message LIKE 'Opened:%' GROUP BY key",
                                         (now - minutes * 60,))}


def annotate(con, incidents, hosts, now, cfg=None):
    """Add group, cause, flapping and the acknowledgement to the open incidents Sentinel publishes (in place)."""
    import hxalerts
    cfg = cfg or hxalerts.load()
    con.execute(SCHEMA)
    open_keys = {i['key'] for i in incidents}
    flapping = {r[0] for r in con.execute('SELECT key FROM flapping')}
    ack = acks()
    for i in incidents:
        i['group'] = group(i['key'], hosts)
        i['cause'] = cause(i['key'], open_keys, hosts)
        i['flapping'] = i['key'] in flapping
        a = ack.get(i['key'])
        i['ack'] = _ack(a) if a and a['first'] == i.get('first') else None
    return incidents


# ---------------------------------------------------------------- acknowledgements

ACK_SCHEMA = 'CREATE TABLE IF NOT EXISTS acks(key TEXT PRIMARY KEY, first REAL NOT NULL, actor TEXT NOT NULL, at REAL NOT NULL, note TEXT NOT NULL, until REAL)'
SNOOZE_HOURS = (1, 4, 8, 24, 72)


def _ack(a):
    return {'by': a['by'], 'at': a['at'], 'note': a['note'], 'until': a.get('until')}


def acks(now=None):
    """{key: {'first', 'by', 'at', 'note', 'until'}} from the automation store, snoozes that ended left out; {} when it
    cannot be read."""
    import time
    now = time.time() if now is None else now
    try:
        import hxautomation
        with hxautomation.db() as c:
            if not c.execute("SELECT 1 FROM sqlite_master WHERE name='acks'").fetchone():
                return {}
            out = {}
            for r in c.execute('SELECT * FROM acks'):
                until = r['until'] if 'until' in r.keys() else None
                if until is None or until > now:
                    out[r['key']] = {'first': r['first'], 'by': r['actor'], 'at': r['at'], 'note': r['note'], 'until': until}
            return out
    except Exception:
        return {}


def acknowledge(action, key, incidents, actor, note='', now=None, hours=None):
    """Acknowledge (or take back) one open incident; hours (one of SNOOZE_HOURS) snoozes it for that long instead of
    until it resolves. incidents: Sentinel's open incidents. Raises ValueError."""
    import time, hxautomation
    now = time.time() if now is None else now
    if action not in ('ack', 'unack') or not isinstance(key, str) or not 0 < len(key) <= 300 or not key.isprintable():
        raise ValueError('Unknown incident')
    note = ' '.join(str(note or '').split())
    if len(note) > 200 or not note.isprintable():
        raise ValueError('The note is up to 200 printable characters')
    if hours is not None and (type(hours) is not int or hours not in SNOOZE_HOURS):
        raise ValueError('Snooze for 1, 4, 8, 24 or 72 hours')
    until = now + hours * 3600 if hours else None
    inc = next((i for i in incidents if i.get('key') == key), None)
    with hxautomation.db(write=True) as c:
        c.execute(ACK_SCHEMA)
        if 'until' not in [r[1] for r in c.execute('PRAGMA table_info(acks)')]:
            c.execute('ALTER TABLE acks ADD COLUMN until REAL')
        open_keys = [i.get('key') for i in incidents if isinstance(i.get('key'), str)]
        c.execute('DELETE FROM acks WHERE key NOT IN (%s)' % ','.join('?' * len(open_keys)), open_keys)   # resolved since
        if action == 'unack':
            c.execute('DELETE FROM acks WHERE key=?', (key,))
            return {'ok': True}
        if inc is None:
            raise ValueError('This incident is not open (any more)')
        c.execute('INSERT OR REPLACE INTO acks(key, first, actor, at, note, until) VALUES(?,?,?,?,?,?)',
                  (key, inc.get('first') or 0, str(actor)[:120], now, note, until))
    return {'ok': True, 'ack': {'by': str(actor)[:120], 'at': now, 'note': note, 'until': until}}


def view(sentinel, ack=None, now=None):
    """GET /api/incidents: Sentinel's open incidents in groups, worst first, with acknowledgements."""
    import time
    now = time.time() if now is None else now
    ack = acks() if ack is None else ack
    sampled = sentinel.get('sampled') if isinstance(sentinel.get('sampled'), (int, float)) else 0
    hosts = {h.get('name') for h in sentinel.get('hosts') or [] if isinstance(h, dict)}
    groups = {}
    for i in sentinel.get('incidents') or []:
        if not isinstance(i, dict) or not isinstance(i.get('key'), str):
            continue
        a = ack.get(i['key'])
        row = {k: i.get(k) for k in ('key', 'subject', 'level', 'message', 'first', 'last', 'observation')}
        row.update(cause=i.get('cause'), flapping=bool(i.get('flapping')),
                   ack=_ack(a) if a and a['first'] == i.get('first') else None)
        g = i.get('group') or group(i['key'], hosts)
        groups.setdefault(g, {'group': g, 'device': device(i['key'], hosts), 'incidents': []})['incidents'].append(row)
    rank = {'critical': 0, 'warning': 1}
    out = []
    for g in groups.values():
        g['incidents'].sort(key=lambda r: (rank.get(r['level'], 2), r['first'] or 0))
        g['worst'] = g['incidents'][0]['level']
        g['count'] = len(g['incidents'])
        out.append(g)
    out.sort(key=lambda g: (rank.get(g['worst'], 2), -g['count'], g['group']))
    return {'schema': 1, 'sampled': sampled, 'stale': not 0 <= now - sampled <= 600, 'groups': out}


def _line(lev, subject, message):
    return '%s | %s | %s' % (str(lev).upper(), subject, message)


def digest(con, changes, hosts, now, cfg=None):
    """The grouped notice for one run's incident changes: (subject, body lines, severity) or None when nothing is left
    to tell (everything was flapping or acknowledged). Updates the flapping state."""
    left, notes, held = triage(con, changes, hosts, now, cfg)
    return compose(left, notes, held, hosts, cfg)


def triage(con, changes, hosts, now, cfg=None):
    """Update the flapping state for one run. Returns (changes to tell, notes, held changes); a note is a change-shaped
    (key, subject, level, line) about flapping or stability, so it can be routed like the incident it is about."""
    import hxalerts
    cfg = cfg or hxalerts.load()
    con.execute(SCHEMA)
    count, minutes = hxalerts.smart('flap_count', cfg), hxalerts.smart('flap_minutes', cfg)
    recent = opens(con, now, minutes)
    known = {r[0]: r for r in con.execute('SELECT key, subject, since, opens FROM flapping')}
    notes = []
    changed = {k for k, *_ in changes}
    for key, subject, lev, msg in changes:
        if recent.get(key, 0) >= count and key not in known:
            con.execute('INSERT INTO flapping VALUES(?,?,?,?)', (key, subject, now, recent[key]))
            known[key] = (key, subject, now, recent[key])
            notes.append((key, subject, 'warning', _line('warning', subject, 'Flapping: opened %d times in %d minutes. '
                          'Its changes are held until it is stable.' % (recent[key], minutes))))
    for key, (k, subject, since, n) in list(known.items()):
        if key in changed or recent.get(key, 0) >= count:
            continue
        last = con.execute('SELECT max(ts) FROM events WHERE key=?', (key,)).fetchone()[0] or 0
        if now - last < STABLE:
            continue
        con.execute('DELETE FROM flapping WHERE key=?', (key,))
        del known[key]
        row = con.execute('SELECT state, level, message FROM incidents WHERE key=?', (key,)).fetchone()
        state = ('still open (%s): %s' % (row[1], row[2])) if row and row[0] == 'open' else 'resolved'
        lev = row[1] if row and row[0] == 'open' else 'healthy'
        notes.append((key, subject, lev, _line(lev, subject, 'Stable again, ' + state)))
    acked = {}
    ack = acks()
    if ack:
        firsts = {r[0]: r[1] for r in con.execute("SELECT key, first FROM incidents WHERE state='open'")}
        acked = {k for k, a in ack.items() if k in firsts and firsts[k] == a['first']}
    held = [c for c in changes if c[0] in known or (c[0] in acked and not c[3].startswith('Resolved'))]
    return [c for c in changes if c not in held], notes, held


def compose(left, notes, held, hosts, cfg=None):
    """(subject, body lines, severity) for changes and notes (see triage), or None when there is nothing to tell."""
    import hxalerts
    cfg = cfg or hxalerts.load()
    shown = list(left)
    if not left and not notes:
        return None
    # Storms: many agents offline (or back) in one run become one line.
    lines = []
    storm = hxalerts.smart('storm_devices', cfg)
    for word, lev in (('Opened', None), ('Resolved', 'healthy')):
        agents = [c for c in left if c[0].startswith('agent:') and c[3].startswith(word)]
        if len(agents) >= storm:
            names = sorted(c[1] for c in agents)
            level = lev or ('critical' if any(c[2] == 'critical' for c in agents) else 'warning')
            lines.append(('Agents', level, _line(level, '%d agents' % len(agents), ('went offline at once: ' if word == 'Opened' else 'are back: ')
                          + ', '.join(names[:20]) + (' and %d more' % (len(names) - 20) if len(names) > 20 else ''))))
            gone = {c[0] for c in agents}
            left = [c for c in left if c[0] not in gone]
    # Root cause: a change whose cause changed in the same run is folded into the cause's line.
    related = {}
    if hxalerts.smart('group_related', cfg) == 'on':
        roots = {c[0] for c in left if c[0].startswith('agent:') or (c[0].startswith('netdev:') and c[0].count(':') == 1)}
        for c in left:
            r = cause(c[0], roots, hosts)
            if r:
                related.setdefault(r, []).append(c)
        folded = {c[0] for cs in related.values() for c in cs}
        left = [c for c in left if c[0] not in folded]
    for key, subject, lev, msg in left:
        extra = len(related.get(key, []))
        lines.append((group(key, hosts), lev, _line(lev, subject, msg) + (' (+%d related)' % extra if extra else '')))
    lines += [(group(k, hosts), lev, line) for k, _, lev, line in notes]
    order = {'critical': 0, 'warning': 1}
    groups = {}
    for g, lev, line in lines:
        groups.setdefault(g, []).append((order.get(lev, 2), line))
    body = []
    for g in sorted(groups, key=lambda g: (min(x[0] for x in groups[g]), g)):
        items = sorted(groups[g])
        body.append('%s (%d)' % (g, len(items)) if len(items) > 1 else g)
        body += ['  ' + line for _, line in items]
    if len(body) > MAX_LINES:
        body = body[:MAX_LINES] + ['... and %d more lines' % (len(body) - MAX_LINES)]
    if held:
        body.append('%d change%s of flapping or acknowledged incidents held' % (len(held), '' if len(held) == 1 else 's'))
    levels = {lev for _, lev, _ in lines}
    severity = 'critical' if 'critical' in levels else 'warning' if levels - {'healthy', 'info'} else 'info'
    opened = sum(1 for c in shown if c[3].startswith('Opened'))
    resolved = sum(1 for c in shown if c[3].startswith('Resolved'))
    parts = [p for p in ('%d opened' % opened if opened else '', '%d resolved' % resolved if resolved else '') if p]
    subject = 'HyperX Sentinel: ' + (', '.join(parts) if parts else 'incident changes')
    return subject, body, severity
