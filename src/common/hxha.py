"""HyperX RMM high availability: fallback server addresses, agent relays and the warm standby's report.

Agents reach the server over SSH (hxsentinel@server_address, port 22, pinned host key). This module decides, for each
agent, the ordered list of addresses it may try, and keeps the relay records. The list travels to the agent over its
authenticated command channel (hxcommand adds it to every command_wait reply), so nothing here can point an agent at a
server that does not hold the pinned host key: a relay only forwards bytes, and a standby restored from the self-backup
has the same host keys.

Settings  /etc/hyperx-rmm/ha/ha.json (root, 0644, no secrets)
  fallback_servers       [{"address": "standby.example.com", "port": 22}], at most 4. Agents try them, in order, when
                         the primary does not answer. `hyperx-rmm-standby allow` adds the standby here.
  primary                address agents try first instead of server_address ('' = server_address). Set by
                         `hyperx-rmm-standby repoint` after a failover, when the DNS name cannot be moved.
  primary_port           SSH port of the primary (22)
  standby_max_age_hours  Sentinel warns when the standby's restored backup is older than this (default 36)

State     /var/lib/hyperx-rmm/ha/ha.db (root): the relays table, keyed by the relay agent's host name.
Report    /var/lib/hxstandby/report/report.json: written by the standby on every sync (see hxstandby.py).

Nothing here changes a device. Turning a relay on or off is a signed relay_on / relay_off job that an administrator
starts on the High availability page; the agent runs it like any other Command job.
"""
import contextlib, ipaddress, json, os, pathlib, re, sqlite3, time

CONFIG = pathlib.Path(os.environ.get('HX_HA_CONFIG', '/etc/hyperx-rmm/ha/ha.json'))
DB = pathlib.Path(os.environ.get('HX_HA_DB', '/var/lib/hyperx-rmm/ha/ha.db'))
STANDBY_HOME = pathlib.Path(os.environ.get('HX_STANDBY_HOME', '/var/lib/hxstandby'))
REPORT = STANDBY_HOME / 'report' / 'report.json'

DEFAULTS = {'fallback_servers': [], 'primary': '', 'primary_port': 22, 'standby_max_age_hours': 36}
MAX_FALLBACKS = 4
MAX_RELAYS = 50
MAX_RELAY_AGENTS = 200
MAX_NETWORKS = 8
RELAY_PORT_DEFAULT = 8022
HOST = re.compile(r'[A-Z0-9][A-Z0-9-]{0,62}\Z')
DNS = re.compile(r'(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z')
# relay_on:<port>:<network>[,<network>...]   relay_off
RELAY_WIRE = re.compile(r'relay_on:([1-9][0-9]{0,4}):((?:[0-9]{1,3}\.){3}[0-9]{1,3}/[0-9]{1,2}(?:,(?:[0-9]{1,3}\.){3}[0-9]{1,3}/[0-9]{1,2}){0,7})\Z')


class Invalid(ValueError):
    pass


def need(ok, msg):
    if not ok:
        raise Invalid(msg)


# ---- settings ------------------------------------------------------------------------------------------------------

def address(v, what='Address'):
    """A DNS name or an IP address an agent can reach (lower case)."""
    need(isinstance(v, str), what + ' is required')
    v = v.strip().lower().rstrip('.')
    need(v, what + ' is required')
    try:
        ip = ipaddress.ip_address(v)
        need(not ip.is_unspecified and not ip.is_multicast and not ip.is_loopback, what + ' must be a reachable address')
        return str(ip)
    except ValueError:
        pass
    need(DNS.fullmatch(v) is not None and not v.replace('.', '').isdigit(), what + ' must be a DNS name or an IP address')
    return v


def port(v, what='Port'):
    need(type(v) is int and 1 <= v <= 65535, what + ' must be a number from 1 to 65535')
    return v


def normalize(raw):
    d = dict(DEFAULTS)
    if isinstance(raw, dict):
        d.update({k: v for k, v in raw.items() if k in DEFAULTS})
    fb = d['fallback_servers']
    need(isinstance(fb, list) and len(fb) <= MAX_FALLBACKS, 'Up to %d fallback servers' % MAX_FALLBACKS)
    out = []
    for x in fb:
        need(isinstance(x, dict), 'Invalid fallback server')
        e = {'address': address(x.get('address'), 'Fallback server address'), 'port': port(x.get('port', 22), 'Fallback server port')}
        need(e not in out, 'A fallback server is listed twice')
        out.append(e)
    d['fallback_servers'] = out
    d['primary'] = address(d['primary'], 'Primary address') if d['primary'] else ''
    d['primary_port'] = port(d['primary_port'], 'Primary port')
    h = d['standby_max_age_hours']
    need(type(h) is int and 2 <= h <= 24 * 14, 'Standby age warning must be 2 to 336 hours')
    return d


def load(path=None):
    p = pathlib.Path(path or CONFIG)
    try:
        raw = json.loads(p.read_text())
    except FileNotFoundError:
        raw = {}
    return normalize(raw)


def save(d, path=None):
    d = normalize(d)
    p = pathlib.Path(path or CONFIG)
    p.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    tmp = p.with_name('.' + p.name + '.tmp')
    tmp.write_text(json.dumps(d, indent=2) + '\n')
    os.chmod(tmp, 0o644)
    os.replace(tmp, p)
    return d


def primary(cfg=None, server_address=None):
    """(address, port) agents try first."""
    cfg = cfg or load()
    if server_address is None:
        import hxsettings
        server_address = hxsettings.SERVER_ADDRESS
    return (cfg['primary'] or server_address, cfg['primary_port'])


# ---- relays --------------------------------------------------------------------------------------------------------

def networks(v):
    """Private IPv4 networks a relay accepts agents from (1 to 8, /8 or smaller)."""
    if isinstance(v, str):
        v = [x for x in re.split(r'[\s,]+', v) if x]
    need(isinstance(v, list) and 1 <= len(v) <= MAX_NETWORKS, 'Give 1 to %d site networks' % MAX_NETWORKS)
    out = []
    for n in v:
        try:
            net = ipaddress.IPv4Network(str(n), strict=True)
        except ValueError:
            raise Invalid('Not an IPv4 network: %s (write it like 192.0.2.0/24)' % str(n)[:40])
        need(net.prefixlen >= 8, 'Site networks must be /8 or smaller')
        need(net.is_private, 'Site networks must be private networks: ' + str(net))
        if str(net) not in out:
            out.append(str(net))
    return out


def relay_wire(listen_port, nets):
    w = 'relay_on:%d:%s' % (port(listen_port, 'Relay port'), ','.join(networks(nets)))
    need(RELAY_WIRE.fullmatch(w) is not None, 'Invalid relay settings')
    return w


def wire_ok(action):
    """Command's mutation hook for relay jobs: a fixed, validated action."""
    if action == 'relay_off':
        return True
    m = RELAY_WIRE.fullmatch(action or '')
    if not m:
        return False
    try:
        port(int(m[1]))
        return m[1] != '22' and networks(m[2].split(',')) == m[2].split(',')
    except Invalid:
        return False


@contextlib.contextmanager
def db(path=None):
    p = pathlib.Path(path or DB)
    p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    c = sqlite3.connect(p, timeout=5, isolation_level=None)
    c.row_factory = sqlite3.Row
    try:
        c.execute('CREATE TABLE IF NOT EXISTS relays(host TEXT PRIMARY KEY, address TEXT NOT NULL, port INTEGER NOT NULL, '
                  'networks TEXT NOT NULL, agents TEXT NOT NULL, state TEXT NOT NULL, job TEXT, changed REAL, changed_by TEXT, '
                  'link_up REAL, link_seen REAL, link_from TEXT, streams INTEGER DEFAULT 0, total_streams INTEGER DEFAULT 0, '
                  'clients TEXT DEFAULT \'[]\', error TEXT)')
        yield c
    finally:
        c.close()


RELAY_STATES = ('enabling', 'on', 'disabling', 'off', 'failed')


def _row(r):
    d = dict(r)
    for k in ('networks', 'agents', 'clients'):
        try:
            d[k] = json.loads(d[k] or '[]')
        except ValueError:
            d[k] = []
    return d


def relays(path=None):
    with db(path) as c:
        return [_row(r) for r in c.execute('SELECT * FROM relays ORDER BY host')]


def relay(host, path=None):
    with db(path) as c:
        r = c.execute('SELECT * FROM relays WHERE host=?', (host,)).fetchone()
        return _row(r) if r else None


def validate_relay(d, enrolled_linux, all_agents):
    """A relay from the page: {host, address, port, networks, agents}. enrolled_linux: Linux agent names;
    all_agents: every enrolled agent name."""
    need(isinstance(d, dict), 'Invalid relay')
    host = d.get('host')
    need(isinstance(host, str) and HOST.fullmatch(host) and host in enrolled_linux, 'Choose an enrolled Linux agent as the relay')
    lp = d.get('port', RELAY_PORT_DEFAULT)
    need(type(lp) is int and 1024 <= lp <= 65535 and lp != 22, 'Relay port must be 1024 to 65535')
    agents = d.get('agents') or []
    need(isinstance(agents, list) and len(agents) <= MAX_RELAY_AGENTS, 'Up to %d agents per relay' % MAX_RELAY_AGENTS)
    need(all(isinstance(a, str) and a in all_agents for a in agents), 'Unknown agent in the relay list')
    agents = sorted(set(a for a in agents if a != host))
    return {'host': host, 'address': address(d.get('address'), 'Relay address'), 'port': lp,
            'networks': networks(d.get('networks')), 'agents': agents}


def put_relay(r, state, job, actor, path=None):
    """Insert or replace a relay record. An agent may use only one relay: it is taken off any other."""
    with db(path) as c:
        c.execute('BEGIN IMMEDIATE')
        try:
            need(c.execute('SELECT count(*) FROM relays WHERE host<>?', (r['host'],)).fetchone()[0] < MAX_RELAYS,
                 'Up to %d relays' % MAX_RELAYS)
            for o in c.execute('SELECT host, agents FROM relays WHERE host<>?', (r['host'],)).fetchall():
                left = [a for a in json.loads(o['agents'] or '[]') if a not in r['agents'] and a != r['host']]
                c.execute('UPDATE relays SET agents=? WHERE host=?', (json.dumps(left), o['host']))
            old = c.execute('SELECT * FROM relays WHERE host=?', (r['host'],)).fetchone()
            keep = dict(old) if old else {}
            c.execute('INSERT OR REPLACE INTO relays(host,address,port,networks,agents,state,job,changed,changed_by,link_up,link_seen,'
                      'link_from,streams,total_streams,clients,error) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                      (r['host'], r['address'], r['port'], json.dumps(r['networks']), json.dumps(r['agents']), state, job,
                       time.time(), actor, keep.get('link_up'), keep.get('link_seen'), keep.get('link_from'),
                       keep.get('streams') or 0, keep.get('total_streams') or 0, keep.get('clients') or '[]', None))
            c.execute('COMMIT')
        except Exception:
            c.execute('ROLLBACK')
            raise


def set_state(host, state, job=None, error=None, path=None):
    need(state in RELAY_STATES, 'Invalid relay state')
    with db(path) as c:
        c.execute('UPDATE relays SET state=?, job=COALESCE(?, job), error=?, changed=? WHERE host=?', (state, job, error, time.time(), host))


def delete_relay(host, path=None):
    with db(path) as c:
        c.execute('DELETE FROM relays WHERE host=?', (host,))


def link_event(host, up=None, seen=None, peer=None, streams=None, opened_from=None, path=None):
    """The hub's view of a relay link: when it came up, when it was last heard, open streams, recent agent addresses."""
    with db(path) as c:
        r = c.execute('SELECT clients, total_streams FROM relays WHERE host=?', (host,)).fetchone()
        if not r:
            return
        clients = json.loads(r['clients'] or '[]')
        total = r['total_streams'] or 0
        if opened_from:
            clients = [opened_from] + [x for x in clients if x != opened_from]
            clients = clients[:20]
            total += 1
        c.execute('UPDATE relays SET link_up=COALESCE(?, link_up), link_seen=COALESCE(?, link_seen), link_from=COALESCE(?, link_from), '
                  'streams=COALESCE(?, streams), total_streams=?, clients=? WHERE host=?',
                  (up, seen, peer, streams, total, json.dumps(clients), host))


def link_ok(r, now=None):
    """True while the relay's link to this server is up and was heard from in the last 90 seconds."""
    now = time.time() if now is None else now
    return bool(r.get('link_up')) and isinstance(r.get('link_seen'), (int, float)) and now - r['link_seen'] < 90


def relay_health(rows=None, now=None):
    """[(key, subject, level, message)] for Sentinel: a relay that is on but has no link for 5 minutes."""
    now = time.time() if now is None else now
    out = []
    for r in relays() if rows is None else rows:
        if r['state'] != 'on':
            continue
        if link_ok(r, now):
            out.append(('rmm:relay:' + r['host'], 'Agent relay ' + r['host'], 'healthy', 'Linked; %d open connections' % (r.get('streams') or 0)))
        elif now - max(r.get('link_seen') or 0, r.get('changed') or 0) > 300:
            out.append(('rmm:relay:' + r['host'], 'Agent relay ' + r['host'], 'warning',
                        'No link to this server' + (' since ' + time.strftime('%Y-%m-%d %H:%M', time.localtime(r['link_seen'])) if r.get('link_seen') else '')))
    return out


def link_down(host, path=None):
    with db(path) as c:
        c.execute('UPDATE relays SET link_up=NULL, streams=0 WHERE host=?', (host,))


def servers_for(host, cfg=None, relay_rows=None, server_address=None):
    """Ordered addresses for one agent: its site relay (if any), the primary, then the fallback servers."""
    cfg = cfg or load()
    rows = relays() if relay_rows is None else relay_rows
    out = []
    for r in rows:
        if r['state'] == 'on' and host in r['agents'] and r['host'] != host:
            out.append({'host': r['address'], 'port': r['port'], 'via': 'relay'})
            break
    a, p = primary(cfg, server_address)
    out.append({'host': a, 'port': p, 'via': 'primary'})
    for f in cfg['fallback_servers']:
        out.append({'host': f['address'], 'port': f['port'], 'via': 'fallback'})
    seen, uniq = set(), []
    for e in out:
        k = (e['host'], e['port'])
        if k not in seen:
            seen.add(k); uniq.append(e)
    return uniq[:6]


# ---- warm standby --------------------------------------------------------------------------------------------------

def standby_report(path=None):
    try:
        d = json.loads(pathlib.Path(path or REPORT).read_text())
        return d if isinstance(d, dict) else None
    except (OSError, ValueError):
        return None


def paired(home=None):
    """Names of the standby servers allowed to pull backups (from hxstandby's authorized_keys)."""
    p = pathlib.Path(home or STANDBY_HOME) / '.ssh' / 'authorized_keys'
    try:
        lines = p.read_text().splitlines()
    except OSError:
        return []
    return [m[1] for m in (re.search(r' serve ([A-Z0-9][A-Z0-9-]{0,62})"', l) for l in lines) if m]


def lag(report, now=None):
    """Seconds between now and the time the backup the standby restored was made (None when it has none)."""
    now = time.time() if now is None else now
    t = (report or {}).get('restored_created')
    return max(0, now - t) if isinstance(t, (int, float)) else None


def hours(s):
    return '%d minutes' % (s // 60) if s < 7200 else '%.0f hours' % (s / 3600) if s < 172800 else '%.1f days' % (s / 86400)


def standby_health(report=None, cfg=None, now=None, names=None):
    """(level, message) for Sentinel, or None when no standby is paired."""
    names = paired() if names is None else names
    if not names:
        return None
    now = time.time() if now is None else now
    cfg = cfg or load()
    report = standby_report() if report is None else report
    limit = cfg['standby_max_age_hours'] * 3600
    if not report:
        return ('warning', 'Standby %s has not synced yet' % names[0])
    name = report.get('name') or names[0]
    seen = report.get('reported')
    if not isinstance(seen, (int, float)) or now - seen > limit:
        return ('warning', 'Standby %s has not been heard from for %s' % (name, hours(now - seen) if isinstance(seen, (int, float)) else 'a long time'))
    if report.get('ok') is False:
        return ('warning', 'Standby %s: last sync failed: %s' % (name, str(report.get('error') or 'unknown error')[:200]))
    lg = lag(report, now)
    if lg is None:
        return ('warning', 'Standby %s has no restored backup yet' % name)
    if lg > limit:
        return ('warning', 'Standby %s is %s behind (restored backup from %s)' % (
            name, hours(lg), time.strftime('%Y-%m-%d %H:%M', time.localtime(report['restored_created']))))
    return ('healthy', 'Standby %s is %s behind' % (name, hours(lg)))
