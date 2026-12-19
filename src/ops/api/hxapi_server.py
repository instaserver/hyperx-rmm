#!/usr/bin/env python3
"""HyperX RMM REST API 1.1 (/api/v1): read devices, clients, groups, alerts, inventory, vulnerabilities, patches and
incidents with a scoped token, and ask for actions an administrator approves. See docs/API.md.

Runs as hxapi.service (a dynamic user in groups hxapi, hxaudit and hxops-groups) on 127.0.0.1:8450, published by
Nginx Proxy Manager at https://<ops host>/api/v1/ for the administrator networks only. It reads the files the
dashboard reads and writes only its own folder (/var/lib/hyperx-rmm/api). It cannot reach an agent, change a setting
or approve anything: an approval request waits for an administrator in Administration > API & webhooks.

Every call, allowed or refused, is a record in the audit log (service "api", the token's name and id).
"""
import collections, http.server, ipaddress, json, os, pathlib, re, sqlite3, sys, threading, time, urllib.parse
from contextlib import closing

import hxsettings as HXS
import hxapi, hxaudit, hxtunnel

VERSION = '1.2.0'
PORT = 8450
OPS = pathlib.Path(os.environ.get('HX_API_OPS', '/var/lib/hyperx-rmm/ops'))
CF = ('CF-Connecting-IP', 'CF-Connecting-IPv6', 'CF-Ray', 'CF-Visitor', 'CF-Worker', 'True-Client-IP', 'CF-Access-Jwt-Assertion')
PREFIX = '/api/v1'
MAX_BODY = 16384
RATE = 600            # calls per token per minute
BAD_AUTH = 30         # refused sign-ins per client address per minute before it is slowed down
HOST = re.compile(r'[A-Z0-9][A-Z0-9-]{0,62}\Z')
LEVELS = ('none', 'low', 'medium', 'high', 'critical')
ALERT_LEVELS = ('warning', 'critical')
YES_NO = {'true': True, 'false': False, '1': True, '0': False, 'yes': True, 'no': False}
ENDPOINTS = ['GET /api/v1/', 'GET /api/v1/devices', 'GET /api/v1/devices/{name}', 'GET /api/v1/devices/{name}/inventory',
             'GET /api/v1/devices/{name}/alerts', 'GET /api/v1/alerts', 'GET /api/v1/clients', 'GET /api/v1/groups',
             'GET /api/v1/vulnerabilities', 'GET /api/v1/patches', 'GET /api/v1/incidents', 'GET /api/v1/requests',
             'GET /api/v1/requests/{id}', 'POST /api/v1/requests', 'GET /api/v1/openapi.json']


class Fail(Exception):
    def __init__(self, status, msg):
        super().__init__(msg); self.status = status; self.msg = msg


def read_json(name, default):
    try:
        d = json.loads((OPS / name).read_text())
        return d if isinstance(d, dict) else default
    except (OSError, ValueError):
        return default


def page(rows, q):
    try:
        limit = int(q.get('limit', ['500'])[0]); offset = int(q.get('offset', ['0'])[0])
    except ValueError:
        raise Fail(400, 'limit and offset must be numbers')
    if not (1 <= limit <= 1000 and 0 <= offset <= 1000000):
        raise Fail(400, 'limit: 1 to 1000; offset: 0 or more')
    return {'total': len(rows), 'offset': offset, 'limit': limit, 'items': rows[offset:offset + limit]}


# ---------------------------------------------------------------------------------------------- sources

def fleet():
    d = read_json('agent-fleet.json', {})
    rows = d.get('agents') if isinstance(d.get('agents'), list) else []
    return [a for a in rows if isinstance(a, dict) and isinstance(a.get('name'), str) and HOST.fullmatch(a['name'])], d.get('sampled')


def groups_view(devs):
    import hxgroups
    try:
        s = hxgroups.snapshot(devs)
    except Exception:
        return {}, {}
    names = {g['id']: g['name'] for g in s.get('groups', [])}
    per = s.get('devices', {})
    try:   # HX CUSTOM FIELDS 1.1: each device's client and that client's custom field values
        with hxgroups.db() as c:
            owner, values = hxgroups.client_map(c), hxgroups.client_values(c)
            cnames = {r['id']: r['name'] for r in c.execute('SELECT id, name FROM clients')} if hxgroups._has(c, 'clients') else {}
        for d in devs:
            cid = owner.get(d['name'].upper(), hxgroups.DEFAULT_CLIENT)
            per.setdefault(d['name'], {})['client'] = {'id': cid, 'name': cnames.get(cid, 'Default'), 'fields': values.get(cid, {})}
    except Exception:
        pass
    return per, names


def device_row(a, per, names):
    p = per.get(a['name'], {})
    return {'name': a['name'], 'platform': a.get('kind'), 'os': a.get('os'), 'os_detail': a.get('os_detail'),
            'enrolled': a.get('enrolled') is True, 'online': a.get('online') is True, 'status': a.get('status'),
            'agent_version': a.get('reported_version'), 'last_seen': a.get('last_seen'), 'patch_status': a.get('patch_status'),
            'groups': [{'id': g, 'name': names.get(g)} for g in p.get('groups', [])], 'tags': p.get('tags', []),
            'fields': p.get('fields', {}), 'client': p.get('client')}


def inventory_host(name):
    db = OPS / 'inventory.db'
    if not db.exists():
        raise Fail(404, 'No software inventory yet. Agents send it after their next patch scan.')
    con = sqlite3.connect('file:' + str(db) + '?mode=ro', uri=True, timeout=5); con.row_factory = sqlite3.Row
    with closing(con):
        h = con.execute('SELECT * FROM hosts WHERE host=?', (name,)).fetchone()
        if not h:
            raise Fail(404, 'No inventory for ' + name)
        pk = [dict(r) for r in con.execute('SELECT name,version,arch,source,source_version,vendor FROM packages WHERE host=? ORDER BY name COLLATE NOCASE LIMIT 10000', (name,))]
    d = dict(h)
    for k, dv in (('os', '{}'), ('hardware', '{}'), ('hotfixes', '[]')):
        try: d[k] = json.loads(d.get(k) or dv)
        except ValueError: d[k] = json.loads(dv)
    d['truncated'] = bool(d.get('truncated')); d['packages'] = pk
    return d


def vulnerabilities(allowed, q):
    d = read_json('vulnerabilities.json', {'waiting': True})
    host = q.get('host', [None])[0]; level = q.get('level', [None])[0]
    if level is not None and level not in LEVELS: raise Fail(400, 'level: ' + ', '.join(LEVELS))
    rows = []
    for c in d.get('cves', []) if isinstance(d.get('cves'), list) else []:
        if not isinstance(c, dict): continue
        hs = [h for h in c.get('hosts', []) if isinstance(h, dict) and hxapi.in_scope(allowed, h.get('host')) and (host is None or h.get('host') == host)]
        lvl = c.get('level')
        if not hs or (level and (lvl not in LEVELS or LEVELS.index(lvl) < LEVELS.index(level))): continue
        rows.append({k: c.get(k) for k in ('cve', 'level', 'cvss', 'vector', 'why', 'summary', 'published', 'kev', 'exploited', 'epss',
                                           'epss_percentile', 'package', 'refs', 'fix', 'no_fix', 'first_seen', 'due', 'overdue')}
                    | {'hosts': [{k: h.get(k) for k in ('host', 'kind', 'package', 'installed', 'fixed', 'confidence', 'first_seen', 'fix',
                                                         'accepted', 'due', 'overdue')} for h in hs]})
    out = page(rows, q)
    out.update(enabled=d.get('enabled', False), sampled=d.get('sampled'), waiting=bool(d.get('waiting')))
    return out


def patches(allowed, q):
    d = hxapi.patches()
    hosts = [h for h in d.get('hosts', []) if isinstance(h, dict) and hxapi.in_scope(allowed, h.get('name'))]
    ups = []
    for u in d.get('updates', []):
        if not isinstance(u, dict): continue
        hs = [h for h in u.get('hosts', []) if hxapi.in_scope(allowed, h)]
        if hs: ups.append(dict(u, hosts=hs))
    runs = [r for r in d.get('runs', []) if isinstance(r, dict) and hxapi.in_scope(allowed, r.get('host'))]
    return {'sampled': d.get('sampled'), 'paused': d.get('paused'), 'hosts': hosts, 'updates': ups, 'runs': runs[:200]}


def incidents(allowed, q):
    import hxwebhooks
    d = read_json('sentinel.json', {})
    out = []
    for r in d.get('incidents', []) if isinstance(d.get('incidents'), list) else []:
        if not isinstance(r, dict): continue
        h = hxwebhooks.incident_host(r.get('key', ''))
        if allowed is not None and (h is None or h not in allowed): continue
        out.append({'key': r.get('key'), 'device': h, 'subject': r.get('subject'), 'level': r.get('level'), 'message': r.get('message'),
                    'state': r.get('state'), 'opened': r.get('first'), 'checked': r.get('last'), 'observation': r.get('observation')})
    events = []
    for e in d.get('events', []) if isinstance(d.get('events'), list) else []:
        if not isinstance(e, dict): continue
        h = hxwebhooks.incident_host(e.get('key', ''))
        if allowed is not None and (h is None or h not in allowed): continue
        events.append({'at': e.get('ts'), 'key': e.get('key'), 'device': h, 'subject': e.get('subject'), 'level': e.get('level'), 'message': e.get('message')})
    res = page(out, q)
    res.update(sampled=d.get('sampled'), recent_changes=events[:100])
    return res


def flag(q, name):
    v = q.get(name, [None])[0]
    if v is None: return None
    if v.lower() not in YES_NO: raise Fail(400, name + ': true or false')
    return YES_NO[v.lower()]


def alerts(allowed, q, device=None):
    """The Alerts page: open incidents with their group, cause, flapping state and acknowledgement (as of Sentinel's
    last run, so an acknowledgement shows here within a minute). Devices in a maintenance window are left out unless
    maintenance=true."""
    import hxwebhooks
    d = read_json('sentinel.json', {})
    level = q.get('level', [None])[0]
    if level is not None and level not in ALERT_LEVELS: raise Fail(400, 'level: ' + ', '.join(ALERT_LEVELS))
    if device is None:
        device = q.get('device', [None])[0]
        device = device.upper() if device else None
    acked, maint = flag(q, 'acknowledged'), flag(q, 'maintenance')
    rank = {'critical': 0, 'warning': 1}
    out = []
    for r in d.get('incidents', []) if isinstance(d.get('incidents'), list) else []:
        if not isinstance(r, dict) or r.get('level') not in ALERT_LEVELS: continue
        h = hxwebhooks.incident_host(r.get('key', ''))
        if allowed is not None and (h is None or h not in allowed): continue
        if device is not None and h != device: continue
        if level == 'critical' and r.get('level') != 'critical': continue
        if r.get('observation') == 'maintenance' and not maint: continue
        a = r.get('ack') if isinstance(r.get('ack'), dict) else None
        if acked is not None and bool(a) != acked: continue
        out.append({'key': r.get('key'), 'device': h, 'group': r.get('group'), 'subject': r.get('subject'), 'level': r.get('level'),
                    'message': r.get('message'), 'opened': r.get('first'), 'checked': r.get('last'), 'observation': r.get('observation'),
                    'flapping': bool(r.get('flapping')), 'cause': r.get('cause'), 'acknowledged': bool(a),
                    'ack': {k: a.get(k) for k in ('by', 'at', 'note')} if a else None})
    out.sort(key=lambda x: (rank.get(x['level'], 2), -(x['opened'] or 0)))
    res = page(out, q)
    res.update(sampled=d.get('sampled'), critical=sum(1 for x in out if x['level'] == 'critical'),
               unacknowledged=sum(1 for x in out if not x['acknowledged']))
    return res


def groups(allowed, q):
    """Device groups with the token's devices among their members; a token for every device also sees empty groups."""
    import hxgroups
    devs, _ = fleet()
    try:
        s = hxgroups.snapshot([{'name': a['name'], 'platform': a.get('kind') or '', 'os': a.get('os') or '', 'os_detail': a.get('os_detail') or ''} for a in devs])
    except Exception:
        raise Fail(503, 'Device groups are not available right now')
    rows = []
    for g in s.get('groups', []):
        members = [h for h in g.get('members', []) if hxapi.in_scope(allowed, h)]
        if allowed is not None and not members: continue
        rows.append({'id': g['id'], 'name': g['name'], 'kind': g['kind'], 'description': g.get('description') or '', 'members': members})
    return page(rows, q)


def clients(allowed, q):
    """Clients and their sites with the token's devices; a token for every device also sees clients without devices."""
    import hxclients
    devs, _ = fleet()
    try:
        s = hxclients.snapshot([{'name': a['name']} for a in devs])
    except Exception:
        raise Fail(503, 'Clients are not available right now')
    per = {}
    for h, v in (s.get('devices') or {}).items():
        if hxapi.in_scope(allowed, h.upper()): per.setdefault(v.get('client'), []).append((h.upper(), v.get('site')))
    rows = []
    for c in s.get('clients', []):
        mine = sorted(per.get(c['id'], []))
        if allowed is not None and not mine: continue
        rows.append({'id': c['id'], 'name': c['name'], 'fields': c.get('fields', {}), 'devices': [h for h, _ in mine],
                     'sites': [{'id': st['id'], 'name': st['name'], 'devices': [h for h, x in mine if x == st['id']]} for st in c.get('sites', [])]})
    return page(rows, q)


# ---------------------------------------------------------------------------------------------- HTTP

class Limits:
    def __init__(self):
        self.lock = threading.Lock(); self.calls = collections.defaultdict(collections.deque); self.bad = collections.defaultdict(collections.deque)

    def _hit(self, table, key, cap, now):
        with self.lock:
            q = table[key]
            while q and q[0] <= now - 60: q.popleft()
            if len(q) >= cap: return False
            q.append(now)
            if len(table) > 5000:
                for k in [k for k, v in table.items() if not v][:1000]: del table[k]
            return True

    def call(self, token, now): return self._hit(self.calls, token, RATE, now)

    def refused(self, client, now): return self._hit(self.bad, client, BAD_AUTH, now)

    def slowed(self, client, now):
        with self.lock:
            q = self.bad.get(client)
            return bool(q) and len([t for t in q if t > now - 60]) >= BAD_AUTH


LIMITS = Limits()


def client_of(peer, headers):
    """The administrator workstation's address, as Nginx Proxy Manager set it, or None."""
    edge = hxtunnel.edge_client(peer, headers, HXS.PROXY, HXS.OPS_HOST)   # HX CLOUDFLARE TUNNEL 1.0
    if edge:
        return edge
    try:
        if peer != HXS.PROXY or (headers.get('Host') or '').lower() != HXS.OPS_HOST.lower() or any(headers.get(k) for k in CF): return None
        a = headers.get_all('X-HX-Client') or []; b = headers.get_all('X-HX-Transport') or []
        if len(a) != 1 or len(b) != 1: return None
        ca = ipaddress.ip_address(a[0].strip())
        if ca != ipaddress.ip_address(b[0].strip()) or not HXS.admin_network(ca): return None
        return str(ca)
    except ValueError:
        return None


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.0'
    server_version = 'HyperX-RMM-API'
    sys_version = ''

    def setup(self):
        super().setup(); self.connection.settimeout(15)

    def log_message(self, *a): pass

    def reply(self, status, obj, extra=None):
        raw = json.dumps(obj, allow_nan=False, ensure_ascii=False, default=str).encode()
        self.status = status
        self.send_response(status)
        for k, v in (('Content-Type', 'application/json; charset=utf-8'), ('Content-Length', str(len(raw))), ('Cache-Control', 'no-store'),
                     ('X-Content-Type-Options', 'nosniff'), ('Referrer-Policy', 'no-referrer'), ('X-Frame-Options', 'DENY'),
                     ('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'")) + tuple((extra or {}).items()):
            self.send_header(k, v)
        self.end_headers(); self.wfile.write(raw)

    def do_GET(self): self.handle_call(False)

    def do_POST(self): self.handle_call(True)

    def do_PUT(self): self.reply(405, {'error': 'Use GET or POST'})
    do_DELETE = do_PATCH = do_PUT

    def handle_call(self, post):
        now = time.time(); self.status = None; token = None; target = ''; action = 'v1.unknown'; detail = {}
        u = urllib.parse.urlsplit(self.path); path = u.path.rstrip('/') or '/'
        try:
            client = client_of(self.client_address[0], self.headers)
            if client is None:
                action = 'v1.refused'
                raise Fail(403, 'The API is limited to the administrator networks, through the HyperX RMM address')
            if LIMITS.slowed(client, now):
                self.reply(429, {'error': 'Too many refused tokens from this address; wait a minute'}, {'Retry-After': '60'}); return
            token, why = hxapi.authenticate(self.headers.get('Authorization'), client, now)
            if token is None:
                LIMITS.refused(client, now); action = 'v1.auth'; detail = {'reason': why}
                msg = {'network': 'This token cannot be used from this address', 'expired': 'This token has expired',
                       'revoked': 'This token was revoked'}.get(why, 'Send a valid token: Authorization: Bearer hxr_...')
                self.reply(401, {'error': msg}, {'WWW-Authenticate': 'Bearer realm="HyperX RMM"'}); return
            if not LIMITS.call(token['id'], now):
                action = 'v1.rate'
                self.reply(429, {'error': 'More than %d calls a minute; slow down' % RATE}, {'Retry-After': '60'}); return
            action, target, body = self.route(post, path, urllib.parse.parse_qs(u.query), token, client, now)
            self.reply(202 if post else 200, body)
        except Fail as e:
            self.reply(e.status, {'error': e.msg})
        except hxapi.Error as e:
            self.reply(400, {'error': str(e)[:300]})
        except Exception as e:
            print('API error on %s: %s' % (path[:80], type(e).__name__), flush=True)
            self.reply(503, {'error': 'HyperX RMM API unavailable; see the hxapi journal'})
        finally:
            who = ('token:%s (%s)' % (token['name'], token['prefix'])) if token else 'anonymous'
            detail = dict(detail, method='POST' if post else 'GET', path=path[:120], http_status=self.status,
                          token_id=token['prefix'] if token else None)
            hxaudit.record('api', action, who, self.headers.get('X-HX-Client', ''), target, hxaudit.outcome(self.status), detail)

    def body(self):
        if self.headers.get('Content-Type', '').split(';')[0].strip() != 'application/json' or self.headers.get('Transfer-Encoding'):
            raise Fail(415, 'Send application/json')
        try: n = int(self.headers.get('Content-Length', '0'))
        except ValueError: raise Fail(400, 'Invalid Content-Length')
        if not 0 < n <= MAX_BODY: raise Fail(413, 'The body must be 1 to %d bytes' % MAX_BODY)
        raw = self.rfile.read(n)
        try: d = json.loads(raw)
        except ValueError: raise Fail(400, 'The body is not JSON')
        if not isinstance(d, dict): raise Fail(400, 'Send a JSON object')
        return d

    def route(self, post, path, q, token, client, now):
        """Returns (audit action, audit target, reply body)."""
        if not path.startswith(PREFIX) or (path != PREFIX and not path.startswith(PREFIX + '/')): raise Fail(404, 'Unknown endpoint')
        parts = [x for x in path[len(PREFIX):].split('/') if x]
        allowed = hxapi.scope_hosts(token['scope'])
        if post:
            if parts != ['requests']: raise Fail(405, 'Only POST /api/v1/requests changes anything, and it only asks')
            r = hxapi.create_request(token, self.body(), client, allowed, hxapi.patches(), now)
            # The approval.requested webhook is queued by HyperX Command (api_access.announce): this service cannot write
            # the root-only webhook store.
            return 'v1.requests.create', ', '.join(r['hosts'][:5]), r
        if not parts:
            return 'v1.whoami', '', {'api': 'HyperX RMM', 'version': VERSION, 'server_time': now, 'endpoints': ENDPOINTS,
                                     'token': {k: token[k] for k in ('prefix', 'name', 'role', 'scope', 'expires', 'networks')}}
        if parts[0] == 'devices':
            devs, sampled = fleet()
            per, names = groups_view([{'name': a['name'], 'platform': a.get('kind') or '', 'os': a.get('os') or '', 'os_detail': a.get('os_detail') or ''} for a in devs])
            mine = [a for a in devs if hxapi.in_scope(allowed, a['name'])]
            if len(parts) == 1:
                out = page([device_row(a, per, names) for a in mine], q); out['sampled'] = sampled
                return 'v1.devices.list', '', out
            name = parts[1].upper()
            a = next((x for x in mine if x['name'] == name), None) if HOST.fullmatch(name) else None
            if a is None: raise Fail(404, 'No such device in this token\'s devices')
            if len(parts) == 2: return 'v1.devices.get', name, dict(device_row(a, per, names), sampled=sampled)
            if parts[2:] == ['inventory']: return 'v1.devices.inventory', name, inventory_host(name)
            if parts[2:] == ['alerts']: return 'v1.devices.alerts', name, alerts(allowed, q, name)
            raise Fail(404, 'Unknown endpoint')
        if parts == ['openapi.json']:   # HX API 1.2
            import openapi
            return 'v1.openapi', '', openapi.spec(VERSION, hxapi.KINDS, hxapi.STATES)
        if parts == ['vulnerabilities']: return 'v1.vulnerabilities', q.get('host', [''])[0][:64], vulnerabilities(allowed, q)
        if parts == ['patches']: return 'v1.patches', '', patches(allowed, q)
        if parts == ['incidents']: return 'v1.incidents', '', incidents(allowed, q)
        if parts == ['alerts']: return 'v1.alerts', q.get('device', [''])[0][:64], alerts(allowed, q)
        if parts == ['groups']: return 'v1.groups', '', groups(allowed, q)
        if parts == ['clients']: return 'v1.clients', '', clients(allowed, q)
        if parts[0] == 'requests':
            if len(parts) == 1:
                st = q.get('state', [None])[0]
                if st is not None and st not in hxapi.STATES: raise Fail(400, 'state: ' + ', '.join(hxapi.STATES))
                return 'v1.requests.list', '', page(hxapi.requests(token=token['id'], state=st, limit=1000, now=now), q)
            if len(parts) == 2:
                try: return 'v1.requests.get', parts[1][:16], hxapi.get_request(parts[1], token=token['id'])
                except hxapi.Error: raise Fail(404, 'Unknown request')
        raise Fail(404, 'Unknown endpoint')


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    slots = threading.BoundedSemaphore(16)

    def process_request(self, *a):
        if not self.slots.acquire(False): self.shutdown_request(a[0]); return
        try: super().process_request(*a)
        except Exception: self.slots.release(); raise

    def process_request_thread(self, *a):
        try: super().process_request_thread(*a)
        finally: self.slots.release()


def main():
    os.umask(0o007)
    print('HyperX RMM API %s on %s:%d' % (VERSION, HXS.BIND, PORT), flush=True)
    Server((HXS.BIND, PORT), Handler).serve_forever()


if __name__ == '__main__':
    main()
