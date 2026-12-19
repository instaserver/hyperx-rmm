#!/usr/bin/env python3
"""HyperX RMM client portal (HX PORTAL 1.0): /portal/ for the people at your clients. See docs/PORTAL.md.

Runs as hxportal.service (a dynamic user in groups hxops-portal, hxops-psa, hxops-groups and hxaudit) on
127.0.0.1:8452, published by Nginx Proxy Manager at https://<ops host>/portal/ for the portal networks
(hyperx-rmm-networks portal; the administrator networks until you change it). It reads the device files the
dashboard reads, writes only the portal database and the tickets database, and cannot reach an agent, the console,
Command or Remote. A portal session is not a console session: nothing else accepts its cookie.

Every sign-in, invitation, ticket and reply is a record in the audit log (service "portal").

HX SESSION RECORDINGS 1.0: Recordings lists the remote session recordings an administrator shared with the account's
client (hxrecshare.py: copies in /var/lib/hyperx-rmm/shared-recordings, never the Remote recordings folder) and plays
them with the same player as the console. Every playback is a record in the audit log.
"""
import collections, http.server, ipaddress, json, os, pathlib, re, sys, threading, time, urllib.parse
from http.cookies import SimpleCookie

import hxsettings as HXS
import hxaudit, hxportal, hxrecshare, hxtunnel

VERSION = '1.0.0'
PORT = 8452
PREFIX = '/portal/'
HERE = pathlib.Path(__file__).resolve().parent
WEB = HERE / 'web'
ICONS = HERE.parent / 'web'                                   # the dashboard's icons (ops/web)
QRCODE = HERE.parent.parent / 'identity' / 'qrcode.js'        # the sign-in page's QR code drawer (identity)
REMOTE = HERE.parent.parent / 'remote'                        # the session recording player (remote), shared with the console
PLAYER = {'player.js': ('player.js', 'application/javascript; charset=utf-8'), 'player.css': ('player.css', 'text/css; charset=utf-8'),
          'xterm.js': ('vendor/xterm.js', 'application/javascript; charset=utf-8'), 'xterm.css': ('vendor/xterm.css', 'text/css; charset=utf-8')}
COOKIE = '__Host-hxportal'
CF = ('CF-Connecting-IP', 'CF-Connecting-IPv6', 'CF-Ray', 'CF-Visitor', 'CF-Worker', 'True-Client-IP', 'CF-Access-Jwt-Assertion')
MAX_BODY = 16384
BAD_AUTH = 20       # refused sign-ins per address per minute before it is slowed down
CALLS = 300         # calls per session per minute
FILES = {'': ('index.html', 'text/html; charset=utf-8'), 'index.html': ('index.html', 'text/html; charset=utf-8'),
         'portal.js': ('portal.js', 'application/javascript; charset=utf-8'), 'portal.css': ('portal.css', 'text/css; charset=utf-8'),
         'manifest.webmanifest': ('manifest.webmanifest', 'application/manifest+json')}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; manifest-src 'self'; "
       "form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
PLAYER_CSP = CSP.replace("style-src 'self'", "style-src 'self' 'unsafe-inline'")   # the terminal player sizes its rows inline
REC = re.compile(r'recordings/([0-9a-f]{16})(/meta)?\Z')
PRIORITIES = ('urgent', 'high', 'normal', 'low')


class Fail(Exception):
    def __init__(self, status, msg):
        super().__init__(msg); self.status = status; self.msg = msg


class Limits:
    def __init__(self):
        self.lock = threading.Lock(); self.bad = collections.defaultdict(collections.deque); self.calls = collections.defaultdict(collections.deque)

    def _hit(self, table, key, cap, now, add=True):
        with self.lock:
            q = table[key]
            while q and q[0] <= now - 60: q.popleft()
            if len(q) >= cap: return False
            if add: q.append(now)
            if len(table) > 5000:
                for k in [k for k, v in table.items() if not v][:1000]: del table[k]
            return True

    def refused(self, who, now): self._hit(self.bad, who, BAD_AUTH, now)
    def slowed(self, who, now): return not self._hit(self.bad, who, BAD_AUTH, now, add=False)
    def call(self, sid, now): return self._hit(self.calls, sid, CALLS, now)


LIMITS = Limits()


def client_of(peer, headers):
    """The visitor's address, as Nginx Proxy Manager set it, when the portal may be reached from it; else None."""
    edge = hxtunnel.edge_client(peer, headers, HXS.PROXY, HXS.OPS_HOST, portal=True)   # HX CLOUDFLARE TUNNEL 1.0
    if edge:
        return edge
    try:
        if peer != HXS.PROXY or (headers.get('Host') or '').lower() != HXS.OPS_HOST.lower() or any(headers.get(k) for k in CF): return None
        a = headers.get_all('X-HX-Client') or []; b = headers.get_all('X-HX-Transport') or []
        if len(a) != 1 or len(b) != 1: return None
        ca = ipaddress.ip_address(a[0].strip())
        if ca != ipaddress.ip_address(b[0].strip()) or not HXS.portal_network(ca): return None
        return str(ca)
    except ValueError:
        return None


def token_of(headers):
    try:
        raw = headers.get('Cookie', '') or ''
        if len(raw) > 8192 or raw.count(COOKIE + '=') != 1: return None
        c = SimpleCookie(); c.load(raw); v = c[COOKIE].value
        return v if hxportal.TOKEN.fullmatch(v) else None
    except Exception:
        return None


def cookie(token, age):
    return '%s=%s; Path=/; Max-Age=%d; Secure; HttpOnly; SameSite=Strict' % (COOKIE, token, age)


def public(e):
    """What a portal account sees of a shared recording: not who shared it inside the IT team or which client id."""
    return {k: e.get(k) for k in ('id', 'kind', 'host', 'operator', 'start', 'duration', 'bytes', 'truncated', 'expires', 'note')}


def me(a, s):
    return {'email': a['email'], 'name': a['name'], 'client': hxportal._client_names().get(a['client'], ''),
            'can_tickets': bool(a['tickets']) and s['tickets'], 'expires': a.get('session_expires'),
            'portal': {k: s[k] for k in ('title', 'welcome', 'phone', 'email', 'hours')}}


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.0'
    server_version = 'HyperX-RMM-Portal'
    sys_version = ''

    def setup(self):
        super().setup(); self.connection.settimeout(15)

    def log_message(self, *a): pass

    def send(self, status, raw, mime, extra=()):
        self.status = status
        self.send_response(status)
        csp = dict(extra).get('Content-Security-Policy', CSP); extra = tuple(x for x in extra if x[0] != 'Content-Security-Policy')
        for k, v in (('Content-Type', mime), ('Content-Length', str(len(raw))), ('Cache-Control', 'no-store'), ('X-Content-Type-Options', 'nosniff'),
                     ('Referrer-Policy', 'no-referrer'), ('X-Frame-Options', 'DENY'), ('Content-Security-Policy', csp),
                     ('Cross-Origin-Opener-Policy', 'same-origin'), ('Permissions-Policy', 'camera=(), microphone=(), geolocation=()')) + tuple(extra):
            self.send_header(k, v)
        self.end_headers()
        if self.command != 'HEAD': self.wfile.write(raw)

    def reply(self, status, obj, extra=()):
        self.send(status, json.dumps(obj, allow_nan=False, ensure_ascii=False, default=str).encode(), 'application/json; charset=utf-8', extra)

    def do_GET(self): self.handle_call(False)
    def do_HEAD(self): self.handle_call(False)
    def do_POST(self): self.handle_call(True)

    def body(self):
        if self.headers.get('Content-Type', '').split(';')[0].strip() != 'application/json' or self.headers.get('Transfer-Encoding'):
            raise Fail(415, 'Send application/json')
        try: n = int(self.headers.get('Content-Length', '0'))
        except ValueError: raise Fail(400, 'Invalid Content-Length')
        if not 0 < n <= MAX_BODY: raise Fail(413, 'The request is too large')
        try: d = json.loads(self.rfile.read(n))
        except ValueError: raise Fail(400, 'The request is not JSON')
        if not isinstance(d, dict): raise Fail(400, 'Send a JSON object')
        return d

    def handle_call(self, post):
        now = time.time(); self.status = None; self.audit = None
        u = urllib.parse.urlsplit(self.path); path = u.path
        client = client_of(self.client_address[0], self.headers)
        try:
            if client is None:
                raise Fail(403, 'The client portal cannot be reached from this network')
            if not path.startswith(PREFIX):
                raise Fail(404, 'Not found')
            sub = path[len(PREFIX):]
            if sub.startswith('recordings/'):
                if post: raise Fail(405, 'Use GET')
                return self.recording(sub, now)
            if not sub.startswith('api/'):
                if post: raise Fail(405, 'Use GET')
                return self.asset(sub)
            if post and (self.headers.get('Origin') != HXS.OPS_URL or self.headers.get('X-HX-Portal') != '1'):
                raise Fail(403, 'Request refused')   # same-origin JavaScript only: a custom header cannot be sent cross-site
            self.api(post, sub[len('api/'):].rstrip('/'), urllib.parse.parse_qs(u.query), client, now)
        except Fail as e:
            self.reply(e.status, {'error': e.msg})
        except hxportal.Error as e:
            self.reply(400, {'error': str(e)[:300]})
        except Exception as e:
            print('Portal error on %s: %s' % (path[:80], type(e).__name__), flush=True)
            self.reply(503, {'error': 'The client portal is not available right now. Try again in a few minutes.'})
        finally:
            if self.audit:
                action, actor, target, detail = self.audit
                hxaudit.record('portal', action, actor, client or self.headers.get('X-HX-Client', ''), target, hxaudit.outcome(self.status), detail)

    def asset(self, name):
        if name in FILES:
            f, mime = FILES[name]; raw = (WEB / f).read_bytes()
        elif name in ('icon-192.png', 'icon-512.png'):
            raw = (ICONS / name).read_bytes(); mime = 'image/png'
        elif name == 'qrcode.js':
            raw = QRCODE.read_bytes(); mime = 'application/javascript; charset=utf-8'
        elif name == 'player.html':
            return self.send(200, (WEB / 'player.html').read_bytes(), 'text/html; charset=utf-8', [('Content-Security-Policy', PLAYER_CSP)])
        elif name in PLAYER:
            f, mime = PLAYER[name]; raw = (REMOTE / f).read_bytes()
        else:
            raise Fail(404, 'Not found')
        self.send(200, raw, mime)

    def recording(self, sub, now):
        """HX SESSION RECORDINGS 1.0: a recording shared with this account's client: its details, or the file."""
        m = REC.fullmatch(sub)
        if not m: raise Fail(404, 'Not found')
        a = self.account(now)
        hosts, _ = hxportal.client_hosts(a['client'])
        e = next((x for x in hxrecshare.for_client(a['client'], hosts, now) if x['id'] == m.group(1)), None)
        f = hxrecshare.file(m.group(1)) if e else None
        if not f: raise Fail(404, 'This recording is not shared with you, or the share has ended')
        if m.group(2):
            return self.reply(200, dict(public(e), can_delete=False))
        self.audit = ('recording.view', a['email'], e.get('host') or '', {'id': e['id'], 'session': e.get('kind'), 'operator': e.get('operator')})
        with f.open('rb') as src:
            size = os.fstat(src.fileno()).st_size
            self.status = 200
            self.send_response(200)
            for k, v in (('Content-Type', 'application/octet-stream'), ('Content-Length', str(size)), ('Cache-Control', 'no-store'),
                         ('Content-Disposition', 'attachment; filename="%s.hxrec"' % e['id']), ('X-Content-Type-Options', 'nosniff'),
                         ('Referrer-Policy', 'no-referrer'), ('Content-Security-Policy', CSP)):
                self.send_header(k, v)
            self.end_headers()
            if self.command == 'HEAD': return
            self.connection.settimeout(120)
            left = size
            while left > 0:
                chunk = src.read(min(left, 256 * 1024))
                if not chunk: break
                self.wfile.write(chunk); left -= len(chunk)

    # ------------------------------------------------------------------------------------------ API
    def account(self, now):
        a = hxportal.session(token_of(self.headers), now)
        if not a: raise Fail(401, 'Sign in to the client portal')
        if not LIMITS.call(a['id'], now): raise Fail(429, 'Too many requests; wait a minute')
        return a

    def api(self, post, op, q, client, now):
        if op == 'login' and post:
            if LIMITS.slowed(client, now): raise Fail(429, 'Too many attempts from this address; wait a minute')
            d = self.body(); who = str(d.get('email') or '')[:254].lower()
            try:
                state, a = hxportal.login(d.get('email'), d.get('password'), d.get('code'), now)
            except hxportal.Error as e:
                LIMITS.refused(client, now)
                self.audit = ('sign-in', who if hxportal.known(who) else '(unknown account)', '', {'reason': str(e)[:120]})
                self.status = 401; return self.reply(401, {'error': str(e)})
            if state == 'code': return self.reply(200, {'need': 'code'})
            t = hxportal.new_session(a['id'], client, now)
            self.audit = ('sign-in', a['email'], hxportal._client_names().get(a['client'], ''), {'second_factor': a['used']})
            return self.reply(200, {'ok': True, 'recovery_left': a['recovery_left'] if a['used'] != 'code' else None},
                              [('Set-Cookie', cookie(t, hxportal.TTL))])
        if op == 'invite' and post:
            if LIMITS.slowed(client, now): raise Fail(429, 'Too many attempts from this address; wait a minute')
            try: return self.reply(200, hxportal.invitation(self.body().get('token'), now))
            except hxportal.Error: LIMITS.refused(client, now); raise
        if op == 'activate' and post:
            if LIMITS.slowed(client, now): raise Fail(429, 'Too many attempts from this address; wait a minute')
            d = self.body()
            try: a, codes = hxportal.activate(d.get('token'), d.get('password'), d.get('code'), now)
            except hxportal.Error: LIMITS.refused(client, now); raise
            t = hxportal.new_session(a['id'], client, now)
            self.audit = ('account.activate', a['email'], hxportal._client_names().get(a['client'], ''), {})
            return self.reply(200, {'ok': True, 'recovery': codes}, [('Set-Cookie', cookie(t, hxportal.TTL))])
        if op == 'logout' and post:
            a = hxportal.session(token_of(self.headers), now)
            hxportal.end_session(token_of(self.headers))
            if a: self.audit = ('sign-out', a['email'], '', {})
            return self.reply(200, {'ok': True}, [('Set-Cookie', cookie('', 0))])
        a = self.account(now)
        s = hxportal.settings()
        tickets_ok = bool(a['tickets']) and s['tickets']
        if op == 'me' and not post: return self.reply(200, me(a, s))
        if op == 'overview' and not post: return self.reply(200, dict(hxportal.overview(a['client']), me=me(a, s)))
        if op == 'devices' and not post: return self.reply(200, hxportal.devices(a['client']))
        if op == 'recordings' and not post:   # HX SESSION RECORDINGS 1.0
            hosts, _ = hxportal.client_hosts(a['client'])
            return self.reply(200, {'recordings': [public(e) for e in hxrecshare.for_client(a['client'], hosts, now)]})
        import hxpsa
        if op == 'tickets' and not post:
            t = q.get('id', [''])[0]
            if t:
                if not t.isdigit() or len(t) > 9: raise Fail(404, 'Unknown ticket')
                try: return self.reply(200, dict(hxpsa.portal_ticket(a['client'], int(t)), can_reply=tickets_ok))
                except hxpsa.Error: raise Fail(404, 'Unknown ticket')
            hosts, _ = hxportal.client_hosts(a['client'])
            return self.reply(200, {'tickets': hxpsa.portal_tickets(a['client']), 'can_open': tickets_ok, 'priorities': PRIORITIES,
                                    'devices': sorted(hosts)})
        if op == 'tickets' and post:
            if not tickets_ok: raise Fail(403, 'Your portal account cannot open tickets. Ask your IT team.')
            d = self.body(); actor = '%s (client portal)' % a['name']
            hosts, _ = hxportal.client_hosts(a['client'])
            if d.get('action') == 'open':
                try: r = hxpsa.portal_open(a['client'], a['id'], actor, d, hosts, now)
                except hxpsa.Error as e: raise hxportal.Error(str(e))
                self.audit = ('ticket.open', a['email'], '#%d' % r['id'], {'priority': d.get('priority'), 'device': d.get('device') or None})
                return self.reply(200, {'id': r['id']})
            if d.get('action') == 'reply':
                tid = d.get('id')
                try: hxpsa.portal_reply(a['client'], tid if type(tid) is int else -1, actor, d.get('text'), now)
                except hxpsa.Error as e: raise hxportal.Error(str(e))
                self.audit = ('ticket.reply', a['email'], '#%s' % tid, {})
                return self.reply(200, {'ok': True})
            raise Fail(400, 'Unknown action')
        if op == 'password' and post:
            d = self.body()
            try: hxportal.change_password(a, d.get('current'), d.get('new'), now)
            except hxportal.Error as e:
                LIMITS.refused(client, now); self.audit = ('account.password', a['email'], '', {'reason': str(e)[:120]}); self.status = 400
                return self.reply(400, {'error': str(e)})
            t = hxportal.new_session(a['id'], client, now)
            self.audit = ('account.password', a['email'], '', {})
            return self.reply(200, {'ok': True}, [('Set-Cookie', cookie(t, hxportal.TTL))])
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
    print('HyperX RMM client portal %s on %s:%d' % (VERSION, HXS.BIND, PORT), flush=True)
    Server((HXS.BIND, PORT), Handler).serve_forever()


if __name__ == '__main__':
    main()
