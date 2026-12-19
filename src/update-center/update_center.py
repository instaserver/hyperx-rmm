#!/usr/bin/env python3
"""HX RMM Update Center: check for a new cumulative release, show what changes, install it, roll it back.

Served only to signed-in administrators on the private administrator networks, through Nginx Proxy Manager. The
release logic is in releases.py; the install itself runs installer/upgrade.py in its own systemd unit.

  hxupdate-center password                    set the Update Center password (kept for older tools)
  hxupdate-center enable --confirm-private    allow installs from the web page
  hxupdate-center disable                     stop new installs from the web page
  hxupdate-center status                      installed version, the last upgrades
"""
import getpass, hashlib, hmac, http.server, ipaddress, json, os, pathlib, secrets, sys, threading, time, urllib.parse
from identity_session import identity as ops_identity, read_only as ops_read_only
import releases as RL
import hxsettings as HXS
import hxnetworks
import hxtunnel  # HX CLOUDFLARE TUNNEL 1.0
import hxaudit  # HX RMM AUDIT 1.0.0
import hxrbac  # HX RMM ROLES 1.0.0
import hxclients  # HX CLIENTS 1.0
import backup_api as BK
import hxnotify
import hxprobes, hxhistory
import hxdatastore  # HX DATA 1.0
import hxalerts
import hxwebpush  # HX RMM PUSH 1.0.0: browser push devices
sys.path.append(str(pathlib.Path(__file__).resolve().parent.parent / 'licensing'))
import hxlicense  # HX RMM LICENSE 1.0: Administration › License

ROOT = pathlib.Path('/var/lib/hxrmm/update-center'); CONF = pathlib.Path('/etc/hxrmm/update-center')
VAR = pathlib.Path('/var/lib/hxrmm'); APP = pathlib.Path(__file__).resolve().parent
HOST = HXS.OPS_HOST; PROXY = HXS.PROXY; BIND = HXS.BIND; PORT = 8446
NETS = HXS.ADMIN_NETWORKS
MARK = HXS.UPDATE_INHIBIT
CF = ('CF-Connecting-IP', 'CF-Connecting-IPv6', 'CF-Ray', 'CF-Visitor', 'CF-Worker', 'True-Client-IP', 'CF-Access-Jwt-Assertion')
ADMIN_CONFIG = CONF / 'private-console.json'
STATIC = {'/updates/': ('index.html', 'text/html; charset=utf-8'), '/updates/app.js': ('app.js', 'application/javascript; charset=utf-8'),
          '/updates/style.css': ('style.css', 'text/css; charset=utf-8'),
          # HX RMM AUDIT 1.0.0: Administration > Audit log
          '/updates/audit/': ('audit.html', 'text/html; charset=utf-8'), '/updates/audit/audit.js': ('audit.js', 'application/javascript; charset=utf-8'),
          '/updates/audit/audit.css': ('audit.css', 'text/css; charset=utf-8')}


class Error(Exception):
    pass


def need(ok, msg):
    if not ok:
        raise Error(msg)


def atomic(p, obj):
    p = pathlib.Path(p)
    t = p.with_name(p.name + '.tmp')
    with t.open('w') as f:
        json.dump(obj, f, indent=2); f.flush(); os.fsync(f.fileno())
    os.chmod(t, 0o600); t.replace(p)


def read(p):
    return json.loads(pathlib.Path(p).read_text())


def password_hash(p, salt):
    return hashlib.pbkdf2_hmac('sha256', p.encode(), bytes.fromhex(salt), 600000).hex()


def set_password():
    p = getpass.getpass('Update Center administrator password (at least 20 characters): ')
    need(20 <= len(p) <= 256, 'Password must be 20–256 characters'); need(p == getpass.getpass('Repeat password: '), 'Passwords differ')
    salt = secrets.token_hex(32); atomic(CONF / 'auth.json', {'salt': salt, 'hash': password_hash(p, salt), 'generation': secrets.token_hex(16)})


def private_client(peer, h):
    if hxtunnel.edge_client(peer, h, PROXY, HOST):   # through Cloudflare Access (hxtunnel checks its token)
        return True
    try:
        return peer == PROXY and h.get('Host') == HOST and not any(h.get(x) for x in CF) and \
            all(any(ipaddress.ip_address(h.get(k, '')) in n for n in NETS) for k in ('X-HX-Client', 'X-HX-Transport'))
    except ValueError:
        return False


def admin_client(peer, headers):
    if hxtunnel.edge_client(peer, headers, PROXY, HOST):
        return True
    try:
        if not private_client(peer, headers):
            return False
        allowed = read(ADMIN_CONFIG)['admin_ipv4']
        if not isinstance(allowed, list) or not 1 <= len(allowed) <= 8:
            return False
        ips = tuple(ipaddress.IPv4Network(a, strict=True) for a in allowed)
        # A real-IP rewrite (e.g. tunnel or forwarded header) must not confer authorization.
        client = str(ipaddress.IPv4Address(headers.get('X-HX-Client', '')))
        transport = str(ipaddress.IPv4Address(headers.get('X-HX-Transport', '')))
        return client == transport and any(ipaddress.IPv4Address(client) in n for n in ips)
    except (OSError, ValueError, KeyError, TypeError):
        return False


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.0'

    def setup(self):
        super().setup(); self.connection.settimeout(120)

    def log_message(self, *args):
        pass

    def reply(self, status, data, mime='application/json; charset=utf-8'):
        if not isinstance(data, bytes):
            data = json.dumps(data).encode()
        self.send_response(status); self.send_header('Content-Type', mime); self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store, private'); self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'SAMEORIGIN'); self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Content-Security-Policy', "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'self'; base-uri 'none'; form-action 'none'")
        self.end_headers(); self.wfile.write(data)

    def body(self, limit):
        need(not self.headers.get('Transfer-Encoding'), 'Chunked request not supported')
        n = int(self.headers.get('Content-Length', '0')); need(0 < n <= limit, 'Invalid request size')
        b = self.rfile.read(n); need(len(b) == n, 'Incomplete request'); return b

    def data(self, limit=8192):
        need(self.headers.get('Content-Type', '').split(';')[0] == 'application/json', 'Expected JSON')
        obj = json.loads(self.body(limit)); need(isinstance(obj, dict), 'Expected object'); self.hx_body = obj; return obj

    def send_response(self, code, message=None):
        self.hx_status = code; super().send_response(code, message)

    def do_GET(self):
        self.handle_route(False)

    def do_POST(self):
        self.hx_body = self.hx_status = None
        try:
            self.handle_route(True)
        finally:  # HX RMM AUDIT 1.0.0: every change made through Update Center
            if admin_client(self.client_address[0], self.headers):
                hxaudit.web_request('update-center', self, ops_identity(self.headers), '/updates/')

    def handle_route(self, post):
        if not admin_client(self.client_address[0], self.headers):
            self.reply(403, {'error': 'Private administrator workstation required'}); return
        actor = ops_identity(self.headers)
        if not actor:
            self.reply(401, {'error': 'Sign in to HX RMM'}); return
        # HX RMM PUSH 1.0.0: turning push on or off for your own browser is not a change to HX RMM: anyone signed in may.
        if post and urllib.parse.urlsplit(self.path).path not in self.PUSH_SELF:  # HX RMM ROLES 1.0.0: every Update Center change needs the Settings permission
            refusal = hxrbac.gate(actor, 'update-center', urllib.parse.urlsplit(self.path).path, hxrbac.peek_json(self),
                                  client=self.headers.get('X-HX-Client', ''))
            if refusal:
                self.reply(refusal.status, refusal.json()); return
        u = urllib.parse.urlsplit(self.path); path = u.path
        # HX CLIENTS 1.0: Update Center pages are whole-server settings; a role limited to clients only turns push on
        # or off for its own browser.
        if path not in STATIC and path != '/updates/api/push' and path not in self.PUSH_SELF and hxclients.view(actor, self.headers).limited:
            self.reply(403, {'error': 'Not available to a role limited to clients'}); return
        try:
            if not post and path in STATIC:
                name, mime = STATIC[path]; self.reply(200, (APP / name).read_bytes(), mime); return
            if path == '/updates/api/networks':
                self.networks(post, actor); return
            if path == '/updates/api/license':   # HX RMM LICENSE 1.0: Administration › License and the license banners
                self.license(post, actor); return
            if path == '/updates/api/tunnel':   # HX CLOUDFLARE TUNNEL 1.0: Integrations › Cloudflare Tunnel
                self.tunnel(post, actor); return
            if path.startswith('/updates/api/audit'):
                self.audit(post, path, u, actor); return
            if path == '/updates/api/backup':
                self.backup(post, actor); return
            if path in ('/updates/api/notifications', '/updates/api/notifications/test'):
                self.notifications(post, path, actor); return
            if path in ('/updates/api/probes', '/updates/api/history'):
                self.monitoring(post, actor, path); return
            if path == '/updates/api/push' or path in self.PUSH_SELF:
                self.push(post, path, actor); return
            if path == '/updates/api/alerts':
                self.alerts(post, actor); return
            if path == '/updates/api/storage' and not post:   # HX DATA 1.0: Settings › Data kept on this server
                need(self.headers.get('X-HX-Update') == '1', 'Missing request guard')
                self.reply(200, hxdatastore.cached(fresh=urllib.parse.parse_qs(u.query).get('fresh') == ['1'])); return
            if RL.route(self, post, path, u, actor):
                return
            self.reply(404, {'error': 'Unknown route'})
        except (Error, ValueError, KeyError, TypeError, OSError) as e:
            self.reply(400, {'error': str(e)[:500]})
        except Exception as e:
            print('Request failure:', type(e).__name__, flush=True); self.reply(500, {'error': 'Update Center error; see journalctl -u hxupdate-center'})


    def networks(self, post, actor):
        """Settings → Networks: show the networks, or change them (in a separate unit, as it restarts this service)."""
        need(self.headers.get('X-HX-Update') == '1', 'Missing request guard')
        client = self.headers.get('X-HX-Client', '')
        if post:
            need(self.headers.get('Origin') == 'https://' + HOST, 'Invalid origin')
            d = self.data()
            try:
                edge = bool(hxtunnel.edge_client(self.client_address[0], self.headers, PROXY, HOST))
                job = hxnetworks.start_job(d.get('admin'), d.get('agents'), actor.get('user', ''), client, check_client=not edge)
            except (hxnetworks.Invalid, RuntimeError) as e:
                raise Error(str(e)) from None
            self.reply(202, {'job': job}); return
        self.reply(200, {'current': hxnetworks.current(), 'job': hxnetworks.latest_job(), 'client': client,
                         'limits': {'admin': hxnetworks.ADMIN_LIMIT, 'agents': hxnetworks.AGENT_LIMIT}})

    def tunnel(self, post, actor):
        """Integrations › Cloudflare Tunnel: the tunnel state, or turn it on, change it or turn it off (as root, in its
        own unit). Changes are accepted only from the administrator networks, never through the tunnel itself."""
        need(self.headers.get('X-HX-Update') == '1', 'Missing request guard')
        edge = bool(hxtunnel.edge_client(self.client_address[0], self.headers, PROXY, HOST))
        if post:
            need(self.headers.get('Origin') == 'https://' + HOST, 'Invalid origin')
            need(not edge, 'Change the Cloudflare Tunnel from a computer on an administrator network, not through the tunnel')
            d = self.data()
            try:
                job = hxtunnel.start_job(d.get('action'), d, actor.get('user', ''), self.headers.get('X-HX-Client', ''))
            except (hxtunnel.Invalid, RuntimeError) as e:
                raise Error(str(e)) from None
            self.reply(202, {'job': job}); return
        self.reply(200, {'status': hxtunnel.status(), 'job': hxtunnel.latest_job(), 'host': HOST, 'through_tunnel': edge})

    def license(self, post, actor):
        """HX RMM LICENSE 1.0: the license, devices in use and banners for every signed-in user; administrators change the
        license (key, trial, offline file, release), anyone with Settings refreshes it, sends feedback or changes the
        improvement program. The audit log keeps the action, never the key, the file or the feedback text."""
        need(self.headers.get('X-HX-Update') == '1', 'Missing request guard')
        data = {}
        if post:
            need(self.headers.get('Origin') == 'https://' + HOST, 'Invalid origin')
            data = self.data(32768)
            self.hx_body = hxlicense.audit_body(data)
        status, body = hxlicense.api(post, data, hxrbac.is_admin(actor), hxrbac.can(actor, 'settings'))
        if post:
            print('License: %s by %s' % (self.hx_body.get('action'), actor.get('user', '?')), flush=True)
        self.reply(status, body)

    TESTED = {}; NOTIFY_LOCK = threading.Lock()

    def notifications(self, post, path, actor):
        """Administration → Notifications: show the channels (no secrets), save them, or send a test notice."""
        need(self.headers.get('X-HX-Update') == '1', 'Missing request guard')
        if post:
            need(self.headers.get('Origin') == 'https://' + HOST, 'Invalid origin')
            d = self.data(); user = actor.get('user', '')
            if path.endswith('/test') and d.get('routing') is True:   # HX NOTIFY 1.1: one notice per severity
                with Handler.NOTIFY_LOCK:
                    need(time.monotonic() - Handler.TESTED.get('__routing', -120) >= 60, 'Wait a minute before the next routing test')
                    Handler.TESTED['__routing'] = time.monotonic()
                out = hxnotify.test_routing(actor=user)
                print(f'Notifications: {user} sent a routing test: ' + '; '.join(f'{k}: {v}' for k, v in out.items()), flush=True)
                self.reply(200, {'ok': True, 'results': out}); return
            if path.endswith('/test'):
                name = d.get('channel'); need(name in hxnotify.CHANNELS, 'Unknown channel')
                with Handler.NOTIFY_LOCK:
                    need(time.monotonic() - Handler.TESTED.get(name, -60) >= 10, 'Wait a few seconds before the next test')
                    Handler.TESTED[name] = time.monotonic()
                ok, why = hxnotify.test(name, actor=user)
                print(f'Notifications: {user} sent a test on {name}: ' + ('accepted' if ok else why), flush=True)
                self.reply(200, {'ok': ok, 'error': why}); return
            with Handler.NOTIFY_LOCK:
                try:
                    cfg = hxnotify.merge(hxnotify.load(), d)
                except hxnotify.Invalid as e:
                    raise Error(str(e)) from None
                hxnotify.save(cfg)
            print(f'Notifications: {user} saved the channels; enabled: ' + (', '.join(hxnotify.enabled(cfg)) or 'none'), flush=True)
        cfg = hxnotify.load()
        self.reply(200, dict(hxnotify.public(cfg), held=hxnotify.held_counts(), channels_order=list(hxnotify.CHANNELS)))


    PUSH_SELF = ('/updates/api/push/subscribe', '/updates/api/push/unsubscribe', '/updates/api/push/test')
    PUSH_TESTED = {}

    def push(self, post, path, actor):
        """HX RMM PUSH 1.0.0: browser push on this device. Everyone manages their own devices; administrators see and
        can remove every device. The server's public key is made on first use (/etc/hxrmm/webpush/vapid.json)."""
        need(self.headers.get('X-HX-Update') == '1', 'Missing request guard')
        user = actor.get('user', ''); admin = hxrbac.is_admin(actor); why = hxwebpush.available()
        if post:
            need(self.headers.get('Origin') == 'https://' + HOST, 'Invalid origin')
            d = self.data()
            try:
                if path.endswith('/subscribe'):
                    need(not why, why)
                    hxwebpush.public_key()  # the key the browser subscribed with must exist
                    label = hxwebpush.label_of(self.headers.get('User-Agent', ''))
                    self.hx_body = {'name': label}  # the audit log keeps the device name, not the push address or keys
                    hxwebpush.subscribe(user, d.get('subscription'), label)
                    print(f'Browser push: {user} turned push on for a device', flush=True)
                elif path.endswith('/unsubscribe'):
                    dev = d.get('device') if isinstance(d.get('device'), str) else None
                    self.hx_body = {'id': dev or 'this device'}
                    hxwebpush.unsubscribe(user, endpoint=d.get('endpoint'), device=dev, admin=admin)
                    print(f'Browser push: {user} removed a device', flush=True)
                else:
                    with Handler.NOTIFY_LOCK:
                        need(time.monotonic() - Handler.PUSH_TESTED.get(user, -60) >= 10, 'Wait a few seconds before the next test')
                        Handler.PUSH_TESTED[user] = time.monotonic()
                    sent, failed, err = hxwebpush.send('test', 'HX RMM test notice', f'Browser push works. Sent by {user} from the dashboard.', who=user)
                    self.reply(200, {'ok': sent > 0, 'sent': sent, 'failed': failed, 'error': err}); return
            except hxwebpush.Invalid as e:
                raise Error(str(e)) from None
        key = None
        if not why:
            try:
                key = hxwebpush.public_key()
            except (hxwebpush.Invalid, OSError) as e:
                why = str(e) or 'The browser push key cannot be made'
        devs = [hxwebpush.public_device(i, d) for i, d in hxwebpush.devices().items() if admin or d.get('user') == user]
        self.reply(200, {'available': not why, 'problem': why, 'public_key': key, 'user': user, 'admin': admin,
                         'devices': sorted(devs, key=lambda x: (x['user'] != user, x['user'] or '', -(x['created'] or 0))),
                         'channel_on': hxnotify.channel(hxnotify.load(), 'webpush').get('enabled') is True})

    def audit(self, post, path, u, actor):
        """HX RMM AUDIT 1.0.0: Administration > Audit log. Read only, for every signed-in user (Read-only included)."""
        need(self.headers.get('X-HX-Update') == '1', 'Missing request guard')
        need(not post, 'The audit log cannot be changed')
        q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
        if not hxaudit.DB.exists():
            self.reply(200, {'events': [], 'total': 0, 'head': {'seq': 0, 'hash': hxaudit.GENESIS, 'ts': None},
                             'services': [], 'actors': [], 'empty': True}); return
        c = hxaudit.connect()
        try:
            if path == '/updates/api/audit':
                rows, total = hxaudit.query(c, q, min(int(q.get('limit') or 200), 500))
                self.reply(200, dict(hxaudit.facets(c), events=rows, total=total, head=hxaudit.head(c)))
            elif path == '/updates/api/audit/verify':
                self.reply(200, hxaudit.verify(c, hxaudit.journal_checkpoints()))
            elif path == '/updates/api/audit/export':
                rows, total = hxaudit.query(c, q, 100000)
                hxaudit.record('update-center', 'audit.export', actor.get('user', ''), self.headers.get('X-HX-Client', ''),
                               '%d records' % len(rows), 'ok', {k: q.get(k) for k in ('since', 'until', 'service', 'actor', 'result', 'q') if q.get(k)})
                self.reply(200, hxaudit.csv_rows(list(reversed(rows))).encode(), 'text/csv; charset=utf-8')
            else:
                self.reply(404, {'error': 'Unknown route'})
        finally:
            c.close()

    def backup(self, post, actor):
        """Administration › Backups: self-backup status, Back up now, settings and copy targets (backup_api)."""
        need(self.headers.get('X-HX-Update') == '1', 'Missing request guard')
        data = {}
        if post:
            need(self.headers.get('Origin') == 'https://' + HOST, 'Invalid origin')
            data = self.data()
        try:
            status, body = BK.handle(post, data, actor)
        except (BK.B.Problem, BK.T.Problem) as e:
            raise Error(str(e)) from None
        self.reply(status, body)

    def monitoring(self, post, actor, path):
        """Uptime probes (/etc/hxrmm/probes.json) and Settings -> Metric history (/etc/hxrmm/history.json).
        Every signed-in user may read them; Read-only users are refused a change (and a test run) before this runs."""
        need(self.headers.get('X-HX-Update') == '1', 'Missing request guard')
        if post:
            need(self.headers.get('Origin') == 'https://' + HOST, 'Invalid origin')
            d = self.data(); who = actor.get('user', '?')
        try:
            if path == '/updates/api/history':
                if post:
                    cfg = hxhistory.save(d)
                    print('Metric history retention changed by %s: %s' % (who, json.dumps(cfg)), flush=True)
                self.reply(200, {'settings': hxhistory.load(), 'limits': hxhistory.LIMITS, 'can_edit': hxrbac.can(actor, 'settings')}); return
            if post and d.get('action') == 'test':
                # Runs the probe once from this server, as Sentinel would; nothing is saved.
                self.reply(200, {'result': hxprobes.run(hxprobes.normalize_probe(dict(d.get('probe') or {}, id=None)))}); return
            if post:
                cfg = hxprobes.apply(d)
                print('Uptime probes: %s %s by %s' % (d.get('action'), (d.get('probe') or {}).get('name') or d.get('id'), who), flush=True)
            else:
                cfg = hxprobes.load()
        except ValueError as e:
            raise Error(str(e)) from None
        self.reply(200, {'probes': cfg['probes'], 'error': cfg.get('error'), 'can_edit': hxrbac.can(actor, 'settings'),
                         'limits': {'probes': hxprobes.MAX_PROBES, 'intervals': hxprobes.INTERVALS}, 'cert_rules': hxprobes.cert_rules({})})

    def alerts(self, post, actor):
        """Settings -> Warnings & thresholds and a VM's expected replication interval (/etc/hxrmm/alerts.json).
        Every signed-in user may read it; Read-only users are refused a change before this runs."""
        need(self.headers.get('X-HX-Update') == '1', 'Missing request guard')
        if post:
            need(self.headers.get('Origin') == 'https://' + HOST, 'Invalid origin')
            d = self.data()
            try:
                cfg = hxalerts.apply(d)
            except ValueError as e:
                raise Error(str(e)) from None
            what = 'VM %s replication interval' % d['vm'].get('vmid') if isinstance(d.get('vm'), dict) else 'warning settings'
            print('Warning settings: %s changed by %s' % (what, actor.get('user', '?')), flush=True)
            self.reply(200, hxalerts.public(cfg)); return
        self.reply(200, hxalerts.public())


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    slots = threading.BoundedSemaphore(12)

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


def main():
    os.umask(0o077); need(os.geteuid() == 0, 'Run as root')
    ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    if len(sys.argv) > 1:
        cmd = sys.argv[1:]
        if cmd == ['password']:
            set_password()
        elif cmd == ['enable', '--confirm-private']:
            (CONF / 'enabled').touch(mode=0o600); print('Update Center installs enabled')
        elif cmd == ['disable']:
            (CONF / 'enabled').unlink(missing_ok=True); print('Update Center installs disabled; a running upgrade is not interrupted')
        elif cmd == ['status']:
            RL.attach(sys.modules[__name__], start=False)
            v = RL.view(); print(json.dumps({'installed': v['installed'], 'enabled': v['enabled'], 'job': v['job'], 'rollback': v['rollback']}, indent=2))
        else:
            raise Error('Use password | enable --confirm-private | disable | status')
        return
    RL.attach(sys.modules[__name__]); Server((BIND, PORT), Handler).serve_forever()


if __name__ == '__main__':
    main()
