"""HX PORTAL 1.0: the client portal (accounts, sign-in, what a client sees, tickets and replies) and the technicians'
phone app (/m/)."""
import http.client, json, pathlib, re, sys, tempfile, threading, time, unittest
from unittest import mock
import helpers
from helpers import ROOT

sys.path.insert(0, str(ROOT / 'src' / 'ops' / 'portal'))
sys.path.insert(0, str(ROOT / 'src' / 'identity'))
import hx_totp, hxclients, hxgroups, hxportal, hxpsa, hxrbac  # noqa: E402

FLEET = {'schema': 1, 'sampled': 100, 'agents': [
    {'name': 'FS01', 'kind': 'windows', 'os': 'Windows Server 2022', 'online': True, 'enrolled': True, 'last_seen': 90, 'patch_status': 'successful'},
    {'name': 'FS02', 'kind': 'linux', 'os': 'Debian 13', 'online': False, 'enrolled': True, 'last_seen': 50, 'patch_status': 'failed'},
    {'name': 'DC01', 'kind': 'windows', 'os': 'Windows Server 2025', 'online': True, 'enrolled': True, 'last_seen': 95, 'patch_status': 'successful'}]}
SENTINEL = {'sampled': 100, 'incidents': [
    {'key': 'agent:FS02', 'subject': 'FS02 agent offline', 'level': 'critical', 'message': 'internal detail', 'state': 'open'},
    {'key': 'agent:DC01', 'subject': 'DC01 agent offline', 'level': 'critical', 'message': 'x', 'state': 'open'}]}


def code(secret, now=None):
    return hx_totp.code_at(secret, int((now or time.time()) // 30))


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        (self.dir / 'ops').mkdir()
        (self.dir / 'ops' / 'agent-fleet.json').write_text(json.dumps(FLEET))
        (self.dir / 'ops' / 'sentinel.json').write_text(json.dumps(SENTINEL))
        self.patches = [mock.patch.object(hxgroups, 'DB', self.dir / 'groups.sqlite3'),
                        mock.patch.object(hxgroups, 'FLEET', self.dir / 'ops' / 'agent-fleet.json'),
                        mock.patch.object(hxrbac, 'ROLES_FILE', self.dir / 'roles.json'),
                        mock.patch.object(hxpsa, 'DB', self.dir / 'psa' / 'psa.sqlite3'),
                        mock.patch.object(hxportal, 'DB', self.dir / 'portal' / 'portal.sqlite3'),
                        mock.patch.object(hxportal, 'OPS', self.dir / 'ops'),
                        mock.patch.object(hxportal, 'ROUNDS', 1000)]   # the real 600,000 rounds make the tests slow
        for p in self.patches:
            p.start()
        self.acme = hxclients.apply('client_save', {'name': 'Acme'}, 'ann')['id']
        self.beta = hxclients.apply('client_save', {'name': 'Beta'}, 'ann')['id']
        site = hxclients.apply('site_save', {'client': self.acme, 'name': 'Main office'}, 'ann')['id']
        hxclients.apply('assign', {'hosts': ['FS01', 'FS02'], 'client': self.acme, 'site': site}, 'ann')
        hxclients.apply('assign', {'hosts': ['DC01'], 'client': self.beta}, 'ann')
        hxportal.apply('settings', {'settings': {'enabled': True}}, 'ann @ 192.0.2.10')

    def tearDown(self):
        for p in self.patches:
            p.stop()

    def account(self, client=None, mail='jane@example.com', tickets=True, password='correct horse battery'):
        r = hxportal.apply('create', {'client': client or self.acme, 'name': 'Jane Doe', 'email': mail, 'tickets': tickets}, 'ann @ 192.0.2.10')
        inv = hxportal.invitation(r['invite'])
        a, codes = hxportal.activate(r['invite'], password, code(inv['secret']))
        return a, inv['secret'], codes


class Accounts(Base):
    def test_invitation_password_and_two_factor(self):
        r = hxportal.apply('create', {'client': self.acme, 'name': 'Jane Doe', 'email': 'Jane@Example.com'}, 'ann')
        self.assertEqual(r['email'], 'jane@example.com')
        self.assertRegex(r['invite'], r'^[A-Za-z0-9_-]{43}$')
        inv = hxportal.invitation(r['invite'])
        self.assertEqual((inv['client'], inv['name']), ('Acme', 'Jane Doe'))
        self.assertEqual(hxportal.invitation(r['invite'])['secret'], inv['secret'])   # opening it twice shows the same QR code
        with self.assertRaisesRegex(hxportal.Error, '12 to 256'):
            hxportal.activate(r['invite'], 'short', code(inv['secret']))
        with self.assertRaisesRegex(hxportal.Error, 'did not match'):
            hxportal.activate(r['invite'], 'correct horse battery', '000000' if code(inv['secret']) != '000000' else '111111')
        a, codes = hxportal.activate(r['invite'], 'correct horse battery', code(inv['secret']))
        self.assertEqual(len(codes), 10)
        with self.assertRaisesRegex(hxportal.Error, 'not valid'):
            hxportal.invitation(r['invite'])   # used once
        view = json.dumps(hxportal.admin_view())
        for secret in (inv['secret'], r['invite'], 'correct horse battery', a['hash'], a['salt']):
            self.assertNotIn(secret, view)
        self.assertEqual(hxportal.admin_view()['accounts'][0]['state'], 'active')

    def test_sign_in_needs_password_and_code(self):
        a, secret, codes = self.account()
        self.assertEqual(hxportal.login('jane@example.com', 'correct horse battery', '')[0], 'code')
        later = time.time() + 60   # the code used at activation cannot be used again
        state, who = hxportal.login('JANE@example.com', 'correct horse battery', code(secret, later), later)
        self.assertEqual((state, who['email'], who['used']), ('ok', 'jane@example.com', 'code'))
        with self.assertRaisesRegex(hxportal.Error, 'did not work'):
            hxportal.login('jane@example.com', 'correct horse battery', code(secret, later), later)   # no replay
        state, who = hxportal.login('jane@example.com', 'correct horse battery', codes[0], later)
        self.assertEqual((who['used'], who['recovery_left']), ('recovery code', 9))

    def test_one_message_for_every_wrong_detail_and_a_lockout(self):
        self.account()
        msgs = set()
        for mail, pw in (('nobody@example.com', 'correct horse battery'), ('not-an-address', 'x'), ('jane@example.com', 'wrong password!!')):
            with self.assertRaises(hxportal.Error) as e:
                hxportal.login(mail, pw, '')
            msgs.add(str(e.exception))
        self.assertEqual(msgs, {'Wrong e-mail address, password or code'})
        for _ in range(4):
            with self.assertRaises(hxportal.Error):
                hxportal.login('jane@example.com', 'wrong password!!', '')
        with self.assertRaisesRegex(hxportal.Error, 'Wait 15 minutes'):
            hxportal.login('jane@example.com', 'correct horse battery', '')

    def test_sessions_end_when_turned_off_disabled_or_moved(self):
        a, _, _ = self.account()
        t = hxportal.new_session(a['id'], '192.0.2.50')
        self.assertEqual(hxportal.session(t)['email'], 'jane@example.com')
        self.assertIsNone(hxportal.session('x' * 43))
        hxportal.apply('disable', {'id': a['id']}, 'ann')
        self.assertIsNone(hxportal.session(t))
        hxportal.apply('enable', {'id': a['id']}, 'ann')
        t = hxportal.new_session(a['id'])
        hxportal.apply('update', {'id': a['id'], 'client': self.beta}, 'ann')
        self.assertIsNone(hxportal.session(t))
        t = hxportal.new_session(a['id'])
        hxportal.apply('settings', {'settings': {'enabled': False}}, 'ann')
        self.assertIsNone(hxportal.session(t))
        with self.assertRaisesRegex(hxportal.Error, 'turned off'):
            hxportal.login('jane@example.com', 'correct horse battery', '')

    def test_new_invitation_resets_password_and_two_factor(self):
        a, _, _ = self.account()
        t = hxportal.new_session(a['id'])
        r = hxportal.apply('invite', {'id': a['id']}, 'ann')
        self.assertIsNone(hxportal.session(t))
        with self.assertRaises(hxportal.Error):
            hxportal.login('jane@example.com', 'correct horse battery', '')
        self.assertEqual(hxportal.invitation(r['invite'])['email'], 'jane@example.com')

    def test_change_password_ends_other_sessions(self):
        a, _, _ = self.account()
        t = hxportal.new_session(a['id'])
        with self.assertRaisesRegex(hxportal.Error, 'current password'):
            hxportal.change_password(a, 'wrong', 'a new long password')
        hxportal.change_password(a, 'correct horse battery', 'a new long password')
        self.assertIsNone(hxportal.session(t))
        self.assertEqual(hxportal.login('jane@example.com', 'a new long password', '')[0], 'code')

    def test_validation(self):
        bad = [({'client': 999, 'name': 'X', 'email': 'x@example.com'}, 'Pick a client'),
               ({'client': self.acme, 'name': 'X', 'email': 'not an address'}, 'e-mail address'),
               ({'client': self.acme, 'name': '', 'email': 'x@example.com'}, 'Name is required')]
        for d, msg in bad:
            with self.assertRaisesRegex(hxportal.Error, msg):
                hxportal.apply('create', d, 'ann')
        hxportal.apply('create', {'client': self.acme, 'name': 'X', 'email': 'x@example.com'}, 'ann')
        with self.assertRaisesRegex(hxportal.Error, 'exists'):
            hxportal.apply('create', {'client': self.beta, 'name': 'Y', 'email': 'X@example.com'}, 'ann')
        aid = hxportal.admin_view()['accounts'][0]['id']
        with self.assertRaisesRegex(hxportal.Error, 'confirm'):
            hxportal.apply('delete', {'id': aid, 'confirm': 'nope'}, 'ann')
        with self.assertRaisesRegex(hxportal.Error, 'Support e-mail'):
            hxportal.apply('settings', {'settings': {'enabled': True, 'email': 'nope'}}, 'ann')


class WhatAClientSees(Base):
    def test_devices_of_its_own_client_only(self):
        d = hxportal.devices(self.acme)
        self.assertEqual([r['name'] for r in d['devices']], ['FS02', 'FS01'])   # the one that needs attention first
        fs02 = d['devices'][0]
        self.assertEqual((fs02['site'], fs02['online'], fs02['alerts']), ('Main office', False, [{'subject': 'FS02 agent offline', 'level': 'critical'}]))
        self.assertNotIn('DC01', json.dumps(d))
        self.assertNotIn('internal detail', json.dumps(d))   # alert subjects only
        o = hxportal.overview(self.acme)
        self.assertEqual((o['devices'], o['online'], o['offline'], o['attention'], o['update_checks_failing']), (2, 1, 1, 1, 1))

    def test_tickets_opened_in_the_portal_and_shared_notes(self):
        hosts, _ = hxportal.client_hosts(self.acme)
        mine = hxpsa.portal_open(self.acme, 7, 'Jane Doe (client portal)', {'subject': 'Printer offline', 'description': 'Since 9', 'device': 'fs01'}, hosts)['id']
        with self.assertRaisesRegex(hxpsa.Error, 'one of your devices'):
            hxpsa.portal_open(self.acme, 7, 'Jane', {'subject': 'X', 'device': 'DC01'}, hosts)
        internal = hxpsa.apply('ticket_open', {'client': self.acme, 'subject': 'Rotate backup keys', 'description': 'internal plan'}, 'ann @ 192.0.2.10')['id']
        other = hxpsa.apply('ticket_open', {'client': self.beta, 'subject': 'Beta only'}, 'ann @ 192.0.2.10')['id']
        self.assertEqual([t['id'] for t in hxpsa.portal_tickets(self.acme)], [mine])
        hxpsa.apply('entry_add', {'ticket': internal, 'text': 'secret note', 'minutes': 30}, 'ann @ 192.0.2.10')
        hxpsa.apply('entry_add', {'ticket': internal, 'text': 'We will rotate the keys tonight', 'minutes': 15, 'shared': True}, 'ann @ 192.0.2.10')
        self.assertEqual(sorted(t['id'] for t in hxpsa.portal_tickets(self.acme)), sorted([mine, internal]))
        t = hxpsa.portal_ticket(self.acme, internal)
        self.assertEqual(t['description'], '')   # a technician's description stays internal
        self.assertEqual([m['text'] for m in t['messages']], ['We will rotate the keys tonight'])
        self.assertNotIn('minutes', json.dumps(t))
        self.assertEqual(hxpsa.portal_ticket(self.acme, mine)['description'], 'Since 9')
        for tid in (other, 999):
            with self.assertRaisesRegex(hxpsa.Error, 'Unknown ticket'):
                hxpsa.portal_ticket(self.acme, tid)
        with self.assertRaisesRegex(hxpsa.Error, 'Unknown ticket'):
            hxpsa.portal_reply(self.acme, other, 'Jane', 'let me in')

    def test_a_reply_opens_a_waiting_ticket_again(self):
        hosts, _ = hxportal.client_hosts(self.acme)
        tid = hxpsa.portal_open(self.acme, 7, 'Jane Doe (client portal)', {'subject': 'VPN'}, hosts)['id']
        hxpsa.portal_reply(self.acme, tid, 'Jane Doe (client portal)', 'Also the printer')
        t = hxpsa.snapshot(ticket=tid)['ticket']
        self.assertEqual((t['status'], t['first_response']), ('new', None))   # the client's own reply is not the team's response
        hxpsa.apply('ticket_update', {'id': tid, 'status': 'waiting'}, 'ann @ 192.0.2.10')
        hxpsa.portal_reply(self.acme, tid, 'Jane Doe (client portal)', 'It works from home now')
        snap = hxpsa.snapshot(ticket=tid)
        self.assertEqual(snap['ticket']['status'], 'open')
        e = snap['ticket']['entries'][0]
        self.assertEqual((e['from_client'], e['shared'], e['minutes'], e['billable']), (1, 1, 0, 0))
        with self.assertRaisesRegex(hxpsa.Error, 'Administrator'):
            hxpsa.apply('entry_delete', {'id': e['id']}, 'bob @ 192.0.2.11', hxpsa.Scope(admin=False))
        hxpsa.apply('ticket_update', {'id': tid, 'status': 'closed'}, 'ann @ 192.0.2.10')
        with self.assertRaisesRegex(hxpsa.Error, 'closed'):
            hxpsa.portal_reply(self.acme, tid, 'Jane', 'one more thing')

    def test_shared_note_needs_text(self):
        tid = hxpsa.apply('ticket_open', {'client': self.acme, 'subject': 'X'}, 'ann @ 192.0.2.10')['id']
        with self.assertRaisesRegex(hxpsa.Error, 'share'):
            hxpsa.apply('entry_add', {'ticket': tid, 'minutes': 10, 'shared': True}, 'ann @ 192.0.2.10')

    def test_existing_database_gets_the_new_columns(self):
        import sqlite3
        hxpsa.DB.parent.mkdir(parents=True, exist_ok=True)
        c = sqlite3.connect(hxpsa.DB)
        c.executescript(hxpsa.SCHEMA.replace(', portal INTEGER);', ');').replace(",\n  shared INTEGER NOT NULL DEFAULT 0, from_client INTEGER NOT NULL DEFAULT 0);", ');'))
        c.close()
        with hxpsa.db() as c:
            self.assertTrue({'shared', 'from_client'} <= {r[1] for r in c.execute('PRAGMA table_info(entries)')})
            self.assertIn('portal', {r[1] for r in c.execute('PRAGMA table_info(tickets)')})


class Server(Base):
    """The portal service, in-process, behind a pretend Nginx Proxy Manager (127.0.0.1)."""
    def setUp(self):
        super().setUp()
        helpers.load_settings({'ops_url': 'https://ops.example.com', 'admin_networks': ['192.0.2.0/24'], 'portal_networks': ['198.51.100.0/24']})
        sys.modules.pop('hxportal_server', None)
        import hxportal_server
        self.m = hxportal_server
        self.audit = []
        self._record = self.m.hxaudit.record   # the module the service imported (another test may have loaded a fresh one)
        self.m.hxaudit.record = lambda *a, **k: self.audit.append(a)
        self.m.LIMITS = self.m.Limits()
        self.srv = self.m.Server(('127.0.0.1', 0), self.m.Handler)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.cookie = None

    def tearDown(self):
        self.srv.shutdown(); self.srv.server_close()
        self.m.hxaudit.record = self._record
        super().tearDown()

    def call(self, path, body=None, client='198.51.100.7', headers=None, raw=False):
        c = http.client.HTTPConnection('127.0.0.1', self.srv.server_address[1], timeout=5)
        h = {'Host': 'ops.example.com', 'X-HX-Client': client, 'X-HX-Transport': client}
        if body is not None: h.update({'Content-Type': 'application/json', 'Origin': 'https://ops.example.com', 'X-HX-Portal': '1'})
        if self.cookie: h['Cookie'] = '__Host-hxportal=' + self.cookie
        h.update(headers or {})
        c.request('POST' if body is not None else 'GET', path, body=json.dumps(body) if body is not None else None, headers=h)
        r = c.getresponse(); data = r.read(); c.close()
        m = re.search(r'__Host-hxportal=([A-Za-z0-9_-]*);', r.getheader('Set-Cookie') or '')
        if m: self.cookie = m.group(1) or None
        self.last = r
        return (r.status, data) if raw else (r.status, json.loads(data or b'{}'))

    def sign_in(self):
        a, secret, _ = self.account()
        self.assertEqual(self.call('/portal/api/login', {'email': 'jane@example.com', 'password': 'correct horse battery'})[1], {'need': 'code'})
        st, d = self.call('/portal/api/login', {'email': 'jane@example.com', 'password': 'correct horse battery', 'code': code(secret, time.time() + 30)})
        self.assertEqual(st, 200, d)
        return a

    def test_page_and_headers(self):
        st, raw = self.call('/portal/', raw=True)
        self.assertEqual(st, 200)
        self.assertIn(b'portal.js', raw)
        self.assertIn("frame-ancestors 'none'", self.last.getheader('Content-Security-Policy'))
        for f in ('portal.js', 'portal.css', 'qrcode.js', 'icon-192.png', 'manifest.webmanifest'):
            self.assertEqual(self.call('/portal/' + f, raw=True)[0], 200, f)
        self.assertEqual(self.call('/portal/../ops4.py', raw=True)[0], 404)
        self.assertEqual(self.call('/api/agent-fleet', raw=True)[0], 404)

    def test_only_from_the_portal_networks_and_through_the_proxy(self):
        self.assertEqual(self.call('/portal/', client='203.0.113.9', raw=True)[0], 403)
        self.assertEqual(self.call('/portal/', headers={'Host': 'other.example.com'}, raw=True)[0], 403)
        self.assertEqual(self.call('/portal/', headers={'CF-Ray': 'x'}, raw=True)[0], 403)
        self.assertEqual(self.call('/portal/', headers={'X-HX-Transport': '198.51.100.8'}, raw=True)[0], 403)

    def test_sign_in_cookie_and_scoped_answers(self):
        self.assertEqual(self.call('/portal/api/me')[0], 401)
        self.sign_in()
        self.assertTrue(self.m.COOKIE in self.last.getheader('Set-Cookie') and 'HttpOnly' in self.last.getheader('Set-Cookie') and 'SameSite=Strict' in self.last.getheader('Set-Cookie'))
        st, me = self.call('/portal/api/me')
        self.assertEqual((st, me['client'], me['can_tickets']), (200, 'Acme', True))
        st, d = self.call('/portal/api/devices')
        self.assertEqual(sorted(r['name'] for r in d['devices']), ['FS01', 'FS02'])
        self.assertEqual(self.call('/portal/api/overview')[1]['devices'], 2)
        st, r = self.call('/portal/api/tickets', {'action': 'open', 'subject': 'Printer', 'device': 'FS01', 'priority': 'high'})
        self.assertEqual(st, 200, r)
        st, t = self.call('/portal/api/tickets?id=%d' % r['id'])
        self.assertEqual((t['subject'], t['device'], t['can_reply']), ('Printer', 'FS01', True))
        self.assertEqual(self.call('/portal/api/tickets', {'action': 'reply', 'id': r['id'], 'text': 'Still broken'})[0], 200)
        self.assertEqual(self.call('/portal/api/tickets?id=%d' % r['id'])[1]['messages'][0]['text'], 'Still broken')
        self.assertEqual(self.call('/portal/api/tickets', {'action': 'open', 'subject': 'X', 'device': 'DC01'})[0], 400)
        actions = [a[1] for a in self.audit]
        self.assertEqual(actions, ['sign-in', 'ticket.open', 'ticket.reply'])
        self.assertEqual(self.call('/portal/api/logout', {})[0], 200)
        self.assertIsNone(self.cookie)

    def test_read_only_account(self):
        a = self.sign_in()
        hxportal.apply('update', {'id': a['id'], 'tickets': False}, 'ann')
        self.assertFalse(self.call('/portal/api/me')[1]['can_tickets'])
        self.assertEqual(self.call('/portal/api/tickets', {'action': 'open', 'subject': 'X'})[0], 403)

    def test_changes_need_the_same_origin_header(self):
        self.sign_in()
        for h in ({'X-HX-Portal': ''}, {'Origin': 'https://evil.example.com'}):
            self.assertEqual(self.call('/portal/api/tickets', {'action': 'open', 'subject': 'X'}, headers=h)[0], 403)
        self.assertEqual(self.call('/portal/api/tickets', {'action': 'open', 'subject': 'X'}, headers={'Content-Type': 'text/plain'})[0], 415)

    def test_console_cookie_is_not_a_portal_session(self):
        self.account()
        self.assertEqual(self.call('/portal/api/me', headers={'Cookie': '__Host-hxops=' + 'a' * 43})[0], 401)

    def test_failed_sign_ins_slow_an_address_down(self):
        self.account()
        for _ in range(self.m.BAD_AUTH):
            self.call('/portal/api/login', {'email': 'nobody@example.com', 'password': 'x'})
        st, d = self.call('/portal/api/login', {'email': 'jane@example.com', 'password': 'correct horse battery'})
        self.assertEqual(st, 429)
        self.assertEqual(self.audit[0][2], '(unknown account)')

    def test_invitation_over_http(self):
        r = hxportal.apply('create', {'client': self.acme, 'name': 'Jane Doe', 'email': 'jane@example.com'}, 'ann')
        st, inv = self.call('/portal/api/invite', {'token': r['invite']})
        self.assertEqual((st, inv['email']), (200, 'jane@example.com'))
        st, d = self.call('/portal/api/activate', {'token': r['invite'], 'password': 'correct horse battery', 'code': code(inv['secret'])})
        self.assertEqual((st, len(d['recovery'])), (200, 10))
        self.assertEqual(self.call('/portal/api/me')[1]['email'], 'jane@example.com')

    def test_shared_session_recordings(self):
        """HX SESSION RECORDINGS 1.0: only recordings shared with the account's client, of its own devices, not expired."""
        import hxrecshare
        out = pathlib.Path(tempfile.mkdtemp())
        raw = b'HXREC1\n{"id":"x"}\n' + b'\0' * 300000
        def put(sid, host, client, days=30):
            src = out / ('src-' + sid)
            src.write_bytes(raw)
            hxrecshare.share({'id': sid, 'kind': 'desktop', 'host': host, 'operator': 'ann', 'start': time.time() - 60, 'duration': 42},
                             src, client, 'x', 'ann', days, 'Printer fix', directory=out)
            src.unlink()
        with mock.patch.object(hxrecshare, 'DIR', out):
            put('00000000000000a1', 'FS01', self.acme)
            put('00000000000000a2', 'DC01', self.beta)
            put('00000000000000a3', 'DC01', self.acme)   # shared before DC01 moved away from Acme
            self.assertEqual(self.call('/portal/recordings/00000000000000a1/meta')[0], 401)
            self.sign_in()
            st, d = self.call('/portal/api/recordings')
            self.assertEqual((st, [r['id'] for r in d['recordings']]), (200, ['00000000000000a1']))
            r = d['recordings'][0]
            self.assertEqual((r['host'], r['note'], r['duration']), ('FS01', 'Printer fix', 42))
            for hidden in ('client', 'client_name', 'shared_by', 'shared_at'):
                self.assertNotIn(hidden, r)
            st, meta = self.call('/portal/recordings/00000000000000a1/meta')
            self.assertEqual((st, meta['can_delete']), (200, False))
            st, data = self.call('/portal/recordings/00000000000000a1', raw=True)
            self.assertEqual((st, data), (200, raw))
            self.assertEqual(self.audit[-1][1:4], ('recording.view', 'jane@example.com', '198.51.100.7'))
            for sid in ('00000000000000a2', '00000000000000a3', '00000000000000ff', '../../etc/passwd'):
                self.assertEqual(self.call('/portal/recordings/%s' % sid, raw=True)[0], 404, sid)
            self.assertEqual(self.call('/portal/recordings/00000000000000a1', {})[0], 405)
            st, page = self.call('/portal/player.html', raw=True)
            self.assertEqual(st, 200)
            self.assertIn(b'data-portal="1"', page)
            self.assertIn("style-src 'self' 'unsafe-inline'", self.last.getheader('Content-Security-Policy'))
            for f in ('player.js', 'player.css', 'xterm.js', 'xterm.css'):
                self.assertEqual(self.call('/portal/' + f, raw=True)[0], 200, f)
            self.assertNotIn('unsafe-inline', self.last.getheader('Content-Security-Policy'))
            hxrecshare.unshare('00000000000000a1')
            self.assertEqual(self.call('/portal/recordings/00000000000000a1/meta')[0], 404)


class Wiring(unittest.TestCase):
    def test_settings_and_proxy(self):
        s = helpers.load_settings({'admin_networks': ['192.0.2.0/24']})
        self.assertTrue(s.portal_network('192.0.2.9'))           # empty: the administrator networks
        self.assertFalse(s.portal_network('198.51.100.1'))
        s = helpers.load_settings({'admin_networks': ['192.0.2.0/24'], 'portal_networks': ['0.0.0.0/0', '::/0']})
        self.assertTrue(s.portal_network('198.51.100.1') and s.portal_network('2001:db8::1'))
        self.assertFalse(s.admin_network('198.51.100.1'))
        with self.assertRaises(ValueError):
            helpers.load_settings({'portal_networks': ['198.51.100.1/24']})
        import npm_api
        conf = npm_api.render(ROOT / 'packaging' / 'npm', 'ops.example.com', '127.0.0.1', ['192.0.2.0/24'], ['192.0.2.0/24'], ['0.0.0.0/0'])
        block = conf[conf.index('location ^~ /portal/'):]
        block = block[:block.index('\n}')]
        self.assertIn('allow 0.0.0.0/0;', block)
        self.assertIn('proxy_pass http://127.0.0.1:8452;', block)
        self.assertNotIn('allow 0.0.0.0/0;', conf[:conf.index('location ^~ /portal/')])   # nothing else opens up
        conf = npm_api.render(ROOT / 'packaging' / 'npm', 'ops.example.com', '127.0.0.1', ['192.0.2.0/24'], ['192.0.2.0/24'])
        self.assertIn('allow 192.0.2.0/24;', conf[conf.index('location ^~ /portal/'):])

    def test_portal_networks_command(self):
        import hxnetworks
        self.assertEqual(hxnetworks.portal_networks('0.0.0.0/0, ::/0'), ['0.0.0.0/0', '::/0'])
        for bad in ('', 'nope', '198.51.100.1/24'):
            with self.assertRaises(hxnetworks.Invalid):
                hxnetworks.portal_networks(bad)

    def test_admin_only_and_console_files(self):
        self.assertEqual(hxrbac.classify('ops', '/api/portal', {'action': 'create'}), ('admin', []))
        src = (ROOT / 'src' / 'ops' / 'ops4.py').read_text()
        for f in ('mobile.html', 'mobile.js', 'mobile.css', 'mobile.webmanifest', 'portaladmin.js', 'portaladmin.css'):
            self.assertIn("'%s'" % f, src)
            self.assertTrue((ROOT / 'src' / 'ops' / 'web' / f).is_file(), f)
        self.assertIn("'/auth/?next=m'", src)
        self.assertIn("get('next')==='m'?'/m/':'/'", (ROOT / 'src' / 'identity' / 'identity.js').read_text())
        index = (ROOT / 'src' / 'ops' / 'web' / 'index.html').read_text()
        self.assertIn('data-tab="portal"', index)
        self.assertIn('id="portal-root"', index)
        m = json.loads((ROOT / 'src' / 'ops' / 'web' / 'mobile.webmanifest').read_text())
        self.assertEqual((m['start_url'], m['display']), ('/m/', 'standalone'))

    def test_mobile_app_only_uses_existing_guarded_routes(self):
        js = (ROOT / 'src' / 'ops' / 'web' / 'mobile.js').read_text()
        for route in ('/api/agent-fleet', '/api/incidents', '/updates/command/approvals/api/', '/auth/api/stepup', '/api/help', '/api/psa', '/updates/command/api/run'):
            self.assertIn(route, js)
        self.assertNotIn('innerHTML', js)
        self.assertNotIn('innerHTML', (ROOT / 'src' / 'ops' / 'portal' / 'web' / 'portal.js').read_text())


if __name__ == '__main__':
    unittest.main()
