"""HyperX Help (HX HELP 1.0.0): help requests from the end-user app, the receiver, the help store and sync, the
dashboard wiring and the agents' drop-folder pickup."""
import base64, importlib.util, json, os, pathlib, re, subprocess, sys, tempfile, unittest
from unittest import mock
from helpers import ROOT
import hxhelp, hxrbac

sys.path.insert(0, str(ROOT / 'src/ops/sentinel'))
ME = 'helpdesk @ 192.0.2.10'
NOW = 1.8e9
SID = 'S-1-5-21-1000-2000-3000-1104'
JPEG = b'\xff\xd8\xff\xe0' + b'\x00' * 200


def load(rel, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m


p = load('src/ops/sentinel/protocol.py', 'protocol_help')


def report(**kw):
    d = dict(mode='help', host='FS01', kind='windows', version='1.3.0', id='a' * 32, sampled=NOW, user='EXAMPLE\\alice', sid=SID,
             subject='Printer  does not print', message='Since this morning.\r\nError 0x0000011b', urgency='high',
             contact={'phone': '+1 555 0100', 'email': 'alice@example.com'},
             device={'os': 'Windows 11 Pro 26100', 'ip': ['192.0.2.20'], 'uptime': 3600, 'session': 'Console'},
             screenshot={'type': 'jpeg', 'data': base64.b64encode(JPEG).decode()})
    d.update(kw)
    return d


class Receiver(unittest.TestCase):
    def test_valid_request(self):
        d = p.validate(report(), 'FS01', 'windows', NOW)
        self.assertEqual((d['mode'], d['subject'], d['message'], d['urgency'], d['contact']['email'], d['device']['ip']),
                         ('help', 'Printer does not print', 'Since this morning.\nError 0x0000011b', 'high', 'alice@example.com', ['192.0.2.20']))
        self.assertEqual(d['screenshot']['type'], 'jpeg')

    def test_refuses_bad_requests(self):
        bad = [dict(id='x'), dict(sid='uid:1000'), dict(subject=''), dict(subject='x' * 121), dict(urgency='panic'),
               dict(contact={'email': 'not an address'}), dict(contact={'fax': '1'}), dict(message='a\x00b'),
               dict(screenshot={'type': 'jpeg', 'data': base64.b64encode(b'<svg/>').decode()}),
               dict(screenshot={'type': 'gif', 'data': ''}), dict(sampled=NOW + 3600)]
        for kw in bad:
            with self.assertRaises((ValueError, TypeError), msg=kw):
                p.validate(report(**kw), 'FS01', 'windows', NOW)
        with self.assertRaises(ValueError):   # a Linux agent names accounts by uid, Windows by SID
            p.validate(report(kind='linux', host='WEB01'), 'WEB01', 'linux', NOW)
        self.assertEqual(p.validate(report(kind='linux', host='WEB01', sid='uid:1000', screenshot=None), 'WEB01', 'linux', NOW)['sid'], 'uid:1000')
        with self.assertRaises(ValueError):   # identity comes from the forced command
            p.validate(report(), 'DC01', 'windows', NOW)

    def test_bad_device_details_are_dropped(self):
        d = p.validate(report(device={'os': 'x\x07', 'ip': ['192.0.2.1', '<b>'], 'uptime': -1}), 'FS01', 'windows', NOW)
        self.assertEqual(d['device'], {'ip': ['192.0.2.1']})

    def test_inbox_one_file_per_request_and_a_cap(self):
        home = pathlib.Path(tempfile.mkdtemp())
        with mock.patch.multiple(p, HELP_INBOX=home / 'help', locked=mock.MagicMock(), registry=lambda: ([], {'FS01': {'kind': 'windows'}}, [])):
            (home / 'help').mkdir()
            p.receive(report(), 'FS01', 'windows', NOW)
            p.receive(report(), 'FS01', 'windows', NOW)   # the same request again: accepted once
            self.assertEqual([x.name for x in (home / 'help').iterdir()], ['FS01.' + 'a' * 32 + '.json'])
            for i in range(p.HELP_PENDING - 1):
                p.receive(report(id='%032x' % (i + 1)), 'FS01', 'windows', NOW)
            with self.assertRaises(ValueError):
                p.receive(report(id='f' * 32), 'FS01', 'windows', NOW)

    def test_status_answer(self):
        home = pathlib.Path(tempfile.mkdtemp())
        with mock.patch.multiple(p, HELP_OUT=home, registry=lambda: ([], {'FS01': {'kind': 'windows'}}, [])):
            self.assertEqual(p.help_status('FS01', 'windows'), {'schema': 1, 'enabled': False})
            (home / 'FS01.json').write_text('{"schema":1,"enabled":true}')
            self.assertTrue(p.help_status('FS01', 'windows')['enabled'])
            with self.assertRaises(ValueError):
                p.help_status('FS01', 'linux')
        recv = (ROOT / 'src/ops/sentinel/receiver.py').read_text()
        self.assertIn("r.get('mode')=='help_status'", recv)


class Store(unittest.TestCase):
    def setUp(self):
        d = pathlib.Path(tempfile.mkdtemp())
        self.patch = mock.patch.multiple(hxhelp, DB=d / 'help' / 'help.sqlite3', INBOX=d / 'inbox' / 'help', OUT=d / 'out',
                                         AUTH=d / 'authorized_keys')
        self.patch.start()
        hxhelp.INBOX.mkdir(parents=True)
        hxhelp.AUTH.write_text(''.join('restrict,command="/usr/bin/python3 /opt/hyperx-rmm/ops/sentinel/receiver.py report %s %s" ssh-ed25519 AAAA sentinel-agent\n' % x
                                       for x in (('FS01', 'windows'), ('WEB01', 'linux'))))
        self.sent, self.events, self.tickets = [], [], []

    def tearDown(self):
        self.patch.stop()

    def drop(self, **kw):
        d = p.validate(report(**kw), kw.get('host', 'FS01'), kw.get('kind', 'windows'), NOW)
        (hxhelp.INBOX / ('%s.%s.json' % (d['host'], d['id']))).write_text(json.dumps(d))
        return d['id']

    def sync(self, now=NOW + 10):
        new = hxhelp.ingest(now)
        hxhelp.announce(now, send=lambda *a: self.sent.append(a), emit=lambda *a: self.events.append(a),
                        ticket=lambda r, body: self.tickets.append(r['id']) or {'id': 'OPS-%d' % len(self.tickets), 'url': 'https://example.atlassian.net/browse/OPS-1'})
        hxhelp.publish(now)
        return new

    def test_empty_store_reads_without_a_file(self):
        s = hxhelp.snapshot()
        self.assertEqual((s['requests'], s['settings']['enabled']), ([], False))
        self.assertFalse(hxhelp.DB.exists())

    def test_request_flow(self):
        rid = self.drop()
        self.assertEqual(self.sync(), [rid])
        self.assertEqual(list(hxhelp.INBOX.iterdir()), [])                     # taken from the inbox
        (subject, body, severity), = self.sent
        self.assertIn('EXAMPLE\\alice on FS01', subject)
        self.assertIn('Error 0x0000011b', body)
        self.assertEqual(severity, 'critical')                                  # high urgency
        self.assertEqual(self.events[0][0], 'help.requested')
        self.assertEqual(self.tickets, [])                                      # tickets are off by default
        r = hxhelp.snapshot()['requests'][0]
        self.assertEqual((r['state'], r['screenshot'], r['user']), ('new', 'jpeg', 'EXAMPLE\\alice'))
        self.assertEqual(hxhelp.screenshot(rid, 'FS01'), ('image/jpeg', JPEG))
        with self.assertRaises(hxhelp.Error):
            hxhelp.screenshot(rid, 'DC01')                                      # the device must match
        self.sync()
        self.assertEqual(len(self.sent), 1)                                     # announced once

        hxhelp.apply('note', {'id': rid, 'text': 'Driver issue, see KB'}, ME, now=NOW + 11)
        hxhelp.apply('reply', {'id': rid, 'text': 'We are on it.\nPlease restart the spooler.'}, ME, now=NOW + 12)
        r = hxhelp.snapshot()['requests'][0]
        self.assertEqual((r['state'], r['assignee']), ('open', 'helpdesk'))
        self.assertEqual([m['kind'] for m in r['messages']], ['event', 'note', 'reply', 'event'])

        # What the app on FS01 shows: settings once turned on, the reply, never the internal note.
        hxhelp.publish(NOW + 20)
        self.assertEqual(json.loads((hxhelp.OUT / 'FS01.json').read_text())['enabled'], False)
        hxhelp.apply('settings', {'settings': {'enabled': True, 'company': 'Example Ltd', 'email': 'help@example.com'}}, ME)
        hxhelp.publish(NOW + 30)
        v = json.loads((hxhelp.OUT / 'FS01.json').read_text())
        self.assertEqual(v['settings']['company'], 'Example Ltd')
        q, = v['requests']
        self.assertEqual((q['sid'], q['state_label'], [m['text'] for m in q['replies']]), (SID, 'In progress', ['We are on it.\nPlease restart the spooler.']))
        self.assertNotIn('Driver issue', json.dumps(v))
        self.assertEqual(json.loads((hxhelp.OUT / 'WEB01.json').read_text())['requests'], [])   # per device

        hxhelp.apply('state', {'id': rid, 'state': 'resolved'}, ME)
        hxhelp.apply('assign', {'id': rid, 'to': ''}, ME)
        hxhelp.apply('delete_screenshot', {'id': rid}, ME)
        r = hxhelp.snapshot()['requests'][0]
        self.assertEqual((r['state'], r['assignee'], r['screenshot']), ('resolved', '', None))
        hxhelp.apply('delete', {'id': rid}, ME)
        self.assertEqual(hxhelp.snapshot()['requests'], [])

    def test_tickets(self):
        hxhelp.apply('settings', {'settings': {'ticket': True}}, ME)
        rid = self.drop()
        self.sync()
        self.assertEqual(self.tickets, [rid])
        r = hxhelp.snapshot()['requests'][0]
        self.assertEqual(r['ticket']['id'], 'OPS-1')
        with self.assertRaises(hxhelp.Error):
            hxhelp.apply('ticket', {'id': rid}, ME)                             # one ticket per request
        other = self.drop(id='b' * 32)
        hxhelp.apply('settings', {'settings': {'ticket': False}}, ME)
        self.sync()
        hxhelp.apply('ticket', {'id': other}, ME)                               # by hand
        self.sync()
        self.assertEqual(self.tickets, [rid, other])

    def test_ticket_failure_is_shown(self):
        rid = self.drop()
        self.sync()
        hxhelp.apply('ticket', {'id': rid}, ME)

        def fail(r, body):
            raise hxhelp.Error('Ticketing is not set up (Integrations > Ticketing)')
        hxhelp.announce(NOW + 20, send=lambda *a: None, emit=lambda *a: None, ticket=fail)
        r = hxhelp.snapshot()['requests'][0]
        self.assertEqual((r['ticket'], r['ticket_wanted'], r['ticket_error']), (None, False, 'Ticketing is not set up (Integrations > Ticketing)'))

    def test_notices_are_limited_per_device(self):
        for i in range(hxhelp.NOTIFY_PER_HOUR + 3):
            self.drop(id='%032x' % (i + 1))
        self.sync()
        self.assertEqual(len(self.sent), hxhelp.NOTIFY_PER_HOUR)
        self.assertEqual(len(hxhelp.snapshot()['requests']), hxhelp.NOTIFY_PER_HOUR + 3)   # all kept

    def test_bad_inbox_files_are_dropped(self):
        (hxhelp.INBOX / 'FS01.nope.json').write_text('{}')
        (hxhelp.INBOX / ('FS01.' + 'c' * 32 + '.json')).write_text('not json')
        (hxhelp.INBOX / ('DC01.' + 'a' * 32 + '.json')).write_text(json.dumps(p.validate(report(), 'FS01', 'windows', NOW)))  # name mismatch
        with mock.patch('sys.stderr'):
            self.assertEqual(self.sync(), [])
        self.assertEqual(list(hxhelp.INBOX.iterdir()), [])

    def test_unenrolled_devices_lose_their_view(self):
        hxhelp.publish(NOW)
        (hxhelp.OUT / 'OLD01.json').write_text('{}')
        hxhelp.publish(NOW + 1)
        self.assertEqual(sorted(x.name for x in hxhelp.OUT.iterdir()), ['FS01.json', 'WEB01.json'])

    def test_retention(self):
        rid = self.drop()
        self.sync()
        hxhelp.apply('state', {'id': rid, 'state': 'resolved'}, ME, now=NOW + 20)
        hxhelp.expire(NOW + 31 * 86400)
        self.assertIsNone(hxhelp.snapshot()['requests'][0]['screenshot'])     # screenshots go after 30 days
        hxhelp.expire(NOW + 181 * 86400)
        self.assertEqual(hxhelp.snapshot()['requests'], [])                    # resolved requests after 180

    def test_refuses_bad_changes(self):
        rid = self.drop()
        self.sync()
        for action, d in (('reply', {'id': rid, 'text': ''}), ('reply', {'id': rid, 'text': 'x' * 4001}), ('state', {'id': rid, 'state': 'gone'}),
                          ('assign', {'id': rid, 'to': 'bob'}), ('nope', {'id': rid}), ('reply', {'id': 'f' * 32, 'text': 'x'}),
                          ('settings', {'settings': {'url': 'http://example.com'}}), ('settings', {'settings': {'retention_days': 1}}),
                          ('settings', {'settings': {'enabled': 'yes'}}), ('settings', {'settings': {'email': 'nope'}})):
            with self.assertRaises(hxhelp.Error, msg=(action, d)):
                hxhelp.apply(action, d, ME)

    def test_cli(self):
        self.drop()
        self.sync()
        import contextlib, io
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            hxhelp.main(['hxhelp.py', 'list'])
        self.assertIn('Printer does not print', out.getvalue())


class Wiring(unittest.TestCase):
    def test_roles(self):
        with mock.patch.object(hxhelp, 'request_host', return_value='FS01'):
            self.assertEqual(hxrbac.classify('ops', '/api/help', {'action': 'reply', 'id': 'a' * 32}), ('helpdesk', ['FS01']))
        self.assertEqual(hxrbac.classify('ops', '/api/help', {'action': 'settings'}), ('settings', []))
        self.assertEqual(hxrbac.PERMISSIONS['helpdesk'][1], 'device')        # a role limited to clients can answer its clients

    def test_dashboard(self):
        ops = (ROOT / 'src/ops/ops4.py').read_text()
        index = (ROOT / 'src/ops/web/index.html').read_text()
        for f in ('help.js', 'help.css'):
            self.assertIn("FILES['/%s']" % f, ops)
            self.assertIn('/%s?v=' % f, index)
        self.assertIn('data-tab="help"', index)
        self.assertIn('<section id="help" class="page"', index)
        self.assertIn("'/api/help/screenshot':'host'", ops)
        js = (ROOT / 'src/ops/web/help.js').read_text()
        self.assertNotIn('innerHTML', js)                                       # text from devices is only ever text

    def test_packaging(self):
        import provision
        self.assertIn('hxops-help', provision.GROUPS)
        self.assertEqual(provision.DIRS[provision.VAR / 'help'], ('root', 'hxops-help', 0o2770))
        self.assertEqual(provision.DIRS[pathlib.Path('/var/lib/hxsentinel/inbox/help')], ('hxsentinel', 'hxsentinel', 0o700))
        self.assertIn('hyperx-rmm-help.timer', provision.SERVICES)
        unit = (ROOT / 'packaging/systemd/hyperx-rmm-ops.service').read_text()
        self.assertIn('hxops-help', unit)
        self.assertIn('ReadWritePaths=/var/lib/hyperx-rmm/help', unit)
        import hxwebhooks
        self.assertIn('help.requested', hxwebhooks.EVENTS)

    def test_payload_carries_the_apps(self):
        pp = (ROOT / 'src/agent-release/prepare_payload.py').read_text()
        for name, key, app in (('linux-agent.py', '__HX_HELP_LINUX_B64__', 'linux-help.py'), ('windows-agent.ps1', '__HX_HELP_WINDOWS_B64__', 'windows-help.ps1')):
            self.assertEqual((ROOT / 'src/agent-release' / name).read_text().count(key), 1)
            self.assertIn("('%s', '%s')" % (key, app), pp)
        compile((ROOT / 'src/agent-release/linux-help.py').read_text(), 'linux-help.py', 'exec')


def linux_agent():
    g = {'__name__': 'agent_help_test'}
    exec(compile((ROOT / 'src/agent-release/linux-agent.py').read_text(), 'linux-agent.py', 'exec'), g)
    return g


@unittest.skipUnless(os.geteuid() == 0, 'needs root to hand files to another account')
class LinuxAgent(unittest.TestCase):
    def setUp(self):
        self.g = linux_agent()
        self.d = pathlib.Path(tempfile.mkdtemp())
        os.chmod(self.d, 0o755)
        self.g['HELP_DIR'] = self.d / 'help'
        self.g['HELP_APP'] = self.d / 'app'
        self.g['HELP_DESKTOP'] = self.d / 'apps' / 'hyperx-help.desktop'
        self.g['BASE'] = self.d
        self.reports = []
        self.g['send'] = lambda key, r: self.reports.append(r)

    def test_install_collect_publish_remove(self):
        g = self.g
        g['help_install']({'company': 'Example Ltd', 'screenshots': True})
        out = g['HELP_DIR'] / 'outbox'
        self.assertEqual(oct(out.stat().st_mode & 0o7777), '0o1733')
        self.assertEqual(json.loads((g['HELP_DIR'] / 'settings.json').read_text())['company'], 'Example Ltd')
        req = out / ('d' * 32 + '.json')
        req.write_text(json.dumps({'subject': 'VPN drops', 'message': 'every hour', 'urgency': 'low', 'contact': {'email': 'bob@example.com'},
                                   'screenshot': {'type': 'png', 'data': base64.b64encode(b'\x89PNG\r\n\x1a\n').decode()}}))
        os.chown(req, 1234, 1234)
        (out / ('refresh-' + 'e' * 32 + '.json')).write_text('{}')
        (out / 'junk.txt').write_text('x')
        self.assertTrue(g['help_collect']('key', {'screenshots': True}))
        r, = self.reports
        self.assertEqual((r['mode'], r['sid'], r['subject'], r['urgency'], r['contact'], r['screenshot']['type']),
                         ('help', 'uid:1234', 'VPN drops', 'low', {'email': 'bob@example.com'}, 'png'))
        self.assertRegex(r['id'], r'^[0-9a-f]{32}$')
        self.assertEqual(sorted(os.listdir(out)), [])
        # a file with two names (a hard link) is never read
        target = self.d / 'secret.json'
        target.write_text('{"subject":"x"}')
        os.link(target, out / ('f' * 32 + '.json'))
        g['help_collect']('key', {})
        self.assertEqual(len(self.reports), 1)
        g['help_publish']({'published': 1, 'requests': [{'id': 'a' * 32, 'sid': 'uid:1234', 'subject': 'VPN drops', 'replies': []},
                                                        {'id': 'b' * 32, 'sid': 'uid:999', 'subject': 'Other', 'replies': []},
                                                        {'id': 'c' * 32, 'sid': SID, 'subject': 'Windows', 'replies': []}]})
        mine = g['HELP_DIR'] / 'status' / '1234.json'
        self.assertEqual((mine.stat().st_uid, oct(mine.stat().st_mode & 0o777)), (1234, '0o400'))
        self.assertEqual([x['subject'] for x in json.loads(mine.read_text())['requests']], ['VPN drops'])
        self.assertEqual(sorted(x.name for x in (g['HELP_DIR'] / 'status').iterdir()), ['1234.json', '999.json'])
        g['help_remove']()
        self.assertFalse(g['HELP_DIR'].exists())


class Consent(unittest.TestCase):
    def test_policy_has_windows_terminal(self):
        sys.path.insert(0, str(ROOT / 'src/remote'))
        import session_policy as P
        self.assertFalse(P.defaults()['consent']['windows_terminal'])
        d = pathlib.Path(tempfile.mkdtemp()) / 'missing.json'
        self.assertIsNone(P.consent('windows_terminal', d))
        self.assertEqual(P.validate({'consent': {'windows_terminal': True}})['consent']['windows_terminal'], True)
        bad = pathlib.Path(tempfile.mkdtemp()) / 'sessions.json'
        bad.write_text('{"consent": "x"}')
        self.assertIsNotNone(P.consent('windows_terminal', bad))       # a broken policy asks everywhere

    def test_wiring(self):
        cmd = (ROOT / 'src/command/command.py').read_text()
        self.assertIn("kind in ('linux','windows') and bool(CONSENT_WIRE.fullmatch(action))", cmd)
        broker = (ROOT / 'src/remote/broker.py').read_text()
        self.assertIn("session_policy.consent('linux_terminal' if lin else 'windows_terminal')", broker)
        agent = (ROOT / 'src/agent-release/windows-agent.ps1').read_text()
        self.assertIn("'^consent_ask:[1-9][0-9]:[01]:[a-z][a-z0-9_.-]{1,31}$'", agent)
        self.assertIn("$owner -ceq $sid", agent)                         # only the asked person's own file answers
        app = (ROOT / 'src/agent-release/windows-help.ps1').read_text()
        self.assertIn('$f.AcceptButton=$deny', app)                      # Enter never allows
        self.assertIn('windows-terminal', (ROOT / 'packaging/bin/hxremote-session').read_text())


class Agents(unittest.TestCase):
    def test_windows_agent(self):
        s = (ROOT / 'src/agent-release/windows-agent.ps1').read_text()
        self.assertIn("Invoke-HxHelpCycle ([string]$r.version)", s)
        self.assertIn("GetOwner([Security.Principal.SecurityIdentifier])", s)       # the account comes from the file's owner
        self.assertIn("'CreateFiles,Synchronize' 'None' 'None'", s)                 # Users may add files, not list or read them
        app = (ROOT / 'src/agent-release/windows-help.ps1').read_text()
        self.assertNotIn('GetNewClosure', app)
        self.assertNotIn('Invoke-Expression', app)

    def test_linux_agent_calls_the_cycle(self):
        s = (ROOT / 'src/agent-release/linux-agent.py').read_text()
        self.assertIn('help_cycle(key)', s)
        self.assertIn('st.st_nlink!=1', s)


if __name__ == '__main__':
    unittest.main()


class BuiltinTickets(unittest.TestCase):
    """HX HELP 1.1: with no ticketing integration, Open ticket opens one on Workspace › Tickets."""
    def setUp(self):
        import hxclients, hxgroups, hxpsa
        self.hxpsa = hxpsa
        d = pathlib.Path(tempfile.mkdtemp())
        self.patches = [mock.patch.object(hxgroups, 'DB', d / 'groups.sqlite3'), mock.patch.object(hxgroups, 'FLEET', d / 'fleet.json'),
                        mock.patch.object(hxpsa, 'DB', d / 'psa' / 'psa.sqlite3')]
        for x in self.patches:
            x.start()
        hxgroups.FLEET.write_text(json.dumps({'schema': 1, 'agents': [{'name': n, 'kind': 'windows', 'os': ''} for n in ('FS01', 'WEB01')]}))
        acme = hxclients.apply('client_save', {'name': 'Acme'}, 'ann')['id']
        hxclients.apply('assign', {'hosts': ['FS01'], 'client': acme}, 'ann')

    def tearDown(self):
        for x in self.patches:
            x.stop()

    def row(self, host='FS01'):
        return {'id': 'a' * 32, 'host': host, 'user': 'EXAMPLE\\alice', 'subject': 'Printer  does not print', 'urgency': 'high'}

    def test_opens_a_builtin_ticket(self):
        with mock.patch.dict(sys.modules, {'ticketing': None}):          # no ticketing integration installed
            t = hxhelp._ticket(self.row(), 'Since this morning.')
        self.assertEqual(t['url'], '#tickets')
        tk = self.hxpsa.snapshot(status='all')['tickets']
        self.assertEqual(len(tk), 1)
        self.assertEqual((tk[0]['device'], tk[0]['priority'], tk[0]['subject']), ('FS01', 'high', 'Help: Printer does not print (EXAMPLE\\alice)'))
        self.assertEqual(t['id'], 'Ticket %s' % tk[0]['id'])

    def test_device_without_a_client_goes_to_the_default_client(self):
        with mock.patch.dict(sys.modules, {'ticketing': None}):
            hxhelp._ticket(dict(self.row('WEB01'), urgency='low'), 'x')
        tk = self.hxpsa.snapshot(status='all')['tickets']
        self.assertEqual((tk[0]['device'], tk[0]['priority']), ('WEB01', 'low'))

    def test_service_may_write_tickets(self):
        self.assertIn('-/var/lib/hyperx-rmm/psa', (ROOT / 'packaging/systemd/hyperx-rmm-help.service').read_text())
