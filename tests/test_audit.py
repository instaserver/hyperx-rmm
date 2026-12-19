"""The tamper-evident audit log (src/common/hxaudit.py): hash chain, writer socket, filters, CSV and secrets."""
import importlib, json, os, pathlib, sqlite3, sys, tempfile, threading, time, unittest
import helpers  # noqa: F401  (puts src/common on the path)


def fresh(tmp):
    os.environ['HX_AUDIT_DB'] = str(pathlib.Path(tmp) / 'audit.db')
    os.environ['HX_AUDIT_SOCKET'] = str(pathlib.Path(tmp) / 'audit.sock')
    sys.modules.pop('hxaudit', None)
    return importlib.import_module('hxaudit')


class Chain(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.A = fresh(self.tmp)
        self.c = self.A.connect(write=True)

    def tearDown(self):
        self.c.close()

    def add(self, n=5):
        for i in range(n):
            self.A.append(self.c, {'service': 'command', 'action': 'run.restart', 'actor': 'alice', 'client': '192.0.2.10',
                                   'target': 'FS01', 'detail': {'host': 'FS01', 'n': i}}, 'root')

    def test_intact_chain_verifies(self):
        self.add(5)
        r = self.A.verify(self.c)
        self.assertTrue(r['ok'], r)
        self.assertEqual(r['records'], 5)
        self.assertEqual(r['head']['seq'], 5)
        first = self.c.execute('SELECT prev FROM events WHERE seq=1').fetchone()[0]
        self.assertEqual(first, self.A.GENESIS)

    def test_database_refuses_update_and_delete(self):
        self.add(2)
        with self.assertRaises(sqlite3.DatabaseError):
            self.c.execute("UPDATE events SET actor='mallory' WHERE seq=1")
        with self.assertRaises(sqlite3.DatabaseError):
            self.c.execute('DELETE FROM events WHERE seq=2')

    def tamper(self, sql):
        self.c.executescript('DROP TRIGGER events_no_update; DROP TRIGGER events_no_delete;' + sql)

    def test_daily_check_alerts_only_when_broken(self):
        self.add(3)
        sent = []
        send = lambda subject, body, severity=None: sent.append((subject, body, severity)) or 'sent'
        self.assertEqual(self.A.verify_notify(self.A.verify(self.c), send=send), 0)
        self.assertEqual(sent, [])
        self.tamper("UPDATE events SET actor='mallory' WHERE seq=2;")
        self.assertEqual(self.A.verify_notify(self.A.verify(self.c), send=send), 1)
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0][2], 'critical')
        self.assertIn('changed', sent[0][1])

    def test_daily_check_is_installed(self):
        root = pathlib.Path(__file__).resolve().parent.parent
        timer = (root / 'packaging/systemd/hyperx-rmm-audit-verify.timer').read_text()
        self.assertIn('OnCalendar', timer)
        svc = (root / 'packaging/systemd/hyperx-rmm-audit-verify.service').read_text()
        self.assertIn('verify --notify', svc)
        for f in ('installer/provision.py', 'src/setup/setup.py'):
            self.assertIn('hyperx-rmm-audit-verify.timer', (root / f).read_text(), f)

    def test_changed_record_is_found(self):
        self.add(5)
        self.tamper("UPDATE events SET actor='mallory' WHERE seq=3;")
        r = self.A.verify(self.c)
        self.assertFalse(r['ok'])
        self.assertEqual(r['problem']['seq'], 3)
        self.assertIn('changed', r['problem']['reason'])

    def test_removed_record_is_found(self):
        self.add(5)
        self.tamper('DELETE FROM events WHERE seq=2;')
        r = self.A.verify(self.c)
        self.assertFalse(r['ok'])
        self.assertEqual(r['problem']['seq'], 2)

    def test_rehashed_chain_is_caught_by_checkpoints(self):
        self.add(5)
        cps = [(r['seq'], r['hash']) for r in self.c.execute('SELECT seq, hash FROM events')]
        # Rewrite record 2 and recompute every hash after it: the chain alone looks fine again.
        self.tamper("UPDATE events SET actor='mallory' WHERE seq=2;")
        prev = self.c.execute('SELECT hash FROM events WHERE seq=1').fetchone()[0]
        for r in self.c.execute('SELECT * FROM events WHERE seq>=2 ORDER BY seq').fetchall():
            h = self.A.digest(prev, {f: r[f] for f in self.A.FIELDS})
            self.c.execute('UPDATE events SET prev=?, hash=? WHERE seq=?', (prev, h, r['seq']))
            prev = h
        self.assertTrue(self.A.verify(self.c)['ok'])
        r = self.A.verify(self.c, cps)
        self.assertFalse(r['ok'])
        self.assertTrue(any('rewritten' in p for p in r['checkpoints']['problems']))

    def test_truncated_tail_is_caught_by_checkpoints(self):
        self.add(5)
        cps = [(5, self.c.execute('SELECT hash FROM events WHERE seq=5').fetchone()[0])]
        self.tamper('DELETE FROM events WHERE seq>=4;')
        r = self.A.verify(self.c, cps)
        self.assertIsNone(r['problem'])
        self.assertFalse(r['ok'])
        self.assertIn('removed from the end', r['checkpoints']['problems'][0])

    def test_filters_and_csv(self):
        self.add(3)
        self.A.append(self.c, {'service': 'identity', 'action': 'sign-in', 'actor': 'bob', 'result': 'failed'}, 'hxops-identity')
        rows, total = self.A.query(self.c, {'actor': 'bob'})
        self.assertEqual((len(rows), total), (1, 1))
        self.assertEqual(rows[0]['origin'], 'hxops-identity')
        rows, total = self.A.query(self.c, {'q': 'restart'})
        self.assertEqual(total, 3)
        rows, _ = self.A.query(self.c, {'result': 'failed', 'service': 'identity'})
        self.assertEqual(rows[0]['action'], 'sign-in')
        rows, _ = self.A.query(self.c, {'before': 3})
        self.assertEqual([r['seq'] for r in rows], [2, 1])
        self.assertEqual(self.A.query(self.c, {'q': '100%_'})[1], 0)
        self.assertEqual(self.A.facets(self.c)['actors'], ['alice', 'bob'])
        csv = self.A.csv_rows(self.A.query(self.c, {})[0])
        self.assertTrue(csv.startswith('seq,time_utc,service,recorded_by,user,'))
        self.assertEqual(len(csv.strip().split('\r\n')), 5)

    def test_csv_neutralises_formulas(self):
        self.A.append(self.c, {'service': 'command', 'action': 'run', 'actor': 'alice', 'target': '=HYPERLINK("x")'}, 'root')
        self.assertIn('"\'=HYPERLINK(""x"")"', self.A.csv_rows(self.A.query(self.c, {})[0]))


class Contents(unittest.TestCase):
    def setUp(self):
        self.A = fresh(tempfile.mkdtemp())

    def test_secrets_never_kept(self):
        d = self.A.summarize({'username': 'alice', 'password': 'x' * 20, 'token': 't', 'api_key': 'k', 'code': '123456',
                              'client_secret': 's', 'recovery': 'r', 'url': 'https://user:pw@nas.example.com/',
                              'body': 'Write-Host hello', 'hosts': ['FS01', 'WEB01'], 'nested': {'password': 'p', 'vmid': 101}})
        self.assertEqual(set(d), {'username', 'url', 'body', 'hosts', 'nested'})
        self.assertEqual(d['url'], 'https://nas.example.com/')
        self.assertTrue(d['body'].startswith('sha256:'))
        self.assertEqual(d['nested'], {'vmid': 101})

    def test_clean_rejects_bad_names_and_strips_control_characters(self):
        with self.assertRaises(ValueError):
            self.A.clean({'service': 'Bad Service', 'action': 'x'})
        with self.assertRaises(ValueError):
            self.A.clean({'service': 'ops', 'action': ''})
        r = self.A.clean({'service': 'ops', 'action': 'proxmox.snapshot', 'actor': 'al\nice', 'result': 'weird'})
        self.assertEqual((r['actor'], r['result']), ('al ice', 'ok'))

    def test_action_names(self):
        self.assertEqual(self.A.action_name('/updates/command/patches/api/approve', '/updates/command/'), 'patches.approve')
        self.assertEqual(self.A.action_name('/updates/api/install?x=1', '/updates/'), 'install')
        self.assertEqual(self.A.outcome(200), 'ok')
        self.assertEqual(self.A.outcome(403), 'refused')
        self.assertEqual(self.A.outcome(400), 'failed')
        self.assertEqual(self.A.outcome(None), 'error')

    def test_target(self):
        self.assertEqual(self.A.target_of({'hosts': ['A', 'B', 'C', 'D', 'E', 'F', 'G']}), 'A, B, C, D, E and 2 more')
        self.assertEqual(self.A.target_of({'host': 'FS01', 'name': 'x'}), 'FS01')
        self.assertEqual(self.A.target_of({'enabled': True}), '')


class Writer(unittest.TestCase):
    """The writer service and the client, over a real socket."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.A = fresh(self.tmp)
        self.A.DIRECT = False   # the tests may run as root: records must really go through the socket
        self.srv = self.A.Writer(self.A.SOCKET, self.A.DB)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self):
        self.srv.shutdown(); self.srv.server_close()

    def test_records_arrive_in_order_with_the_sender_account(self):
        self.assertEqual(self.A.record('command', 'run.reboot', 'alice', '192.0.2.10', 'FS01', wait=True), 2)
        for i in range(20):
            self.A.record('remote', 'session.start', 'bob', '192.0.2.11', 'WEB%02d' % i)
        self.A.flush(10)
        c = self.A.connect()
        rows, total = self.A.query(c, {})
        self.assertEqual(total, 22)               # writer.start + 21
        self.assertEqual(rows[-1]['action'], 'writer.start')
        self.assertEqual([r['target'] for r in rows[:20]][::-1], ['WEB%02d' % i for i in range(20)])
        import pwd
        self.assertEqual(rows[0]['origin'], pwd.getpwuid(os.geteuid()).pw_name)
        self.assertTrue(self.A.verify(c)['ok'])

    def test_invalid_record_is_refused(self):
        import socket
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as s:
            s.connect(self.A.SOCKET); s.send(b'{"service":"BAD SERVICE","action":"x"}')
            self.assertIn('error', json.loads(s.recv(4096)))

    def test_unreachable_writer_goes_to_the_journal(self):
        self.srv.shutdown(); self.srv.server_close(); os.unlink(self.A.SOCKET)
        self.srv = type('S', (), {'shutdown': lambda s: None, 'server_close': lambda s: None})()
        os.environ['HX_AUDIT_DB'] = os.path.join(self.tmp, 'missing.db')
        A = fresh(self.tmp + '/none')
        A.DIRECT = False
        import io, contextlib
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertIsNone(A.record('ops', 'proxmox.snapshot', 'alice', wait=True))
        self.assertIn('HXAUDIT-UNSENT', err.getvalue())


if __name__ == '__main__':
    unittest.main()
