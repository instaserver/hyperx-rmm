"""Scheduled reports (src/common/hxreports.py), the PDF writer (hxpdf) and their dashboard wiring."""
import csv, datetime, io, json, pathlib, re, sqlite3, tempfile, time, unittest, zipfile, zlib
from helpers import ROOT
import hxgroups, hxnotify, hxpdf, hxreports

ME = 'admin @ 192.0.2.10'
NOW = datetime.datetime(2026, 12, 16, 12, 0, tzinfo=datetime.timezone.utc).timestamp()
UTC = datetime.timezone.utc


def fixtures(ops, now=NOW):
    w = lambda name, d: (ops / name).write_text(json.dumps(d))
    w('agent-fleet.json', {'agents': [
        {'name': 'FS01', 'kind': 'windows', 'os': 'Windows Server 2022', 'enrolled': True, 'status': 'online', 'last_seen': now},
        {'name': 'WEB01', 'kind': 'linux', 'os': 'Debian 13', 'enrolled': True, 'status': 'offline', 'last_seen': now - 9000}]})
    w('compliance.json', {'sampled': now, 'updates': [
        {'name': 'FS01', 'kind': 'windows', 'level': 'warning', 'status': 'Updates available', 'pending': 2, 'reboot': True,
         'sampled': now - 3600, 'items': ['=HYPERLINK("x")', 'KB5050002']},
        {'name': 'WEB01', 'kind': 'linux', 'level': 'healthy', 'status': 'No pending updates', 'pending': 0, 'reboot': False, 'sampled': now}],
        'backups': {'available': True, 'notes': [], 'rows': [
            {'name': 'FS01', 'vmid': 101, 'node': 'PVE01', 'last': now - 7200, 'age_hours': 2, 'storage': 'pbs', 'level': 'healthy', 'status': 'Current', 'verification': 'Verified'},
            {'name': 'APP02', 'vmid': 102, 'node': 'PVE01', 'last': None, 'age_hours': None, 'storage': None, 'level': 'critical', 'status': 'No completed PBS backup', 'verification': '—'}],
            'failed': [{'node': 'PVE01', 'guest': '102', 'time': now - 86400, 'status': 'job errors'},
                       {'node': 'PVE01', 'guest': '101', 'time': now - 20 * 86400, 'status': 'old'}]}})
    w('vulnerabilities.json', {'enabled': True, 'cves': [
        {'cve': 'CVE-2026-0001', 'level': 'critical', 'kev': {'due': '2026-12-01'}, 'cvss': 9.8, 'epss': 0.5, 'hosts': [
            {'host': 'FS01', 'package': 'Windows', 'installed': '10.0.20348.1', 'fixed': '10.0.20348.9', 'first_seen': now - 20 * 86400,
             'due': now - 13 * 86400, 'overdue': True, 'accepted': None}]},
        {'cve': 'CVE-2026-0002', 'level': 'medium', 'hosts': [
            {'host': 'WEB01', 'package': 'openssl', 'installed': '3.0.1', 'fixed': '3.0.2', 'first_seen': now - 2 * 86400, 'due': now + 80 * 86400,
             'overdue': False, 'accepted': {'until': now + 30 * 86400, 'by': 'admin', 'reason': 'Not exposed'}}]}],
        'hosts': {'FS01': {'score': 40, 'risk': 'high', 'open': 1, 'critical': 1, 'high': 0, 'kev': 1, 'overdue': 1, 'fixable': 1}},
        'resolved': [{'host': 'FS01', 'cve': 'CVE-2025-1', 'first_seen': now - 10 * 86400, 'resolved_at': now - 86400},
                     {'host': 'WEB01', 'cve': 'CVE-2025-2', 'first_seen': now - 5 * 86400, 'resolved_at': now - 2 * 86400}]})
    w('inventory.json', {'hosts': [
        {'name': 'FS01', 'kind': 'windows', 'os': 'Windows Server 2022 Standard', 'packages': 120, 'received': now,
         'hardware': {'vendor': 'Example', 'model': 'VM', 'serial': 'X1', 'cpu': 'Xeon', 'cores': 4, 'memory_mb': 16384}},
        {'name': 'WEB01', 'kind': 'linux', 'os': 'Debian 13', 'packages': 800, 'received': now, 'hardware': {}}]})
    w('posture.json', {'hosts': [{'name': 'FS01', 'kind': 'windows', 'os': 'Windows Server 2022', 'state': 'current', 'level': 'warning', 'sampled': now,
                                  'checks': {'antivirus': {'level': 'healthy', 'text': 'Defender on'}, 'firewall': {'level': 'warning', 'text': 'Public profile off'}}}]})
    w('sentinel.json', {'hosts': [{'name': 'FS01', 'kind': 'windows', 'status': 'online', 'uptime': 3 * 86400, 'age': 20}],
                        'probes': [{'name': 'Intranet', 'kind': 'http', 'target': 'https://intranet.example.com', 'status': 'HTTP 200', 'uptime': {'7': 99.5, '30': 99.9}}]})
    con = sqlite3.connect(ops / 'history.sqlite3')
    con.execute('CREATE TABLE metrics(ts INTEGER, name TEXT, metric TEXT, value REAL)')
    con.executemany('INSERT INTO metrics VALUES(?,?,?,?)', [(int(now) - i * 60, 'FS01', 'cpu', 5) for i in range(1, 7 * 1440 + 1) if i % 4])
    con.commit(); con.close()


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        (self.dir / 'ops').mkdir()
        fixtures(self.dir / 'ops')
        hxreports.DB = self.dir / 'reports.sqlite3'
        hxreports.OPS = self.dir / 'ops'
        hxreports.VULN_DB = self.dir / 'missing.db'
        hxgroups.DB = self.dir / 'groups.sqlite3'
        hxgroups.FLEET = self.dir / 'ops' / 'agent-fleet.json'

    def schedule(self, **kw):
        s = dict(name='Weekly patch', kinds=['patch'], formats=['pdf', 'csv'], frequency='weekly', weekday=0, at='07:00', recipients='ops@example.com')
        s.update(kw)
        return hxreports.apply('save', {'schedule': s}, ME)['id']


class Schedules(Base):
    def test_empty_store_reads_without_a_file(self):
        self.assertEqual(hxreports.snapshot()['schedules'], [])
        self.assertFalse(hxreports.DB.exists())

    def test_save_change_pause_delete(self):
        sid = self.schedule()
        s = hxreports.schedules()[0]
        self.assertEqual((s['kinds'], s['formats'], s['recipients'], s['enabled']), (['patch'], ['pdf', 'csv'], ['ops@example.com'], True))
        hxreports.apply('save', {'id': sid, 'schedule': dict(name='Monthly all', kinds=['uptime', 'patch'], formats=['csv'], frequency='monthly', monthday=3, at='06:30')}, ME)
        s = hxreports.schedules()[0]
        self.assertEqual((s['name'], s['kinds'], s['monthday'], s['recipients']), ('Monthly all', ['patch', 'uptime'], 3, []))
        hxreports.apply('enable', {'id': sid, 'enabled': False}, ME)
        self.assertFalse(hxreports.schedules()[0]['enabled'])
        hxreports.apply('send_now', {'id': sid}, ME)
        self.assertTrue(hxreports.schedules()[0]['send_now'])
        hxreports.apply('delete', {'id': sid}, ME)
        self.assertEqual(hxreports.schedules(), [])
        self.assertEqual(len(hxreports.snapshot()['changes']), 5)

    def test_validation(self):
        bad = [dict(name=''), dict(kinds=[]), dict(kinds=['payroll']), dict(formats=['docx']), dict(frequency='daily'),
               dict(weekday=7), dict(frequency='monthly', monthday=31), dict(at='7am'), dict(recipients='not-an-address'),
               dict(recipients=['a%d@example.com' % i for i in range(21)]), dict(group=999)]
        for b in bad:
            with self.subTest(b), self.assertRaises(hxreports.Error):
                self.schedule(**b)
        self.schedule()
        with self.assertRaises(hxreports.Error):
            self.schedule(name='weekly  PATCH')        # names are unique, case and spaces ignored

    def test_group_scope_is_stored(self):
        gid = hxgroups.apply('group_save', {'name': 'Site A', 'kind': 'static', 'members': ['FS01']}, ME)['id']
        self.schedule(group=gid)
        s = hxreports.schedules()[0]
        self.assertEqual((s['group_id'], s['group_name']), (gid, 'Site A'))
        self.assertEqual(hxreports.snapshot()['groups'], [{'id': gid, 'name': 'Site A', 'count': 1}])


class Timing(unittest.TestCase):
    def test_weekly_and_monthly_next_run(self):
        wed = datetime.datetime(2026, 12, 16, 12, 0, tzinfo=UTC).timestamp()
        nxt = hxreports.next_run({'frequency': 'weekly', 'weekday': 0, 'at': '07:00'}, wed, UTC)
        self.assertEqual(datetime.datetime.fromtimestamp(nxt, UTC), datetime.datetime(2026, 12, 21, 7, 0, tzinfo=UTC))
        same = hxreports.next_run({'frequency': 'weekly', 'weekday': 2, 'at': '13:00'}, wed, UTC)
        self.assertEqual(datetime.datetime.fromtimestamp(same, UTC), datetime.datetime(2026, 12, 16, 13, 0, tzinfo=UTC))
        nxt = hxreports.next_run({'frequency': 'monthly', 'monthday': 1, 'at': '07:00'}, wed, UTC)
        self.assertEqual(datetime.datetime.fromtimestamp(nxt, UTC), datetime.datetime(2027, 1, 1, 7, 0, tzinfo=UTC))

    def test_time_zone(self):
        tz = hxnotify._zone('Europe/London')
        if tz is None:
            self.skipTest('no time zone data')
        summer = datetime.datetime(2026, 7, 1, tzinfo=UTC).timestamp()
        nxt = hxreports.next_run({'frequency': 'monthly', 'monthday': 2, 'at': '07:00'}, summer, tz)
        self.assertEqual(datetime.datetime.fromtimestamp(nxt, UTC), datetime.datetime(2026, 7, 2, 6, 0, tzinfo=UTC))

    def test_periods(self):
        jan = datetime.datetime(2027, 1, 1, 7, 0, tzinfo=UTC).timestamp()
        a, b, label = hxreports.period('monthly', jan, UTC)
        self.assertEqual((datetime.datetime.fromtimestamp(a, UTC).date(), datetime.datetime.fromtimestamp(b, UTC).date(), label),
                         (datetime.date(2026, 12, 1), datetime.date(2027, 1, 1), 'December 2026'))
        a, b, _ = hxreports.period('weekly', jan, UTC)
        self.assertEqual(b - a, 7 * 86400)
        a, b, _ = hxreports.period('monthly', jan, UTC, scheduled=False)
        self.assertEqual(b - a, 30 * 86400)


class Build(Base):
    def test_every_report(self):
        r = hxreports.build(list(hxreports.KINDS), now=NOW, tz=UTC)
        sec = {s['kind']: s for s in r['sections']}
        self.assertEqual(list(sec), list(hxreports.KINDS))
        tiles = lambda k: {t[0]: t[1] for t in sec[k]['tiles']}
        self.assertEqual(tiles('patch')['Compliant'], '50%')
        self.assertEqual(tiles('patch')['Restart required'], '1')
        v = tiles('vulnerabilities')
        self.assertEqual((v['Open findings'], v['Overdue'], v['Accepted risks'], v['Fixed in period']), ('1', '1', '1', '2'))
        self.assertEqual(v['Mean time to fix'], '6.0 days')     # (9 + 3) / 2 days from the dashboard file
        risk = sec['vulnerabilities']['tables'][0]
        self.assertEqual(risk['title'], 'Devices by risk')
        self.assertEqual(risk['rows'], [['1', 'FS01', '40', 'high', '1', '1', '0', '1', '1', '1']])
        self.assertEqual(tiles('backups')['Failed tasks'], '1')  # the 20-day-old failure is outside the week
        self.assertEqual(tiles('inventory')['Software entries'], '920')
        self.assertEqual(tiles('posture')['Warning'], '1')
        up = {r[0]: r[3] for r in sec['uptime']['tables'][0]['rows']}
        self.assertTrue(up['FS01'].startswith('75.0'))                # three heartbeats in every four minutes
        self.assertEqual(up['WEB01'], '-')
        self.assertEqual(sec['uptime']['tables'][1]['rows'][0][4], '99.50%')

    def test_mttr_from_the_findings_store(self):
        con = sqlite3.connect(hxreports.VULN_DB)
        con.execute('CREATE TABLE findings(host TEXT, cve TEXT, package TEXT, first_seen REAL, resolved_at REAL)')
        con.executemany('INSERT INTO findings VALUES(?,?,?,?,?)', [('FS01', 'A', 'p', NOW - 5 * 86400, NOW - 86400),
                                                                    ('FS01', 'B', 'p', NOW - 40 * 86400, NOW - 30 * 86400)])
        con.commit(); con.close()
        s = hxreports.build(['vulnerabilities'], now=NOW, tz=UTC)['sections'][0]
        self.assertEqual({t[0]: t[1] for t in s['tiles']}['Mean time to fix'], '4.0 days')
        self.assertEqual(s['notes'], [])

    def test_group_scope(self):
        gid = hxgroups.apply('group_save', {'name': 'Site B', 'kind': 'static', 'members': ['WEB01']}, ME)['id']
        r = hxreports.build(list(hxreports.KINDS), group=gid, now=NOW, tz=UTC)
        sec = {s['kind']: s for s in r['sections']}
        self.assertIn('Site B', r['scope'])
        self.assertEqual([x[0] for x in sec['patch']['tables'][0]['rows']], ['WEB01'])
        self.assertEqual(sec['vulnerabilities']['tables'][0]['rows'], [])   # FS01 is the only device at risk, outside the group
        self.assertEqual(sec['vulnerabilities']['tables'][1]['rows'], [])
        self.assertEqual(len(sec['vulnerabilities']['tables'][2]['rows']), 1)
        self.assertEqual(sec['backups']['tables'][0]['rows'], [])
        self.assertEqual(len(sec['uptime']['tables']), 1)        # probes are not tied to devices: left out of a group
        self.assertEqual({t[0]: t[1] for t in sec['vulnerabilities']['tiles']}['Fixed in period'], '1')

    def test_vulnerabilities_off(self):
        (hxreports.OPS / 'vulnerabilities.json').write_text(json.dumps({'enabled': False}))
        s = hxreports.build(['vulnerabilities'], now=NOW)['sections'][0]
        self.assertIn('off', s['notes'][0])

    def test_missing_data_still_builds(self):
        for f in hxreports.OPS.iterdir():
            f.unlink()
        r = hxreports.build(list(hxreports.KINDS), now=NOW)
        self.assertTrue(hxreports.pdf(r).startswith(b'%PDF-1.4'))

    def test_files_pdf_and_csv(self):
        r = hxreports.build(['patch', 'inventory'], now=NOW, tz=UTC)
        out = hxreports.files(r, ['pdf', 'csv'])
        names = [x[0] for x in out]
        self.assertEqual(names, ['hyperx-report-2026-12-16.pdf', 'hyperx-patch-2026-12-16.csv', 'hyperx-inventory-2026-12-16.csv'])
        text = out[1][2].decode('utf-8-sig')
        rows = list(csv.reader(io.StringIO(text)))
        self.assertEqual(rows[0][0], 'device')
        self.assertIn('\'=HYPERLINK("x")', rows[1][-1])        # no spreadsheet formula
        z = zipfile.ZipFile(io.BytesIO(hxreports.bundle(out[1:], 'x.zip')[2]))
        self.assertEqual(len(z.namelist()), 2)


class Pdf(unittest.TestCase):
    def test_valid_structure_and_page_breaks(self):
        d = hxpdf.Document('Patch compliance – Ünïcode ✓', subtitle='All devices')
        d.heading('Summary'); d.tiles([('Devices', '42', 'healthy'), ('Critical', '3', 'critical')])
        d.paragraph('A long paragraph ' * 80)
        d.table(['Device', 'Status'], [['FS%02d' % i, 'x' * 300] for i in range(120)], [1, 4], levels=None)
        data = d.render(NOW)
        self.assertTrue(data.startswith(b'%PDF-1.4') and data.rstrip().endswith(b'%%EOF'))
        start = int(re.search(rb'startxref\n(\d+)', data).group(1))
        self.assertTrue(data[start:].startswith(b'xref'))
        offsets = [int(x) for x in re.findall(rb'(\d{10}) 00000 n', data)]
        for n, o in enumerate(offsets, 1):
            self.assertTrue(data[o:].startswith(b'%d 0 obj' % n))
        pages = int(re.search(rb'/Count (\d+)', data).group(1))
        self.assertGreaterEqual(pages, 4)
        streams = [zlib.decompress(m) for m in re.findall(rb'stream\n(.*?)\nendstream', data, re.S)]
        self.assertTrue(any(b'Page %d of %d' % (pages, pages) in s for s in streams))
        self.assertTrue(any(b'FS00' in s for s in streams) and any(b'FS119' in s for s in streams))

    def test_fit_and_escape(self):
        self.assertEqual(hxpdf.fit('short', 10, 200), 'short')
        self.assertTrue(hxpdf.fit('x' * 500, 10, 100).endswith('...'))
        self.assertLessEqual(hxpdf.width(hxpdf.fit('W' * 500, 10, 100), 10), 100)
        self.assertEqual(hxpdf._esc('a(b)\\'), b'a\\(b\\)\\\\')


class Run(Base):
    def sender(self, ok=True):
        self.sent = []
        def send(subject, body, attachments, to):
            self.sent.append((subject, body, [a[0] for a in attachments], to)); return (ok, '' if ok else 'Connection refused')
        return send

    def test_first_run_schedules_then_sends_when_due(self):
        self.schedule(weekday=2, at='13:00')
        out = hxreports.run(NOW, sender=self.sender(), tz=UTC)
        self.assertEqual(out, [])                                 # nothing is sent the moment a schedule is saved
        nxt = hxreports.schedules()[0]['next_run']
        self.assertEqual(nxt, NOW + 3600)
        hxreports.run(nxt + 30, sender=self.sender(), tz=UTC)
        self.assertEqual(len(self.sent), 1)
        subject, body, names, to = self.sent[0]
        self.assertIn('Weekly patch', subject)
        self.assertEqual(names, ['hyperx-weekly-patch-2026-12-16.pdf', 'hyperx-patch-2026-12-16.csv'])
        self.assertEqual(to, ['ops@example.com'])
        self.assertIn('Compliant: 50%', body)
        s = hxreports.schedules()[0]
        self.assertTrue(s['last_ok'])
        self.assertEqual(s['next_run'], nxt + 7 * 86400)
        self.assertEqual(hxreports.snapshot()['runs'][0]['trigger'], 'Schedule')

    def test_send_now_and_paused(self):
        sid = self.schedule()
        hxreports.apply('enable', {'id': sid, 'enabled': False}, ME)
        hxreports.run(NOW, sender=self.sender(), tz=UTC)
        self.assertEqual(self.sent, [])
        self.assertIsNone(hxreports.schedules()[0]['next_run'])
        hxreports.apply('send_now', {'id': sid}, ME)
        hxreports.run(NOW, sender=self.sender(), tz=UTC)
        self.assertEqual(len(self.sent), 1)
        self.assertFalse(hxreports.schedules()[0]['send_now'])
        self.assertTrue(hxreports.snapshot()['runs'][0]['trigger'].startswith('Sent now by admin'))

    def test_failure_is_retried_three_times(self):
        self.schedule()
        hxreports.run(NOW, sender=self.sender(), tz=UTC)
        due = hxreports.schedules()[0]['next_run']
        t = due
        for i in range(3):
            hxreports.run(t, sender=self.sender(False), tz=UTC)
            s = hxreports.schedules()[0]
            self.assertFalse(s['last_ok'])
            self.assertEqual(s['last_message'], 'Connection refused')
            t = s['next_run']
            if i < 2:
                self.assertEqual(t, due + (i + 1) * hxreports.RETRY)
        self.assertEqual(t, due + 7 * 86400)                       # then it waits for the next week

    def test_send_mail_attaches_the_files(self):
        import smtplib
        got = {}
        class Fake:
            def __init__(self, host, port, timeout=None): got['to'] = (host, port)
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def ehlo(self): pass
            def starttls(self, context=None): got['tls'] = True
            def login(self, u, p): got['login'] = u
            def send_message(self, msg, to_addrs=None): got['msg'] = msg; got['rcpt'] = to_addrs; return {}
        cfg = {'smtp': {'enabled': True, 'host': 'smtp.example.com', 'port': 587, 'security': 'starttls', 'from': 'rmm@example.com',
                        'to': ['ops@example.com'], 'username': 'rmm', 'password': 'x'}}
        real = smtplib.SMTP; smtplib.SMTP = Fake
        try:
            ok, why = hxnotify.send_mail('Report', 'Body', [('a.pdf', 'application/pdf', b'%PDF-1.4'), ('b.csv', 'text/csv', b'a,b')],
                                         ['boss@example.com'], cfg=cfg)
        finally:
            smtplib.SMTP = real
        self.assertTrue(ok, why)
        self.assertEqual((got['rcpt'], got['tls'], got['login']), (['boss@example.com'], True, 'rmm'))
        self.assertEqual([p.get_filename() for p in got['msg'].iter_attachments()], ['a.pdf', 'b.csv'])

    def test_send_mail_needs_the_email_channel(self):
        ok, why = hxnotify.send_mail('s', 'b', [('a.pdf', 'application/pdf', b'%PDF')], cfg={})
        self.assertFalse(ok)
        self.assertIn('E-mail channel', why)


class Wiring(unittest.TestCase):
    def test_dashboard_and_packaging(self):
        ops = (ROOT / 'src/ops/ops4.py').read_text()
        for f in ('reports.js', 'reports.css'):
            self.assertIn("FILES['/%s']" % f, ops)
            self.assertTrue((ROOT / 'src/ops/web' / f).exists())
        # The role check (Read-only has no permissions) comes before the reports change handler.
        post = ops[ops.index('def handle_post'):]
        self.assertLess(post.index('hxrbac.gate('), post.index("'/api/reports'"))
        import hxrbac
        self.assertEqual(hxrbac.classify('ops', '/api/reports', {'action': 'save'}), ('settings', []))
        self.assertIn("X-HX-Reports", ops)
        html = (ROOT / 'src/ops/web/index.html').read_text()
        self.assertIn('data-tab="reports"', html)
        self.assertIn('<section id="reports"', html)
        self.assertIn('/reports.js', html)
        js = (ROOT / 'src/ops/web/reports.js').read_text()
        self.assertIn('data-hx-change', js)
        unit = (ROOT / 'packaging/systemd/hyperx-rmm-ops.service').read_text()
        self.assertIn('hxops-reports', unit)
        self.assertIn('/var/lib/hyperx-rmm/reports', unit)
        import provision
        self.assertIn('hxops-reports', provision.GROUPS)
        self.assertEqual(provision.DIRS[provision.VAR / 'reports'], ('root', 'hxops-reports', 0o2770))
        self.assertIn('hyperx-rmm-reports.timer', provision.SERVICES)
        self.assertTrue((ROOT / 'packaging/systemd/hyperx-rmm-reports.service').exists())
        self.assertTrue((ROOT / 'packaging/bin/hyperx-rmm-reports').exists())


if __name__ == '__main__':
    unittest.main()
