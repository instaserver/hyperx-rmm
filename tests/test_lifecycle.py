"""Asset lifecycle: warranties, licenses, hardware age and refresh planning (src/common/hxlifecycle.py), its reports,
reminders and dashboard wiring."""
import contextlib, datetime, io, json, pathlib, sqlite3, tempfile, unittest
from helpers import ROOT
import hxgroups, hxlifecycle, hxreports

ME = 'admin @ 192.0.2.10'
NOW = datetime.datetime(2026, 12, 16, 12, 0).timestamp()          # local time: lifecycle dates are calendar days


def fixtures(ops):
    w = lambda name, d: (ops / name).write_text(json.dumps(d))
    w('inventory.json', {'hosts': [
        {'name': 'FS01', 'kind': 'windows', 'os': 'Windows Server 2022 Standard',
         'hardware': {'vendor': 'Example', 'model': 'R1', 'serial': 'X1', 'bios_date': '2019-03-01'}},
        {'name': 'WS01', 'kind': 'windows', 'os': 'Windows 11 Pro', 'hardware': {'vendor': 'Example', 'model': 'L5'}},
        {'name': 'WEB01', 'kind': 'linux', 'os': 'Debian 13', 'hardware': {'bios_date': 'not a date'}}]})
    w('agent-fleet.json', {'agents': [{'name': n, 'kind': 'windows', 'enrolled': True} for n in ('FS01', 'WS01', 'WEB01')] +
                           [{'name': 'NEW01', 'kind': 'linux', 'enrolled': True}, {'name': 'OLD01', 'enrolled': False}]})
    con = sqlite3.connect(ops / 'inventory.db')
    con.execute('CREATE TABLE packages(host TEXT, name TEXT, version TEXT)')
    con.executemany('INSERT INTO packages VALUES(?,?,?)', [('WS01', 'Adobe Acrobat Reader', '1'), ('FS01', 'Adobe Acrobat (64-bit)', '2'),
                                                          ('FS01', 'Adobe Acrobat Update', '2'), ('WEB01', 'openssl', '3')])
    con.commit(); con.close()


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        (self.dir / 'ops').mkdir()
        fixtures(self.dir / 'ops')
        hxlifecycle.DB = self.dir / 'lifecycle.sqlite3'
        hxlifecycle.OPS = self.dir / 'ops'
        hxreports.OPS = self.dir / 'ops'
        hxreports.DB = self.dir / 'reports.sqlite3'
        hxgroups.DB = self.dir / 'groups.sqlite3'
        hxgroups.FLEET = self.dir / 'ops' / 'agent-fleet.json'

    def asset(self, host='WS01', **d):
        return hxlifecycle.apply('asset_save', {'host': host, **d}, ME)

    def lic(self, **d):
        return hxlifecycle.apply('license_save', {'name': 'Acrobat Pro', 'kind': 'subscription', **d}, ME)['id']

    def rows(self):
        return {r['name']: r for r in hxlifecycle.overview(NOW)['devices']}


class Devices(Base):
    def test_empty_store_is_not_created_by_reading(self):
        o = hxlifecycle.overview(NOW)
        self.assertFalse(hxlifecycle.DB.exists())
        self.assertEqual(sorted(r['name'] for r in o['devices']), ['FS01', 'NEW01', 'WEB01', 'WS01'])   # not an unenrolled agent
        self.assertEqual(o['settings'], hxlifecycle.DEFAULTS)
        self.assertEqual(o['summary']['recorded'], 0)

    def test_age_from_firmware_date_is_an_estimate(self):
        fs = self.rows()['FS01']
        self.assertEqual((fs['class'], fs['since'], fs['since_source']), ('server', '2019-03-01', 'firmware'))
        self.assertEqual(fs['replace_by'], '2025-03-01')                                       # 6-year server lifespan
        self.assertEqual(fs['refresh'], 'overdue')
        self.assertAlmostEqual(fs['age_years'], 7.8, places=1)
        web = self.rows()['WEB01']
        self.assertEqual((web['class'], web['since'], web['refresh']), ('server', None, 'unknown'))   # a bad date is ignored
        self.assertEqual(self.rows()['WS01']['class'], 'workstation')

    def test_purchase_date_wins_and_drives_refresh(self):
        self.asset(purchased='2023-06-30', warranty_end='2027-02-01', coverage='Next business day', cost=1200, supplier='Example Supply')
        ws = self.rows()['WS01']
        self.assertEqual((ws['since_source'], ws['replace_by'], ws['refresh']), ('purchase', '2027-06-30', 'due'))   # within 12 months
        self.assertEqual((ws['warranty'], ws['warranty_days']), ('expiring', 47))
        self.assertEqual(ws['cost'], 1200.0)
        self.asset(purchased='2024-02-29', lifespan=2, **{'class': 'server'})
        ws = self.rows()['WS01']
        self.assertEqual((ws['class'], ws['lifespan'], ws['replace_by'], ws['refresh']), ('server', 2, '2026-02-28', 'overdue'))
        self.assertEqual(ws['warranty'], 'unknown')                                              # a save replaces the record

    def test_defaults_from_settings(self):
        hxlifecycle.apply('settings_save', {'settings': {'lifespan_server': 8, 'cost_server': 5000, 'currency': 'eur', 'plan_months': 3}}, ME)
        fs = self.rows()['FS01']
        self.assertEqual((fs['replace_by'], fs['refresh'], fs['cost'], fs['cost_set']), ('2027-03-01', 'due', 5000.0, False))
        self.assertEqual(hxlifecycle.settings()['currency'], 'EUR')
        for bad in ({'lifespan_server': 0}, {'warn_days': 400}, {'currency': 'EURO'}, {'cost_server': -1}, {}):
            with self.assertRaises(hxlifecycle.Error, msg=bad):
                hxlifecycle.apply('settings_save', {'settings': bad}, ME)

    def test_validation(self):
        for d in ({'purchased': '2023-02-30'}, {'purchased': '23-01-01'}, {'warranty_end': '1980-01-01'}, {'purchased': '2024-01-01', 'warranty_end': '2023-01-01'},
                  {'purchased': '2099-01-01'}, {'cost': 'lots'}, {'cost': -5}, {'lifespan': 40}, {'class': 'laptop'}, {'coverage': 'x' * 121},
                  {'notes': 'bad\x00char'}):
            with self.assertRaises(hxlifecycle.Error, msg=d):
                self.asset(**d)
        for h in ('', '../x', 'a b', 5):
            with self.assertRaises(hxlifecycle.Error):
                self.asset(host=h)
        with self.assertRaises(hxlifecycle.Error):
            hxlifecycle.apply('nope', {}, ME)

    def test_record_for_a_device_that_stopped_reporting_and_forget(self):
        self.asset('GONE01', purchased='2020-01-01')
        r = self.rows()['GONE01']
        self.assertEqual((r['enrolled'], r['recorded'], r['refresh']), (False, True, 'overdue'))
        hxlifecycle.apply('asset_forget', {'host': 'gone01'}, ME)
        self.assertNotIn('GONE01', self.rows())
        with self.assertRaises(hxlifecycle.Error):
            hxlifecycle.apply('asset_forget', {'host': 'GONE01'}, ME)

    def test_device_view(self):
        self.asset(warranty_end='2026-12-01')
        lid = self.lic(expires='2027-06-01', devices='ws01, FS01')
        d = hxlifecycle.device('ws01', NOW)
        self.assertEqual((d['host'], d['device']['warranty']), ('WS01', 'expired'))
        self.assertEqual([l['id'] for l in d['licenses']], [lid])
        self.assertEqual(hxlifecycle.device('WEB01', NOW)['licenses'], [])

    def test_refresh_plan(self):
        hxlifecycle.apply('settings_save', {'settings': {'cost_workstation': 900}}, ME)
        self.asset(purchased='2024-05-01')                                            # 2028
        self.asset('WEB01', purchased='2022-01-10', cost=3000)                        # 2028 (server, 6 years)
        self.asset('NEW01', purchased='2023-01-01', **{'class': 'workstation'})       # 2027, due
        p = hxlifecycle.overview(NOW)['plan']
        years = {b['key']: b for b in p['years']}
        self.assertEqual(years['overdue']['devices'], ['FS01'])
        self.assertEqual(years['overdue']['unpriced'], 1)
        self.assertEqual((years['2027']['devices'], years['2027']['cost']), (['NEW01'], 900.0))
        self.assertEqual((sorted(years['2028']['devices']), years['2028']['cost']), (['WEB01', 'WS01'], 3900.0))
        self.assertEqual([b['key'] for b in p['years']], ['overdue', '2026', '2027', '2028', '2029', '2030', 'later'])
        self.assertEqual((p['window']['devices'], p['window']['cost'], p['window']['unpriced']), (2, 900.0, 1))


class Licenses(Base):
    def test_seats_from_installs_or_assigned_devices(self):
        a = self.lic(seats=1, expires='2027-01-10', match='acrobat', cost='1,250.50')
        b = self.lic(name='Backup agent', kind='perpetual', seats=5, devices=['FS01', 'WS01'])
        c = self.lic(name='Support', kind='support', expires='2026-11-30', auto_renew=True)
        ls = {l['id']: l for l in hxlifecycle.overview(NOW)['licenses']}
        self.assertEqual((ls[a]['installed'], ls[a]['in_use'], ls[a]['over'], ls[a]['status'], ls[a]['cost']), (2, 2, True, 'expiring', 1250.5))
        self.assertEqual((ls[b]['installed'], ls[b]['in_use'], ls[b]['over'], ls[b]['status']), (None, 2, False, 'perpetual'))
        self.assertEqual((ls[c]['status'], ls[c]['days_left'], ls[c]['auto_renew']), ('expired', -16, True))
        s = hxlifecycle.overview(NOW)['summary']
        self.assertEqual((s['licenses'], s['licenses_expired'], s['licenses_expiring'], s['licenses_over']), (3, 1, 1, 1))

    def test_edit_delete_and_validation(self):
        lid = self.lic(expires='2027-01-10')
        hxlifecycle.apply('license_save', {'id': lid, 'name': 'Acrobat Pro DC', 'kind': 'subscription', 'expires': '2028-01-10'}, ME)
        self.assertEqual(hxlifecycle.overview(NOW)['licenses'][0]['name'], 'Acrobat Pro DC')
        for d in ({'expires': ''}, {'kind': 'pirated', 'expires': '2027-01-01'}, {'name': '', 'expires': '2027-01-01'},
                  {'seats': 0, 'expires': '2027-01-01'}, {'devices': ['bad name'], 'expires': '2027-01-01'}):
            with self.assertRaises(hxlifecycle.Error, msg=d):
                self.lic(**d)
        with self.assertRaises(hxlifecycle.Error):
            hxlifecycle.apply('license_save', {'id': 999, 'name': 'x', 'kind': 'perpetual'}, ME)
        hxlifecycle.apply('license_delete', {'id': lid}, ME)
        self.assertEqual(hxlifecycle.overview(NOW)['licenses'], [])

    def test_installs_without_an_inventory(self):
        (self.dir / 'ops' / 'inventory.db').unlink()
        self.lic(expires='2027-01-10', match='acrobat', devices=['WS01'])
        o = hxlifecycle.overview(NOW)
        self.assertFalse(o['inventory_readable'])
        self.assertEqual(o['licenses'][0]['in_use'], 1)                               # falls back to the assigned devices


class Reminders(Base):
    def setUp(self):
        super().setUp()
        self.sent = []
        self.send = lambda subject, body, severity='warning': self.sent.append((subject, body, severity)) or 'E-mail sent'

    def test_each_stage_is_notified_once_a_day_at_most(self):
        self.assertEqual(hxlifecycle.remind(NOW, self.send), '')                    # nothing recorded
        self.asset(warranty_end='2027-01-20')
        self.lic(name='Firewall support', kind='support', expires='2026-12-01')
        hxlifecycle.remind(NOW, self.send)
        self.assertEqual(len(self.sent), 1)
        subject, body, severity = self.sent[0]
        self.assertIn('2 warranties and licenses', subject)
        self.assertEqual(severity, 'critical')
        self.assertIn('WS01: warranty ends 2027-01-20', body)
        self.assertIn('Firewall support: expired 2026-12-01', body)
        self.assertEqual(hxlifecycle.remind(NOW + 3600, self.send), '')             # same day
        hxlifecycle.remind(NOW + 86400, self.send)                                  # next day: nothing new
        self.assertEqual(len(self.sent), 1)
        hxlifecycle.remind(datetime.datetime(2027, 1, 21, 12).timestamp(), self.send)   # the warranty has now expired
        self.assertEqual(len(self.sent), 2)
        self.assertIn('WS01: warranty ended 2027-01-20', self.sent[1][1])
        self.assertNotIn('Firewall', self.sent[1][1])

    def test_not_marked_as_sent_without_a_channel(self):
        self.asset(warranty_end='2027-01-20')
        hxlifecycle.remind(NOW, lambda *a, **k: 'No notification channels configured')
        hxlifecycle.remind(NOW + 86400, self.send)
        self.assertEqual(len(self.sent), 1)


class Reports(Base):
    def test_both_reports_build_pdf_and_csv(self):
        self.asset(purchased='2023-06-30', warranty_end='2027-02-01', cost=1200)
        self.lic(seats=1, expires='2027-01-10', match='acrobat', devices=['WS01'])
        r = hxreports.build(['lifecycle', 'refresh'], now=NOW)
        sec = {s['kind']: s for s in r['sections']}
        self.assertEqual(list(sec), ['lifecycle', 'refresh'])
        tiles = dict(t[:2] for t in sec['lifecycle']['tiles'])
        self.assertEqual((tiles['Licenses'], tiles['Over-allocated'], tiles['No warranty recorded']), ('1', '1', '3'))
        self.assertEqual(sec['refresh']['tables'][0]['rows'][0][:2], ['Overdue', 1])
        self.assertEqual(sec['refresh']['tables'][2]['rows'][0][0], 'FS01')            # the most urgent first
        files = hxreports.files(r, ['pdf', 'csv'])
        self.assertTrue(files[0][2].startswith(b'%PDF'))
        self.assertEqual(len(files), 3)
        self.assertIn(b'warranty,WS01', files[1][2])

    def test_group_scope(self):
        gid = hxgroups.apply('group_save', {'name': 'Site A', 'kind': 'static', 'members': ['WS01']}, ME)['id']
        self.lic(expires='2027-01-10', devices=['FS01'])
        r = hxreports.build(['lifecycle', 'refresh'], group=gid, now=NOW)
        sec = {s['kind']: s for s in r['sections']}
        self.assertEqual([row[0] for row in sec['lifecycle']['tables'][0]['rows']], ['WS01'])
        self.assertEqual(sec['lifecycle']['tables'][1]['rows'], [])                      # the license is on another device
        self.assertEqual([row[0] for row in sec['refresh']['tables'][2]['rows']], ['WS01'])

    def test_kinds_offered(self):
        self.assertIn('lifecycle', hxreports.KINDS)
        self.assertIn('refresh', hxreports.KINDS)
        self.assertEqual(set(hxreports.BUILDERS), set(hxreports.KINDS))


class Cli(Base):
    def test_cli(self):
        self.asset(purchased='2023-06-30')
        self.lic(expires='2027-01-10')
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(hxlifecycle.main(['list']), 0)
            self.assertEqual(hxlifecycle.main(['licenses']), 0)
            self.assertEqual(hxlifecycle.main([]), 2)
        self.assertIn('WS01', out.getvalue())
        self.assertIn('Acrobat Pro', out.getvalue())


class Wiring(unittest.TestCase):
    def test_dashboard_serves_and_loads_the_files(self):
        ops = (ROOT / 'src/ops/ops4.py').read_text()
        index = (ROOT / 'src/ops/web/index.html').read_text()
        for f in ('lifecycle.js', 'lifecycle.css'):
            self.assertIn("FILES['/%s']" % f, ops)
            self.assertIn('/%s?v=' % f, index)
        for needle in ('data-tab="lifecycle"', 'id="lifecycle"', 'data-hd-tab="lifecycle"', 'data-hd-panel="lifecycle"', 'id="hd-lifecycle"'):
            self.assertIn(needle, index)
        js = (ROOT / 'src/ops/web/lifecycle.js').read_text()
        self.assertNotIn('innerHTML', js)

    def test_changes_go_through_roles_and_clients(self):
        ops = (ROOT / 'src/ops/ops4.py').read_text()
        post = ops[ops.index('    def handle_post(self):'):ops.index('    def do_GET(self):')]
        self.assertLess(post.index('hxrbac.gate(actor'), post.index("'/api/lifecycle'"))
        self.assertIn('X-HX-Lifecycle', ops)
        self.assertIn("'/api/lifecycle/device':'host'", ops)
        import hxrbac
        self.assertEqual(hxrbac.classify('ops', '/api/lifecycle', {'action': 'asset_save'}), ('devices', []))
        self.assertEqual(hxrbac.classify('ops', '/api/lifecycle', {'action': 'settings_save'}), ('settings', []))

    def test_store_and_reminders_can_be_written(self):
        reports = (ROOT / 'packaging/systemd/hyperx-rmm-reports.service').read_text()
        self.assertIn('/var/lib/hyperx-rmm/docs', reports)
        ops = (ROOT / 'packaging/systemd/hyperx-rmm-ops.service').read_text()
        self.assertIn('ReadWritePaths=/var/lib/hyperx-rmm/docs', ops)
        self.assertIn("'/var/lib/hyperx-rmm/docs/lifecycle.sqlite3'", (ROOT / 'src/common/hxlifecycle.py').read_text())

    def test_agents_report_the_firmware_date(self):
        self.assertIn("'bios_date'", (ROOT / 'src/ops/sentinel/protocol.py').read_text())
        self.assertIn("bios_date", (ROOT / 'src/agent-release/linux-agent.py').read_text())
        self.assertIn("bios_date=", (ROOT / 'src/agent-release/windows-agent.ps1').read_text())


if __name__ == '__main__':
    unittest.main()
