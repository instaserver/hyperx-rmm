"""Metric history rollups (hxhistory) and Sentinel's uptime probe incidents."""
import json, pathlib, sqlite3, sys, tempfile, unittest
from unittest import mock
from helpers import load_settings, ROOT
sys.path.insert(0, str(ROOT / 'src' / 'common'))
import hxhistory as HH

DAY = 86400
CFG = {'raw_days': 31, 'hourly_days': 400, 'daily_days': 1830}


def db(column='name'):
    con = sqlite3.connect(':memory:'); con.row_factory = sqlite3.Row
    con.execute('CREATE TABLE metrics(ts INTEGER, %s TEXT, metric TEXT, value REAL, PRIMARY KEY(%s, metric, ts))' % (column, column))
    return con


def fill(con, start, end, step=60, name='WEB01', value=lambda t: 50.0):
    con.executemany('INSERT INTO metrics VALUES(?,?,?,?)', [(t, name, 'cpu', value(t)) for t in range(start, end, step)])


class Settings(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(HH.normalize({}), CFG)
        self.assertEqual(HH.normalize({'raw_days': 14})['raw_days'], 14)
        for bad in ({'raw_days': 3}, {'hourly_days': 20}, {'daily_days': 9999}, {'raw_days': True}, {'raw_days': 60, 'hourly_days': 40}, []):
            with self.assertRaises(ValueError, msg=bad):
                HH.normalize(bad)

    def test_load_and_save(self):
        with tempfile.TemporaryDirectory() as d:
            f = pathlib.Path(d, 'history.json')
            self.assertEqual(HH.load(f), CFG)
            HH.save({'raw_days': 14, 'hourly_days': 200, 'daily_days': 1000}, f)
            self.assertEqual(HH.load(f)['hourly_days'], 200)
            f.write_text('not json')
            self.assertEqual(HH.load(f), CFG)


class Rollup(unittest.TestCase):
    def test_hours_and_days(self):
        con = db(); now = 100 * DAY + 1800
        fill(con, now - 3 * DAY, now, value=lambda t: 20.0 if (t // 3600) % 2 else 60.0)
        HH.rollup(con, now, cfg=CFG)
        hours = con.execute('SELECT ts, avg, peak, low, n FROM metrics_hour ORDER BY ts').fetchall()
        self.assertEqual(len(hours), 73)                                  # 72 full hours and the current half hour
        self.assertEqual((hours[1]['n'], hours[1]['peak'], hours[1]['low']), (60, hours[1]['avg'], hours[1]['avg']))
        days = {r['ts']: r for r in con.execute('SELECT * FROM metrics_day')}
        self.assertAlmostEqual(days[98 * DAY]['avg'], 40.0)
        self.assertEqual((days[98 * DAY]['peak'], days[98 * DAY]['low'], days[98 * DAY]['n']), (60.0, 20.0, 1440))

    def test_late_samples_and_current_hour(self):
        con = db(); now = 10 * DAY + 600
        fill(con, now - 2 * 3600, now)
        HH.rollup(con, now, cfg=CFG)
        con.execute("INSERT INTO metrics VALUES(?,?,?,?)", (now - 3001, 'WEB01', 'cpu', 99.0))   # arrives late
        fill(con, now, now + 1200)
        HH.rollup(con, now + 1200, cfg=CFG)
        r = con.execute('SELECT peak, n FROM metrics_hour WHERE ts=?', ((now - 3001) // 3600 * 3600,)).fetchone()
        self.assertEqual(r['peak'], 99.0)
        self.assertEqual(con.execute('SELECT n FROM metrics_hour WHERE ts=?', (now // 3600 * 3600,)).fetchone()[0], 30)

    def test_backfill_in_chunks_keeps_raw_until_folded(self):
        con = db(); now = 200 * DAY
        fill(con, now - 30 * DAY, now, step=600)
        cfg = dict(CFG, raw_days=7)
        HH.rollup(con, now, cfg=cfg)                                       # first week only
        self.assertGreater(con.execute('SELECT count(*) FROM metrics WHERE ts<?', (now - 20 * DAY,)).fetchone()[0], 0)
        for _ in range(6):
            HH.rollup(con, now, cfg=cfg)
        self.assertEqual(con.execute('SELECT count(*) FROM metrics WHERE ts<?', (now - 7 * DAY - 3600,)).fetchone()[0], 0)
        self.assertEqual(con.execute('SELECT sum(n) FROM metrics_hour').fetchone()[0], 30 * 144)

    def test_retention(self):
        con = db(); now = 3000 * DAY
        HH.ensure(con, 'metrics')
        con.execute("INSERT INTO metrics_hour VALUES(?,?,?,?,?,?,?)", (now - 500 * DAY, 'A', 'cpu', 1, 1, 1, 1))
        con.execute("INSERT INTO metrics_day VALUES(?,?,?,?,?,?,?)", (now - 2000 * DAY, 'A', 'cpu', 1, 1, 1, 1))
        con.execute("INSERT INTO metrics_day VALUES(?,?,?,?,?,?,?)", (now - 1000 * DAY, 'A', 'cpu', 1, 1, 1, 1))
        HH.rollup(con, now, cfg=CFG)
        self.assertEqual(con.execute('SELECT count(*) FROM metrics_hour').fetchone()[0], 0)
        self.assertEqual(con.execute('SELECT count(*) FROM metrics_day').fetchone()[0], 1)
        self.assertEqual(HH.oldest(con), now - 1000 * DAY)

    def test_series_sources(self):
        con = db(); now = 500 * DAY
        fill(con, now - 30 * DAY, now, step=300, value=lambda t: 10.0)
        HH.ensure(con, 'metrics')
        for i in range(31, 400):                                          # older history only in the rollups
            con.execute("INSERT INTO metrics_hour VALUES(?,?,?,?,?,?,?)", (now - i * DAY, 'WEB01', 'cpu', 30.0, 40.0, 20.0, 12))
            con.execute("INSERT INTO metrics_day VALUES(?,?,?,?,?,?,?)", (now - i * DAY // DAY * DAY, 'WEB01', 'cpu', 30.0, 40.0, 20.0, 288))
        HH.rollup(con, now, cfg=CFG)
        for _ in range(5):
            HH.rollup(con, now, cfg=CFG)
        s = HH.series(con, 'WEB01', 'cpu', 30, now, cfg=CFG)
        self.assertEqual((s['source'], s['step']), ('samples', 14400))
        s = HH.series(con, 'WEB01', 'cpu', 90, now, cfg=CFG)
        self.assertEqual((s['source'], s['step']), ('hourly', 21600))
        vals = {p['avg'] for p in s['points'] if p['n']}
        self.assertEqual(vals, {10.0, 30.0})
        s = HH.series(con, 'WEB01', 'cpu', 1825, now, cfg=CFG)
        self.assertEqual(s['source'], 'daily'); self.assertIn(len(s['points']), (261, 262))
        self.assertEqual(HH.source(30, 14400, dict(CFG, raw_days=7)), ('metrics_hour', 3600))
        with self.assertRaises(ValueError):
            HH.series(con, 'WEB01', 'cpu', 2, now, cfg=CFG)
        self.assertEqual(HH.average(con, 'WEB01', 'cpu', DAY, now, cfg=CFG), 10.0)
        self.assertAlmostEqual(HH.average(con, 'WEB01', 'cpu', 90 * DAY, now, cfg=CFG), (30 * 288 * 10 + 60 * 12 * 30) / (30 * 288 + 60 * 12), 2)


class SentinelProbes(unittest.TestCase):
    """Probe results become Sentinel incidents after two checks in a row, and uptime comes from the history."""

    @classmethod
    def setUpClass(cls):
        load_settings({'ops_url': 'https://ops.example.com'})
        for p in ('src/ops', 'src/ops/sentinel'):
            sys.path.insert(0, str(ROOT / p))
        sys.modules.pop('collector', None)
        import collector
        cls.C = collector

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.con = self.C.open_db(pathlib.Path(self.tmp.name, 'history.sqlite3'))
        self.cfg = dict(self.C.DEFAULT, expected={}, endpoints={})
        self.probe = {'id': 'a1b2c3d4', 'name': 'Intranet', 'kind': 'http', 'target': 'https://intranet.example.com/', 'port': None,
                      'enabled': True, 'interval': 1, 'timeout': 10, 'severity': 'critical', 'expect': '200-399', 'keyword': '',
                      'verify_tls': True, 'slow_ms': None, 'cert_warning_days': None, 'cert_critical_days': None}

    def tearDown(self):
        self.con.close(); self.tmp.cleanup()

    def build(self, now, level, up, probe=None, fresh=True):
        pr = probe or self.probe
        items = [dict(probe=pr, result=dict(id=pr['id'], level=level, status='HTTP 200' if up else 'Timed out', up=up, ms=12.0 if up else None, checked=now), fresh=fresh)]
        with mock.patch.dict('os.environ', {'HXRMM_HISTORY': str(pathlib.Path(self.tmp.name, 'none.json'))}):
            return self.C.build(self.con, self.cfg, {}, {}, {'fresh': True}, {}, {}, [], now, {'items': items, 'error': None})

    def test_incident_after_two_failures_and_uptime(self):
        now = 1000 * DAY
        for i in range(10):
            self.build(now + i * 60, 'healthy', True)
        r, changes = self.build(now + 600, 'critical', False)
        self.assertEqual(changes, []); self.assertEqual(r['incidents'], [])
        r, changes = self.build(now + 660, 'critical', False)
        self.assertEqual([(c[0], c[2]) for c in changes], [('probe:a1b2c3d4', 'critical')])
        row = r['probes'][0]
        self.assertEqual((row['level'], row['up'], row['name']), ('critical', False, 'Intranet'))
        self.assertAlmostEqual(row['uptime']['1'], 100 * 10 / 12, 2)
        self.assertEqual(len(row['days']), 1)
        self.assertTrue(row['trend'])
        self.build(now + 720, 'healthy', True)
        r, changes = self.build(now + 780, 'healthy', True)
        self.assertEqual([c[3][:9] for c in changes], ['Resolved:'])

    def test_not_due_keeps_incident_counters(self):
        now = 1000 * DAY
        self.build(now, 'critical', False)
        r, changes = self.build(now + 60, 'critical', False, fresh=False)    # cached result, not a new check
        self.assertEqual(changes, [])

    def test_removed_probe_closes_incident(self):
        now = 1000 * DAY
        self.build(now, 'critical', False); self.build(now + 60, 'critical', False)
        r, _ = self.C.build(self.con, self.cfg, {}, {}, {'fresh': True}, {}, {}, [], now + 120, {'items': [], 'error': None})
        self.assertEqual(r['incidents'], [])
        self.assertEqual(r['events'][0]['message'], 'Closed: probe removed or paused')

    def test_run_probes_reuses_results_until_due(self):
        import hxprobes
        f = pathlib.Path(self.tmp.name, 'probes.json'); f.write_text(json.dumps({'schema': 1, 'probes': [dict(self.probe, interval=60)]}))
        calls = []
        fake = lambda pr, now=None: calls.append(pr['id']) or dict(id=pr['id'], name=pr['name'], kind=pr['kind'], level='healthy', status='HTTP 200', up=True, ms=5.0, checked=1000.0)
        with mock.patch.object(hxprobes, 'FILE', f), mock.patch.object(hxprobes, 'run', fake), \
             mock.patch.object(self.C, 'PROBE_STATE', pathlib.Path(self.tmp.name, 'state.json')):
            a = self.C.run_probes(self.con, 1000.0)
            b = self.C.run_probes(self.con, 1300.0)
            self.assertEqual(calls, ['a1b2c3d4'])
            self.assertEqual((a['items'][0]['fresh'], b['items'][0]['fresh'], b['items'][0]['result']['level']), (True, False, 'healthy'))
            f.write_text(json.dumps({'schema': 1, 'probes': [dict(self.probe, interval=60, target='https://other.example.com/')]}))
            c = self.C.run_probes(self.con, 1360.0)                           # a changed probe runs again at once
            self.assertTrue(c['items'][0]['fresh']); self.assertEqual(len(calls), 2)


if __name__ == '__main__':
    unittest.main()
