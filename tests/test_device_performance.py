"""Device page -> Performance: disk performance from the agent heartbeat into the metric history, and the
/api/device-history answer (CPU, memory, total and per-disk disk performance)."""
import json, os, pathlib, sys, tempfile, time, unittest
from helpers import ROOT

sys.path.insert(0, str(ROOT / 'src' / 'ops'))
from sentinel import resource_bridge as RB


def disk(name, rmb=1.0, wmb=2.0, riops=10.0, wiops=30.0, rms=1.0, wms=3.0):
    return dict(name=name, read_mbps=rmb, write_mbps=wmb, read_iops=riops, write_iops=wiops, read_ms=rms, write_ms=wms)


class IoMetrics(unittest.TestCase):
    def test_total_per_disk_and_weighted_latency(self):
        m = RB.io_metrics([disk('sda'), disk('nvme0n1', 4.0, 0.0, 40.0, 0.0, 0.5, None)])
        self.assertEqual(m['io:read_mbps'], 5.0)
        self.assertEqual(m['io:write_iops'], 30.0)
        self.assertEqual(m['io:read_mbps:sda'], 1.0)
        self.assertEqual(m['io:latency_ms:sda'], 2.5)          # (10*1 + 30*3) / 40
        self.assertEqual(m['io:latency_ms:nvme0n1'], 0.5)      # writes without a time do not count
        self.assertEqual(m['io:latency_ms'], 1.5)              # (100 + 20) / 80

    def test_layered_devices_do_not_count_twice(self):
        m = RB.io_metrics([disk('sda'), disk('dm-0'), disk('md0')])
        self.assertEqual(m['io:read_mbps'], 1.0)
        self.assertNotIn('io:read_mbps:dm-0', m)
        # Only layered devices reported (unusual): keep them rather than show nothing.
        self.assertEqual(RB.io_metrics([disk('dm-0')])['io:read_mbps'], 1.0)

    def test_windows_names_idle_disks_and_bad_rows(self):
        m = RB.io_metrics([disk('0 C:', 0, 0, 0, 0, None, None), dict(name='1 D:', read_mbps=-1), 'junk', dict(read_mbps=1)])
        self.assertEqual(m['io:read_mbps:0 C:'], 0)
        self.assertNotIn('io:latency_ms:0 C:', m)              # no operation in the sample: no latency, not zero
        self.assertNotIn('io:latency_ms', m)
        self.assertFalse(any('1 D:' in k for k in m))
        self.assertEqual(RB.io_metrics(None), {})
        self.assertEqual(RB.io_metrics([]), {})

    def test_disk_limit(self):
        m = RB.io_metrics([disk('sd' + chr(97 + i)) for i in range(20)])
        self.assertEqual(len([k for k in m if k.startswith('io:read_mbps:')]), RB.IO_DISKS)


class DeviceHistory(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        os.environ['HX4_STATE'] = self.d.name
        os.environ['HXRMM_HISTORY'] = str(pathlib.Path(self.d.name, 'history.json'))
        sys.modules.pop('ops4', None); sys.modules.pop('hxhistory', None)
        import ops4
        self.ops4 = ops4

    def tearDown(self):
        os.environ.pop('HX4_STATE', None); os.environ.pop('HXRMM_HISTORY', None)
        sys.modules.pop('hxhistory', None)
        self.d.cleanup()

    def record(self, ts, io):
        row = dict(name='FS01', cpu=12.5, memory=40.0, disk=55.0, disk_mount='/', status='Agent online', level='healthy',
                   telemetry_source='HyperX RMM Agent', metric_epoch=ts, _io=io)
        with self.ops4.closing(self.ops4.dbopen()) as con:
            s = dict(source_epoch=None, servers=[row], replication=[])
            self.ops4.record(con, s, ts)
            return s, con.execute('SELECT value FROM meta WHERE key=?', ('snapshot',)).fetchone()[0]

    def test_recorded_and_served(self):
        now = int(time.time())
        for k in range(3):
            s, snap = self.record(now - 120 + 60 * k, RB.io_metrics([disk('sda', rmb=float(k)), disk('0 C:')]))
        self.assertNotIn('_io', s['servers'][0])
        self.assertNotIn('_io', snap)
        with self.ops4.closing(self.ops4.dbopen(True)) as con:
            self.assertEqual(con.execute("SELECT count(*) FROM metrics WHERE metric LIKE 'io:%'").fetchone()[0], 3 * 15)
        h = self.ops4.device_history('FS01', 1)
        json.dumps(h, allow_nan=False)
        self.assertEqual(h['step'], 600)
        self.assertEqual(len(h['cpu']['avg']), len(h['total']['read_mbps']['avg']))
        self.assertEqual([d['name'] for d in h['disks']], ['0 C:', 'sda'])
        self.assertEqual(set(h['total']), {'read_mbps', 'write_mbps', 'read_iops', 'write_iops', 'latency_ms'})
        self.assertIn(12.5, h['cpu']['avg'])
        sda = next(d for d in h['disks'] if d['name'] == 'sda')
        self.assertEqual(max(v for v in sda['read_mbps']['peak'] if v is not None), 2.0)
        # The Performance history page keeps listing CPU, memory and filesystems only.
        with self.ops4.closing(self.ops4.dbopen()) as con:
            series = [dict(x) for x in con.execute("SELECT DISTINCT name,metric FROM metrics WHERE metric NOT LIKE 'io:%'")]
        self.assertEqual({x['metric'] for x in series}, {'cpu', 'memory', 'disk'})

    def test_no_disk_data_and_bad_requests(self):
        self.record(int(time.time()), {})
        h = self.ops4.device_history('FS01', 7)
        self.assertIsNone(h['total']); self.assertEqual(h['disks'], [])
        for name, days in (('FS01', 2), ('', 1), ('x' * 241, 1)):
            with self.assertRaises(ValueError):
                self.ops4.device_history(name, days)


class PageWiring(unittest.TestCase):
    def test_chart_moved_to_performance(self):
        html = (ROOT / 'src/ops/web/index.html').read_text()
        summary = html.split('data-hd-panel="summary"')[1].split('data-hd-panel="performance"')[0]
        perf = html.split('data-hd-panel="performance"')[1].split('data-hd-panel="services"')[0]
        self.assertNotIn('hd-chart', summary)
        for part in ('id="hd-chart"', 'id="hd-io"', 'id="hd-range"', 'id="hd-io-disk"', 'Disk performance'):
            self.assertIn(part, perf)
        ops = (ROOT / 'src/ops/ops4.py').read_text()
        self.assertIn("u.path=='/api/device-history'", ops)


if __name__ == '__main__':
    unittest.main()
