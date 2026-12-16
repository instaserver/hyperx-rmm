"""Phase 5 integrations: Synology DSM (fake DSM API) and the package mirror (local HTTP server). No NAS needed."""
import http.server, json, os, pathlib, stat, subprocess, sys, tempfile, threading, time, types, unittest
from unittest import mock
import helpers

helpers.load_settings({'ops_url': 'https://ops.example.com', 'server_name': 'RMM01'})
sys.path.insert(0, str(helpers.ROOT / 'src' / 'ops'))
import hxhttp, hxmirror, hxsynology  # noqa: E402
import storage_integrations as SI  # noqa: E402

INFO = {'SYNO.API.Auth': {'path': 'entry.cgi', 'maxVersion': 7}, 'SYNO.Core.System': {'path': 'entry.cgi', 'maxVersion': 3}}
STORAGE = {'vol_info': [{'name': 'volume_1', 'status': 'normal', 'total_size': '1000', 'used_size': '850', 'vol_desc': ''},
                        {'name': 'volume_2', 'status': 'degraded', 'total_size': '1000', 'used_size': '100', 'vol_desc': 'Backups'}],
           'hdd_info': [{'diskno': 'Drive 1', 'model': 'HAT5300 ', 'status': 'normal', 'temp': 34},
                        {'diskno': 'Drive 2', 'model': 'HAT5300', 'status': 'normal', 'temp': 38}]}


class FakeDSM:
    """Stands in for hxhttp.Client: answers query.cgi and entry.cgi like DSM 7."""
    def __init__(self, two_factor=False, admin=True, storage=None):
        self.two_factor = two_factor; self.admin = admin; self.storage = storage or STORAGE; self.calls = []; self.trusted = set()

    def client(self, base, pin=None, label='', timeout=15):
        fake = self
        class C:
            def json(self, path, method='GET', form=None, headers=None, timeout=None):
                fake.calls.append((path, dict(form or {})))
                if path.startswith('/webapi/query.cgi'): return {'success': True, 'data': INFO}
                f = form or {}
                if f['api'] == 'SYNO.API.Auth' and f['method'] == 'login':
                    if f['passwd'] != 'right': return {'success': False, 'error': {'code': 400}}
                    if fake.two_factor and f.get('device_id') not in fake.trusted:
                        if not f.get('otp_code'): return {'success': False, 'error': {'code': 403}}
                        if f['otp_code'] != '123456': return {'success': False, 'error': {'code': 404}}
                        fake.trusted.add('did-1'); return {'success': True, 'data': {'sid': 's1', 'did': 'did-1'}}
                    return {'success': True, 'data': {'sid': 's1'}}
                if f['api'] == 'SYNO.API.Auth': return {'success': True}
                if not fake.admin: return {'success': False, 'error': {'code': 105}}
                if f.get('type') == '"storage"': return {'success': True, 'data': fake.storage}
                return {'success': True, 'data': {'model': 'DS1821+', 'firmware_ver': 'DSM 7.2.2-72806', 'sys_temp': 40}}
        return C()


def cap(kind, name, used=None, total=None, status='OK', usage=None, detail=''):
    import ops4
    return ops4.cap(kind, name, used, total, status, usage, detail)


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        for mod, names in ((hxsynology, ('DIR', 'FILE')), (hxmirror, ('DIR', 'FILE'))):
            p = mock.patch.object(mod, 'DIR', self.dir); p.start(); self.addCleanup(p.stop)
            p = mock.patch.object(mod, 'FILE', self.dir / (mod.FILE.name)); p.start(); self.addCleanup(p.stop)
        os.environ['HX4_STATE'] = tempfile.mkdtemp()
        SI.PENDING.clear()

    def fake(self, **kw):
        f = FakeDSM(**kw); p = mock.patch.object(hxhttp, 'Client', f.client); p.start(); self.addCleanup(p.stop); return f


class Urls(unittest.TestCase):
    def test_clean_url(self):
        self.assertEqual(hxhttp.clean_url('NAS01.example.com:5001/', 'x'), 'https://nas01.example.com:5001')
        for bad in ('http://nas01.example.com:5000', 'https://nas01.example.com/webman', 'https://u:p@nas01.example.com', ''):
            with self.subTest(bad=bad), self.assertRaises(hxhttp.Problem): hxhttp.clean_url(bad, 'x')
        self.assertEqual(hxhttp.clean_url('192.0.2.40:61209/api/v1/status', 'x', ('http', 'https'), path=True), 'http://192.0.2.40:61209/api/v1/status')


class Synology(Base):
    D = dict(url='https://nas01.example.com:5001', username='hx-rmm', password='right')

    def test_check_and_save_private(self):
        self.fake()
        out = hxsynology.save('nas01', dict(self.D), 'admin @ PC1')
        self.assertEqual(out['name'], 'NAS01'); self.assertEqual(out['info']['model'], 'DS1821+')
        self.assertEqual(stat.S_IMODE(hxsynology.FILE.stat().st_mode), 0o600)
        pub = json.dumps(hxsynology.public())
        self.assertNotIn('right', pub); self.assertNotIn('device_id', pub)
        self.assertEqual(json.loads(pub)['systems'][0]['info']['volumes'][1]['status'], 'degraded')

    def test_wrong_password_and_not_admin(self):
        self.fake()
        with self.assertRaisesRegex(hxhttp.Problem, 'user name or password'): hxsynology.check(dict(self.D, password='wrong'))
        self.fake(admin=False)
        with self.assertRaisesRegex(hxhttp.Problem, 'administrators group'): hxsynology.check(dict(self.D))

    def test_two_factor_once_then_trusted_device(self):
        f = self.fake(two_factor=True)
        with self.assertRaises(hxhttp.Problem) as e: SI.handle('synology/test', dict(self.D, name='NAS01'), 'admin', lambda *a: None)
        self.assertTrue(e.exception.detail['otp'])
        r = SI.handle('synology/test', dict(self.D, name='NAS01', otp='123456'), 'admin', lambda *a: None)
        self.assertTrue(r['two_factor'])
        SI.handle('synology/save', dict(self.D, name='NAS01'), 'admin', lambda *a: None)  # no second code
        self.assertEqual(hxsynology.settings()['systems']['NAS01']['device_id'], 'did-1')
        rows = hxsynology.collect(cap)  # the collector signs in with the device token, no code
        self.assertTrue(any(r['name'] == 'NAS01 / Volume 1' for r in rows))
        logins = [c for p, c in f.calls if c.get('method') == 'login']
        self.assertEqual(logins[-1].get('device_id'), 'did-1'); self.assertNotIn('otp_code', logins[-1])

    def test_rows_health_and_capacity_policy(self):
        self.fake()
        hxsynology.save('NAS01', dict(self.D), 'admin')
        rows = {r['name']: r for r in hxsynology.collect(cap)}
        self.assertEqual(rows['NAS01 / Volume 1']['level'], 'warning')  # 85 % used
        self.assertEqual(rows['NAS01 / Backups']['level'], 'critical')  # degraded
        self.assertEqual(rows['NAS01 / drives']['level'], 'healthy')
        self.assertIn('hottest 38', rows['NAS01 / drives']['detail'])
        hxsynology.set_alerts('NAS01', False)
        rows = {r['name']: r for r in hxsynology.collect(cap)}
        self.assertEqual(rows['NAS01 / Volume 1']['level'], 'healthy'); self.assertTrue(rows['NAS01 / Volume 1']['capacity_alert_excluded'])
        self.assertEqual(rows['NAS01 / Backups']['level'], 'critical')  # health still alerts

    def test_failing_drive_and_unreachable(self):
        bad = dict(STORAGE, hdd_info=[{'diskno': 'Drive 3', 'status': 'crashed'}])
        self.fake(storage=bad); hxsynology.save('NAS01', dict(self.D), 'admin')
        rows = {r['name']: r for r in hxsynology.collect(cap)}
        self.assertEqual(rows['NAS01 / drives']['level'], 'critical')
        def boom(*a, **k): raise hxhttp.Problem('Cannot reach nas01.example.com:5001 (timed out)')
        with mock.patch.object(hxsynology, 'read_one', boom):
            rows = hxsynology.collect(cap)
        self.assertEqual(len(rows), 1); self.assertEqual(rows[0]['level'], 'unknown'); self.assertIn('timed out', rows[0]['detail'])

    def test_not_configured(self):
        self.assertEqual(hxsynology.collect(cap), []); self.assertFalse(hxsynology.configured())


class Status(http.server.BaseHTTPRequestHandler):
    doc = {}
    def do_GET(self):
        raw = json.dumps(Status.doc).encode() if self.path == '/api/v1/status' else b''
        self.send_response(200 if raw else 404); self.send_header('Content-Type', 'application/json'); self.end_headers(); self.wfile.write(raw)
    def log_message(self, *a): pass


class Mirror(Base):
    @classmethod
    def setUpClass(cls):
        cls.srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Status)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.url = f'http://127.0.0.1:{cls.srv.server_port}/api/v1/status'

    @classmethod
    def tearDownClass(cls): cls.srv.shutdown()

    def test_generic_document(self):
        Status.doc = {'health': 'Healthy', 'sync': 'Idle', 'repository_summary': '3 / 3', 'progress': {'activity': 'Waiting'},
                      'storage': {'used_bytes': 950, 'total_bytes': 1000, 'state': 'OK'}}
        hxmirror.save(dict(name='mirror01', url=self.url), 'admin')
        status, rows = hxmirror.collect(cap)
        self.assertEqual(status['state'], 'Healthy'); self.assertEqual(status['activity'], 'Waiting'); self.assertEqual(status['name'], 'MIRROR01')
        self.assertEqual(rows[0]['name'], 'MIRROR01 / repository'); self.assertEqual(rows[0]['level'], 'critical')  # 95 %

    def test_pom_schema_checks_counts_and_age(self):
        repos = [{'id': 'a', 'status': 'CURRENT'}, {'id': 'b', 'status': 'CURRENT'}]
        Status.doc = {'health': 'Healthy', 'repository_summary': '2 / 2', 'repository_count': 2, 'current_count': 2, 'attention_count': 0,
                      'repositories': repos, 'generated_epoch': time.time(), 'sync': 'Idle', 'network': {'rx_label': '1 MB/s'}}
        hxmirror.save(dict(url=self.url), 'admin')
        self.assertEqual(hxmirror.collect(cap)[0]['state'], 'Healthy')
        Status.doc['generated_epoch'] = time.time() - 3600
        self.assertEqual(hxmirror.collect(cap)[0]['state'], 'Unknown')

    def test_not_a_mirror_and_unreachable(self):
        Status.doc = {'hello': 'world'}
        with self.assertRaisesRegex(hxhttp.Problem, 'none of the mirror status fields'): hxmirror.check(dict(url=self.url))
        Status.doc = {'health': 'Healthy'}; hxmirror.save(dict(url=self.url), 'admin')
        with mock.patch.object(hxmirror, 'fetch', side_effect=hxhttp.Problem('Cannot reach (connection refused)')):
            status, rows = hxmirror.collect(cap)
        self.assertEqual(status['state'], 'Unavailable'); self.assertEqual(rows[0]['level'], 'unknown')
        hxmirror.remove(); self.assertEqual(hxmirror.collect(cap), ({}, []))


class Page(unittest.TestCase):
    def test_wizards_present_and_routes_served(self):
        html = (helpers.ROOT / 'src/command/integrations.html').read_text()
        for x in ('id="sw"', 'id="mw"', 'id="card-synology"', 'id="card-mirror"', 'integrations-storage.js', 'synouser --add', 'hxsynology add'):
            self.assertIn(x, html)
        self.assertNotIn('Coming in Phase 5', html)
        self.assertIn("'integrations-storage.js'", (helpers.ROOT / 'src/command/integrations.py').read_text())


if __name__ == '__main__':
    unittest.main()


class MirrorStatusService(unittest.TestCase):
    """The service that runs on a Proxmox Offline Mirror host: a fake mirror tree, no systemd units configured."""
    def test_collect_and_read_back(self):
        import importlib, datetime as dt
        d = pathlib.Path(tempfile.mkdtemp()); root = d / 'mirror'
        now = time.time(); fresh = dt.datetime.fromtimestamp(now - 3600, dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
        old = dt.datetime.fromtimestamp(now - 50 * 3600, dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
        for name, snap in (('debian-main', fresh), ('pve-no-sub', old)):
            s = root / name / snap / 'dists' / 'trixie'; s.mkdir(parents=True)
            (s / 'InRelease').write_text('Origin: Debian\nSHA256:\n')
            (root / name / 'last').symlink_to(root / name / snap)
        (d / 'pom.cfg').write_text(f'mirror: debian-main\n\tbase-dir {root}\n\trepository deb http://deb.example.com trixie main\n\n'
                                   f'mirror: pve-no-sub\n\tbase-dir {root}\n')
        (d / 'config.json').write_text(json.dumps({'allowed': ['192.0.2.10'], 'pom_config': str(d / 'pom.cfg')}))
        os.environ['HX_MIRROR_STATUS_CONFIG'] = str(d / 'config.json'); os.environ['HX_MIRROR_STATUS_STATE'] = str(d / 'state' / 'status.json')
        self.addCleanup(os.environ.pop, 'HX_MIRROR_STATUS_CONFIG'); self.addCleanup(os.environ.pop, 'HX_MIRROR_STATUS_STATE')
        sys.path.insert(0, str(helpers.ROOT / 'src' / 'mirror-status')); sys.modules.pop('hxmirror_status', None)
        S = importlib.import_module('hxmirror_status')
        with mock.patch('builtins.print'): S.collect()
        raw = json.loads((d / 'state' / 'status.json').read_text())
        self.assertEqual(raw['repository_summary'], '1 / 2'); self.assertEqual(raw['health'], 'ATTENTION')
        self.assertEqual({r['id']: r['status'] for r in raw['repositories']}, {'debian-main': 'CURRENT', 'pve-no-sub': 'STALE'})
        self.assertEqual(raw['sync'], 'Idle'); self.assertEqual(raw['storage']['state'] in ('OK', 'LOW SPACE'), True)
        self.assertIn('192.0.2.10', S.CFG['allowed']); self.assertIn('127.0.0.1', S.CFG['allowed'])
        status, storage = hxmirror.parse(raw)  # what HyperX RMM reads from it
        self.assertEqual(status['state'], 'ATTENTION'); self.assertEqual(status['current'], '1 / 2'); self.assertIsNotNone(storage['total'])

    def test_installer_and_units_ship(self):
        src = helpers.ROOT / 'src' / 'mirror-status'
        for f in ('install.sh', 'hxmirror_status.py', 'hyperx-mirror-status-api.service', 'hyperx-mirror-status-collect.service', 'hyperx-mirror-status-collect.timer'):
            self.assertTrue((src / f).is_file(), f)
        self.assertTrue(os.access(src / 'install.sh', os.X_OK))
        self.assertEqual(subprocess.run(['sh', '-n', str(src / 'install.sh')]).returncode, 0)
        self.assertIn("'src/mirror-status': 'mirror-status'", (helpers.ROOT / 'installer' / 'provision.py').read_text())
