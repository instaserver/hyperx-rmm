"""HX DATA 1.0: Settings › Data kept on this server."""
import importlib, os, pathlib, re, sys, tempfile, unittest
from helpers import ROOT


class DataKept(unittest.TestCase):
    def setUp(self):
        self.d = pathlib.Path(tempfile.mkdtemp())
        os.environ['HX_DATA_BASE'] = str(self.d / 'lib')
        os.environ['HX_DATA_BACKUPS'] = str(self.d / 'backups')
        sys.modules.pop('hxdatastore', None)
        self.D = importlib.import_module('hxdatastore')

    def put(self, rel, n):
        p = self.d / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b'x' * n)

    def test_each_file_is_counted_once(self):
        self.put('lib/remote/recordings/1.rec', 100000)
        self.put('lib/remote/scripts.sqlite3', 20000)
        self.put('lib/audit/audit.db', 8000)
        self.put('lib/groups/groups.sqlite3', 4000)
        self.put('backups/hyperx-rmm-1.tar.gz', 50000)
        r = self.D.report(now=1.0)
        by = {a['key']: a for a in r['areas']}
        self.assertEqual(by['recordings']['files'], 1)
        self.assertEqual(by['scripts']['files'], 1)          # the recordings under remote/ are not counted twice
        self.assertEqual((by['audit']['files'], by['backups']['files'], by['other']['files']), (1, 1, 1))
        self.assertGreaterEqual(by['recordings']['bytes'], 100000)
        self.assertTrue(r['complete'])
        self.assertEqual(len(r['disks']), 1)                  # one file system

    def test_budget_marks_partial_counts(self):
        for i in range(20):
            self.put('lib/ops/h%d' % i, 10)
        self.D.MAX_FILES = 5
        self.assertFalse(self.D.report()['complete'])

    def test_cache(self):
        a = self.D.cached(now=100.0)
        self.put('lib/help/x', 10)
        self.assertEqual(self.D.cached(now=200.0)['checked'], 100.0)
        self.assertEqual(self.D.cached(now=200.0, fresh=True)['checked'], 200.0)
        self.assertEqual(self.D.cached(now=100.0 + 2 * self.D.CACHE_SECONDS)['checked'], 100.0 + 2 * self.D.CACHE_SECONDS)

    def test_pages_exist_and_wiring(self):
        tabs = set(re.findall(r'data-tab="([a-z0-9-]+)"', (ROOT / 'src/ops/web/index.html').read_text()))
        for key, label, dirs, kept, page in self.D.AREAS:
            self.assertIn(page, tabs, key)
        uc = (ROOT / 'src/update-center/update_center.py').read_text()
        self.assertIn("path == '/updates/api/storage' and not post", uc)
        self.assertIn("FILES['/datakept.js']", (ROOT / 'src/ops/ops4.py').read_text())
        self.assertIn('/datakept.js?v=', (ROOT / 'src/ops/web/index.html').read_text())
