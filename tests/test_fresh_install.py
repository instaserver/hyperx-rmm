"""A new installation has no integrations yet: the collector must still work."""
import json, pathlib, sys, tempfile, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / 'src' / 'ops'))
import native


class FreshConfig(unittest.TestCase):
    def test_missing_file_uses_local_npm(self):
        with tempfile.TemporaryDirectory() as d:
            admin = pathlib.Path(d) / 'admin.json'
            admin.write_text(json.dumps({'email': 'admin@example.com', 'password': 'x' * 32}))
            old = native.CONFIG, native.NPM_ADMIN
            native.CONFIG, native.NPM_ADMIN = pathlib.Path(d) / 'missing.json', admin
            try:
                c = native.config()
            finally:
                native.CONFIG, native.NPM_ADMIN = old
        self.assertEqual(c['expected'], [])
        self.assertEqual(c['pve_endpoints'], [])
        self.assertEqual(c['npm']['url'], 'http://127.0.0.1:81')
        self.assertTrue(c['npm']['allow_private_http'])
        self.assertEqual(c['npm']['identity'], 'admin@example.com')


class NoOldBranding(unittest.TestCase):
    def test_screens_say_hyperx_rmm(self):
        root = pathlib.Path(__file__).resolve().parents[1] / 'src'
        for p in list(root.rglob('*.html')) + list(root.rglob('*.webmanifest')):
            t = p.read_text()
            for old in ('HyperX Ops', 'HyperX Operations', 'HYPERX OPERATIONS', 'SOLUTIONS', 'HX V4', 'HYPERX'):
                self.assertNotIn(old, t, f'{p.name} still says {old}')


if __name__ == '__main__':
    unittest.main()
