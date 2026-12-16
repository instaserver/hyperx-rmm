"""Phase 2 part 3: the compliance collector (certificates and agent patch scans)."""
import json, pathlib, sys, tempfile, time, unittest
from helpers import ROOT

sys.path.insert(0, str(ROOT / 'src' / 'ops'))
import compliance, hxcompliance

DAY = 86400


class Thresholds(unittest.TestCase):
    def test_levels(self):
        now = 1_000_000_000
        level = lambda days: compliance.cert_row('x', now + days * DAY + 60, now, 's')['level']
        self.assertEqual(level(90), 'healthy')
        self.assertEqual(level(31), 'healthy')
        self.assertEqual(level(30), 'warning')
        self.assertEqual(level(8), 'warning')
        self.assertEqual(level(7), 'critical')
        self.assertEqual(compliance.cert_row('x', now - 1, now, 's')['status'], 'Expired')
        self.assertEqual(compliance.cert_row('x', None, now, 's')['level'], 'unknown')

    def test_npm_rows(self):
        now = time.time()
        rows = compliance.npm_rows([
            {'provider': 'letsencrypt', 'domain_names': ['rmm.example.com'], 'expires_on': '2099-01-01 00:00:00'},
            {'provider': 'other', 'nice_name': 'Internal CA', 'domain_names': [], 'expires_on': 'garbage'},
            'not a certificate'], now)
        self.assertEqual([r['name'] for r in rows], ['rmm.example.com', 'Internal CA'])
        self.assertEqual(rows[0]['source'], "Nginx Proxy Manager · Let's Encrypt")
        self.assertEqual(rows[1]['level'], 'unknown')


class Build(unittest.TestCase):
    def setUp(self):
        self.endpoints = compliance.endpoints
        compliance.endpoints = lambda: []

    def tearDown(self):
        compliance.endpoints = self.endpoints

    def build(self, old, proxmox=False, npm=None):
        calls = []
        def npm_hosts(o):
            calls.append(1)
            if npm is None:
                raise OSError('down')
            return [], npm
        patch = lambda rows, now: [dict(name='FS01', kind='linux', level='healthy')]
        return compliance.build(old, 1000.0, npm_hosts, None, patch, proxmox), calls

    def test_npm_down_is_a_note_not_a_failure(self):
        d, _ = self.build({})
        self.assertEqual(d['certificates']['rows'], [])
        self.assertIn('Nginx Proxy Manager certificates unavailable', d['certificates']['notes'])
        self.assertFalse(d['backups']['available'])
        self.assertEqual(d['updates'][0]['name'], 'FS01')

    def test_certificates_cached_for_five_minutes(self):
        old = {'certificates': {'rows': [{'name': 'cached'}], 'notes': [], 'sampled': 900.0}}
        d, calls = self.build(old, npm=[])
        self.assertEqual(d['certificates']['rows'][0]['name'], 'cached')
        self.assertEqual(calls, [])
        old['certificates']['sampled'] = 0
        d, calls = self.build(old, npm=[])
        self.assertEqual(calls, [1])

    def test_write_is_world_readable_json(self):
        with tempfile.TemporaryDirectory() as t:
            compliance.write(pathlib.Path(t) / 'compliance.json', {'a': 1})
            p = pathlib.Path(t) / 'compliance.json'
            self.assertEqual(json.loads(p.read_text()), {'a': 1})
            self.assertEqual(p.stat().st_mode & 0o777, 0o644)


class Endpoints(unittest.TestCase):
    def test_clean(self):
        self.assertEqual(hxcompliance.clean(['Mail.Example.com', 'fs01.example.com:8443', 'mail.example.com:443']),
                         ['mail.example.com:443', 'fs01.example.com:8443'])
        for bad in (['bad host'], ['x.example.com:0'], ['x.example.com:70000'], ['-x.example.com'], 'mail.example.com',
                    ['a'] * 51, [''], ['http://x.example.com']):
            with self.assertRaises(ValueError, msg=bad):
                hxcompliance.clean(bad)

    def test_save_and_load(self):
        with tempfile.TemporaryDirectory() as t:
            p = pathlib.Path(t) / 'endpoints.json'
            self.assertEqual(hxcompliance.load(p), [])
            hxcompliance.save(['mail.example.com'], p)
            self.assertEqual(hxcompliance.load(p), ['mail.example.com:443'])


if __name__ == '__main__':
    unittest.main()
