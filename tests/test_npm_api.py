import re, unittest
import helpers
import npm_api

TEMPLATES = helpers.ROOT / 'packaging' / 'npm'


class Render(unittest.TestCase):
    def setUp(self):
        self.conf = npm_api.render(TEMPLATES, 'ops.example.com', '127.0.0.1', ['172.16.10.0/24'], ['172.16.10.0/24', '172.16.20.0/24'])

    def test_every_template_is_used(self):
        on_disk = {p.name[:-len('.conf.tmpl')] for p in TEMPLATES.glob('*.conf.tmpl')}
        self.assertEqual(on_disk, set(npm_api.TEMPLATES))

    def test_filled(self):
        self.assertNotIn('{{', self.conf)
        self.assertIn('allow 172.16.10.0/24;', self.conf)
        self.assertIn('allow 172.16.20.0/24;', self.conf)
        self.assertIn('proxy_set_header Host ops.example.com;', self.conf)

    def test_locations(self):
        locs = re.findall(r'^location (\^~ )?(\S+) \{', self.conf, re.M)
        self.assertEqual(sorted(p for _, p in locs), sorted(['/', '/auth/', '/updates/', '/updates/command/',
                         '/updates/remote/', '/deploy/', '/agents/stable/', '/api/v1', '/portal/']))
        # Nginx Proxy Manager drops its own default location only when the advanced config has "location / {".
        self.assertRegex(self.conf, r'(?m)^location / \{')

    def test_upstreams_are_local(self):
        for target in re.findall(r'proxy_pass (\S+);', self.conf):
            self.assertTrue(target.startswith('http://127.0.0.1:'), target)

    def test_balanced(self):
        self.assertEqual(self.conf.count('{'), self.conf.count('}'))

    def test_payload(self):
        p = npm_api.proxy_host_payload('ops.example.com', 7, self.conf)
        self.assertEqual(p['domain_names'], ['ops.example.com'])
        self.assertEqual((p['forward_host'], p['forward_port'], p['certificate_id'], p['ssl_forced']), ('127.0.0.1', 61211, 7, True))

    def test_multipart(self):
        body, ctype = npm_api.multipart({'certificate': ('c.pem', b'CERT'), 'certificate_key': ('k.pem', b'KEY')})
        boundary = ctype.split('boundary=')[1]
        self.assertIn(b'name="certificate"', body)
        self.assertTrue(body.endswith(('--' + boundary + '--\r\n').encode()))


if __name__ == '__main__':
    unittest.main()
