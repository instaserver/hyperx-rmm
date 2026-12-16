import unittest
from helpers import load_settings

BASE = {'ops_url': 'https://Ops.Example.com', 'host_domain': 'corp.example.com',
        'protected_hosts': ['pve*', 'dc01'], 'admin_networks': ['192.0.2.0/24']}


class Settings(unittest.TestCase):
    def test_values(self):
        s = load_settings(BASE)
        self.assertEqual(s.OPS_URL, 'https://ops.example.com')
        self.assertEqual(s.OPS_HOST, 'ops.example.com')
        self.assertEqual(s.SERVER_ADDRESS, 'ops.example.com')

    def test_protected(self):
        s = load_settings(BASE)
        self.assertTrue(s.protected('PVE02'))
        self.assertTrue(s.protected('dc01'))
        self.assertFalse(s.protected('web01'))

    def test_host_address(self):
        s = load_settings(BASE)
        self.assertEqual(s.host_address('WEB01'), 'web01.corp.example.com')
        self.assertEqual(s.host_address('web01.other.example.com'), 'web01.other.example.com')

    def test_admin_network(self):
        s = load_settings(BASE)
        self.assertTrue(s.admin_network('192.0.2.5'))
        self.assertFalse(s.admin_network('198.51.100.1'))
        self.assertFalse(s.admin_network('not-an-ip'))

    def test_defaults_without_file(self):
        s = load_settings({})
        self.assertEqual(s.OPS_URL, 'https://ops.invalid')
        self.assertFalse(s.protected('anything'))

    def test_rejects_bad_urls(self):
        for url in ('http://ops.example.com', 'https://user@ops.example.com', 'https://ops.example.com/path'):
            with self.assertRaises(ValueError):
                load_settings({'ops_url': url})

    def test_rejects_bad_domain(self):
        with self.assertRaises(ValueError):
            load_settings({'host_domain': 'bad domain'})


if __name__ == '__main__':
    unittest.main()
