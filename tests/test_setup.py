import unittest
import helpers  # noqa: F401  (sets sys.path)
import setup

GOOD = {'ops_url': 'ops.example.com', 'server_ip': '172.16.10.10', 'admin_networks': '172.16.10.0/24',
        'agent_networks': '', 'host_domain': 'corp.example.com', 'server_name': 'RMM01', 'username': 'admin',
        'password': 'x' * 24, 'password2': 'x' * 24}


class Validate(unittest.TestCase):
    def test_good(self):
        p = setup.validate(dict(GOOD))
        self.assertEqual(p['settings']['ops_url'], 'https://ops.example.com')
        self.assertEqual(p['host'], 'ops.example.com')
        self.assertEqual(p['agent_networks'], ['172.16.10.0/24'])  # defaults to the administrator networks
        self.assertEqual(p['settings']['admin_networks'], ['172.16.10.0/24'])
        self.assertEqual(p['settings']['bind'], '127.0.0.1')

    def bad(self, **change):
        with self.assertRaises(setup.Invalid):
            setup.validate(dict(GOOD, **change))

    def test_rejects(self):
        self.bad(ops_url='https://ops.example.com/path')
        self.bad(ops_url='https://ops.example.com:8443')
        self.bad(ops_url='https://172.16.10.10')
        self.bad(server_ip='not-an-ip')
        self.bad(admin_networks='8.8.8.0/24')           # not private
        self.bad(admin_networks='172.16.10.5/24')       # host bits set
        self.bad(admin_networks='')
        self.bad(username='Admin!')
        self.bad(password='short', password2='short')
        self.bad(password2='y' * 24)
        self.bad(host_domain='bad domain')



class Accounts(unittest.TestCase):
    def test_password_record_matches_identity(self):
        import hashlib
        r = setup.password_record('correct horse battery staple')
        self.assertTrue(r['enabled'])
        self.assertEqual(r['hash'], hashlib.pbkdf2_hmac('sha256', b'correct horse battery staple', bytes.fromhex(r['salt']), 600000).hex())


if __name__ == '__main__':
    unittest.main()
