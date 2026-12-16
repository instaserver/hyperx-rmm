import json, os, pathlib, tempfile, unittest
import helpers
import hxnetworks as N
import setup


class FakeNPM:
    def __init__(self, online=True):
        self.online, self.puts = online, []
        self.host = {'id': 7, 'domain_names': ['ops.example.com'], 'advanced_config': 'old', 'certificate_id': 3}

    def find_host(self, host):
        return self.host if host in self.host['domain_names'] else None

    def call(self, method, path, payload=None, timeout=30):
        if method == 'PUT':
            self.puts.append(payload)
            return {'id': 7}
        return {'meta': {'nginx_online': self.online, 'nginx_err': 'bad'}}


class Networks(unittest.TestCase):
    def setUp(self):
        self.etc = pathlib.Path(tempfile.mkdtemp())
        files = {'rmm.json': {'ops_url': 'https://ops.example.com', 'bind': '127.0.0.1', 'admin_networks': ['192.0.2.0/24']},
                 'identity/private-console.json': {'admin_ipv4': ['192.0.2.0/24']},
                 'update-center/private-console.json': {'admin_ipv4': ['192.0.2.0/24']},
                 'ops-access/admin-access.json': {'mode': 'hx', 'admin_ipv4': ['192.0.2.0/24']},
                 'agent-release/server.json': {'bind': '127.0.0.1', 'allowed_networks': ['192.0.2.0/24'], 'excluded_clients': []}}
        for rel, obj in files.items():
            p = self.etc / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(json.dumps(obj))
        os.chmod(self.etc / 'update-center/private-console.json', 0o600)
        self.restarted = []
        self.opt = pathlib.Path(tempfile.mkdtemp())
        (self.opt / 'npm-templates').symlink_to(helpers.ROOT / 'packaging' / 'npm')
        (self.opt / 'setup').symlink_to(helpers.ROOT / 'src' / 'setup')

    def apply(self, admin, agents, npm):
        return N.apply(admin, agents, etc=self.etc, opt=self.opt, client=npm, step=lambda t: None,
                       restart_services=lambda: self.restarted.append(True))

    def test_parse(self):
        self.assertEqual(N.networks('172.16.10.0/24, 172.16.20.0/24\n172.16.10.0/24', 'x', 8), ['172.16.10.0/24', '172.16.20.0/24'])
        for bad in ('', '8.8.8.0/24', '172.16.10.5/24', 'nonsense'):
            with self.assertRaises(N.Invalid):
                N.networks(bad, 'x', 8)
        with self.assertRaises(N.Invalid):
            N.networks(['172.16.%d.0/24' % i for i in range(9)], 'x', 8)

    def test_apply_changes_every_file_and_the_proxy(self):
        npm = FakeNPM()
        self.apply('172.16.10.0/24 172.16.20.0/24', '172.16.10.0/24', npm)
        self.assertEqual(N.current(self.etc), {'admin': ['172.16.10.0/24', '172.16.20.0/24'], 'agents': ['172.16.10.0/24']})
        for rel in ('identity/private-console.json', 'update-center/private-console.json', 'ops-access/admin-access.json'):
            self.assertEqual(json.loads((self.etc / rel).read_text())['admin_ipv4'], ['172.16.10.0/24', '172.16.20.0/24'])
        self.assertEqual(json.loads((self.etc / 'ops-access/admin-access.json').read_text())['mode'], 'hx')
        self.assertEqual(os.stat(self.etc / 'update-center/private-console.json').st_mode & 0o777, 0o600)
        self.assertEqual(len(npm.puts), 1)
        self.assertEqual(set(npm.puts[0]), {'advanced_config'})  # the certificate and other fields are kept
        self.assertIn('allow 172.16.20.0/24;', npm.puts[0]['advanced_config'])
        self.assertEqual(self.restarted, [True])

    def test_rejected_proxy_config_changes_nothing(self):
        npm = FakeNPM(online=False)
        with self.assertRaises(RuntimeError):
            self.apply('172.16.10.0/24', '172.16.10.0/24', npm)
        self.assertEqual(npm.puts[-1], {'advanced_config': 'old'})
        self.assertEqual(N.current(self.etc)['admin'], ['192.0.2.0/24'])
        self.assertEqual(self.restarted, [])

    def test_web_change_refuses_a_lockout(self):
        var = pathlib.Path(tempfile.mkdtemp())
        with self.assertRaises(N.Invalid):
            N.start_job(['172.16.10.0/24'], ['172.16.10.0/24'], 'admin', '172.16.20.57', var=var, launch=lambda *a, **k: None)
        launched = []

        class R:
            returncode = 0
        job = N.start_job(['172.16.10.0/24', '172.16.20.0/24'], ['172.16.10.0/24'], 'admin', '172.16.20.57', var=var,
                          launch=lambda cmd, **k: launched.append(cmd) or R())
        self.assertEqual(job['state'], 'queued')
        self.assertIn('run', launched[0])
        self.assertEqual(N.latest_job(var)['id'], job['id'])
        with self.assertRaises(N.Invalid):  # one change at a time
            N.start_job(['172.16.20.0/24'], ['172.16.20.0/24'], 'admin', '172.16.20.57', var=var, launch=lambda *a, **k: R())


class Wizard(unittest.TestCase):
    GOOD = {'ops_url': 'ops.example.com', 'server_ip': '172.16.10.10', 'admin_networks': '172.16.10.0/24',
            'agent_networks': '', 'host_domain': '', 'server_name': 'RMM01', 'username': 'admin',
            'password': 'x' * 24, 'password2': 'x' * 24}

    def test_browser_outside_admin_networks_is_refused(self):
        with self.assertRaises(setup.Invalid) as e:
            setup.validate(dict(self.GOOD), '172.16.20.57')
        self.assertIn('172.16.20.0/24', str(e.exception))
        setup.validate(dict(self.GOOD, admin_networks='172.16.10.0/24, 172.16.20.0/24'), '172.16.20.57')
        setup.validate(dict(self.GOOD), '172.16.10.50')


if __name__ == '__main__':
    unittest.main()
