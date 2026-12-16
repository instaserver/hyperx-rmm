import importlib, pathlib, re, unittest
from helpers import load_settings, ROOT

CFG = {'ops_url': 'https://ops.example.com', 'server_ip': '192.0.2.2', 'protected_hosts': ['pve*']}


def payload(cfg=CFG):
    load_settings(cfg)
    return importlib.import_module('prepare_payload')


class Render(unittest.TestCase):
    def test_fills_placeholders(self):
        p = payload()
        out = p.render_text('a=__HX_OPS_URL__ b=__HX_SERVER__ c=__HX_SERVER_IP__ d=__HX_PROTECTED_RE__')
        self.assertIn('a=https://ops.example.com', out)
        self.assertIn('b=ops.example.com', out)
        self.assertIn('c=192.0.2.2', out)
        self.assertTrue(re.fullmatch(out.split('d=')[1], 'PVE01'))

    def test_no_protected_hosts_matches_nothing(self):
        p = payload({'ops_url': 'https://ops.example.com'})
        self.assertEqual(p.protected_re(), '(?!)')

    def test_server_ip_required_when_used(self):
        p = payload({'ops_url': 'https://ops.example.com'})
        with self.assertRaises(ValueError):
            p.render_text('__HX_SERVER_IP__')

    def test_rejects_quotes(self):
        p = payload()
        with self.assertRaises(ValueError):
            p.render_text('__X__', {'__X__': "it's"})

    def test_agents_leave_no_placeholders(self):
        p = payload()
        extra = {k: 'AAAA' for k in ('__HX_COMMAND_PEM_B64__', '__HX_COMMAND_XML_B64__', '__HX_REMOTE_PUBLIC_KEY__')}
        for name in p.AGENTS:
            out = p.render_text((ROOT / 'src/agent-release' / name).read_text(), extra)
            self.assertEqual(re.findall(r'__HX_[A-Z0-9_]+__', out), [], name)
        compile(p.render_text((ROOT / 'src/agent-release/linux-agent.py').read_text(), extra), 'linux-agent.py', 'exec')


if __name__ == '__main__':
    unittest.main()
