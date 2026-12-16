import pathlib, re, unittest
from helpers import ROOT

A = ROOT / 'src/agent-release'


class AgentVersion(unittest.TestCase):
    """The agents carry one version, the server accepts it, and the retired Glances check is gone."""

    def test_one_version_everywhere(self):
        linux, windows = (A / 'linux-agent.py').read_text(), (A / 'windows-agent.ps1').read_text()
        (v,) = re.findall(r"\bVERSION='([0-9.]+)'", linux)
        self.assertEqual(re.findall(r"\bversion='([0-9.]+)'", windows), [v])
        quoted = set(re.findall(r"""agent_version=['"]([0-9.]+)['"]""", windows))
        self.assertEqual(quoted, {v})
        self.assertIn(f"[version]$target -gt [version]'{v}'", windows)

    def test_server_accepts_agent_version(self):
        (v,) = re.findall(r"\bVERSION='([0-9.]+)'", (A / 'linux-agent.py').read_text())
        command = (ROOT / 'src/command/command.py').read_text()
        ready = re.search(r'READY_VERSIONS=\(([^)]*)\)', command).group(1)
        self.assertIn(f'"{v}"', ready.replace('READY_VERSION', re.search(r'READY_VERSION="[0-9.]+"', command).group(0).split('=')[1]))
        for f in ('src/command/windows_password.py', 'src/remote/windows_password.py'):
            self.assertIn(f"'{v}'", re.search(r"agent_version'\) not in \(([^)]*)\)", (ROOT / f).read_text()).group(1), f)
        # remote_trust accepts every release from 1.4.6 on by comparing versions.
        floor = re.search(r"\)<\((\d+),(\d+),(\d+)\)", (ROOT / 'src/command/remote_trust.py').read_text())
        self.assertIsNotNone(floor)
        self.assertGreaterEqual(tuple(map(int, v.split('.'))), tuple(map(int, floor.groups())))

    def test_no_glances_check(self):
        for f in ('linux-agent.py', 'windows-agent.ps1'):
            self.assertIsNone(re.search(r'(?i)glances', (A / f).read_text()), f)


if __name__ == '__main__':
    unittest.main()
