"""Phase 4: the Proxmox VE / Proxmox Backup Server integration, driven end to end against mock Proxmox APIs.

The checks live in proxmox_checks.py and guest_checks.py (ported from the HyperX Ops Proxmox checks). Each runs in its
own isolated interpreter because it starts servers, threads and sockets and changes module state.
"""
import pathlib, re, subprocess, sys, unittest

HERE = pathlib.Path(__file__).resolve().parent


def run(script):
    r = subprocess.run([sys.executable, '-I', str(HERE / script)], capture_output=True, text=True, timeout=600)
    return r.returncode, r.stdout + r.stderr


class Proxmox(unittest.TestCase):
    def test_connector_wizard_and_relay(self):
        code, out = run('proxmox_checks.py')
        self.assertEqual(code, 0, out[-3000:])
        self.assertRegex(out, r'All \d+ HyperX RMM Proxmox checks passed')

    def test_install_agent(self):
        code, out = run('guest_checks.py')
        self.assertEqual(code, 0, out[-3000:])
        self.assertRegex(out, r'All \d+ Install Agent checks passed')


if __name__ == '__main__':
    unittest.main()
