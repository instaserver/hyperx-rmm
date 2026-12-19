"""installer/bootstrap.sh, the one-line installer at releases.hxrmm.app/install.sh: its feed check."""
import base64, importlib.util, json, pathlib, re, subprocess, sys, tempfile, unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = (ROOT / 'installer' / 'bootstrap.sh').read_text()
PICK = re.search(r"<<'EOF'\n(.*?)\nEOF\n", SCRIPT, re.S).group(1)


def releases():
    spec = importlib.util.spec_from_file_location('hx_releases_bootstrap', ROOT / 'src' / 'update-center' / 'releases.py')
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


class BootstrapTest(unittest.TestCase):
    def test_shell_syntax(self):
        subprocess.run(['sh', '-n', str(ROOT / 'installer' / 'bootstrap.sh')], check=True)

    def test_keys_match_the_update_center(self):
        RL = releases()
        self.assertIn('KEYS = %r' % (RL.FEED_KEYS,), PICK)
        self.assertIn(repr(RL.FEED_CONTEXT)[1:], PICK)
        self.assertIn(RL.LABEL_RE.pattern, PICK.replace("r'", '').replace("')", ''))

    def test_main_runs_last(self):
        self.assertEqual(SCRIPT.rstrip().splitlines()[-1], 'main "$@"')

    def pick(self, feed, *args):
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: F401
        except ImportError:
            self.skipTest('python3-cryptography is missing')
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / 'releases.json'
            p.write_text(json.dumps(feed))
            code = PICK.replace("'hx-release-1': '", "'test-1': '" + self.pub + "', 'x': '")
            r = subprocess.run([sys.executable, '-I', '-c', code, str(p), *args], capture_output=True, text=True)
            return r.returncode, r.stdout.strip(), r.stderr.strip()

    def entry(self, version, prerelease=False, tamper=False):
        name = 'hxrmm-%s.tar.gz' % version
        text = json.dumps({'version': version, 'package': {'name': name, 'sha256': 'a' * 64, 'bytes': 12}})
        sig = self.key.sign(b'hxrmm-release-manifest\n' + text.encode())
        if tamper:
            text = text.replace('12', '13')
        return {'version': version, 'prerelease': prerelease, 'manifest': text, 'key': 'test-1',
                'signature': base64.b64encode(sig).decode(), 'url': 'https://releases.hxrmm.app/v1/files/' + name}

    def setUp(self):
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        except ImportError:
            self.key = None
            return
        self.key = Ed25519PrivateKey.generate()
        self.pub = base64.b64encode(self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()

    def test_picks_the_newest_signed_general_release(self):
        if not self.key:
            self.skipTest('python3-cryptography is missing')
        feed = {'schema': 1, 'releases': [self.entry('2.1.0-Build021', tamper=True), self.entry('2.0.4-Build020', True),
                                          self.entry('2.0.3-Build019'), self.entry('2.0.2-Build018')]}
        rc, out, _ = self.pick(feed, '', '0')
        self.assertEqual((rc, out.split()[0]), (0, '2.0.3-Build019'))
        self.assertEqual(self.pick(feed, '', '1')[1].split()[0], '2.0.4-Build020')
        self.assertEqual(self.pick(feed, '2.0.2-Build018', '0')[1].split()[0], '2.0.2-Build018')
        rc, _, err = self.pick(feed, '2.1.0-Build021', '0')
        self.assertNotEqual(rc, 0)
        self.assertIn('no signed release', err)

    def test_refuses_a_foreign_url(self):
        if not self.key:
            self.skipTest('python3-cryptography is missing')
        e = self.entry('2.0.3-Build019')
        e['url'] = 'https://example.com/hxrmm-2.0.3-Build019.tar.gz'
        self.assertNotEqual(self.pick({'schema': 1, 'releases': [e]}, '', '0')[0], 0)


if __name__ == '__main__':
    unittest.main()
