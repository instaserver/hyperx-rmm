"""Startup and collection costs: the NPM sign-in is reused, and the program is byte-compiled at install."""
import io, json, os, pathlib, stat, sys, tempfile, time, unittest, urllib.error
import helpers
sys.path.insert(0, str(helpers.ROOT / 'src' / 'ops'))
import native
import provision


class FakeOps:
    """The parts of ops4 that native.npm_hosts uses, counting NPM sign-ins."""

    def __init__(self, expires='2099-01-01T00:00:00.000Z', reject=()):
        self.logins, self.reads, self.expires, self.reject = 0, [], expires, set(reject)
        self.OPENER = self

    def open(self, req, timeout=None):
        assert req.full_url == 'http://127.0.0.1:81/api/tokens' and req.get_method() == 'POST'
        self.logins += 1
        return io.BytesIO(json.dumps({'token': 'token-%d' % self.logins, 'expires': self.expires}).encode())

    def get(self, url, headers=None):
        token = headers['Authorization'][len('Bearer '):]
        self.reads.append(token)
        if token in self.reject:
            raise urllib.error.HTTPError(url, 401, 'Unauthorized', {}, None)
        return []

    def httpsbase(self, v):
        return v


class NpmToken(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        d = pathlib.Path(self.dir.name)
        admin = d / 'admin.json'
        admin.write_text(json.dumps({'email': 'admin@example.com', 'password': 'x' * 32}))
        self.old = native.CONFIG, native.NPM_ADMIN, native.NPM_TOKEN
        native.CONFIG, native.NPM_ADMIN = d / 'missing.json', admin
        (d / 'run').mkdir(mode=0o700)
        native.NPM_TOKEN = d / 'run' / 'npm-token.json'
        native._NPM_TOKEN.clear()

    def tearDown(self):
        native.CONFIG, native.NPM_ADMIN, native.NPM_TOKEN = self.old
        native._NPM_TOKEN.clear()
        self.dir.cleanup()

    def test_one_sign_in_per_collection(self):
        o = FakeOps()
        native.npm_hosts(o)
        native.npm_hosts(o)  # the compliance page reads NPM again in the same run
        self.assertEqual(o.logins, 1)

    def test_token_kept_between_runs_root_only(self):
        o = FakeOps()
        native.npm_hosts(o)
        native._NPM_TOKEN.clear()  # a new collector process
        native.npm_hosts(o)
        self.assertEqual(o.logins, 1)
        self.assertEqual(stat.S_IMODE(native.NPM_TOKEN.stat().st_mode), 0o600)

    def test_rejected_token_signs_in_again(self):
        o = FakeOps(reject={'token-1'})
        self.assertEqual(native.npm_hosts(o), ([], []))
        self.assertEqual(o.logins, 2)
        self.assertEqual(o.reads[-1], 'token-2')

    def test_second_rejection_is_an_error(self):
        o = FakeOps(reject={'token-1', 'token-2'})
        with self.assertRaises(urllib.error.HTTPError):
            native.npm_hosts(o)

    def test_not_reused_near_expiry(self):
        soon = time.strftime('%Y-%m-%dT%H:%M:%S.000Z', time.gmtime(time.time() + 1800))
        o = FakeOps(expires=soon)
        native.npm_hosts(o)
        native.npm_hosts(o)
        self.assertEqual(o.logins, 2)

    def test_reuse_is_bounded(self):
        now = time.time()
        self.assertLessEqual(native._token_until('2099-01-01T00:00:00.000Z', now), now + native.NPM_TOKEN_REUSE)
        self.assertLessEqual(native._token_until('not a date', now), now + native.NPM_TOKEN_REUSE)

    def test_other_account_signs_in(self):
        o = FakeOps()
        native.npm_hosts(o)
        native.NPM_ADMIN.write_text(json.dumps({'email': 'other@example.com', 'password': 'y' * 32}))
        native._NPM_TOKEN.clear()
        native.npm_hosts(o)
        self.assertEqual(o.logins, 2)

    def test_no_runtime_folder_keeps_it_in_memory(self):
        native.NPM_TOKEN = pathlib.Path(self.dir.name) / 'absent' / 'npm-token.json'
        o = FakeOps()
        native.npm_hosts(o)
        native.npm_hosts(o)
        self.assertEqual(o.logins, 1)
        self.assertFalse(native.NPM_TOKEN.parent.exists())


class CollectorUnit(unittest.TestCase):
    def test_token_folder_is_private_tmpfs(self):
        unit = (helpers.ROOT / 'packaging' / 'systemd' / 'hxrmm-collect.service').read_text()
        self.assertIn('RuntimeDirectory=hxrmm-collect\n', unit)
        self.assertIn('RuntimeDirectoryMode=0700\n', unit)
        self.assertIn('RuntimeDirectoryPreserve=yes\n', unit)
        self.assertEqual(str(native.NPM_TOKEN), '/run/hxrmm-collect/npm-token.json')


class Bytecode(unittest.TestCase):
    def test_compiled_readable_by_every_account(self):
        with tempfile.TemporaryDirectory() as d:
            mod = pathlib.Path(d) / 'common'
            mod.mkdir()
            (mod / 'example.py').write_text('VALUE = 1\n')
            (mod / 'example.py').chmod(0o600)  # whatever the source mode, the cache is world-readable
            old = os.umask(0o077)  # Update Center runs upgrades with a strict umask
            try:
                self.assertTrue(provision.compile_program(pathlib.Path(d)))
            finally:
                os.umask(old)
            cache = mod / '__pycache__'
            pyc = next(cache.glob('example.*.pyc'))
            self.assertEqual(stat.S_IMODE(cache.stat().st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(pyc.stat().st_mode), 0o644)

    def test_install_compiles(self):
        src = (helpers.ROOT / 'installer' / 'provision.py').read_text()
        body = src[src.index('def copy_program'):src.index('def install_units_and_commands')]
        self.assertIn('compile_program()', body)


if __name__ == '__main__':
    unittest.main()
