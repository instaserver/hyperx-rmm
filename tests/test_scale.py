"""HX RMM SCALE 1.0: up to 2,000 agents. The enrollment registry is parsed once per change, the command channel holds a
slot for every agent, and waiting agents share one read of the job queue instead of each scanning it every 3 seconds."""
import base64, importlib, json, os, pathlib, shutil, struct, sys, tempfile, threading, time, unittest, unittest.mock
import helpers

sys.path.insert(0, str(helpers.ROOT / 'src/ops/sentinel'))
sys.path.insert(0, str(helpers.ROOT / 'src/command'))


def blob(i):
    return base64.b64encode(struct.pack('>I', 11) + b'ssh-ed25519' + struct.pack('>I', 32) + i.to_bytes(32, 'big')).decode()


class Registry(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        sys.modules.pop('protocol', None)
        self.P = importlib.import_module('protocol')
        self.P.AUTH = self.dir / 'authorized_keys'

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)
        sys.modules.pop('protocol', None)

    def write(self, n, kind='windows'):
        lines = [f'restrict,command="/usr/bin/python3 {self.P.BIN} report PC{i:05d} {kind}" ssh-ed25519 {blob(i + 1)} sentinel-agent' for i in range(n)]
        tmp = self.dir / 'new'
        tmp.write_text('\n'.join(lines) + '\n')
        os.replace(tmp, self.P.AUTH)   # always replaced, like atomic() does

    def test_two_thousand_agents_fit(self):
        self.assertEqual(self.P.MAX_AGENTS, 2000)
        self.write(2000)
        self.assertEqual(len(self.P.enrolled()), 2000)
        self.write(2001)
        with self.assertRaisesRegex(ValueError, 'Registry limit'):
            self.P.registry()

    def test_parse_is_kept_until_the_file_changes(self):
        self.write(3)
        first = self.P.enrolled()
        with unittest.mock.patch.object(self.P, 'read_text', side_effect=AssertionError('read again')):
            self.assertEqual(self.P.enrolled(), first)
        self.write(3, 'linux')
        self.assertEqual(set(self.P.enrolled().values()), {'linux'})

    def test_callers_cannot_change_the_kept_parse(self):
        self.write(2)
        lines, agents, boots = self.P.registry()
        agents['PC00000']['kind'] = 'macos'; lines.append('x')
        self.P.enrolled()['PC00001'] = 'macos'
        self.assertEqual(self.P.enrolled(), {'PC00000': 'windows', 'PC00001': 'windows'})
        self.assertEqual(len(self.P.registry()[0]), 2)

    def test_two_thousand_lookups_are_cheap(self):
        self.write(2000)
        self.P.enrolled()
        t = time.perf_counter()
        for _ in range(2000):
            self.P.enrolled()
        self.assertLess(time.perf_counter() - t, 2.0)   # was about 6 s (3 ms per parse)



class Channel(unittest.TestCase):
    """The real wait_job against a job table, with signing and the registry stubbed."""

    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        sys.modules.pop('command', None)
        self.C = importlib.import_module('command')
        C = self.C
        C.ROOT = self.dir; C.ENABLED = self.dir / 'enabled'; C.ENABLED.touch()
        C.MARK = self.dir / 'no-mark'; C.RELEASE = self.dir / 'release.json'
        C.RELEASE.write_text(json.dumps({'schema': 1, 'versions': {'linux': '1.9.1', 'windows': '1.9.1'}}))
        C.QUEUE['at'] = -1e9; C.CLEANED[0] = -1e9
        self.patches = [unittest.mock.patch.object(C, 'registered', lambda: {'PC00001': 'linux', 'PC00002': 'linux'}),
                        unittest.mock.patch.object(C, 'envelope', lambda row, now: {'id': row['id']}),
                        unittest.mock.patch.object(C, 'mutation_allowed', lambda *a: True),
                        unittest.mock.patch.object(C, 'WAIT_SECONDS', 6)]
        for p in self.patches:
            p.start()
        C.setup()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        shutil.rmtree(self.dir, ignore_errors=True)
        sys.modules.pop('command', None)

    def queue(self, host, wake=False, expires=300):
        now = time.time()
        with self.C.db() as c:
            c.execute('INSERT INTO jobs VALUES(?,?,?,?,?,?,?,?,?,?,?)', (os.urandom(16).hex(), host, 'linux', 'x', now, now + expires, 'test', 'queued', None, None, None))
        if wake:
            with self.C.LOCK:
                self.C.wake_waiters()

    def wait(self, host='PC00001'):
        out = {}
        t = threading.Thread(target=lambda: out.update(r=self.C.wait_job(host, 'linux', '1.9.1'), at=time.monotonic()))
        start = time.monotonic(); t.start()
        return t, out, start

    def test_indexes(self):
        with self.C.db() as c:
            names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='index'")}
        self.assertTrue({'jobs_state', 'jobs_device'} <= names)

    def test_queued_job_is_delivered_at_once(self):
        self.queue('PC00001')
        t, out, start = self.wait(); t.join(5)
        self.assertIsNotNone(out['r']['job'])
        self.assertLess(out['at'] - start, 1)

    def test_job_queued_with_a_wake_reaches_a_waiting_agent(self):
        t, out, start = self.wait(); time.sleep(0.3)
        self.queue('PC00001', wake=True)
        t.join(5)
        self.assertIsNotNone(out['r']['job'])
        self.assertLess(out['at'] - start, 1.5)

    def test_job_queued_by_another_module_without_a_wake_arrives_within_a_few_seconds(self):
        t, out, start = self.wait(); time.sleep(0.3)
        self.queue('PC00001')
        t.join(6)
        self.assertIsNotNone(out['r']['job'])
        self.assertLess(out['at'] - start, 4.5)

    def test_another_devices_job_does_not_wake_this_one(self):
        self.queue('PC00002')
        t, out, start = self.wait(); t.join(8)
        self.assertIsNone(out['r']['job'])
        self.assertGreater(out['at'] - start, 5)

    def test_expired_job_is_never_delivered(self):
        self.queue('PC00001', expires=-1)
        t, out, start = self.wait(); t.join(8)
        self.assertIsNone(out['r']['job'])

    def test_slots_for_every_agent(self):
        import protocol
        self.assertGreaterEqual(self.C.AGENT_SLOTS, protocol.MAX_AGENTS + 64)
        self.assertEqual(self.C.AgentServer.slots._value, self.C.AGENT_SLOTS)


if __name__ == '__main__':
    unittest.main()
