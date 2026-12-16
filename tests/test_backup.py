"""Self-backup: archive, verify, tamper detection, restore, Sentinel health and copy targets."""
import io, json, os, pathlib, sqlite3, subprocess, tarfile, tempfile, time, unittest
import helpers  # noqa: F401  (puts src/common on the path)

TMP = pathlib.Path(tempfile.mkdtemp())
os.environ['HX_BACKUP_ETC'] = str(TMP / 'etc-backup')
os.environ['HX_BACKUP_STATE'] = str(TMP / 'state')
import hxbackup as B            # noqa: E402
import hxbackup_targets as T    # noqa: E402


def server(root):
    """A small fake HyperX RMM server below root."""
    root = pathlib.Path(root)
    files = {'etc/hyperx-rmm/rmm.json': '{"ops_url": "https://ops.example.com"}',
             'etc/hyperx-rmm/notify.json': '{"smtp": {"password": "secret"}}',
             'etc/hyperx-rmm/backup/backup.key': 'must not be archived',
             'etc/hyperx-rmm/agent-release/signing.key': 'PRIVATE KEY',
             'var/lib/hyperx-rmm/command/command.key': 'PRIVATE KEY 2',
             'var/lib/hyperx-rmm/update-center/downloads/hyperx-rmm-1.0.0-Build001.tar.gz': 'big',
             'var/lib/hyperx-rmm/backups/old.tar.gz': 'program backup',
             'var/lib/hyperx-rmm/npm/data/logs/access.log': 'log',
             'var/lib/hxsentinel/.ssh/authorized_keys': 'command="x" ssh-ed25519 AAAA agent',
             'etc/ssh/ssh_host_ed25519_key': 'HOST KEY', 'etc/ssh/ssh_host_ed25519_key.pub': 'ssh-ed25519 AAAA',
             'etc/ssh/sshd_config': 'not ours',
             'opt/hyperx-rmm/VERSION': '1.1.0-Build002\n',
             'opt/hyperx-rmm/installer/provision.py': "SERVICES = ('hxops-identity.service', 'hxsentinel.timer')\n"}
    for rel, text in files.items():
        p = root / rel; p.parent.mkdir(parents=True, exist_ok=True); p.write_text(text)
    (root / 'var/lib/hyperx-rmm/npm/letsencrypt/live').mkdir(parents=True)
    (root / 'var/lib/hyperx-rmm/npm/letsencrypt/live/cert.pem').symlink_to('../archive/cert1.pem')
    db = root / 'var/lib/hyperx-rmm/ops/history.sqlite3'; db.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(db); con.execute('PRAGMA journal_mode=WAL')
    con.execute('CREATE TABLE t(x)'); con.executemany('INSERT INTO t VALUES(?)', [(i,) for i in range(500)]); con.commit()
    return root, con     # the connection stays open: WAL content not yet checkpointed must still be in the backup


class Key(unittest.TestCase):
    def test_round_trip(self):
        k = os.urandom(32)
        text = B.format_key(k)
        self.assertTrue(text.startswith('HXBK-'))
        self.assertEqual(B.parse_key(text), k)
        self.assertEqual(B.parse_key(text.lower().replace('-', ' ')), k)
        with self.assertRaises(B.Problem):
            B.parse_key('HXBK-1234')

    def test_ensure_key_keeps_existing(self):
        p = TMP / 'k' / 'backup.key'
        k1, created = B.ensure_key(p); k2, again = B.ensure_key(p)
        self.assertTrue(created); self.assertFalse(again); self.assertEqual(k1, k2)
        self.assertEqual(p.stat().st_mode & 0o777, 0o600)


class Archive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root, cls.con = server(tempfile.mkdtemp())
        cls.key = os.urandom(32)
        cls.out = pathlib.Path(tempfile.mkdtemp()) / 'backups'
        cls.info = B.create(cls.key, cls.out, root=cls.root, host='ops.example.com')

    @classmethod
    def tearDownClass(cls):
        cls.con.close()

    def members(self):
        h = B.read_header(self.info['path'])
        proc, t = B._decrypted(self.info['path'], self.key, h)
        with tarfile.open(fileobj=proc.stdout, mode='r|gz') as tf:
            names = {m.name: (tf.extractfile(m).read() if m.isreg() else m) for m in tf}
        B._finish(proc, t)
        return names

    def test_file_is_private_and_named(self):
        p = pathlib.Path(self.info['path'])
        self.assertRegex(p.name, B.NAME)
        self.assertEqual(p.stat().st_mode & 0o777, 0o600)
        self.assertNotIn(b'PRIVATE KEY', p.read_bytes())
        self.assertNotIn(b'secret', p.read_bytes())

    def test_contents(self):
        names = self.members()
        for rel in ('etc/hyperx-rmm/rmm.json', 'etc/hyperx-rmm/agent-release/signing.key', 'var/lib/hyperx-rmm/command/command.key',
                    'var/lib/hxsentinel/.ssh/authorized_keys', 'etc/ssh/ssh_host_ed25519_key', 'var/lib/hyperx-rmm/ops/history.sqlite3',
                    'var/lib/hyperx-rmm/npm/letsencrypt/live/cert.pem', B.MANIFEST):
            self.assertIn(rel, names)
        for rel in ('etc/hyperx-rmm/backup/backup.key', 'etc/ssh/sshd_config', 'var/lib/hyperx-rmm/backups/old.tar.gz',
                    'var/lib/hyperx-rmm/npm/data/logs/access.log', 'var/lib/hyperx-rmm/ops/history.sqlite3-wal',
                    'var/lib/hyperx-rmm/update-center/downloads/hyperx-rmm-1.0.0-Build001.tar.gz', 'opt/hyperx-rmm/VERSION'):
            self.assertNotIn(rel, names)

    def test_database_copy_is_complete(self):
        data = self.members()['var/lib/hyperx-rmm/ops/history.sqlite3']
        p = pathlib.Path(tempfile.mkdtemp()) / 'x.sqlite3'; p.write_bytes(data)
        c = sqlite3.connect(p)
        self.assertEqual(c.execute('SELECT count(*) FROM t').fetchone()[0], 500); c.close()

    def test_verify(self):
        v = B.verify(self.info['path'], self.key)
        self.assertEqual(v['databases'], 1)
        self.assertEqual(v['version'], '1.1.0-Build002')
        self.assertGreater(v['files'], 5)

    def test_wrong_key(self):
        with self.assertRaisesRegex(B.Problem, 'different backup key'):
            B.verify(self.info['path'], os.urandom(32))

    def test_tampering_is_detected(self):
        data = bytearray(pathlib.Path(self.info['path']).read_bytes())
        data[len(data) // 2] ^= 1
        bad = self.out.parent / 'bad.hxbak'; bad.write_bytes(bytes(data))
        with self.assertRaisesRegex(B.Problem, 'damaged or was changed'):
            B.verify(bad, self.key)
        bad.write_bytes(bytes(data[:200]))
        with self.assertRaises(B.Problem):
            B.verify(bad, self.key)

    def test_list_and_prune(self):
        d = pathlib.Path(tempfile.mkdtemp())
        for stamp in ('20261201-020000', '20261202-020000', '20261203-020000'):
            (d / f'hyperx-rmm-{stamp}.hxbak').write_bytes(pathlib.Path(self.info['path']).read_bytes())
        (d / 'unrelated.txt').write_text('x')
        rows = B.archives(d)
        self.assertEqual([r['name'][11:26] for r in rows], ['20261203-020000', '20261202-020000', '20261201-020000'])
        self.assertEqual(B.prune(d, 2), ['hyperx-rmm-20261201-020000.hxbak'])
        self.assertTrue((d / 'unrelated.txt').exists())


class Restore(unittest.TestCase):
    def setUp(self):
        self.src, con = server(tempfile.mkdtemp()); con.close()
        self.key = os.urandom(32)
        self.info = B.create(self.key, pathlib.Path(tempfile.mkdtemp()), root=self.src)
        # The new server: release installed, setup not done, a different host key.
        self.dst = pathlib.Path(tempfile.mkdtemp())
        for rel, text in {'opt/hyperx-rmm/VERSION': '1.1.0-Build002\n', 'etc/ssh/ssh_host_ed25519_key': 'NEW HOST KEY',
                          'etc/hyperx-rmm/rmm.json': '{}', 'opt/hyperx-rmm/installer/provision.py':
                          "SERVICES = ('hxops-identity.service', 'hxsentinel.timer')\n"}.items():
            p = self.dst / rel; p.parent.mkdir(parents=True, exist_ok=True); p.write_text(text)
        self.calls = []

    def run_cmd(self, *a):
        self.calls.append(a); return subprocess.CompletedProcess(a, 0, '', '')

    def test_restore(self):
        r = B.restore(self.info['path'], self.key, root=self.dst, run_cmd=self.run_cmd, log=lambda *_: None)
        self.assertEqual((self.dst / 'etc/hyperx-rmm/rmm.json').read_text(), '{"ops_url": "https://ops.example.com"}')
        self.assertEqual((self.dst / 'etc/ssh/ssh_host_ed25519_key').read_text(), 'HOST KEY')
        self.assertEqual(os.readlink(self.dst / 'var/lib/hyperx-rmm/npm/letsencrypt/live/cert.pem'), '../archive/cert1.pem')
        self.assertEqual(B.load_key(self.dst / 'etc/hyperx-rmm/backup/backup.key'), self.key)
        self.assertEqual(len(r['kept']), 1)
        self.assertEqual(pathlib.Path(r['kept'][0], 'rmm.json').read_text(), '{}')      # the previous files are kept
        self.assertEqual(self.calls[0][:2], ('systemctl', 'stop'))
        self.assertIn(('systemctl', 'enable', '--now', 'hyperx-rmm-setup.service'), self.calls)   # no setup/complete

    def test_standby_restore_keeps_services_stopped(self):
        # HX HIGH AVAILABILITY 1.0: the warm standby restores every hour; nothing starts and nothing is kept aside.
        (self.dst / 'etc/hyperx-rmm/setup').mkdir(parents=True)
        (self.dst / 'etc/hyperx-rmm/setup/complete').write_text('')
        r = B.restore(self.info['path'], self.key, root=self.dst, run_cmd=self.run_cmd, log=lambda *_: None, standby=True)
        self.assertEqual((self.dst / 'etc/hyperx-rmm/rmm.json').read_text(), '{"ops_url": "https://ops.example.com"}')
        self.assertEqual(r['kept'], [])
        self.assertEqual(list(self.dst.glob('etc/*.pre-restore-*')) + list(self.dst.glob('var/lib/*.pre-restore-*')), [])
        flat = [' '.join(c) for c in self.calls]
        self.assertFalse(any('enable --now' in c or c.startswith('systemctl start') or c.startswith('docker start')
                             or 'ensure_npm' in c for c in flat), flat)
        self.assertIn(('systemctl', 'disable', 'hxsentinel.timer', 'hxops-identity.service', 'hyperx-rmm-setup.service'), self.calls)

    def test_refuses_newer_backup(self):
        (self.dst / 'opt/hyperx-rmm/VERSION').write_text('1.0.0-Build001\n')
        with self.assertRaisesRegex(B.Problem, 'older than the backup'):
            B.restore(self.info['path'], self.key, root=self.dst, run_cmd=self.run_cmd, log=lambda *_: None)
        self.assertEqual(self.calls, [])

    def test_needs_installed_release(self):
        (self.dst / 'opt/hyperx-rmm/installer/provision.py').unlink()
        with self.assertRaisesRegex(B.Problem, 'not installed'):
            B.restore(self.info['path'], self.key, root=self.dst, run_cmd=self.run_cmd, log=lambda *_: None)

    def test_member_filter(self):
        def m(name, kind=tarfile.REGTYPE, link=''):
            t = tarfile.TarInfo(name); t.type = kind; t.linkname = link; return t
        self.assertTrue(B.member_ok(m('etc/hyperx-rmm/rmm.json')))
        self.assertTrue(B.member_ok(m('etc/ssh/ssh_host_rsa_key.pub')))
        self.assertTrue(B.member_ok(m('var/lib/hyperx-rmm/a/b', tarfile.SYMTYPE, '../c')))
        for bad in (m('etc/passwd'), m('/etc/hyperx-rmm/x'), m('etc/hyperx-rmm/../../etc/shadow'), m('etc/ssh/sshd_config'),
                    m('var/lib/hyperx-rmm/x', tarfile.SYMTYPE, '/etc/shadow'),
                    m('var/lib/hyperx-rmm/x', tarfile.SYMTYPE, '../../../etc/shadow'),
                    m('var/lib/hyperx-rmm/x', tarfile.LNKTYPE, 'etc/hyperx-rmm/rmm.json'),
                    m('var/lib/hyperx-rmm/dev', tarfile.CHRTYPE)):
            self.assertFalse(B.member_ok(bad), bad.name)


class Health(unittest.TestCase):
    NOW = 1_800_000_000

    def test_levels(self):
        h = lambda s: B.health(s, self.NOW)
        ok = {'finished': self.NOW - 3600, 'ok': True, 'copies': {}}
        self.assertEqual(h({})[0], 'unknown')
        self.assertEqual(h({'enabled': True, 'initialized': self.NOW - 3600})[0], 'unknown')
        self.assertEqual(h({'enabled': True, 'initialized': self.NOW - 40 * 3600})[0], 'critical')
        self.assertEqual(h({'enabled': True, 'last_success': ok, 'last_attempt': ok})[0], 'healthy')
        self.assertEqual(h({'enabled': False, 'last_success': ok})[0], 'warning')
        old = dict(ok, finished=self.NOW - 37 * 3600)
        self.assertIn('37 hours old', h({'enabled': True, 'max_age_hours': 36, 'last_success': old, 'last_attempt': old})[1])
        self.assertEqual(h({'enabled': True, 'max_age_hours': 48, 'last_success': old, 'last_attempt': old})[0], 'healthy')
        failed = {'finished': self.NOW - 60, 'ok': False, 'error': 'disk full'}
        self.assertEqual(h({'enabled': True, 'last_success': ok, 'last_attempt': failed}), ('critical', 'The last backup failed: disk full'))
        copy = dict(ok, copies={'s3': {'ok': False, 'message': 'denied'}})
        self.assertEqual(h({'enabled': True, 'last_success': copy, 'last_attempt': copy})[0], 'warning')


class Run(unittest.TestCase):
    def test_run_records_status_and_survives_a_failed_copy(self):
        root, con = server(tempfile.mkdtemp()); con.close()
        B.ensure_key()
        cfg = B.normalize({'directory': str(TMP / 'run-out'), 'keep': 2,
                           'targets': {'pbs': {'server': 'pbs.example.com', 'port': 8007, 'datastore': 'store1', 'auth_id': 'a@pbs!t',
                                               'secret': 'x', 'backup_id': 'hyperx-rmm'}}})
        old = T.PBS_CLIENT; T.PBS_CLIENT = str(TMP / 'missing-client')
        try:
            info = B.run(cfg, log=lambda *_: None, root=root)
        finally:
            T.PBS_CLIENT = old
        self.assertFalse(info['copies']['pbs']['ok'])
        s = B.read_status()
        self.assertEqual(s['last_success']['name'], info['name'])
        self.assertNotIn('secret', json.dumps(s))
        self.assertEqual(B.health(s)[0], 'warning')


class Targets(unittest.TestCase):
    def test_s3_signature_matches_aws_example(self):
        # "GET Bucket (List Objects)" from the Amazon S3 Signature Version 4 documentation.
        s3 = T.S3({'bucket': 'examplebucket', 'region': 'us-east-1', 'access_key': 'AKIAIOSFODNN7EXAMPLE',
                   'secret_key': 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'})
        s3.host = 'examplebucket.s3.amazonaws.com'
        auth, _, query = s3.sign('GET', '/', {'max-keys': '2', 'prefix': 'J'},
                                 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', '20130524T000000Z')
        self.assertEqual(query, 'max-keys=2&prefix=J')
        self.assertTrue(auth.endswith('Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7'), auth)

    def test_s3_paths(self):
        aws = T.S3({'bucket': 'bk1', 'region': 'eu-west-1', 'access_key': 'A', 'secret_key': 'S'})
        self.assertEqual((aws.host, aws.path('p/x y')), ('bk1.s3.eu-west-1.amazonaws.com', '/p/x%20y'))
        other = T.S3({'bucket': 'bk1', 'endpoint': 'https://s3.example.com:9000', 'access_key': 'A', 'secret_key': 'S'})
        self.assertEqual((other.host, other.path(), other.path('a/b')), ('s3.example.com:9000', '/bk1', '/bk1/a/b'))

    def test_secret_kept_when_blank(self):
        old = T.validate('s3', {'bucket': 'bk1', 'access_key': 'AKIA1', 'secret_key': 'old-secret', 'prefix': 'rmm'})
        self.assertEqual(old['prefix'], 'rmm/')
        new = T.validate('s3', {'bucket': 'bk1', 'access_key': 'AKIA1', 'secret_key': '', 'keep': '5'}, old)
        self.assertEqual((new['secret_key'], new['keep']), ('old-secret', 5))
        self.assertNotIn('old-secret', json.dumps(T.public('s3', new)))
        with self.assertRaises(T.Problem):
            T.validate('s3', {'bucket': 'bk1', 'access_key': 'AKIA1'})

    def test_validation(self):
        with self.assertRaises(T.Problem):
            T.validate('synology', {'url': 'https://nas01.example.com:5001', 'username': 'u', 'password': 'p', 'folder': '/a/../b'})
        p = T.validate('pbs', {'server': 'pbs.example.com', 'datastore': 'store1', 'auth_id': 'backup@pbs!rmm', 'secret': 's',
                               'fingerprint': 'AB' * 32})
        self.assertEqual((p['port'], p['backup_id'], p['fingerprint'][:6]), (8007, 'hyperx-rmm', 'ab:ab:'))
        with self.assertRaises(T.Problem):
            T.validate('pbs', {'server': 'pbs.example.com', 'datastore': 'store1', 'auth_id': 'no-token', 'secret': 's'})

    def test_pbs_commands(self):
        calls = []

        def run(cmd, env, **kw):
            calls.append((cmd, env)); return subprocess.CompletedProcess(cmd, 0, '[]', '')
        t = T.validate('pbs', {'server': 'pbs.example.com', 'datastore': 'store1', 'auth_id': 'backup@pbs!rmm', 'secret': 's3cret',
                               'namespace': 'rmm'})
        old = T.PBS_CLIENT; T.PBS_CLIENT = '/bin/true'
        try:
            d = pathlib.Path(tempfile.mkdtemp()); a = d / 'hyperx-rmm-20261201-020000.hxbak'; a.write_bytes(b'x')
            T.PBS(t, run).copy(str(a), 7)
        finally:
            T.PBS_CLIENT = old
        backup, prune = calls
        self.assertEqual(backup[0][1], 'backup'); self.assertIn('--ns', backup[0])
        self.assertEqual(backup[1]['PBS_REPOSITORY'], 'backup@pbs!rmm@pbs.example.com:8007:store1')
        self.assertEqual(backup[1]['PBS_PASSWORD'], 's3cret')
        self.assertNotIn('s3cret', ' '.join(backup[0]))
        self.assertEqual(prune[0][1:5], ['prune', 'host/hyperx-rmm', '--keep-last', '7'])


class Settings(unittest.TestCase):
    def test_folder_must_be_outside_backed_up_folders(self):
        with self.assertRaises(B.Problem):
            B.normalize({'directory': '/var/lib/hyperx-rmm/backups'})
        self.assertEqual(B.normalize({})['keep'], 14)


class SentinelIncident(unittest.TestCase):
    def test_failed_backup_opens_an_incident(self):
        import sys
        for d in ('src/ops/sentinel', 'src/ops'):
            sys.path.insert(0, str(helpers.ROOT / d))
        import collector
        con = collector.open_db(':memory:'); cfg = dict(collector.DEFAULT, expected={})
        bad = ('critical', 'The last backup failed: disk full')
        for i in range(2):
            out, changes = collector.build(con, cfg, {}, {}, {}, {}, {}, [], 1000 + i, backup=bad)
        self.assertIn('rmm:self-backup', [x['key'] for x in out['incidents']])
        self.assertTrue(any(c[0] == 'rmm:self-backup' and c[3].startswith('Opened') for c in changes))
        for i in range(2):
            out, changes = collector.build(con, cfg, {}, {}, {}, {}, {}, [], 2000 + i, backup=('healthy', 'Last backup 1 hours ago'))
        self.assertNotIn('rmm:self-backup', [x['key'] for x in out['incidents']])


class Page(unittest.TestCase):
    def test_view_has_no_secrets_and_settings_save(self):
        import sys
        sys.path.insert(0, str(helpers.ROOT / 'src/update-center'))
        import backup_api
        B.ensure_key()
        cfg = B.normalize({'directory': str(TMP / 'page-out'), 'targets': {'s3': T.validate('s3', {
            'bucket': 'bk1', 'access_key': 'AKIA1', 'secret_key': 'very-secret'})}})
        B.save_settings(cfg)
        status, body = backup_api.handle(False, {}, {'user': 'admin'})
        self.assertEqual(status, 200)
        self.assertNotIn('very-secret', json.dumps(body))
        self.assertEqual(body['settings']['targets']['s3']['bucket'], 'bk1')
        status, body = backup_api.handle(True, {'action': 'settings', 'keep': 3, 'enabled': False}, {'user': 'admin'})
        self.assertEqual((body['settings']['keep'], body['settings']['enabled']), (3, False))
        self.assertEqual(B.settings()['targets']['s3']['secret_key'], 'very-secret')
        with self.assertRaises(B.Problem):
            backup_api.handle(True, {'action': 'settings', 'keep': 0}, {'user': 'admin'})
        B.CONFIG.unlink()


if __name__ == '__main__':
    unittest.main()
