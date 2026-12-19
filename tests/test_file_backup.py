"""Endpoint file backup: the device programs (Linux, and Windows when PowerShell 7 is installed), the server's targets,
plans, schedule, scripts, run bookkeeping and the hxcommand scheduler."""
import base64, datetime, json, os, pathlib, shutil, subprocess, tempfile, time, unittest
from unittest import mock
import helpers  # noqa: F401  (puts src/common and src/command on the path)
import fake_s3

TMP = pathlib.Path(tempfile.mkdtemp())
os.environ['HX_FILEBACKUP_ETC'] = str(TMP / 'etc')
os.environ['HX_FILEBACKUP_DB'] = str(TMP / 'state' / 'file-backup.sqlite3')
os.environ['HX_VAULT_DB'] = str(TMP / 'no-vault.sqlite3')
import hxfilebackup as HX            # noqa: E402
import hxfilebackup_device as D      # noqa: E402
import hxvault                       # noqa: E402
import hxrbac                        # noqa: E402
import file_backup as FB             # noqa: E402

PWSH = shutil.which('pwsh') or ('/opt/pwsh/pwsh' if os.path.exists('/opt/pwsh/pwsh') else None)
ROOT = os.geteuid() == 0


def tree(base):
    base = pathlib.Path(base)
    (base / 'docs' / 'deep').mkdir(parents=True)
    (base / 'docs' / 'a.txt').write_text('alpha\n')
    (base / 'docs' / 'deep' / 'b.bin').write_bytes(os.urandom(250000))
    (base / 'docs' / 'skip.tmp').write_text('excluded')
    (base / 'docs' / 'link').symlink_to('a.txt')
    (base / 'other').mkdir(); (base / 'other' / 'c.txt').write_text('gamma')
    return base


def reset():
    shutil.rmtree(TMP / 'etc', ignore_errors=True)
    shutil.rmtree(TMP / 'state', ignore_errors=True)


def s3_target(fake, **kw):
    d = dict(kind='s3', name='Offsite', endpoint='https://s3.example.com', region='us-east-1', bucket='backups', prefix='hx',
             access_key=fake.access if fake else 'AKTEST', secret_name='S3_SECRET', key_name='FILE_BACKUP_KEY')
    d.update(kw)
    t = HX.save_target(d, 'admin')
    if fake:   # the tests talk to the fake service over plain HTTP; the page only accepts https
        rows = HX.load_targets()
        for r in rows:
            if r['id'] == t['id']:
                r['endpoint'] = fake.endpoint
        HX.save_targets(rows)
        t = HX.target(t['id'])
    return t


@unittest.skipUnless(ROOT, 'the device program runs as root')
class LinuxDevice(unittest.TestCase):
    def setUp(self):
        self.fake = fake_s3.S3Fake(); self.dir = pathlib.Path(tempfile.mkdtemp()); self.src = tree(self.dir / 'src')
        self.t = self.fake.target()
        self.part = D.PART; D.PART = 100000           # several parts per archive

    def tearDown(self):
        D.PART = self.part; self.fake.close(); shutil.rmtree(self.dir, ignore_errors=True)

    def backup(self, key='hx/WEB01/one.hxfb', **kw):
        job = dict(v=1, op='backup', host='WEB01', target=self.t, paths=[str(self.src / 'docs'), str(self.src / 'other' / 'c.txt')],
                   excludes=['*.tmp'], key=key, delete=[])
        job.update(kw)
        return D.s3_backup(job, self.fake.secret, 'correct horse')

    def restore(self, dest, key='hx/WEB01/one.hxfb', pw='correct horse', **kw):
        return D.s3_restore(dict(v=1, op='restore', target=self.t, location=key, dest=str(dest), **kw), self.fake.secret, pw)

    def test_round_trip_multipart(self):
        r = self.backup()
        self.assertEqual((r['files'], r['skipped']), (3, 0))
        self.assertGreater(sum(1 for m in self.fake.log if m[0] == 'PUT' and 'partNumber' in m[2]), 2)
        self.assertEqual(len(self.fake.objects['hx/WEB01/one.hxfb']), r['size'])
        out = self.restore(self.dir / 'back')
        self.assertEqual(out['files'], 3)
        got = self.dir / 'back' / str(self.src).lstrip('/')
        self.assertEqual((got / 'docs' / 'deep' / 'b.bin').read_bytes(), (self.src / 'docs' / 'deep' / 'b.bin').read_bytes())
        self.assertEqual(os.readlink(got / 'docs' / 'link'), 'a.txt')
        self.assertFalse((got / 'docs' / 'skip.tmp').exists())
        self.assertEqual((got / 'other' / 'c.txt').read_text(), 'gamma')
        self.assertEqual(os.listdir(self.dir / 'back'), [str(self.src).lstrip('/').split('/')[0]])   # no temporary file left

    def test_openssl_can_open_it_by_hand(self):
        self.backup()
        data = self.fake.objects['hx/WEB01/one.hxfb']
        n = int.from_bytes(data[6:10], 'big')
        body = data[10 + n:-32]
        p = subprocess.run(['openssl', 'enc', '-d', '-aes-256-cbc', '-pbkdf2', '-iter', str(D.ITER), '-md', 'sha256', '-pass', 'env:P'],
                           input=body, capture_output=True, env={'P': 'correct horse', 'PATH': '/usr/bin:/bin'})
        self.assertEqual(p.returncode, 0)
        import io, tarfile
        names = tarfile.open(fileobj=io.BytesIO(p.stdout)).getnames()
        self.assertIn(str(self.src / 'docs' / 'a.txt').lstrip('/'), names)

    def test_wrong_key_and_tampering_restore_nothing(self):
        self.backup()
        with self.assertRaisesRegex(D.Fail, 'seal does not match'):
            self.restore(self.dir / 'x', pw='wrong')
        obj = bytearray(self.fake.objects['hx/WEB01/one.hxfb']); obj[200] ^= 1
        self.fake.objects['hx/WEB01/one.hxfb'] = bytes(obj)
        with self.assertRaisesRegex(D.Fail, 'seal does not match'):
            self.restore(self.dir / 'y')
        self.assertEqual(os.listdir(self.dir / 'x'), [])
        self.assertEqual(os.listdir(self.dir / 'y'), [])

    def test_only_one_folder_and_overwrite(self):
        self.backup()
        only = [str(self.src / 'other').lstrip('/')]
        out = self.restore(self.dir / 'part', only=only)
        self.assertEqual(out['files'], 1)
        (self.src / 'other' / 'c.txt').write_text('changed')
        out = self.restore('/', only=only)       # the original location: replaced in place
        self.assertEqual((self.src / 'other' / 'c.txt').read_text(), 'gamma')

    def test_restore_never_writes_through_a_planted_link(self):
        # HX SECURITY REVIEW 1.5.0: a person replaces a backed-up folder with a link to somewhere else and asks for a
        # restore in place; root must not write the files there.
        self.backup()
        elsewhere = self.dir / 'elsewhere'; elsewhere.mkdir()
        import shutil as sh
        sh.rmtree(self.src / 'other'); os.symlink(elsewhere, self.src / 'other')
        if os.geteuid() == 0:
            os.lchown(self.src / 'other', 65534, 65534)          # the link belongs to another account
        out = self.restore('/', only=[str(self.src / 'other').lstrip('/')])
        self.assertEqual(os.listdir(elsewhere), [])
        self.assertGreaterEqual(out['refused'], 1)
        # A leftover temporary name that is a link is replaced, not followed.
        os.unlink(self.src / 'other'); (self.src / 'other').mkdir()
        victim = self.dir / 'victim'; victim.write_text('keep')
        os.symlink(victim, self.src / 'other' / 'c.txt.hx-restore-tmp')
        self.restore('/', only=[str(self.src / 'other').lstrip('/')])
        self.assertEqual(victim.read_text(), 'keep')
        self.assertEqual((self.src / 'other' / 'c.txt').read_text(), 'gamma')

    def test_expired_archives_deleted_after_success_only(self):
        self.fake.objects['hx/WEB01/old.hxfb'] = b'old'
        r = self.backup(key='hx/WEB01/two.hxfb', delete=['hx/WEB01/old.hxfb'])
        self.assertEqual(r['deleted'], ['hx/WEB01/old.hxfb'])
        self.assertNotIn('hx/WEB01/old.hxfb', self.fake.objects)
        self.fake.objects['hx/WEB01/old2.hxfb'] = b'old'
        with self.assertRaises(D.Fail):
            self.backup(key='hx/WEB01/three.hxfb', paths=[str(self.dir / 'missing')], delete=['hx/WEB01/old2.hxfb'])
        self.assertIn('hx/WEB01/old2.hxfb', self.fake.objects)
        self.assertNotIn('hx/WEB01/three.hxfb', self.fake.objects)
        self.assertEqual(self.fake.uploads, {})          # the multipart upload was aborted

    def test_retries_server_errors(self):
        self.fake.fail_next = [500, 503]
        with mock.patch('time.sleep'):
            self.backup()
        self.assertIn('hx/WEB01/one.hxfb', self.fake.objects)

    def test_main_reads_secrets_from_the_environment(self):
        job = dict(v=1, op='test', host='WEB01', target=self.t, key='hx/WEB01/.probe', secret_env='HX_SECRET_A', key_env='HX_SECRET_B')
        spec = base64.b64encode(json.dumps(job).encode()).decode()
        self.assertEqual(D.main(spec, {'HX_SECRET_A': self.fake.secret, 'HX_SECRET_B': 'k'}), 0)
        self.assertEqual(D.main(spec, {'HX_SECRET_A': 'wrong', 'HX_SECRET_B': 'k'}), 2)
        self.assertEqual(D.main(spec, {'HX_SECRET_B': 'k'}), 2)

    def test_unsafe_members_are_refused(self):
        import tarfile
        for name, ok in (('etc/x', True), ('../x', False), ('/etc/x', False), ('a/../../x', False)):
            m = tarfile.TarInfo(name); m.type = tarfile.REGTYPE
            self.assertEqual(D.safe_member(m, None), ok, name)
        m = tarfile.TarInfo('a/l'); m.type = tarfile.SYMTYPE; m.linkname = '/etc/shadow'
        self.assertFalse(D.safe_member(m, None))
        m = tarfile.TarInfo('dev/x'); m.type = tarfile.CHRTYPE
        self.assertFalse(D.safe_member(m, None))


class PBSDevice(unittest.TestCase):
    def test_backup_restore_commands(self):
        calls = []

        def run(args, env, **kw):
            calls.append((args, env))
            kf = args[args.index('--keyfile') + 1] if '--keyfile' in args else None
            if kf:
                self.assertEqual(os.stat(kf).st_mode & 0o777, 0o600)
                self.assertEqual(pathlib.Path(kf).read_text(), '{"kdf": null}')
            return subprocess.CompletedProcess(args, 0, 'Uploaded 1.5 MiB\n', '')
        t = dict(kind='pbs', server='pbs.example.com', port=8007, datastore='store1', namespace='clients/a', auth_id='backup@pbs!hx',
                 fingerprint='aa:' * 31 + 'aa')
        d = pathlib.Path(tempfile.mkdtemp())
        with mock.patch.object(D.os.path, 'exists', lambda p: True), mock.patch.object(D.os.path, 'isdir', lambda p: True):
            r = D.pbs_backup(dict(v=1, op='backup', host='WEB01', target=t, paths=['/etc', '/srv/data'], excludes=['*.tmp'], keep=7, time=1765000000),
                             'tok', '{"kdf": null}', run)
        args, env = calls[0]
        self.assertIn('etc.pxar:/etc', args); self.assertIn('srv_data.pxar:/srv/data', args)
        self.assertEqual(args[args.index('--backup-id') + 1], 'WEB01'); self.assertEqual(args[-2:], ['--ns', 'clients/a'])
        self.assertEqual(env['PBS_REPOSITORY'], 'backup@pbs!hx@pbs.example.com:8007:store1')
        self.assertEqual(env['PBS_PASSWORD'], 'tok')
        self.assertEqual(calls[1][0][1:5], ['prune', 'host/WEB01', '--keep-last', '7'])
        self.assertEqual(r['location'], 'host/WEB01/2025-12-06T05:46:40Z')
        self.assertEqual(r['archives'], ['etc', 'srv_data'])
        self.assertFalse(os.path.exists(pathlib.Path(args[args.index('--keyfile') + 1]).parent))   # key file removed
        calls.clear()
        with mock.patch.object(D.os.path, 'exists', lambda p: p == D.PBS_CLIENT or os.path.lexists(p)):
            r = D.pbs_restore(dict(v=1, op='restore', target=t, location=r['location'], dest=str(d / 'r'), archives=['etc']), 'tok', '{"kdf": null}', run)
        self.assertEqual(calls[0][0][1:4], ['restore', 'host/WEB01/2025-12-06T05:46:40Z', 'etc.pxar'])
        with self.assertRaisesRegex(D.Fail, 'not a PBS key file'):
            with mock.patch.object(D.os.path, 'exists', lambda p: True):
                D.PBS(t, 'tok', 'passphrase', run)


class Targets(unittest.TestCase):
    def setUp(self):
        reset()

    def test_s3_and_pbs_targets(self):
        t = s3_target(None)
        self.assertEqual(t['prefix'], 'hx/')
        self.assertNotIn('secret_key', t)
        p = HX.save_target(dict(kind='pbs', name='PBS', server='pbs.example.com', datastore='store1', auth_id='backup@pbs!hx',
                                secret_name='PBS_TOKEN', key_name='PBS_KEYFILE'), 'admin')
        self.assertEqual(p['port'], 8007)
        self.assertEqual(HX.public_target(p)['platforms'], ['linux'])
        self.assertEqual(oct(os.stat(HX.TARGETS).st_mode & 0o777), '0o600')
        with self.assertRaisesRegex(HX.Error, 'two different'):
            HX.save_target(dict(kind='s3', name='X', bucket='bucket1', access_key='AKX', secret_name='A', key_name='A'), 'admin')
        with self.assertRaisesRegex(HX.Error, 'Vault secret'):
            HX.save_target(dict(kind='s3', name='X', bucket='bucket1', access_key='AKX', secret_name='lower', key_name='B'), 'admin')
        with self.assertRaisesRegex(HX.Error, 'Folder inside the bucket'):
            HX.save_target(dict(kind='s3', name='X', bucket='bucket1', prefix='a(b)', access_key='AKX', secret_name='A', key_name='B'), 'admin')
        with self.assertRaisesRegex(HX.Error, 'another storage target has that name'.capitalize()):
            HX.save_target(dict(kind='s3', name='offsite', bucket='bucket1', access_key='AKX', secret_name='A', key_name='B'), 'admin')
        HX.save_plan('WEB01', 'linux', dict(target=t['id'], paths=['/etc'], days=[0], at='01:00', keep=7), 'admin')
        with self.assertRaisesRegex(HX.Error, 'Still used'):
            HX.delete_target(t['id'])
        HX.delete_plan('WEB01'); HX.delete_target(t['id'])
        self.assertEqual([x['name'] for x in HX.load_targets()], ['PBS'])

    def test_vault_names_are_listed_never_values(self):
        db = TMP / 'vault' / 'vault.sqlite3'
        with mock.patch.object(hxvault, 'DB', db), mock.patch.object(hxvault, 'KEY', TMP / 'vault' / 'vault.key'):
            (TMP / 'vault').mkdir(exist_ok=True); (TMP / 'vault' / 'vault.key').write_text(os.urandom(32).hex())
            hxvault.put('S3_SECRET', 'value-1', '', 'admin')
            with mock.patch.object(HX, 'VAULT_DB', db):
                names = HX.vault_names()
        self.assertEqual(names, {'S3_SECRET'})
        t = s3_target(None)
        self.assertEqual(HX.public_target(t, names)['vault_missing'], ['FILE_BACKUP_KEY'])


class Plans(unittest.TestCase):
    def setUp(self):
        reset(); self.t = s3_target(None)
        self.pbs = HX.save_target(dict(kind='pbs', name='PBS', server='pbs.example.com', datastore='s', auth_id='a@pbs!b',
                                       secret_name='PBS_TOKEN', key_name='PBS_KEYFILE'), 'admin')

    def plan(self, **kw):
        d = dict(target=self.t['id'], paths=['/etc/', '/srv/data', '/etc'], excludes=['*.tmp', ' '], days=[0, 2, 4], at='01:30', keep=14)
        d.update(kw)
        return d

    def test_paths(self):
        p = HX.save_plan('WEB01', 'linux', self.plan(), 'admin')
        self.assertEqual(p['paths'], ['/etc', '/srv/data'])
        self.assertEqual(p['excludes'], ['*.tmp'])
        for bad in (['etc'], ['/etc/../root'], ['C:\\Users']):
            with self.assertRaises(HX.Error):
                HX.save_plan('WEB01', 'linux', self.plan(paths=bad), 'admin')
        w = HX.save_plan('PC01', 'windows', self.plan(paths=['c:\\Users\\Public\\', 'D:\\']), 'admin')
        self.assertEqual(w['paths'], ['C:\\Users\\Public', 'D:\\'])
        with self.assertRaisesRegex(HX.Error, 'no Windows client'):
            HX.save_plan('PC01', 'windows', self.plan(target=self.pbs['id'], paths=['C:\\Data']), 'admin')
        with self.assertRaisesRegex(HX.Error, 'below /'):
            HX.save_plan('WEB01', 'linux', self.plan(target=self.pbs['id'], paths=['/']), 'admin')
        for bad in (dict(days=[]), dict(at='25:00'), dict(keep=0), dict(hours=3)):
            with self.assertRaises(HX.Error):
                HX.save_plan('WEB01', 'linux', self.plan(**bad), 'admin')

    def test_schedule(self):
        monday_noon = datetime.datetime(2026, 12, 14, 12, 0).timestamp()      # a Monday
        p = dict(days=[0, 2], at='01:30')
        self.assertEqual(datetime.datetime.fromtimestamp(HX.slot(p, monday_noon)), datetime.datetime(2026, 12, 14, 1, 30))
        self.assertEqual(datetime.datetime.fromtimestamp(HX.next_slot(p, monday_noon)), datetime.datetime(2026, 12, 16, 1, 30))
        self.assertEqual(datetime.datetime.fromtimestamp(HX.slot(dict(days=[4], at='23:00'), monday_noon)), datetime.datetime(2026, 12, 11, 23, 0))
        # Saved at noon: this morning's slot has passed and is not run now; Wednesday's is.
        HX.save_plan('WEB01', 'linux', self.plan(days=[0, 2]), 'admin', now=monday_noon)
        self.assertEqual(HX.due(monday_noon + 60), [])
        wed = datetime.datetime(2026, 12, 16, 1, 31).timestamp()
        self.assertEqual([(p['host'], s) for p, s in HX.due(wed)], [('WEB01', datetime.datetime(2026, 12, 16, 1, 30).timestamp())])
        HX.save_plan('WEB02', 'linux', self.plan(days=[2], enabled=False), 'admin', now=monday_noon)
        self.assertEqual([p['host'] for p, _ in HX.due(wed)], ['WEB01'])

    def test_jobs_scripts_and_retention(self):
        now = datetime.datetime(2026, 12, 14, 1, 30, tzinfo=datetime.timezone.utc).timestamp()
        p = HX.save_plan('WEB01', 'linux', self.plan(keep=2), 'admin')
        for i, when in enumerate((now - 300000, now - 200000, now - 100000)):
            with HX.db() as c:
                c.execute("INSERT INTO points(host,target,kind,platform,created,location,paths,run) VALUES('WEB01',?,'s3','linux',?,?,'[]','r')",
                          (self.t['id'], when, 'hx/WEB01/%d.hxfb' % i))
        job = HX.job_for('backup', 'WEB01', p, self.t, now)
        self.assertEqual(job['key'], 'hx/WEB01/WEB01-20261214-013000.hxfb')
        self.assertEqual(job['delete'], ['hx/WEB01/1.hxfb', 'hx/WEB01/0.hxfb'])     # this run plus the newest one remain
        self.assertEqual((job['secret_env'], job['key_env']), ('HX_SECRET_S3_SECRET', 'HX_SECRET_FILE_BACKUP_KEY'))
        self.assertNotIn('secret', json.dumps(job['target']))
        shell, name, body = HX.script('linux', job, self.t)
        self.assertEqual((shell, name), ('bash', 'File backup · Offsite'))
        self.assertEqual(hxvault.references(body), ['FILE_BACKUP_KEY', 'S3_SECRET'])
        self.assertLess(len(body.encode()), 64 * 1024)
        shell, _, wbody = HX.script('windows', dict(job, paths=['C:\\Data']), self.t)
        self.assertEqual(shell, 'powershell')
        self.assertEqual(hxvault.references(wbody), ['FILE_BACKUP_KEY', 'S3_SECRET'])
        self.assertNotIn('__HXFB_', wbody)
        self.assertLess(len(wbody.encode()), 64 * 1024)

    def test_restore_choices(self):
        pt = dict(kind='s3', platform='windows', archives=None)
        r = HX.clean_restore(dict(mode='folder', only=['C:\\Users\\Public']), pt, 'windows', time.time())
        self.assertTrue(r['dest'].startswith('C:\\HyperX-Restore\\'))
        self.assertEqual(r['only'], ['C/Users/Public'])
        with self.assertRaisesRegex(HX.Error, 'OVERWRITE'):
            HX.clean_restore(dict(mode='original'), pt, 'windows', time.time())
        self.assertEqual(HX.clean_restore(dict(mode='original', confirm='OVERWRITE'), pt, 'windows', time.time())['dest'], '')
        lx = dict(kind='s3', platform='linux', archives=None)
        self.assertEqual(HX.clean_restore(dict(mode='folder', folder='/srv/restore', only=['/etc/nginx']), lx, 'linux', 0),
                         {'dest': '/srv/restore', 'only': ['etc/nginx']})
        with self.assertRaises(HX.Error):
            HX.clean_restore(dict(mode='folder', folder='/'), lx, 'linux', 0)
        pbs = dict(kind='pbs', platform='linux', archives=json.dumps(['etc', 'srv_data']))
        with self.assertRaisesRegex(HX.Error, 'new folder'):
            HX.clean_restore(dict(mode='original', confirm='OVERWRITE'), pbs, 'linux', 0)
        self.assertEqual(HX.clean_restore(dict(mode='folder', folder='/srv/r', archives=['etc']), pbs, 'linux', 0)['archives'], ['etc'])
        with self.assertRaises(HX.Error):
            HX.clean_restore(dict(mode='folder', folder='/srv/r', archives=['root']), pbs, 'linux', 0)

    def test_parse_result(self):
        self.assertEqual(HX.parse_result('x\nHXFB-RESULT {"ok":true,"files":2}\r\n'), {'ok': True, 'files': 2})
        self.assertIsNone(HX.parse_result('HXFB-RESULT {broken'))
        self.assertIsNone(HX.parse_result('nothing'))


@unittest.skipUnless(ROOT, 'the device program runs as root')
class EndToEnd(unittest.TestCase):
    """The generated script, prepared by the vault like the Remote broker does, run by bash; then the server's records."""

    def setUp(self):
        reset()
        self.fake = fake_s3.S3Fake(access='AKTEST')
        self.t = s3_target(self.fake)
        self.dir = pathlib.Path(tempfile.mkdtemp()); self.src = tree(self.dir / 'src')

    def tearDown(self):
        self.fake.close(); shutil.rmtree(self.dir, ignore_errors=True)

    def broker(self, values):
        def call(req, timeout, rid):
            self.assertEqual(req['op'], 'run'); self.assertLessEqual(req['timeout'], 43200)
            names = hxvault.references(req['body'])
            if req['shell'] == 'bash':
                body = hxvault.prepare('bash', req['body'], {n: values[n] for n in names})
                p = subprocess.run(['bash', '-c', body], capture_output=True, text=True, timeout=120)
            else:
                body = hxvault.prepare('powershell', req['body'], {n: values[n] for n in names})
                f = self.dir / 'run.ps1'; f.write_text(body)
                p = subprocess.run([PWSH, '-NoLogo', '-NoProfile', '-File', str(f)], capture_output=True, text=True, timeout=300)
            self.output = p.stdout
            return {'run': 'r1', 'state': 'success' if p.returncode == 0 else 'failed', 'code': p.returncode, 'message': '', 'output': p.stdout[-8192:]}
        return call

    def go(self, op, host, platform, values, job, hours=1):
        rid = HX.new_run(host, op, 'manual', 'admin', self.t['id'], job, point=job.get('point_id'))
        shell, name, body = HX.script(platform, job, self.t)
        with mock.patch.object(FB, 'audit'), mock.patch.object(FB, 'notify'):
            self._exec(rid, host, op, name, shell, body, hours, values)
        return next(r for r in HX.runs(host) if r['id'] == rid)

    def _exec(self, rid, host, op, name, shell, body, hours, values):
        FB.execute(rid, host, {'op': 'run', 'host': host, 'name': name, 'shell': shell, 'body': body, 'timeout': hours * 3600, 'actor': 'admin',
                               'target': host}, hours, op, broker=self.broker(values))

    def check(self, platform, host, paths):
        values = {'S3_SECRET': self.fake.secret, 'FILE_BACKUP_KEY': 'a long passphrase'}
        p = HX.save_plan(host, platform, dict(target=self.t['id'], paths=paths, excludes=['*.tmp'], days=[0], at='01:00', keep=1), 'admin')
        first = self.go('backup', host, platform, values, HX.job_for('backup', host, p, self.t, time.time() - 10))
        self.assertEqual(first['state'], 'success', self.output)
        pts = HX.points(host)
        self.assertEqual(len(pts), 1)
        second = self.go('backup', host, platform, values, HX.job_for('backup', host, p, self.t, time.time()))
        self.assertEqual(second['state'], 'success', self.output)
        pts = HX.points(host)
        self.assertEqual(len(pts), 1)                                 # keep=1: the first archive was deleted ...
        self.assertEqual(sorted(self.fake.objects), [pts[0]['location']])  # ... from the bucket too
        self.assertIn('[secret', self.mask(values))
        pt = HX.point(pts[0]['id'], host)
        dest = str(self.dir / 'restored')
        r = HX.clean_restore(dict(mode='folder', folder=dest), pt, platform, time.time()) if platform == 'linux' else {'dest': dest, 'only': []}
        job = HX.job_for('restore', host, None, self.t, time.time(), point=pt, restore=r)
        run = self.go('restore', host, platform, values, job)
        self.assertEqual(run['state'], 'success', self.output)
        bad = self.go('restore', host, platform, dict(values, FILE_BACKUP_KEY='wrong'), job)
        self.assertEqual(bad['state'], 'failed')
        self.assertIn('seal does not match', bad['message'])
        return dest

    def mask(self, values):
        return hxvault.masker(values)(('x' + values['FILE_BACKUP_KEY']).encode()).decode()

    def test_linux(self):
        dest = self.check('linux', 'WEB01', [str(self.src / 'docs')])
        got = pathlib.Path(dest) / str(self.src).lstrip('/') / 'docs'
        self.assertEqual((got / 'deep' / 'b.bin').read_bytes(), (self.src / 'docs' / 'deep' / 'b.bin').read_bytes())
        self.assertFalse((got / 'skip.tmp').exists())
        self.assertEqual([r['op'] for r in HX.runs('WEB01')], ['restore', 'restore', 'backup', 'backup'])

    @unittest.skipUnless(PWSH, 'PowerShell 7 (pwsh) is not installed')
    def test_windows_program_with_powershell_7(self):
        # On Linux the "Windows" paths are plain folders; the format, encryption, upload and seal are what is tested.
        with mock.patch.object(HX, 'clean_paths', lambda v, platform, what='paths': [x for x in v if x.strip()]):
            dest = self.check('windows', 'PC01', [str(self.src / 'docs')])
        self.assertTrue(os.listdir(dest))   # names use \\ here, as they would on Windows
        self.assertIn('Restored 2 files', HX.runs('PC01')[1]['message'])


class Scheduler(unittest.TestCase):
    def setUp(self):
        reset(); self.t = s3_target(None)
        self.now = datetime.datetime(2026, 12, 16, 1, 31).timestamp()
        HX.save_plan('WEB01', 'linux', dict(target=self.t['id'], paths=['/etc'], days=[2], at='01:30', keep=3), 'admin',
                     now=datetime.datetime(2026, 12, 14, 12, 0).timestamp())
        FB.CANCELLED.clear()

    def run_tick(self, now, broker):
        with mock.patch.object(FB, 'notify') as n, mock.patch.object(FB, 'audit'):
            started = FB.tick(now, broker)
            for th in [t for t in __import__('threading').enumerate() if t.name.startswith('file-backup-')]:
                th.join(10)
        return started, n

    def test_offline_device_is_retried_then_missed(self):
        def offline(req, timeout, rid):
            raise FB.BrokerError('WEB01: not reachable')
        started, n = self.run_tick(self.now, offline)
        self.assertEqual(started, ['WEB01'])
        run = HX.runs('WEB01')[0]
        self.assertEqual(run['state'], 'failed'); self.assertIn('tried again', run['message'])
        self.assertEqual(self.run_tick(self.now + 60, offline)[0], [])           # waits for the retry delay
        self.assertEqual(self.run_tick(self.now + HX.RETRY + 1, offline)[0], ['WEB01'])
        started, n = self.run_tick(self.now + HX.GRACE + 60, offline)
        self.assertEqual(started, [])
        self.assertEqual(HX.runs('WEB01')[0]['state'], 'missed')
        n.assert_called_once()
        self.assertEqual(self.run_tick(self.now + HX.GRACE + 120, offline)[0], [])   # moved on to next week

    def test_success_records_a_recovery_point(self):
        def ok(req, timeout, rid):
            self.assertEqual(req['shell'], 'bash'); self.assertEqual(req['timeout'], 4 * 3600)
            return {'run': 'abc', 'state': 'success', 'output': 'HXFB-RESULT {"ok":true,"location":"hx/WEB01/x.hxfb","size":10,"files":1,"bytes":5,"skipped":2,"deleted":[]}'}
        self.assertEqual(self.run_tick(self.now, ok)[0], ['WEB01'])
        run = HX.runs('WEB01')[0]
        self.assertEqual((run['state'], run['trigger'], run['script_run']), ('warning', 'schedule', 'abc'))
        self.assertIn('2 skipped', run['message'])
        self.assertEqual(HX.points('WEB01')[0]['location'], 'hx/WEB01/x.hxfb')
        self.assertEqual(self.run_tick(self.now + 120, ok)[0], [])                 # this slot is done
        self.assertEqual(HX.overview()[0]['last_state'], 'warning')

    def test_device_failure_is_not_retried(self):
        def fail(req, timeout, rid):
            return {'run': 'abc', 'state': 'failed', 'output': 'Failed: x\nHXFB-RESULT {"ok":false,"error":"S3 PUT failed: HTTP 403"}'}
        started, n = self.run_tick(self.now, fail)
        self.assertEqual(HX.runs('WEB01')[0]['state'], 'failed')
        self.assertIn('403', HX.runs('WEB01')[0]['message'])
        n.assert_called_once()
        self.assertEqual(self.run_tick(self.now + HX.RETRY + 5, fail)[0], [])

    def test_one_run_per_device(self):
        rid = HX.new_run('WEB01', 'backup', 'manual', 'admin', self.t['id'])
        with self.assertRaisesRegex(HX.Error, 'already running'):
            HX.new_run('WEB01', 'restore', 'manual', 'admin', self.t['id'])
        self.assertEqual(self.run_tick(self.now, None)[0], [])
        HX.setup()     # service restart
        self.assertEqual(HX.runs('WEB01')[0]['state'], 'interrupted')
        self.assertTrue(rid)


class Roles(unittest.TestCase):
    def test_routes(self):
        P = '/updates/command/file-backup/api/'
        self.assertEqual(hxrbac.classify('command', P + 'run', {'host': 'WEB01'}), ('backup', ['WEB01']))
        self.assertEqual(hxrbac.classify('command', P + 'restore', {'host': 'WEB01'}), ('backup', ['WEB01']))
        self.assertEqual(hxrbac.classify('command', P + 'restore', {'host': 'WEB01', 'to': 'WEB02'}), ('backup', ['WEB01', 'WEB02']))
        self.assertEqual(hxrbac.classify('command', P + 'cancel', {'run': 'x'}), ('backup', hxrbac.STOP))
        for op in ('target', 'target_delete', 'plan', 'plan_delete'):
            self.assertEqual(hxrbac.classify('command', P + op, {'host': 'WEB01'}), ('settings', []))
        self.assertEqual(hxrbac.PERMISSIONS['backup'][1], 'device')
        self.assertIn('backup', hxrbac.APPROVABLE)


if __name__ == '__main__':
    unittest.main()


class Web(unittest.TestCase):
    """The routes hxcommand hands to file_backup.web()."""

    class Handler:
        def __init__(self, path, body=None, headers=None, view=None):
            self.path = path; self.body = body; self.hx_view = view; self.out = None
            self.headers = {'X-HX-FileBackup': '1', 'Origin': 'https://ops.example.com', 'X-HX-Client': '192.0.2.10', **(headers or {})}

        def data(self, limit):
            return self.body

        def reply(self, status, obj):
            self.out = (status, obj)

    def setUp(self):
        reset(); self.t = s3_target(None)
        self.fleet = fleet = [{'name': 'WEB01', 'kind': 'linux', 'online': True}, {'name': 'PC01', 'kind': 'windows', 'online': False}]
        self.cmd = mock.Mock(PREFIX='/updates/command/', HOST='ops.example.com', fleet=lambda: fleet, ops_read_only=lambda a: False)
        self.actor = {'user': 'admin'}

    def call(self, path, body=None, post=True, **kw):
        h = self.Handler('/updates/command/file-backup/' + path, body, **kw)
        with mock.patch.object(FB, 'can', lambda a, p, host=None: True):
            FB.web(h, post, h.path.split('?')[0], self.actor, self.cmd)
        return h.out

    def test_plan_run_and_state(self):
        plan = dict(target=self.t['id'], paths=['/etc'], days=[0], at='02:00', keep=5)
        self.assertEqual(self.call('api/plan', {'host': 'WEB01', 'plan': plan})[0], 200)
        started = []
        with mock.patch.object(FB, 'launch', lambda *a, **k: started.append(a)):
            st, out = self.call('api/run', {'host': 'WEB01'})
        self.assertEqual(st, 200); self.assertEqual(started[0][1:3], ('WEB01', 'linux'))
        st, out = self.call('api/state?host=WEB01', post=False)
        self.assertEqual((st, out['platform'], out['plan']['paths'], out['runs'][0]['state']), (200, 'linux', ['/etc'], 'queued'))
        self.assertEqual(self.call('api/run', {'host': 'PC01'}), (400, {'error': 'PC01 is offline'}))
        self.assertEqual(self.call('api/state', post=False)[1]['plans'][0]['host'], 'WEB01')

    def backed_up(self, host='WEB01', platform='linux'):
        rid = HX.new_run(host, 'backup', 'manual', 'admin', self.t['id'], {'target': {'kind': 's3'}, 'platform': platform, 'paths': ['/etc'], 'time': 1})
        HX.finish(rid, {'output': 'HXFB-RESULT {"ok":true,"location":"hx/%s/a.hxfb","size":10,"files":3,"bytes":5}' % host})
        return HX.points(host)[0]['id']

    def test_restore_onto_another_device(self):
        self.fleet[:] = [{'name': 'WEB01', 'kind': 'linux', 'online': False}, {'name': 'WEB02', 'kind': 'linux', 'online': True},
                         {'name': 'WEB03', 'kind': 'linux', 'online': False}, {'name': 'PC01', 'kind': 'windows', 'online': True}]
        pid = self.backed_up()
        st = self.call('api/state?host=WEB01', post=False)[1]
        self.assertEqual([a['name'] for a in st['restore_to']], ['PC01', 'WEB02', 'WEB03'])
        # The source is offline: restoring onto itself is refused, onto another Linux agent works.
        self.assertEqual(self.call('api/restore', {'host': 'WEB01', 'point': pid})[1]['error'], 'WEB01 is offline')
        started = []
        with mock.patch.object(FB, 'launch', lambda *a, **k: started.append(a)), mock.patch.object(FB, 'audit') as au:
            st, out = self.call('api/restore', {'host': 'WEB01', 'to': 'WEB02', 'point': pid, 'folder': '/srv/restore', 'only': ['/etc/hosts']})
        self.assertEqual((st, out['to'], out['dest']), (200, 'WEB02', '/srv/restore'))
        rid, to, platform, t, job = started[0][:5]
        self.assertEqual((to, platform, job['host'], job['source'], job['location'], job['only']), ('WEB02', 'linux', 'WEB02', 'WEB01', 'hx/WEB01/a.hxfb', ['etc/hosts']))
        self.assertEqual(au.call_args[0][:4], ('filebackup.restore_to', 'File backup · admin @ 192.0.2.10', 'WEB01', 'started'))
        self.assertEqual([r['op'] for r in HX.runs('WEB02')], ['restore'])        # recorded on the device written to
        HX.finish(rid, {'output': 'HXFB-RESULT {"ok":true,"files":1,"folders":0,"refused":0,"dest":"/srv/restore"}'})
        self.assertEqual(HX.runs('WEB02')[0]['message'], 'Restored 1 files into /srv/restore (backup of WEB01)')
        for to, err in (('WEB03', 'WEB03 is offline'), ('PC01', 'This backup was made on a Linux device; PC01 runs Windows'),
                        ('NOPE01', 'NOPE01 is not an enrolled agent')):
            self.assertEqual(self.call('api/restore', {'host': 'WEB01', 'to': to, 'point': pid})[1]['error'], err)

    def test_restore_elsewhere_needs_the_role_on_both(self):
        self.fleet.append({'name': 'WEB02', 'kind': 'linux', 'online': True})
        pid = self.backed_up()
        view = mock.Mock(); view.sees = lambda h: h == 'WEB01'
        self.assertEqual(self.call('api/restore', {'host': 'WEB01', 'to': 'WEB02', 'point': pid}, view=view)[1]['error'], 'Not available to your role')
        self.assertNotIn('WEB02', [a['name'] for a in self.call('api/state?host=WEB01', post=False, view=view)[1]['restore_to']])
        h = self.Handler('/updates/command/file-backup/api/restore', {'host': 'WEB01', 'to': 'WEB02', 'point': pid})
        with mock.patch.object(FB, 'can', lambda a, p, host=None: host != 'WEB02'):
            FB.web(h, True, h.path, self.actor, self.cmd)
        self.assertEqual(h.out[1]['error'], 'Your role may not restore files to WEB02')

    def test_guards(self):
        self.assertEqual(self.call('api/plan', {}, headers={'X-HX-FileBackup': ''})[1]['error'], 'Request guard missing')
        self.assertEqual(self.call('api/plan', {}, headers={'Origin': 'https://elsewhere.example.com'})[1]['error'], 'Invalid origin')
        view = mock.Mock(); view.sees = lambda h: h == 'PC01'
        self.assertEqual(self.call('api/state?host=WEB01', post=False, view=view)[1]['error'], 'Not available to your role')
        self.assertEqual(self.call('api/run', {'host': 'WEB01'}, view=view)[1]['error'], 'Not available to your role')
        self.assertEqual(self.call('api/nope', {'host': 'WEB01'})[1]['error'], 'Unknown action')
