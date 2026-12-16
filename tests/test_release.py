"""One cumulative release: version rules, the reproducible archive, the upgrade tool and Update Center's view."""
import hashlib, importlib.util, io, json, os, pathlib, shutil, subprocess, sys, tarfile, tempfile, time, types, unittest
from unittest import mock

import helpers  # noqa: F401  (paths and hxsettings)

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'tools'))
import release as R  # noqa: E402
import build_release as B  # noqa: E402


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


UP = load('hx_upgrade_test', ROOT / 'installer' / 'upgrade.py')


def make_repo(tmp):
    """A small git repository shaped like HyperX RMM, at release 1.0.0-Build001."""
    r = pathlib.Path(tmp)
    for rel, text in {'installer/install.sh': '#!/bin/sh\n', 'packaging/systemd/hxx.service': '[Unit]\n', 'packaging/bin/hxx': '#!/bin/sh\n',
                      'src/common/hxsettings.py': 'X=1\n', 'src/ops/ops.py': 'A=1\n',
                      'src/agent-release/linux-agent.py': "VERSION='1.0.0'\n", 'src/agent-release/windows-agent.ps1': "$version='1.0.0'\n"}.items():
        (r / rel).parent.mkdir(parents=True, exist_ok=True)
        (r / rel).write_text(text)
    L = '1.0.0-Build001'
    m = {'schema': 1, 'product': 'HyperX RMM', 'version': L, 'previous': None, 'agent_labels': {'1.0.0': L},
         'components': {'platform': {'title': 'Platform', 'version': L, 'paths': ['installer', 'packaging', 'src/common'], 'fingerprint': ''},
                        'ops': {'title': 'Ops', 'version': L, 'paths': ['src/ops'], 'fingerprint': ''},
                        'agent': {'title': 'Agent', 'version': L, 'paths': ['src/agent-release'], 'fingerprint': '', 'update_number': '1.0.0'}}}
    (r / 'RELEASE.json').write_text(json.dumps(m))
    (r / 'VERSION').write_text(L + '\n')
    (r / 'CHANGELOG.md').write_text('# Changelog\n\n## 1.0.0-Build001 — 2026-12-16\n\n- First release.\n')
    subprocess.run(['git', 'init', '-q'], cwd=r, check=True)
    subprocess.run(['git', 'add', '-A'], cwd=r, check=True)
    fp = R.fingerprints(m, r)
    for n in m['components']:
        m['components'][n]['fingerprint'] = fp[n]
    R.save(m, r)
    return r


class Versions(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.r = make_repo(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_repository_is_consistent(self):
        m = R.check(strict=False)
        self.assertEqual(m['version'], (ROOT / 'VERSION').read_text().strip())
        build = lambda v: int(v.rsplit('-Build', 1)[1])
        # Every component's version comes from this release or an earlier one.
        self.assertTrue(all(build(c['version']) <= build(m['version']) for c in m['components'].values()))
        self.assertTrue(any(c['version'] == m['version'] for c in m['components'].values()))
        self.assertEqual(m['components']['agent']['update_number'], R.agent_number())   # the agents' own update number

    def test_install_command_names_the_release(self):
        v = (ROOT / 'VERSION').read_text().strip()
        cmd = f'curl -fsSLO https://github.com/instaserver/hyperx-rmm/releases/download/v{v}/hyperx-rmm-{v}.tar.gz'
        for rel in R.INSTALL_DOCS:
            self.assertIn(cmd, (ROOT / rel).read_text(), rel)
        (self.r / 'README.md').write_text('<!-- install-command -->\n```\nold\n```\n<!-- /install-command -->\n')
        with self.assertRaisesRegex(R.Bad, 'install command'):
            R.check(root=self.r)
        (self.r / 'src/ops/ops.py').write_text('A=2\n')
        R.bump(root=self.r)
        self.assertIn('v1.0.1-Build002/hyperx-rmm-1.0.1-Build002.tar.gz', (self.r / 'README.md').read_text())

    def test_current_release_banner_names_the_release(self):
        v = (ROOT / 'VERSION').read_text().strip()
        self.assertIn(f'**Current release: {v}.**', (ROOT / 'README.md').read_text())
        ok = R.install_command(R.load(self.r)['version'])
        (self.r / 'README.md').write_text(f'> **Current release: 0.0.1-Build001.**\n<!-- install-command -->\n```\n{ok}\n```\n<!-- /install-command -->\n')
        with self.assertRaisesRegex(R.Bad, 'Current release'):
            R.check(root=self.r)
        (self.r / 'src/ops/ops.py').write_text('A=2\n')
        R.bump(root=self.r)
        self.assertIn('**Current release: 1.0.1-Build002.**', (self.r / 'README.md').read_text())

    def test_every_released_file_has_a_component(self):
        R.fingerprints(R.load())  # raises when a file belongs to no component

    def test_labels(self):
        self.assertEqual(R.parse('1.2.3-Build045'), (1, 2, 3, 45))
        for bad in ('1.2.3', '1.0.0-build001', '1.0.0-Build1', 'v1.0.0-Build001'):
            with self.assertRaises(R.Bad):
                R.parse(bad)
        self.assertLess(R.key('1.0.0-Build001'), R.key('1.0.1-Build002'))

    def test_strict_check_catches_an_unversioned_change(self):
        R.check(strict=True, root=self.r)
        (self.r / 'src/ops/ops.py').write_text('A=2\n')
        with self.assertRaisesRegex(R.Bad, 'ops'):
            R.check(strict=True, root=self.r)
        self.assertEqual(R.changed(self.r), ['ops'])

    def test_bump_changes_only_what_changed(self):
        (self.r / 'src/ops/ops.py').write_text('A=2\n')
        m, moved = R.bump(root=self.r, today='2026-12-20')
        self.assertEqual(moved, ['ops'])
        self.assertEqual(m['version'], '1.0.1-Build002')
        self.assertEqual(m['components']['ops']['version'], '1.0.1-Build002')
        self.assertEqual(m['components']['agent']['version'], '1.0.0-Build001')
        self.assertIn('## 1.0.1-Build002 — 2026-12-20', (self.r / 'CHANGELOG.md').read_text())
        with self.assertRaisesRegex(R.Bad, 'describe'):
            R.check(strict=True, root=self.r)
        (self.r / 'CHANGELOG.md').write_text((self.r / 'CHANGELOG.md').read_text().replace(R.PLACEHOLDER, 'Faster dashboard.'))
        R.check(strict=True, root=self.r)

    def test_agent_minor_means_rmm_minor(self):
        for rel, pat in (('src/agent-release/linux-agent.py', "VERSION='1.1.0'\n"), ('src/agent-release/windows-agent.ps1', "$version='1.1.0'\n")):
            (self.r / rel).write_text(pat)
        m, moved = R.bump(root=self.r, overrides={'agent': 'minor'})
        self.assertEqual(m['version'], '1.1.0-Build002')
        self.assertEqual(m['components']['agent']['version'], '1.1.0-Build002')
        self.assertEqual(m['agent_labels']['1.1.0'], '1.1.0-Build002')
        # A hand edit that gives the product only a patch bump is refused.
        m['version'] = '1.0.1-Build002'
        R.save(m, self.r)
        (self.r / 'VERSION').write_text('1.0.1-Build002\n')
        (self.r / 'CHANGELOG.md').write_text('## 1.0.1-Build002\n\n- Agent.\n')
        with self.assertRaisesRegex(R.Bad, 'minor bump'):
            R.check(root=self.r)

    def test_agent_change_needs_a_higher_update_number(self):
        (self.r / 'src/agent-release/linux-agent.py').write_text("VERSION='1.0.0'\n# fix\n")
        with self.assertRaisesRegex(R.Bad, 'update number'):
            R.bump(root=self.r)


class Archive(unittest.TestCase):
    def test_reproducible_with_manifest(self):
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            ta, tb = B.build(a), B.build(b)
            self.assertEqual(ta.read_bytes(), tb.read_bytes(), 'same files must give the same archive')
            m = json.loads((pathlib.Path(a) / B.MANIFEST).read_text())
            v = (ROOT / 'VERSION').read_text().strip()
            self.assertEqual((m['schema'], m['version'], m['package']['name']), (2, v, f'hyperx-rmm-{v}.tar.gz'))
            self.assertEqual(m['package']['sha256'], hashlib.sha256(ta.read_bytes()).hexdigest())
            self.assertEqual(m['changelog'][0]['version'], v)
            sums = (pathlib.Path(a) / 'SHA256SUMS').read_text()
            self.assertIn(m['package']['sha256'] + '  ' + ta.name, sums)
            info = UP.read_release(ta)
            self.assertEqual(info['version'], v)
            with tempfile.TemporaryDirectory() as d:
                src, _ = UP.unpack(ta, d)
                for p in ('installer/provision.py', 'installer/upgrade.py', 'RELEASE.json', 'CHANGELOG.md', 'src/update-center/releases.py'):
                    self.assertTrue((src / p).is_file(), p)

    def test_foreign_archive_refused(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / 'x.tar.gz'
            with tarfile.open(p, 'w:gz') as t:
                data = b'hi'
                i = tarfile.TarInfo('something/VERSION'); i.size = len(data); t.addfile(i, io.BytesIO(data))
            with self.assertRaises(UP.Failed):
                UP.read_release(p)


def tiny_release(d, version, extra=b'', opt=None):
    """A minimal release archive whose provision.py records its run (or fails when extra says so)."""
    top = f'hyperx-rmm-{version}'
    files = {'VERSION': (version + '\n').encode(), 'CHANGELOG.md': f'## {version}\n\n- x\n'.encode(),
             'RELEASE.json': json.dumps({'version': version, 'components': {'agent': {'title': 'Agent', 'version': version}}}).encode(),
             'src/common/hxsettings.py': b'X=1\n', 'packaging/systemd/hxx.service': b'[Unit]\n', 'packaging/bin/hxx': b'#!/bin/sh\n',
             'installer/provision.py': b'import sys,pathlib,os\nOPT=%r\n' % str(opt or pathlib.Path(d) / 'opt').encode() + extra +
             b'opt=pathlib.Path(OPT.decode());opt.mkdir(exist_ok=True)\n'
             b'src=pathlib.Path(sys.argv[2]);(opt/"VERSION").write_text((src/"VERSION").read_text());(opt/"RELEASE.json").write_text((src/"RELEASE.json").read_text())\n'}
    p = pathlib.Path(d) / f'{top}.tar.gz'
    with tarfile.open(p, 'w:gz') as t:
        for rel, data in files.items():
            i = tarfile.TarInfo(f'{top}/{rel}'); i.size = len(data); i.mode = 0o644; t.addfile(i, io.BytesIO(data))
    return p


class Upgrade(unittest.TestCase):
    """installer/upgrade.py in a sandbox: paths moved to a temp folder, systemctl and the agent publisher faked."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = pathlib.Path(self.tmp.name)
        self.t = t
        self.opt = t / 'opt'
        self.opt.mkdir()
        (self.opt / 'VERSION').write_text('1.0.0-Build001\n')
        (self.opt / 'RELEASE.json').write_text(json.dumps({'version': '1.0.0-Build001', 'components': {'agent': {'title': 'Agent', 'version': '1.0.0-Build001'}}}))
        (self.opt / 'old.txt').write_text('old program')
        self.patches = [mock.patch.multiple(UP, OPT=self.opt, ETC=t / 'etc', VAR=t / 'var', JOBS=t / 'var/jobs', BACKUPS=t / 'var/backups',
                                            WORK=t / 'var/work', INHIBIT=t / 'var/inhibit', LOCK=t / 'lock', UNITS=t / 'units', SBIN=t / 'sbin',
                                            LIBEXEC=t / 'libexec', HEALTH_WAIT=0),
                        mock.patch.object(UP, 'active', lambda units: list(units)), mock.patch.object(UP, 'services', lambda: ['hxx.service']),
                        mock.patch.object(UP, 'restart', lambda job, units: None), mock.patch.object(UP.os, 'geteuid', lambda: 0),
                        mock.patch('site.getsitepackages', lambda: [str(t / 'site')])]
        for p in self.patches:
            p.start()
        (t / 'var').mkdir()
        (t / 'etc' / 'setup').mkdir(parents=True)
        (t / 'etc' / 'setup' / 'complete').write_text('x')
        self.published = []
        self.pp = mock.patch.object(UP, 'publish_agents', lambda job: self.published.append(1))
        self.pp.start()

    def tearDown(self):
        self.pp.stop()
        for p in reversed(self.patches):
            p.stop()
        self.tmp.cleanup()

    def job(self, archive, version):
        orig = UP.Job.run

        def run(job, *args, **kw):  # run provision.py with the test interpreter
            args = (sys.executable,) + args[1:] if str(args[0]).endswith('python3') else args
            return orig(job, *args, **kw)
        with mock.patch.object(UP.Job, 'run', run):
            d = UP.new_job('install', target=version, package=str(archive), sha256=UP.sha256(archive), source={'type': 'cli'}, operator='t')
            ok = UP.execute(d)
        return ok, json.loads((d / 'state.json').read_text())

    def test_install_backs_up_and_publishes_changed_agents(self):
        ok, st = self.job(tiny_release(self.t, '1.1.0-Build002'), '1.1.0-Build002')
        self.assertTrue(ok, st)
        self.assertEqual(st['state'], 'succeeded')
        self.assertEqual((self.opt / 'VERSION').read_text().strip(), '1.1.0-Build002')
        self.assertEqual([s['state'] for s in st['steps']], ['done'] * 6)
        self.assertEqual(self.published, [1])
        self.assertEqual([b['version'] for b in UP.backups()], ['1.0.0-Build001'])
        self.assertFalse(UP.INHIBIT.exists())

    def test_failed_install_rolls_back(self):
        ok, st = self.job(tiny_release(self.t, '1.1.0-Build002', b'pathlib.Path(OPT.decode(),"VERSION").write_text("half\\n");sys.exit(3)\n'), '1.1.0-Build002')
        self.assertFalse(ok)
        self.assertEqual(st['state'], 'rolled_back', st['detail'])
        self.assertEqual((self.opt / 'VERSION').read_text().strip(), '1.0.0-Build001')
        self.assertEqual((self.opt / 'old.txt').read_text(), 'old program')
        self.assertEqual(self.published, [])

    def test_older_release_refused_without_changes(self):
        ok, st = self.job(tiny_release(self.t, '1.0.0-Build001'), '1.0.0-Build001')
        self.assertFalse(ok)
        self.assertEqual(st['state'], 'failed')
        self.assertIn('Nothing was changed', st['detail'])
        self.assertEqual(UP.backups(), [])

    def test_rollback_after_install(self):
        self.job(tiny_release(self.t, '1.1.0-Build002'), '1.1.0-Build002')
        d = UP.new_job('rollback', backup=None, target=None, source={'type': 'cli'}, operator='t')
        self.assertTrue(UP.execute(d))
        self.assertEqual((self.opt / 'VERSION').read_text().strip(), '1.0.0-Build001')

    def test_busy_marker_blocks(self):
        UP.INHIBIT.write_text('other')
        ok, st = self.job(tiny_release(self.t, '1.1.0-Build002'), '1.1.0-Build002')
        self.assertFalse(ok)
        self.assertEqual((self.opt / 'VERSION').read_text().strip(), '1.0.0-Build001')


class FakeResp(io.BytesIO):
    def __init__(self, data, headers=None):
        super().__init__(data)
        self.headers = headers or {}

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class UpdateCenter(unittest.TestCase):
    """releases.py: GitHub check without a token, cumulative changelog, pre-releases kept apart."""

    def setUp(self):
        sys.path.insert(0, str(ROOT / 'src' / 'update-center'))
        self.RL = load('hx_releases_test', ROOT / 'src' / 'update-center' / 'releases.py')
        self.tmp = tempfile.TemporaryDirectory()
        t = pathlib.Path(self.tmp.name)
        opt = t / 'opt'
        opt.mkdir()
        (opt / 'VERSION').write_text('1.0.0-Build001\n')
        (opt / 'RELEASE.json').write_text(json.dumps({'components': {'agent': {'title': 'Agent', 'version': '1.0.0-Build001'},
                                                                      'ops': {'title': 'Ops', 'version': '1.0.0-Build001'}}}))
        uc = types.SimpleNamespace(Error=type('Error', (Exception,), {}), ROOT=t / 'uc', CONF=t / 'conf', VAR=t, MARK=t / 'inhibit', HOST='rmm.example.com',
                                   atomic=lambda p, o: pathlib.Path(p).write_text(json.dumps(o)))
        (t / 'conf').mkdir()
        self.RL.OPT = opt
        self.RL.attach(uc, start=False)
        self.calls = []

        def rel(v, pre):
            log = [{'version': x, 'date': '', 'notes': '- change in ' + x} for x in ('1.2.0-Build004', '1.1.0-Build003', '1.0.1-Build002', '1.0.0-Build001') if R.key(x) <= R.key(v)]
            m = {'schema': 2, 'product': 'hyperx-rmm', 'version': v, 'changelog': log,
                 'components': {'agent': {'title': 'Agent', 'version': '1.1.0-Build003' if R.key(v) >= R.key('1.1.0-Build003') else '1.0.0-Build001'},
                                'ops': {'title': 'Ops', 'version': v}},
                 'package': {'name': f'hyperx-rmm-{v}.tar.gz', 'sha256': 'a' * 64, 'bytes': 10}}
            return m, {'tag_name': 'v' + v, 'prerelease': pre, 'author': {'login': 'github-actions[bot]'}, 'published_at': '2026-12-20T00:00:00Z',
                       'assets': [{'name': 'hyperx-rmm-release.json', 'id': hash(v) % 10**6}, {'name': 'SHA256SUMS', 'id': hash(v) % 10**6 + 1},
                                  {'name': m['package']['name'], 'id': 5, 'size': 10, 'digest': 'sha256:' + 'a' * 64}]}
        self.rels = {v: rel(v, pre) for v, pre in (('1.0.1-Build002', False), ('1.1.0-Build003', False), ('1.2.0-Build004', True))}

        def open_api(path, token, accept=None, timeout=None):
            self.calls.append((path, token))
            if path.endswith('releases?per_page=50'):
                return FakeResp(json.dumps([r for _, r in self.rels.values()] + [{'tag_name': 'agent-v1.9.0', 'assets': []}]).encode())
            aid = int(path.rsplit('/', 1)[1])
            for v, (m, r) in self.rels.items():
                if aid == r['assets'][0]['id']:
                    return FakeResp(json.dumps(m).encode())
                if aid == r['assets'][1]['id']:
                    return FakeResp(f'{"a" * 64}  hyperx-rmm-{v}.tar.gz\n'.encode())
            raise AssertionError(path)
        self.RL.open_api = open_api

    def tearDown(self):
        self.tmp.cleanup()

    def test_check_without_token_and_cumulative_view(self):
        self.RL.check(manual=True)
        self.assertTrue(all(tok is None for _, tok in self.calls), 'no token saved: no Authorization')
        v = self.RL.view()
        self.assertEqual(v['installed']['version'], '1.0.0-Build001')
        self.assertEqual(v['update']['version'], '1.1.0-Build003', 'newest general release, not the pre-release')
        self.assertEqual([c['version'] for c in v['update']['changes']], ['1.1.0-Build003', '1.0.1-Build002'])
        comp = {c['name']: c for c in v['update']['components']}
        self.assertTrue(comp['agent']['changed'] and comp['ops']['changed'])
        self.assertEqual([p['version'] for p in v['prereleases']], ['1.2.0-Build004'])
        self.assertIsNone(v['github']['error'])

    def test_wrong_author_or_checksum_skipped(self):
        self.rels['1.1.0-Build003'][1]['author'] = {'login': 'someone'}
        self.rels['1.0.1-Build002'][1]['assets'][2]['digest'] = 'sha256:' + 'b' * 64
        self.RL.check(manual=True)
        v = self.RL.view()
        self.assertIsNone(v['update'])
        self.assertEqual({s['version'] for s in v['github']['skipped']}, {'1.1.0-Build003', '1.0.1-Build002'})

    def test_private_repository_message(self):
        import urllib.error
        self.assertIn('private', self.RL.friendly(urllib.error.HTTPError('u', 404, 'x', {}, None), 'o/r', None))

    def test_install_starts_its_own_unit(self):
        self.RL.check(manual=True)
        (self.RL.uc.CONF / 'enabled').write_text('')
        self.RL.UPGRADE = ROOT / 'installer' / 'upgrade.py'
        self.RL.get_json = lambda path, token, cap=0: (self.rels['1.1.0-Build003'][1], None)

        def fetch(repo, aid, token, dest, n, sha):
            dest.write_bytes(b'x' * n)
        self.RL.fetch_to = fetch
        with mock.patch.object(self.RL.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, '', '')) as run:
            with self.assertRaises(self.RL.uc.Error):
                self.RL.install('github', '1.1.0-Build003', 'INSTALL 1.0.0', {'user': 'admin'}, None)
            self.RL.install('github', '1.1.0-Build003', 'INSTALL 1.1.0-Build003', {'user': 'admin'}, '192.0.2.5')
        args = run.call_args_list[-1][0][0]
        self.assertEqual(args[0], 'systemd-run')
        self.assertIn('run', args)
        j = json.loads(next((self.RL.jobs_dir()).iterdir()).joinpath('job.json').read_text())
        self.assertEqual((j['target'], j['kind'], j['from_version']), ('1.1.0-Build003', 'install', '1.0.0-Build001'))


if __name__ == '__main__':
    unittest.main()
