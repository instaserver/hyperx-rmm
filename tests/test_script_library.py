"""HX SCRIPT LIBRARY 1.1.0: versions, typed parameters, results across devices, starter scripts and the automation hook."""
import asyncio, json, pathlib, re, shutil, sqlite3, subprocess, sys, tempfile, unittest
from unittest import mock
import helpers
from helpers import ROOT

sys.path.insert(0, str(ROOT / 'src' / 'remote'))
import script_params as SP  # noqa: E402
import hxrbac, hxautomation  # noqa: E402

try:
    import aiohttp  # noqa: F401
except ImportError:
    aiohttp = None

STARTER = ROOT / 'src/remote/starter'


class Parameters(unittest.TestCase):
    DEFS = [{'name': 'ServiceName', 'type': 'string', 'required': True},
            {'name': 'Count', 'type': 'integer', 'default': 5, 'min': 1, 'max': 10},
            {'name': 'Force', 'type': 'boolean', 'default': False},
            {'name': 'Mode', 'type': 'choice', 'choices': ['fast', 'full'], 'default': 'fast'},
            {'name': 'Notes', 'type': 'text'}]

    def test_definitions(self):
        d = SP.definitions(self.DEFS)
        self.assertEqual([p['name'] for p in d], ['ServiceName', 'Count', 'Force', 'Mode', 'Notes'])
        self.assertEqual((d[1]['default'], d[2]['default'], d[3]['default'], d[4]['default']), (5, False, 'fast', None))
        bad = [[{'name': '1x'}], [{'name': 'Path', 'type': 'nope'}], [{'name': 'Host'}], [{'name': 'hxS'}], [{'name': 'PATH'}],
               [{'name': 'A'}, {'name': 'a'}], [{'name': 'C', 'type': 'choice', 'choices': []}], [{'name': 'N', 'type': 'integer', 'default': 'x'}],
               [{'name': 'N', 'type': 'integer', 'min': 5, 'max': 1}], [{'name': 'M', 'type': 'choice', 'choices': ['a'], 'default': 'b'}],
               [{'name': 'S', 'default': 'line\nbreak'}], [{'name': 'S', 'extra': 1}], [{'name': 'P%d' % i} for i in range(21)]]
        for b in bad:
            with self.assertRaises(SP.Invalid, msg=b):
                SP.definitions(b)
        # Bash names are case-sensitive: LogName is fine although LOGNAME is Bash's own.
        self.assertEqual(SP.definitions([{'name': 'LogName'}])[0]['name'], 'LogName')

    def test_resolve(self):
        d = SP.definitions(self.DEFS)
        self.assertEqual(SP.resolve(d, {'ServiceName': 'Spooler', 'Count': '7', 'Force': 'true'}),
                         {'ServiceName': 'Spooler', 'Count': 7, 'Force': True, 'Mode': 'fast', 'Notes': None})
        for given in ({}, {'ServiceName': ''}, {'ServiceName': 'x', 'Count': 11}, {'ServiceName': 'x', 'Mode': 'other'},
                      {'ServiceName': 'x', 'Unknown': 1}, {'ServiceName': 'echo $HX_SECRET_DB_PASSWORD'}, {'ServiceName': 'a\x00b'},
                      {'ServiceName': 'x', 'Force': 'yes'}, {'ServiceName': ['x']}):
            with self.assertRaises(SP.Invalid, msg=given):
                SP.resolve(d, given)
        self.assertEqual(SP.missing(d), ['ServiceName'])

    def test_values_are_data_in_bash(self):
        d = SP.definitions(self.DEFS)
        evil = "x'; touch /tmp/hx-pwned; echo '$(id)`id`"
        v = SP.resolve(d, {'ServiceName': evil, 'Notes': 'two\nlines'})
        body = SP.apply('bash', 'printf "%s|%s|%s|%s|%s\\n" "$ServiceName" "$Count" "$Force" "$Mode" "$Notes"\n', d, v)
        out = subprocess.run(['bash', '-c', body], capture_output=True, text=True, timeout=10)
        self.assertEqual(out.stdout, evil + '|5|false|fast|two\nlines\n')
        self.assertFalse(pathlib.Path('/tmp/hx-pwned').exists())

    def test_powershell_prelude(self):
        d = SP.definitions(self.DEFS)
        v = SP.resolve(d, {'ServiceName': "it's", 'Count': 3, 'Force': True})
        pre = SP.prelude('powershell', d, v)
        self.assertIn("$ServiceName = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('aXQncw=='))", pre)
        self.assertIn('[int]$Count = 3', pre)
        self.assertIn('$Force = $true', pre)
        self.assertIn('$Notes = $null', pre)
        self.assertNotIn("it's", pre)
        # A script that starts with param(...) keeps it first: it runs as a script block after the variables.
        body = '#Requires -Version 5\nparam([string]$Other)\nWrite-Output $ServiceName\n'
        out = SP.apply('powershell', body, d, v)
        self.assertTrue(out.startswith(pre + '& {\r\n#Requires'), out[:200])
        self.assertEqual(SP.apply('powershell', 'Get-Date', [], {}), 'Get-Date')


@unittest.skipIf(aiohttp is None, 'aiohttp not installed')
class Library(unittest.TestCase):
    def setUp(self):
        import script_library as SL
        self.SL = SL
        self.dir = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir, True)
        p = mock.patch.object(SL, 'DIR', self.dir); p.start(); self.addCleanup(p.stop)
        self.lib = SL.Library(None, {})
        self.lib.fleet = lambda now: (None, [])
        self.assertIsNone(self.lib.error)

    def test_versions(self):
        lib = self.lib
        sid = lib.save_script({'name': 'Disk', 'shell': 'bash', 'body': 'df -h\n', 'note': 'first'}, 'alice')
        self.assertEqual(lib.script(sid)['version'], 1)
        self.assertEqual(lib.save_script({'id': sid, 'name': 'Disk', 'shell': 'bash', 'body': 'df -h\n'}, 'alice'), sid)
        self.assertEqual(lib.script(sid)['version'], 1, 'saving without a change makes no new version')
        lib.save_script({'id': sid, 'name': 'Disk', 'shell': 'bash', 'body': 'df -hT\n', 'category': 'Disk',
                         'params': [{'name': 'Min', 'type': 'integer', 'default': 10}]}, 'bob')
        s = lib.script(sid)
        self.assertEqual((s['version'], s['category'], s['params'][0]['name'], s['versions']), (2, 'Disk', 'Min', 2))
        vs = lib.versions(sid)['versions']
        self.assertEqual([(v['version'], v['saved_by'], v['note']) for v in vs], [(2, 'bob', ''), (1, 'alice', 'first')])
        self.assertEqual(lib.version(sid, '1')['body'], 'df -h\n')
        lib.restore({'id': sid, 'version': 1}, 'carol')
        s = lib.script(sid)
        self.assertEqual((s['version'], s['body'], s['params']), (3, 'df -h\n', []))
        self.assertEqual(lib.versions(sid)['versions'][0]['note'], 'Restored version 1')
        with self.assertRaises(self.SL.Refused):
            lib.restore({'id': sid, 'version': 3}, 'carol')
        # Running an older version runs that version's script and parameters.
        old = lib.pick(sid, 2)
        self.assertEqual((old['version'], old['body'], old['defs'][0]['name']), (2, 'df -hT\n', 'Min'))
        with self.assertRaises(self.SL.Refused):
            lib.pick(sid, 9)
        # Only the newest KEEP_VERSIONS are kept.
        with mock.patch.object(self.SL, 'KEEP_VERSIONS', 3):
            for i in range(5):
                lib.save_script({'id': sid, 'name': 'Disk', 'shell': 'bash', 'body': f'echo {i}\n'}, 'alice')
        self.assertEqual([v['version'] for v in lib.versions(sid)['versions']], [8, 7, 6])
        lib.delete_script({'id': sid}, 'alice')
        with sqlite3.connect(self.dir / 'library.sqlite3') as c:
            self.assertEqual(c.execute('SELECT count(*) FROM script_versions').fetchone()[0], 0)

    def test_restoring_a_version_with_secrets_needs_an_administrator(self):
        lib = self.lib
        sid = lib.save_script({'name': 'Key', 'shell': 'bash', 'body': 'echo "$HX_SECRET_API_KEY" >/dev/null\n'}, 'admin', admin=True)
        lib.save_script({'id': sid, 'name': 'Key', 'shell': 'bash', 'body': 'uptime\n'}, 'helpdesk', admin=False)
        with self.assertRaises(self.SL.Refused) as e:
            lib.restore({'id': sid, 'version': 1}, 'helpdesk', admin=False)
        self.assertIn('Administrator', str(e.exception))
        lib.restore({'id': sid, 'version': 1}, 'admin', admin=True)

    def test_migrates_a_1_0_library(self):
        shutil.rmtree(self.dir); self.dir.mkdir()
        with sqlite3.connect(self.dir / 'library.sqlite3') as c:
            c.executescript('''CREATE TABLE scripts(id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, description TEXT NOT NULL, shell TEXT NOT NULL,
  body TEXT NOT NULL, created REAL NOT NULL, created_by TEXT NOT NULL, updated REAL NOT NULL, updated_by TEXT NOT NULL);
CREATE TABLE runs(id TEXT PRIMARY KEY, script_id TEXT, script_name TEXT NOT NULL, shell TEXT NOT NULL, body TEXT NOT NULL, sha256 TEXT NOT NULL,
  target TEXT NOT NULL, operator TEXT NOT NULL, client TEXT NOT NULL, timeout INTEGER NOT NULL, created REAL NOT NULL, finished REAL, state TEXT NOT NULL);
CREATE TABLE run_hosts(run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE, host TEXT NOT NULL, kind TEXT, state TEXT NOT NULL,
  exit_code INTEGER, started REAL, finished REAL, message TEXT NOT NULL DEFAULT '', output BLOB NOT NULL DEFAULT x'', output_bytes INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(run_id, host));
INSERT INTO scripts VALUES('0123456789abcdef','Old','','bash','uptime',1,'alice',2,'bob');
INSERT INTO runs VALUES('fedcba9876543210','0123456789abcdef','Old','bash','uptime','x','FS01','alice','',60,3,4,'done');
INSERT INTO run_hosts(run_id,host,kind,state,exit_code) VALUES('fedcba9876543210','FS01','linux','success',0);''')
        lib = self.SL.Library(None, {})
        self.assertIsNone(lib.error)
        s = lib.script('0123456789abcdef')
        self.assertEqual((s['version'], s['params'], s['versions']), (1, [], 1))
        self.assertEqual(lib.versions('0123456789abcdef')['versions'][0]['saved_by'], 'bob')
        r = lib.run_detail('fedcba9876543210')
        self.assertEqual((r['run']['version'], r['run']['params'], r['groups'][0]['hosts']), (None, {}, ['FS01']))
        lib.save_script({'id': '0123456789abcdef', 'name': 'Old', 'shell': 'bash', 'body': 'uptime -p'}, 'alice')
        self.assertEqual(lib.script('0123456789abcdef')['version'], 2)

    def test_results_across_devices(self):
        SL = self.SL
        self.assertEqual(SL.results_of(b'x\nHX_RESULT free_gb = 12 \r\n  HX_RESULT ok=yes\nHX_RESULTnope=1\nHX_RESULT ok=no\n'), {'free_gb': '12', 'ok': 'no'})
        self.assertEqual(len(SL.results_of(''.join(f'HX_RESULT k{i}=1\n' for i in range(40)))), SL.MAX_RESULTS)
        hosts = [{'host': h, 'state': st, 'exit_code': code, 'message': '', 'output_raw': out, 'results': SL.results_of(out)} for h, st, code, out in (
            ('FS01', 'success', 0, b'FS01: all good\nHX_RESULT disk=ok\n'), ('FS02', 'success', 0, b'fs02: all good\nHX_RESULT disk=ok\n'),
            ('DC01', 'failed', 1, b'DC01: C: low\nHX_RESULT disk=low\n'), ('WS01', 'running', None, b''))]
        groups, results = SL.aggregate(hosts)
        self.assertEqual([(g['state'], g['hosts']) for g in groups], [('failed', ['DC01']), ('success', ['FS01', 'FS02'])])
        self.assertEqual(groups[1]['sample'], '<device>: all good\nHX_RESULT disk=ok')
        self.assertEqual(results, [{'key': 'disk', 'values': [{'value': 'ok', 'hosts': ['FS01', 'FS02']}, {'value': 'low', 'hosts': ['DC01']}]}])
        # A role limited to clients sees only its own devices in every group: device lists, no counts.
        import hxclients
        view = mock.Mock(allowed={'FS01'}, known={'FS01', 'FS02', 'DC01', 'WS01'}, limited=True, clients=[1], selected=None, all=False)
        out = hxclients.restrict({'groups': groups, 'results': results}, view)
        self.assertEqual([g['hosts'] for g in out['groups']], [['FS01']])
        self.assertEqual(out['results'][0]['values'], [{'value': 'ok', 'hosts': ['FS01']}])

    def test_run_records_version_and_parameters(self):
        lib, SL = self.lib, self.SL
        sid = lib.save_script({'name': 'Svc', 'shell': 'bash', 'body': 'systemctl restart "$Unit"\n',
                               'params': [{'name': 'Unit', 'required': True}]}, 'alice')
        lib.fleet = lambda now: ({'ok': True}, [{'name': 'FS01', 'kind': 'linux'}, {'name': 'WS01', 'kind': 'windows'}])
        lib.status = lambda h, k, data, now: ('bash' if k == 'linux' else 'powershell', None)
        seen = {}

        async def execute(rid, script, hosts, timeout, operator, client):
            seen.update(script=script, hosts=hosts)

        lib.execute = execute
        base = {'script': sid, 'hosts': ['FS01', 'WS01'], 'timeout': 60, 'confirm': True}

        async def go():
            with self.assertRaises(SL.Refused):
                lib.start(dict(base), 'alice', '192.0.2.10')
            with self.assertRaises(SL.Refused):
                lib.start(dict(base, params={'Unit': 'x', 'Other': 1}), 'alice', '192.0.2.10')
            rid = lib.start(dict(base, params={'Unit': 'nginx'}), 'alice', '192.0.2.10')
            await asyncio.sleep(0)
            return rid
        rid = asyncio.run(go())
        self.assertEqual((seen['script']['values'], seen['hosts']), ({'Unit': 'nginx'}, [('FS01', 'linux')]))
        d = lib.run_detail(rid)
        self.assertEqual((d['run']['version'], d['run']['params'], d['run']['body']), (1, {'Unit': 'nginx'}, 'systemctl restart "$Unit"\n'))
        self.assertEqual({h['host']: h['state'] for h in d['hosts']}, {'FS01': 'queued', 'WS01': 'skipped'})
        self.assertEqual(lib.history()[0]['params'], {'Unit': 'nginx'})

    def test_patching_actions_use_default_values(self):
        lib, SL = self.lib, self.SL
        sid = lib.save_script({'name': 'Needs', 'shell': 'bash', 'body': 'echo "$Unit"\n', 'params': [{'name': 'Unit', 'required': True}]}, 'alice')
        with self.assertRaises(SL.Refused) as e:
            asyncio.run(lib.run_for_action({'op': 'run', 'host': 'FS01', 'script': sid, 'timeout': 60}))
        self.assertIn('default', str(e.exception))

    def test_starter_import(self):
        lib = self.lib
        cat = lib.state('alice')['starter']
        self.assertGreaterEqual(len(cat), 20)
        keys = [e['key'] for e in cat]
        # A script of the same name that the user made is never replaced.
        lib.save_script({'name': 'Check free disk space (Linux)', 'shell': 'bash', 'body': 'df\n'}, 'alice')
        r = lib.import_starter({'keys': keys}, 'alice', admin=False)
        self.assertEqual((len(r['added']), r['skipped']), (len(keys) - 1, [{'key': 'linux-disk-space', 'reason': 'A script with this name already exists'}]))
        st = lib.state('alice')
        self.assertTrue(all(e['script'] for e in st['starter'] if e['key'] != 'linux-disk-space'))
        self.assertEqual(lib.import_starter({'keys': ['win-disk-space']}, 'alice')['skipped'][0]['reason'], 'Already up to date')
        # A newer starter version is offered and saved as a new version of the user's copy, keeping its name.
        sid = next(e['script'] for e in st['starter'] if e['key'] == 'win-disk-space')
        lib.save_script(dict(lib.script(sid), name='Disk space', params=lib.script(sid)['params']), 'alice')
        newer = [dict(e, version=e['version'] + 1) if e['key'] == 'win-disk-space' else e for e in self.SL.load_starter()]
        with mock.patch.object(self.SL, 'load_starter', lambda: newer):
            self.assertTrue(next(e for e in lib.state('alice')['starter'] if e['key'] == 'win-disk-space')['update'])
            self.assertEqual(lib.import_starter({'keys': ['win-disk-space']}, 'alice')['updated'], ['win-disk-space'])
        s = lib.script(sid)
        self.assertEqual((s['name'], s['version'], s['starter_version']), ('Disk space', 3, 2))


class Starter(unittest.TestCase):
    def catalog(self):
        return json.loads((STARTER / 'catalog.json').read_text())['scripts']

    def test_catalog(self):
        cat = self.catalog()
        files = {p.name for p in STARTER.iterdir() if p.suffix in ('.ps1', '.sh')}
        self.assertEqual({e['file'] for e in cat}, files, 'every starter script file is in the catalog, and the other way round')
        self.assertEqual(len({e['key'] for e in cat}), len(cat))
        self.assertEqual(len({e['name'].lower() for e in cat}), len(cat))
        for e in cat:
            body = (STARTER / e['file']).read_text()
            self.assertEqual(e['shell'], 'bash' if e['file'].endswith('.sh') else 'powershell', e['key'])
            self.assertNotIn('HX_SECRET_', body, e['key'])
            self.assertIn('HX_RESULT', body, e['key'] + ' reports at least one result')
            defs = SP.definitions(e['params'])
            code = re.sub(r'(?m)^\s*#.*$', '', body)
            for p in defs:   # every parameter is used by its script
                self.assertRegex(code, r'\b%s\b' % p['name'], e['key'])
            self.assertEqual(SP.missing([p for p in defs if p['name'] not in ('ServiceName', 'Target')]), [], e['key'])
            self.assertLessEqual(len(body.encode()), 64 * 1024)

    def test_bash_scripts_parse(self):
        for e in self.catalog():
            if e['shell'] == 'bash':
                r = subprocess.run(['bash', '-n', str(STARTER / e['file'])], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, e['key'] + ': ' + r.stderr)

    @unittest.skipUnless(shutil.which('pwsh'), 'PowerShell not installed')
    def test_powershell_scripts_parse(self):
        for e in self.catalog():
            if e['shell'] == 'powershell':
                cmd = "$e=$null;[void][Management.Automation.Language.Parser]::ParseFile('%s',[ref]$null,[ref]$e);if($e){$e;exit 1}" % (STARTER / e['file'])
                r = subprocess.run(['pwsh', '-NoProfile', '-Command', cmd], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, e['key'] + ': ' + r.stdout)


class Integration(unittest.TestCase):
    def test_permissions(self):
        for op in ('script/restore', 'starter/import'):
            self.assertEqual(hxrbac.classify('remote', '/updates/remote/scripts/api/' + op, {}), ('scripts.edit', []))
        self.assertEqual(hxrbac.classify('remote', '/updates/remote/scripts/api/run', {'hosts': ['FS01'], 'params': {'A': 1}}), ('scripts', ['FS01']))
        broker = (ROOT / 'src/remote/broker.py').read_text()
        ops = re.search(r"CLIENT_SCRIPT_OPS=\(([^)]*)\)", broker).group(1)
        for op in ('versions', 'version', 'starter/script'):
            self.assertIn("'%s'" % op, ops)
        self.assertNotIn("'starter/import'", ops)
        self.assertNotIn("'script/restore'", ops)

    def test_automation_approval_carries_parameters(self):
        a = hxautomation.clean_action({'type': 'approval', 'kind': 'script', 'script': '0123456789abcdef', 'script_name': 'Svc', 'timeout': 300,
                                       'params': {'Unit': 'nginx', 'Count': 3, 'Force': True}, 'version': 4}, {})
        self.assertEqual((a['params'], a['version']), ({'Unit': 'nginx', 'Count': 3, 'Force': True}, 4))
        for bad in ({'params': {'1x': 'a'}}, {'params': {'A': ['x']}}, {'params': {'A': '$HX_SECRET_DB'}}, {'version': 0}, {'version': '2'}):
            with self.assertRaises(hxautomation.Error, msg=bad):
                hxautomation.clean_action(dict({'type': 'approval', 'kind': 'script', 'script': '0123456789abcdef', 'timeout': 300}, **bad), {})
        js = (ROOT / 'src/ops/web/automation.js').read_text()
        self.assertIn("callJSON('/updates/remote/scripts/api/run', body)", js)
        self.assertNotIn('scripts/api/start', js)


if __name__ == '__main__':
    unittest.main()
