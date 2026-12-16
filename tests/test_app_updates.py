"""Third-party application updates in Patch Center: winget (Windows), Flatpak and Snap (Linux).

Agents list them read-only in the patch scan; they share Patch Center's approvals and install tickets, are never
auto-approved, and the agent installs exactly the approved version, commit or revision."""
import json, pathlib, shutil, subprocess, tempfile, time, unittest
from unittest import mock
import helpers
from helpers import ROOT
from test_patching_actions import fake_command

COMMIT = 'a' * 64; COMMIT2 = 'b' * 64
FLATPAK_UPDATES = f'app/org.example.Editor/x86_64/stable\t{COMMIT}\tflathub\t2.1.0\tExample Editor\n' \
                  f'runtime/org.example.Platform/x86_64/24.08\t{COMMIT2}\tflathub\t\tExample Platform\n' \
                  'bad ref\tnot-a-commit\tflathub\t1\tBroken\n'
FLATPAK_LIST = 'org.example.Editor\t2.0.0\n'.replace('org.example.Editor', 'app/org.example.Editor/x86_64/stable')
SNAP_REFRESH = 'Name     Version  Rev   Size   Publisher   Notes\nexample-tool  3.2  1201  12MB  example  -\n'
SNAP_LIST = 'Name  Version  Rev  Tracking  Publisher  Notes\nexample-tool  3.1  1100  latest/stable  example  -\ncore22  1  10  latest/stable  canonical  base\n'


def linux_agent(base):
    g = {'__name__': 'agent_test', '__file__': str(base / 'agent.py')}
    exec(compile((ROOT / 'src/agent-release/linux-agent.py').read_text(), 'linux-agent.py', 'exec'), g)
    g['BASE'] = base
    return g


class LinuxAgent(unittest.TestCase):
    def setUp(self):
        self.base = pathlib.Path(tempfile.mkdtemp()); self.g = linux_agent(self.base)

    def scan(self):
        g = self.g
        def out(args, timeout):
            if args[1:3] == ['remote-ls', '--system']: return FLATPAK_UPDATES
            if args[1:2] == ['list'] and args[0].endswith('flatpak'): return FLATPAK_LIST
            if args[1:2] == ['list']: return SNAP_LIST
            raise AssertionError(args)
        with mock.patch.dict(g, app_out=out, snap_pending=lambda: SNAP_REFRESH), mock.patch('pathlib.Path.is_file', return_value=True), \
             mock.patch('pathlib.Path.exists', return_value=True):
            return g['apps_scan']()

    def test_scan_lists_flatpak_and_snap(self):
        a = self.scan()
        self.assertEqual(a['sources'], {'flatpak': True, 'snap': True}); self.assertEqual(a['error'], '')
        rows = {r['src'] + ':' + (r.get('ref') or r.get('name')): r for r in a['rows']}
        self.assertEqual(sorted(rows), ['flatpak:app/org.example.Editor/x86_64/stable', 'flatpak:runtime/org.example.Platform/x86_64/24.08', 'snap:example-tool'])
        ed = rows['flatpak:app/org.example.Editor/x86_64/stable']
        self.assertEqual((ed['t'], ed['c'], ed['commit']), ('Example Editor 2.0.0 -> 2.1.0 (Flatpak)', 'Applications', COMMIT))
        self.assertIn(COMMIT2[:12], rows['flatpak:runtime/org.example.Platform/x86_64/24.08']['t'])
        sn = rows['snap:example-tool']
        self.assertEqual((sn['t'], sn['revision']), ('example-tool 3.1 -> 3.2 (Snap, revision 1201)', '1201'))
        self.assertEqual(sn['i'], self.g['app_id']('snap', 'example-tool', '1201'))
        self.assertNotEqual(sn['i'], self.g['app_id']('snap', 'example-tool', '1202'))

    def test_scan_errors_are_reported_not_raised(self):
        def boom(args, timeout): raise RuntimeError('error: Unable to load summary from remote flathub')
        with mock.patch.dict(self.g, app_out=boom, snap_pending=lambda: SNAP_REFRESH), mock.patch('pathlib.Path.is_file', return_value=True), \
             mock.patch('pathlib.Path.exists', return_value=True):
            a = self.g['apps_scan']()
        self.assertEqual(a['sources'], {'flatpak': False, 'snap': False}); self.assertIn('Flatpak: error: Unable to load summary', a['error'])

    def test_inventory_and_ticket(self):
        g = self.g
        self.g['atomic_json'](self.base / 'app-inventory.json', self.scan())
        apt = 'nginx/stable-security 1.26.3-3+deb13u1 amd64 [upgradable from: 1.26.3-3]'
        with mock.patch.dict(g, apps_record=lambda: None): g['patch_record']([apt], True)
        with mock.patch.dict(g, patch_reboot_pending=lambda: False, patch_boot_epoch=lambda: 1, patch_disabled=lambda: False):
            inv = g['patch_inventory']()
        cls = [(u['c'], u.get('src')) for u in inv['updates']]
        self.assertEqual(cls[0], ('Security Updates', None)); self.assertEqual(cls.count(('Applications', 'flatpak')), 2); self.assertIn(('Applications', 'snap'), cls)
        self.assertEqual(inv['apps']['sources'], {'flatpak': True, 'snap': True})
        ids = [u['i'] for u in inv['updates']]
        dep = 'c' * 32
        with mock.patch.dict(g, patch_status=lambda: {'running': False}, patch_disabled=lambda: False), mock.patch('subprocess.run') as run:
            g['patch_install'](f'patch_install:{dep}:r0:' + ','.join(ids))
        self.assertIn('patchinstall', run.call_args[0][0])
        plan = json.loads((self.base / 'patch-plan.json').read_text())
        self.assertEqual([x.get('src') for x in plan['items']], [None, 'flatpak', 'flatpak', 'snap'])
        self.assertEqual(plan['items'][1]['commit'], COMMIT)

    def test_flatpak_installs_the_approved_commit(self):
        calls = []; state = {'commit': COMMIT2}
        def run(args, **kw):
            calls.append(args)
            if args[1:2] == ['info']: return subprocess.CompletedProcess(args, 0, state['commit'] + '\n', '')
            state['commit'] = COMMIT; return subprocess.CompletedProcess(args, 0, '', '')
        x = dict(src='flatpak', ref='app/org.example.Editor/x86_64/stable', commit=COMMIT)
        with mock.patch('subprocess.run', side_effect=run):
            self.assertEqual(self.g['app_install'](x), ('succeeded', ''))
        self.assertIn(['/usr/bin/flatpak', 'update', '--system', '--noninteractive', '-y', '--commit=' + COMMIT, x['ref']], calls)
        with mock.patch('subprocess.run', side_effect=run):
            self.assertEqual(self.g['app_install'](x)[0], 'not_applicable')
        self.assertEqual(self.g['app_install'](dict(x, ref='app/x; rm -rf /'))[0], 'failed')

    def test_snap_refuses_a_revision_nobody_approved(self):
        x = dict(src='snap', name='example-tool', revision='1200')
        with mock.patch.dict(self.g, snap_list=lambda: {'example-tool': ('3.1', '1100')}, snap_pending=lambda: SNAP_REFRESH), mock.patch('subprocess.run') as run:
            res, msg = self.g['app_install'](x)
        self.assertEqual(res, 'failed'); self.assertIn('revision 1201', msg); run.assert_not_called()
        revs = iter([('3.1', '1100'), ('3.2', '1201')])
        with mock.patch.dict(self.g, snap_list=lambda: {'example-tool': next(revs)}, snap_pending=lambda: SNAP_REFRESH), \
             mock.patch('subprocess.run', return_value=subprocess.CompletedProcess([], 0, '', '')) as run:
            self.assertEqual(self.g['app_install'](dict(x, revision='1201')), ('succeeded', ''))
        self.assertEqual(run.call_args[0][0], ['/usr/bin/snap', 'refresh', 'example-tool'])

    def test_install_run_mixes_apt_and_apps(self):
        g = self.g; dep = 'd' * 32
        g['atomic_json'](self.base / 'patch-plan.json', dict(deployment=dep, reboot='never', items=[
            dict(id='1' * 32, src='snap', name='example-tool', revision='1201', title='example-tool 3.1 -> 3.2'),
            dict(id='2' * 32, src='flatpak', ref='app/org.example.Editor/x86_64/stable', commit=COMMIT, title='Example Editor')]))
        res = {'snap': ('succeeded', ''), 'flatpak': ('failed', 'flatpak exit 1: no network')}
        with mock.patch.dict(g, app_install=lambda x: res[x['src']], patch_reboot_pending=lambda: False, run=lambda *a, **k: '', patch_record=lambda *a: None):
            g['patch_install_run'](dep)
        st = json.loads((self.base / 'patch-install.json').read_text())
        self.assertEqual(st['state'], 'partial'); self.assertEqual([r['result'] for r in st['results']], ['succeeded', 'failed'])
        self.assertIn('Example Editor: flatpak exit 1: no network', st['error'])


class Server(unittest.TestCase):
    def setUp(self):
        import importlib, sys
        sys.modules.pop('patch_center', None)
        self.pc = importlib.import_module('patch_center')
        self.root = pathlib.Path(tempfile.mkdtemp())
        self.pc.C = fake_command(self.root); self.pc.setup(self.root / 'patches.sqlite3')

    def inv(self):
        return dict(available=True, ok=True, scanned=int(time.time()), total=1, updates=[
            dict(i='1' * 32, k='', t='nginx 1.26.3-3 -> 1.26.3-3+deb13u1', c='Security Updates', s='Security'),
            dict(i='2' * 32, k='', t='Example Editor 2.0.0 -> 2.1.0 (Flatpak)', c='Security Updates', src='flatpak'),
            dict(i='3' * 32, k='', t='example-tool 3.1 -> 3.2 (Snap, revision 1201)', c='Applications', src='snap')],
            apps=dict(scanned=5, sources=dict(flatpak=True, snap=False, other=True), error='Snap: x'))

    def test_never_auto_approved(self):
        n = self.pc.normalize_inventory(self.inv())
        self.assertEqual([u['classification'] for u in n['updates']], ['Security Updates', 'Applications', 'Applications'])
        self.assertEqual(n['apps'], dict(scanned=5, error='Snap: x', sources=dict(flatpak=True, snap=False)))
        with self.pc.db() as c:
            c.execute("UPDATE settings SET value=? WHERE key='auto_approve'", (json.dumps(list(self.pc.CLASSES)),))
            self.pc.store_inventory(c, 'APP01', n, time.time())
            self.assertEqual([r['id'] for r in c.execute('SELECT id FROM approvals')], ['1' * 32])
            self.assertEqual(c.execute('SELECT source FROM catalog WHERE id=?', ('3' * 32,)).fetchone()[0], 'snap')
        with self.assertRaises(self.pc.Error): self.pc.api('settings', dict(auto_approve=['Applications']), 'admin', time.time())
        bad = self.inv(); bad['updates'][1]['src'] = 'chocolatey'
        with self.assertRaises(self.pc.Error): self.pc.normalize_inventory(bad)

    def test_approved_app_goes_into_the_ticket(self):
        now = time.time()
        with self.pc.db() as c: self.pc.store_inventory(c, 'APP01', self.pc.normalize_inventory(self.inv()), now)
        with self.assertRaises(self.pc.Error):  # nothing approved yet: nothing to install
            self.pc.api('install', dict(hosts=['APP01'], confirm=True, reboot='never', updates=['3' * 32]), 'admin', now)
        self.pc.api('approve', dict(ids=['3' * 32], state='approved'), 'admin @ 192.0.2.10', now)
        rid = self.pc.api('install', dict(hosts=['APP01'], confirm=True, reboot='never'), 'admin', now)['runs'][0]
        with self.pc.db() as c:
            run = c.execute('SELECT * FROM runs WHERE id=?', (rid,)).fetchone()
            # nginx was approved by the default OS auto-approval rule; the Snap update only by the administrator.
            self.assertEqual(json.loads(run['updates']), ['1' * 32, '3' * 32])
            self.assertEqual(self.pc.wire_for(c, run), f'patch_install:{rid}:r0:' + '1' * 32 + ',' + '3' * 32)
            view = self.pc.state_view(c, now)
        app = next(u for u in view['updates'] if u['id'] == '3' * 32)
        self.assertEqual((app['source'], app['classification'], app['approved_by']), ('snap', 'Applications', 'admin @ 192.0.2.10'))
        self.assertNotIn('Applications', view['auto_approve'])
        self.assertEqual(view['hosts'][0]['inventory']['apps']['sources'], dict(flatpak=True, snap=False))


WINDOWS_TEST = r'''
$ErrorActionPreference='Stop'
$base=$env:HX_BASE
$ast=[System.Management.Automation.Language.Parser]::ParseFile($env:HX_AGENT,[ref]$null,[ref]$null)
foreach($f in $ast.FindAll({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst]},$false)){
  if($f.Name -in @('ConvertTo-HxAscii','Write-HxCommandJson','Get-HxAppId','Get-HxAppRows','Save-HxAppInventory','Get-HxAppSaved','Invoke-HxAppUpgrade')){. ([scriptblock]::Create($f.Extent.Text))}}
foreach($a in $ast.FindAll({param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -like '$script:HxWinget*'},$true)){. ([scriptblock]::Create($a.Extent.Text))}
$script:HxAppMax=60
$script:updated=@()
function Import-HxWinGet {return $true}
function Get-WinGetPackage {param($Source,$Id,$MatchOption)
  $all=@([pscustomobject]@{Id='Example.Editor';Name='Example Editor';InstalledVersion='2.0.0';AvailableVersions=@('2.1.0','2.0.5');IsUpdateAvailable=$true},
         [pscustomobject]@{Id='Example.Current';Name='Current';InstalledVersion='1.0';AvailableVersions=@('1.0');IsUpdateAvailable=$false},
         [pscustomobject]@{Id='bad id; x';Name='Bad';InstalledVersion='1';AvailableVersions=@('2');IsUpdateAvailable=$true})
  if($Id){return @($all|Where-Object{$_.Id -ceq $Id})};return $all}
function Update-WinGetPackage {param($Id,$MatchOption,$Source,$Version,$Mode)
  $script:updated+=($Id+'='+$Version+' '+$MatchOption+' '+$Source+' '+$Mode)
  $r=[pscustomobject]@{Status='Ok';RebootRequired=$false};$r|Add-Member ScriptMethod Succeeded {$true};$r|Add-Member ScriptMethod ErrorMessage {''};return $r}
Save-HxAppInventory
$inv=Get-Content (Join-Path $base 'app-inventory.json') -Raw|ConvertFrom-Json
$row=@(Get-HxAppSaved)[0]
$o=Invoke-HxAppUpgrade $row
$n=Invoke-HxAppUpgrade ([pscustomobject]@{pkg='Example.Gone';version='1.0'})
@{total=$inv.total;winget=$inv.sources.winget;t=$row.t;c=$row.c;i=$row.i;pkg=$row.pkg;version=$row.version;result=$o.result;gone=$n.result;updated=$script:updated;id=(Get-HxAppId 'winget' 'Example.Editor' '2.1.0')}|ConvertTo-Json -Compress
'''


@unittest.skipUnless(shutil.which('pwsh') or pathlib.Path('/opt/pwsh/pwsh').exists(), 'PowerShell is not installed')
class WindowsAgent(unittest.TestCase):
    def test_winget_rows_and_upgrade(self):
        base = tempfile.mkdtemp(); script = pathlib.Path(base) / 't.ps1'; script.write_text(WINDOWS_TEST)
        pwsh = shutil.which('pwsh') or '/opt/pwsh/pwsh'
        p = subprocess.run([pwsh, '-NoProfile', '-NonInteractive', '-File', str(script)], capture_output=True, text=True, timeout=120,
                           env={'HX_BASE': base, 'HX_AGENT': str(ROOT / 'src/agent-release/windows-agent.ps1'), 'PATH': '/usr/bin:/bin', 'HOME': base})
        self.assertEqual(p.returncode, 0, p.stderr)
        r = json.loads(p.stdout.strip().splitlines()[-1])
        self.assertEqual((r['total'], r['winget'], r['c'], r['pkg'], r['version']), (1, True, 'Applications', 'Example.Editor', '2.1.0'))
        self.assertEqual(r['t'], 'Example Editor 2.0.0 -> 2.1.0 (winget)')
        self.assertEqual(r['result'], 'succeeded'); self.assertEqual(r['gone'], 'not_applicable')
        self.assertEqual(r['updated'], ['Example.Editor=2.1.0 Equals winget Silent'])
        # The same ID scheme as the Linux agent: sha256("winget|<id>@<version>"), first 32 hex digits.
        import hashlib
        self.assertEqual(r['i'], hashlib.sha256(('winget|Example.Editor' + chr(64) + '2.1.0').encode()).hexdigest()[:32]); self.assertEqual(r['id'], r['i'])


if __name__ == '__main__':
    unittest.main()
