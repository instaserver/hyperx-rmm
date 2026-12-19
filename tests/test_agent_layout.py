"""HX RMM 2.0 agent layout: a HyperX RMM 1.x agent moves from /opt/hyperx-agent to /opt/hxagent on its first heartbeat
of the new version, leaves links at the old paths, and points its units, helpers and LaunchDaemons at the new names."""
import os, pathlib, plistlib, shutil, subprocess, tempfile, unittest
from helpers import ROOT


def load(name):
    g = {'__name__': 'agent_test'}
    exec(compile((ROOT / 'src/agent-release' / name).read_text(), name, 'exec'), g)
    return g


OLD_UNIT = ('[Unit]\nDescription=HyperX RMM Agent command channel\nAfter=network-online.target\n[Service]\nType=simple\n'
            'ExecStart=/usr/bin/python3 /opt/hyperx-agent/agent.py command\nRestart=always\nRestartSec=2\nUMask=0077\n'
            '[Install]\nWantedBy=multi-user.target\n')
OLD_UPDATE = ("[Unit]\nDescription=HyperX RMM Agent signed update check\nAfter=network-online.target\n[Service]\nType=oneshot\n"
              "ExecStart=/usr/bin/python3 /opt/hyperx-agent/update.py\nTimeoutStartSec=300\nUMask=0077\n")
OLD_TIMER = ("[Unit]\nDescription=HyperX RMM Agent update cadence\n[Timer]\nOnCalendar=*-*-* *:*:00\nAccuracySec=1s\n"
             "Persistent=false\n[Install]\nWantedBy=timers.target\n")


class LinuxLayout(unittest.TestCase):
    def setUp(self):
        self.g = load('linux-agent.py')
        self.root = pathlib.Path(tempfile.mkdtemp())
        r = self.root
        for d in ('opt/hyperx-agent', 'opt/hyperx-help', 'var/lib/hyperx-help/outbox', 'etc/systemd/system', 'var/log', 'usr/share/applications'):
            (r / d).mkdir(parents=True)
        (r / 'opt/hyperx-agent/id_ed25519').write_text('key')
        (r / 'opt/hyperx-agent/run.py').write_text("base=pathlib.Path('/opt/hyperx-agent')\n")
        (r / 'opt/hyperx-agent/update.py').write_text("BASE=pathlib.Path('/opt/hyperx-agent'); URL='x'\n")
        (r / 'opt/hyperx-help/hyperx-help').write_text('app')
        (r / 'usr/share/applications/hyperx-help.desktop').write_text('desktop')
        (r / 'var/log/hyperx-agent.log').write_text('log')
        (r / 'etc/systemd/system/hxagent-command.service').write_text(OLD_UNIT)
        (r / 'etc/systemd/system/hxagent-update.service').write_text(OLD_UPDATE)
        (r / 'etc/systemd/system/hxagent-update.timer').write_text(OLD_TIMER)
        (r / 'etc/systemd/system/other.service').write_text('ExecStart=/opt/hyperx-agent/x HyperX\n')

    def test_moves_and_links(self):
        r = self.root
        self.assertTrue(self.g['layout_migrate'](str(r)))
        for old, new in (('opt/hyperx-agent', 'opt/hxagent'), ('opt/hyperx-help', 'opt/hxhelp'), ('var/lib/hyperx-help', 'var/lib/hxhelp')):
            self.assertTrue((r / new).is_dir() and not (r / new).is_symlink())
            self.assertEqual(os.readlink(r / old), str(r / new))
        self.assertEqual((r / 'opt/hyperx-agent/id_ed25519').read_text(), 'key')   # through the link
        self.assertEqual((r / 'opt/hxagent/run.py').read_text(), "base=pathlib.Path('/opt/hxagent')\n")
        self.assertIn("BASE=pathlib.Path('/opt/hxagent')", (r / 'opt/hxagent/update.py').read_text())
        self.assertEqual((r / 'etc/systemd/system/hxagent-command.service').read_text(), self.g['COMMAND_UNIT'])
        self.assertEqual((r / 'etc/systemd/system/other.service').read_text(), 'ExecStart=/opt/hyperx-agent/x HyperX\n')
        self.assertFalse((r / 'usr/share/applications/hyperx-help.desktop').exists())
        self.assertFalse((r / 'opt/hxhelp/hyperx-help').exists())
        self.assertEqual((r / 'var/log/hxagent.log').read_text(), 'log')

    def test_update_units_match_what_the_agent_expects(self):
        # configure_update_fallback refuses units that differ from its own text: the moved ones must match it.
        self.g['layout_migrate'](str(self.root))
        src = (ROOT / 'src/agent-release/linux-agent.py').read_text()
        for name in ('hxagent-update.service', 'hxagent-update.timer'):
            text = (self.root / 'etc/systemd/system' / name).read_text()
            self.assertIn(repr(text)[1:-1], src)

    def test_again_changes_nothing(self):
        self.g['layout_migrate'](str(self.root))
        self.assertFalse(self.g['layout_migrate'](str(self.root)))
        self.assertTrue((self.root / 'opt/hyperx-agent').is_symlink())

    def test_never_over_an_existing_folder(self):
        (self.root / 'opt/hxagent').mkdir()
        self.g['layout_migrate'](str(self.root))
        self.assertFalse((self.root / 'opt/hyperx-agent').is_symlink())
        self.assertTrue((self.root / 'opt/hyperx-agent/id_ed25519').exists())

    def test_agent_dirs_cover_both_names(self):
        self.assertIn('/opt/hxagent', self.g['AGENT_DIRS']); self.assertIn('/opt/hyperx-agent', self.g['AGENT_DIRS'])
        self.assertTrue(self.g['av_protected']('/opt/hyperx-agent/agent.py'))

    def test_installer_moves_an_old_agent_first(self):
        t = (ROOT / 'src/agent-release/linux-install.template').read_text()
        self.assertLess(t.index('mv "$HX_OLD" "$HX_NEW"'), t.index('Agent identity already exists'))


class MacLayout(unittest.TestCase):
    def setUp(self):
        self.g = load('macos-agent.py')
        self.root = pathlib.Path(tempfile.mkdtemp())

    def test_moves_and_links(self):
        r = self.root
        (r / 'opt/hyperx-agent').mkdir(parents=True); (r / 'var/log').mkdir(parents=True)
        (r / 'opt/hyperx-agent/run.py').write_text("base=pathlib.Path('/opt/hyperx-agent')\n")
        self.g['layout_migrate'](str(r))
        self.assertTrue((r / 'opt/hyperx-agent').is_symlink())
        self.assertEqual((r / 'opt/hxagent/run.py').read_text(), "base=pathlib.Path('/opt/hxagent')\n")

    def test_launch_daemon_relabelled(self):
        old = plistlib.dumps({'Label': 'com.hyperx.agent.heartbeat', 'ProgramArguments': ['/usr/bin/python3', '-E', '-s', '/opt/hyperx-agent/run.py', 'heartbeat'],
                              'StartInterval': 60, 'StandardErrorPath': '/var/log/hyperx-agent.log'})
        new = plistlib.loads(self.g['legacy_plist'](old))
        self.assertEqual(new['Label'], 'app.hxrmm.agent.heartbeat')
        self.assertEqual(new['ProgramArguments'], ['/usr/bin/python3', '-E', '-s', '/opt/hxagent/run.py', 'heartbeat'])
        self.assertEqual((new['StartInterval'], new['StandardErrorPath']), (60, '/var/log/hxagent.log'))

    def test_heartbeat_job_moves_last(self):
        src = (ROOT / 'src/agent-release/macos-agent.py').read_text()
        self.assertIn("for job in ('patch','update','heartbeat'):", src)



def ps_function(src, name):
    """One function's source from a PowerShell file (top-level, closed by a line that is just '}')."""
    start = src.index('function %s(' % name) if 'function %s(' % name in src else src.index('function %s{' % name)
    return src[start:src.index('\n}\n', start) + 3]


class WindowsLayout(unittest.TestCase):
    src = (ROOT / 'src/agent-release/windows-agent.ps1').read_text()

    def test_runs_from_its_own_folder(self):
        head = self.src[:self.src.index('$hxTaskMoves')]
        self.assertIn("$hxOldBase=Join-Path $env:ProgramData 'HyperXAgent';$hxNewBase=Join-Path $env:ProgramData 'HXAgent'", head)
        self.assertIn("if($PSCommandPath -and (Split-Path -Parent $PSCommandPath) -ieq $hxOldBase){$base=$hxOldBase}", head)

    def test_move_only_from_the_installed_old_agent_and_heartbeat_last(self):
        self.assertIn("if($Mode -eq 'heartbeat' -and $base -eq $hxOldBase -and $PSCommandPath -eq (Join-Path $hxOldBase 'agent.ps1')){", self.src)
        move = ps_function(self.src, 'Move-HxLegacyAgent')
        self.assertIn("Start-ScheduledTask -TaskName 'HX Agent Heartbeat'", move)
        # Stopping its own task would end the move before it unregisters it (found on Windows): the new heartbeat
        # removes the old heartbeat task, and only then the old folder.
        self.assertNotIn("Stop-HxOldTask 'HyperX Agent Heartbeat'", move)
        rm = ps_function(self.src, 'Remove-HxLegacyAgent')
        self.assertLess(rm.index("Stop-HxOldTask 'HyperX Agent Heartbeat' $true"), rm.index('Remove-HxTree $hxOldBase'))
        self.assertIn("if($x -and $x.State -eq 'Running'){return $false}", move)   # never during a scan or an update

    def test_old_folder_removed_only_after_every_old_task_is_gone(self):
        rm = ps_function(self.src, 'Remove-HxLegacyAgent')
        self.assertLess(rm.index("'HyperX Anti-Virus')){if(Get-ScheduledTask"), rm.index('Remove-HxTree $hxOldBase'))

    def test_uninstaller_knows_both_names(self):
        u = (ROOT / 'src/agent-release/windows-msi-uninstall.ps1').read_text()
        for name in ("'HX Agent Heartbeat'", "-like 'HyperX *'", "'HX Isolation','HyperX Isolation'", "'HXAgent','HXHelp','HyperXAgent','HyperXHelp'"):
            self.assertIn(name, u)
        self.assertIn("('__HX_MSI_UNINSTALL_B64__', 'windows-msi-uninstall.ps1')", (ROOT / 'src/agent-release/prepare_payload.py').read_text())

    @unittest.skipUnless(shutil.which('pwsh'), 'PowerShell 7 not installed')
    def test_copy_and_remove_never_follow_links(self):
        root = pathlib.Path(tempfile.mkdtemp()); old = root / 'old'; outside = root / 'outside'
        (old / 'sub').mkdir(parents=True); outside.mkdir()
        (old / 'id_ed25519').write_text('key'); (old / 'sub' / 'a.json').write_text('{}'); (outside / 'keep').write_text('x')
        (old / 'hxfb-link').symlink_to(outside, target_is_directory=True)
        script = ps_function(self.src, 'Copy-HxAgentFolder') + ps_function(self.src, 'Remove-HxTree') + (
            "$ErrorActionPreference='Stop';[void][IO.Directory]::CreateDirectory('%s');Copy-HxAgentFolder '%s' '%s';Remove-HxTree '%s'\n"
            % (root / 'new', old, root / 'new', old))
        r = subprocess.run(['pwsh', '-NoProfile', '-NonInteractive', '-Command', script], capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((root / 'new/id_ed25519').read_text(), 'key'); self.assertTrue((root / 'new/sub/a.json').exists())
        self.assertFalse((root / 'new/hxfb-link').exists())
        self.assertFalse(old.exists()); self.assertEqual((outside / 'keep').read_text(), 'x')


if __name__ == '__main__':
    unittest.main()
