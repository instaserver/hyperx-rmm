"""HX MASS DEPLOYMENT 1.0: the Windows agent MSI (built by wixl at each agent publish) and the wizard that deploys it
through Intune, Group Policy or msiexec."""
import base64, os, pathlib, re, shutil, subprocess, tempfile, unittest
from helpers import ROOT

REL = ROOT / 'src/agent-release'
WEB = ROOT / 'src/ops/web'
import windows_msi as M  # noqa: E402  (helpers put src/agent-release on the path)


def installer():
    text = (REL / 'windows-install.template').read_text()
    for name in ('KNOWN', 'BOOT', 'AGENT', 'RUNNER', 'UPDATER', 'SIGNING'):
        text = text.replace('__' + name + '__', base64.b64encode(name.encode() * 50).decode())
    return text.encode()


class Installer(unittest.TestCase):
    def test_unattended_switch_is_off_in_the_served_installer_and_on_in_the_msi_copy(self):
        text = (REL / 'windows-install.template').read_text()
        self.assertEqual(text.count("$hxUnattended=$false\n"), 1)
        on = M.unattended(installer()).decode()
        self.assertIn("$hxUnattended=$true\n", on)
        self.assertNotIn("$hxUnattended=$false", on)
        with self.assertRaises(ValueError):
            M.unattended(b'Write-Host no switch')

    def test_unattended_mode_accepts_an_enrolled_computer_and_a_late_heartbeat(self):
        text = (REL / 'windows-install.template').read_text()
        # Already enrolled: a success before anything changes; interactive runs keep refusing.
        first_change = text.index('New-Item -ItemType Directory -Path $base')
        self.assertLess(text.index("if($hxUnattended -and (Test-Path \"$base\\id_ed25519\")"), first_change)
        self.assertIn('Agent identity already exists; use its update mechanism', text)
        self.assertIn("if($hxUnattended -and -not(Test-Path \"$base\\heartbeat.ok\")){Write-Warning", text)
        self.assertIn("elseif(-not(Test-Path \"$base\\heartbeat.ok\")){throw 'First heartbeat not confirmed.", text)

    def test_proxmox_install_agent_edits_still_apply(self):
        # hxprovision.py rewrites these lines of the installer; they must stay exactly as they were.
        text = (REL / 'windows-install.template').read_text()
        for line in ('if((Test-Path "$base\\id_ed25519") -and -not((Test-Path "$base\\bootstrap") -or (Test-Path "$base\\bootstrap.next"))){throw "Agent identity already exists; use its update mechanism, not this installer."}',
                     "if(-not(Test-Path \"$base\\id_ed25519\") -or (Test-Path \"$base\\bootstrap\")){Put 'bootstrap.next' '__BOOT__'}"):
            self.assertIn(line, text)


class Package(unittest.TestCase):
    def test_wxs_sequences_enroll_on_install_and_removal_only_on_a_real_uninstall(self):
        x = M.wxs('1.9.0', '{00000000-0000-4000-8000-000000000000}')
        self.assertIn('UpgradeCode="' + M.UPGRADE_CODE + '"', x)
        self.assertIn('<MajorUpgrade', x)
        self.assertIn('<Custom Action="HxEnroll" After="InstallFiles">NOT Installed AND NOT REMOVE</Custom>', x)
        self.assertIn('<Custom Action="HxRemove" Before="RemoveFiles">REMOVE~="ALL" AND NOT UPGRADINGPRODUCTCODE</Custom>', x)
        self.assertRegex(x, r'Id="HxEnroll"[^>]*Execute="deferred" Impersonate="no" Return="check"')
        self.assertIn('InstallScope="perMachine"', x)

    def test_msi_versions(self):
        self.assertEqual(M.msi_version('1.9.0'), '1.9.0')
        for bad in ('256.0.0', '1.256.0', '1.0.65536', '1.0'):
            with self.assertRaises(ValueError):
                M.msi_version(bad)

    @unittest.skipUnless(shutil.which('wixl') and shutil.which('msiinfo'), 'wixl and msitools not installed')
    def test_wixl_builds_a_per_machine_x64_msi(self):
        with tempfile.TemporaryDirectory() as d:
            out = pathlib.Path(d) / 'HyperX-Agent.msi'
            info = M.build(installer(), '1.9.0', out, wixl=shutil.which('wixl'))
            self.assertEqual(info['size'], out.stat().st_size)
            self.assertRegex(info['product_code'], r'^\{[0-9A-F-]{36}\}$')
            prop = subprocess.run(['msiinfo', 'export', str(out), 'Property'], capture_output=True, text=True).stdout
            self.assertIn('ALLUSERS\t1', prop); self.assertIn('ProductVersion\t1.9.0', prop)
            self.assertIn('ProductCode\t' + info['product_code'], prop)
            ca = subprocess.run(['msiinfo', 'export', str(out), 'CustomAction'], capture_output=True, text=True).stdout
            self.assertRegex(ca, r'HxEnroll\t3122\tHXPOWERSHELL\t')   # 50 + deferred + no impersonation
            self.assertIn('x64;1033', subprocess.run(['msiinfo', 'suminfo', str(out)], capture_output=True, text=True).stdout)
            x = pathlib.Path(d) / 'x'; x.mkdir()
            subprocess.run(['msiextract', '-C', str(x), str(out)], check=True, capture_output=True)
            files = {p.name: p for p in x.rglob('*.ps1')}
            self.assertEqual(set(files), {'Install-HyperXAgent.ps1', 'Deploy-HyperXAgent.ps1', 'Uninstall-HyperXAgent.ps1'})
            self.assertIn('$hxUnattended=$true', files['Install-HyperXAgent.ps1'].read_text())

    def test_setup_script_deletes_the_installer_and_reports_failure(self):
        deploy = (REL / 'windows-msi-deploy.ps1').read_text()
        self.assertIn("Remove-Item -LiteralPath $installer", deploy.split('finally{', 1)[1])
        self.assertIn('$code=1603', deploy); self.assertIn('exit $code', deploy)
        self.assertIn("HyperX-Agent-Setup.log", deploy)
        remove = (REL / 'windows-msi-uninstall.ps1').read_text()
        self.assertIn("$p.ProcessId -ne $PID", remove)
        self.assertIn("'HyperX Isolation'", remove)
        self.assertIn('ReparsePoint', remove)


class Release(unittest.TestCase):
    def test_publish_builds_the_msi_without_blocking_a_release(self):
        rel = (REL / 'release.py').read_text()
        self.assertIn('if boot is not None and windows_msi.available():', rel)
        self.assertIn("except (OSError,ValueError,subprocess.SubprocessError) as e:print('Windows MSI not built:',e)", rel)
        self.assertIn('windows_msi=msi', rel)
        self.assertIn("'/deploy/windows.msi'", rel)

    def test_served_on_the_agent_networks_like_the_other_installers(self):
        server = (REL / 'server.py').read_text()
        self.assertIn("'/deploy/windows.msi':('HyperX-Agent.msi',True)", server)
        self.assertIn("application/x-msi", server)

    def test_signed_in_download_needs_settings_and_enrollment(self):
        cmd = (ROOT / 'src/command/command.py').read_text()
        self.assertIn("if post and p==PREFIX+'api/enrollment/msi':", cmd)
        block = cmd.split("if post and p==PREFIX+'api/enrollment/msi':", 1)[1].split('return', 1)[0]
        self.assertIn("deployment.enabled", block)
        self.assertIn('hashlib.sha256(raw)', cmd)
        import hxrbac
        self.assertEqual(hxrbac.classify('command', '/updates/command/api/enrollment/msi', {})[0], 'settings')

    def test_server_installs_wixl(self):
        self.assertIn(' wixl\n', (ROOT / 'installer/install.sh').read_text())
        self.assertIn("('wixl', '/usr/bin/wixl')", (ROOT / 'installer/provision.py').read_text())


class Wizard(unittest.TestCase):
    def test_one_header_and_two_modes_on_the_add_agent_page(self):
        html = (WEB / 'index.html').read_text()
        enroll = re.search(r'<section id="enroll".*?</section>', html).group(0)
        self.assertEqual(enroll.count('class="pagehead"'), 1)
        self.assertEqual(re.findall(r'data-enroll-mode="([a-z]+)"', enroll), ['one', 'many'])
        self.assertIn('id="hx-deploy"', enroll)
        self.assertLess(html.index('/app.js'), html.index('/deploy.js'))
        ops = (ROOT / 'src/ops/ops4.py').read_text()
        self.assertIn("FILES['/deploy.js']", ops); self.assertIn("FILES['/deploy.css']", ops)

    def test_wizard_covers_intune_group_policy_and_msiexec_without_innerhtml(self):
        js = (WEB / 'deploy.js').read_text()
        self.assertNotIn('innerHTML', js)
        for want in ("STEPS=['Method','Package','Deploy','Track']", 'intune:{', 'gpo:{', 'other:{', 'Line-of-business app',
                     'Win32 app', 'IntuneWinAppUtil', 'New-SmbShare', 'New-GPLink', 'Assigned', 'msiexec /i HyperX-Agent.msi /qn',
                     '/updates/command/api/enrollment/msi', "crypto.subtle.digest('SHA-256'", 'hxsentinelctl rotate-enrollment'):
            self.assertIn(want, js)

    def test_powershell_values_are_quoted(self):
        js = (WEB / 'deploy.js').read_text()
        self.assertIn("const q=s=>\"'\"+String(s).replace(/'/g,\"''\")+\"'\";", js)
        self.assertNotIn("setAttribute('style'", js)   # the dashboard's CSP forbids inline style attributes

    def test_docs(self):
        doc = (ROOT / 'docs/MASS-DEPLOYMENT.md').read_text()
        for want in ('{' + M.UPGRADE_CODE + '}', 'C:\\Windows\\Temp\\HyperX-Agent-Setup.log', 'Ignore app version', 'Assigned'):
            self.assertIn(want, doc)
        self.assertIn("'MASS-DEPLOYMENT'", (ROOT / 'tools/build_docs.py').read_text())


if __name__ == '__main__':
    unittest.main()
