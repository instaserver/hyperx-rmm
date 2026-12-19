#!/usr/bin/env python3
"""Build the Windows agent MSI for mass deployment (Intune, Group Policy, msiexec).

The MSI wraps the same enrollment installer that /deploy/windows serves (Install-HyperXAgent.ps1, with this server's
address, SSH pins, signed agent and enrollment key), so it is exactly as sensitive as that installer. It is built on
the server by `wixl` (Debian package wixl, from msitools) each time release.py publishes agents with enrollment on.

What the MSI does on a computer
  install    copies three scripts to "C:\\Program Files\\HyperX RMM\\Agent Setup" and runs Deploy-HyperXAgent.ps1 as
             SYSTEM. That runs the installer unattended (an enrolled computer is a success; a late first heartbeat is
             not a failure), logs to C:\\Windows\\Temp\\HyperX-Agent-Setup.log, then deletes the installer.
  upgrade    a newer HyperX RMM Agent MSI (same upgrade code) replaces the old one without touching the agent. The
             agent itself updates through its signed release channel, never through the MSI.
  uninstall  Uninstall-HyperXAgent.ps1 removes the agent's tasks and folders (not on an upgrade).

Usage (for a test build): windows_msi.py INSTALLER.ps1 VERSION OUT.msi
"""
import hashlib, json, os, pathlib, shutil, subprocess, sys, tempfile, uuid
from xml.sax.saxutils import quoteattr

HERE = pathlib.Path(__file__).resolve().parent
WIXL = '/usr/bin/wixl'
FILENAME = 'HyperX-Agent.msi'
# Fixed for the product's whole life: Windows Installer finds earlier HyperX RMM Agent MSIs by it.
UPGRADE_CODE = '6B0E1F3A-6C55-4E0B-9C1D-2B8F5A3D7E41'
COMPONENT_GUID = '3F2B7C1E-9A4D-4C8B-8E5F-1D2C3B4A5968'
MARKER = "$hxUnattended=$false\n"
POWERSHELL_ARGS = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File '


def available():
    return os.access(WIXL, os.X_OK)


def unattended(installer):
    """The MSI's copy of the installer: the same text with the unattended switch on."""
    text = installer.decode('utf-8')
    if text.count(MARKER) != 1:
        raise ValueError('Installer has no unattended switch')
    return text.replace(MARKER, MARKER.replace('$false', '$true'), 1).encode('utf-8')


def msi_version(v):
    """Windows Installer versions are major.minor.build with major and minor below 256 and build below 65536."""
    parts = [int(x) for x in v.split('.')]
    if len(parts) != 3 or not (parts[0] < 256 and parts[1] < 256 and parts[2] < 65536):
        raise ValueError('Agent version does not fit an MSI version: ' + v)
    return '.'.join(map(str, parts))


def wxs(version, product_code):
    attr = quoteattr
    run = lambda name: attr(POWERSHELL_ARGS + '"[INSTALLDIR]' + name + '"')
    return f'''<?xml version="1.0" encoding="utf-8"?>
<Wix xmlns="http://schemas.microsoft.com/wix/2006/wi">
  <Product Id={attr(product_code)} Name="HyperX RMM Agent" Language="1033" Version={attr(version)} Manufacturer="HyperX RMM" UpgradeCode={attr(UPGRADE_CODE)}>
    <Package InstallerVersion="500" Compressed="yes" InstallScope="perMachine" Description="HyperX RMM Agent" Comments="Enrolls this computer in HyperX RMM. Contains this server's enrollment key: store it like a password."/>
    <MajorUpgrade DowngradeErrorMessage="A newer HyperX RMM Agent setup is already installed."/>
    <Media Id="1" Cabinet="agent.cab" EmbedCab="yes"/>
    <Property Id="ARPNOMODIFY" Value="1"/>
    <Property Id="ARPNOREPAIR" Value="1"/>
    <Property Id="ARPCOMMENTS" Value="Removing it removes the HyperX RMM agent from this computer."/>
    <Directory Id="TARGETDIR" Name="SourceDir">
      <Directory Id="ProgramFiles64Folder">
        <Directory Id="HXROOT" Name="HyperX RMM">
          <Directory Id="INSTALLDIR" Name="Agent Setup">
            <Component Id="Setup" Guid={attr(COMPONENT_GUID)} Win64="yes">
              <File Id="Deploy" Source="Deploy-HyperXAgent.ps1" Name="Deploy-HyperXAgent.ps1" KeyPath="yes"/>
              <File Id="Installer" Source="Install-HyperXAgent.ps1" Name="Install-HyperXAgent.ps1"/>
              <File Id="Remover" Source="Uninstall-HyperXAgent.ps1" Name="Uninstall-HyperXAgent.ps1"/>
            </Component>
          </Directory>
        </Directory>
      </Directory>
      <Directory Id="System64Folder"/>
    </Directory>
    <Feature Id="Agent" Level="1"><ComponentRef Id="Setup"/></Feature>
    <CustomAction Id="HxSetPowerShell" Property="HXPOWERSHELL" Value="[System64Folder]WindowsPowerShell\\v1.0\\powershell.exe"/>
    <CustomAction Id="HxEnroll" Property="HXPOWERSHELL" Execute="deferred" Impersonate="no" Return="check" ExeCommand={run('Deploy-HyperXAgent.ps1')}/>
    <CustomAction Id="HxRemove" Property="HXPOWERSHELL" Execute="deferred" Impersonate="no" Return="ignore" ExeCommand={run('Uninstall-HyperXAgent.ps1')}/>
    <InstallExecuteSequence>
      <Custom Action="HxSetPowerShell" After="CostFinalize"/>
      <Custom Action="HxEnroll" After="InstallFiles">NOT Installed AND NOT REMOVE</Custom>
      <Custom Action="HxRemove" Before="RemoveFiles">REMOVE~="ALL" AND NOT UPGRADINGPRODUCTCODE</Custom>
    </InstallExecuteSequence>
  </Product>
</Wix>
'''


def build(installer, version, out, wixl=WIXL):
    """Write the MSI to `out` (a path) and return its description for release.json."""
    product_code = '{' + str(uuid.uuid4()).upper() + '}'
    version = msi_version(version)
    with tempfile.TemporaryDirectory(prefix='hx-msi-') as tmp:
        tmp = pathlib.Path(tmp)
        os.chmod(tmp, 0o700)
        (tmp / 'Install-HyperXAgent.ps1').write_bytes(unattended(installer))
        shutil.copyfile(HERE / 'windows-msi-deploy.ps1', tmp / 'Deploy-HyperXAgent.ps1')
        shutil.copyfile(HERE / 'windows-msi-uninstall.ps1', tmp / 'Uninstall-HyperXAgent.ps1')
        (tmp / 'agent.wxs').write_text(wxs(version, product_code))
        r = subprocess.run([wixl, '-a', 'x64', '-o', str(tmp / FILENAME), str(tmp / 'agent.wxs')], cwd=tmp,
                           capture_output=True, text=True, timeout=120)
        msi = tmp / FILENAME
        if r.returncode or not msi.is_file() or msi.stat().st_size < 4096:
            raise ValueError('wixl could not build the MSI: ' + ((r.stderr or r.stdout).strip().splitlines() or ['no output'])[-1][:200])
        data = msi.read_bytes()
    pathlib.Path(out).write_bytes(data)
    return dict(file=FILENAME, version=version, product_code=product_code, upgrade_code='{' + UPGRADE_CODE + '}',
                size=len(data), sha256=hashlib.sha256(data).hexdigest())


if __name__ == '__main__':
    if len(sys.argv) != 4:
        raise SystemExit(__doc__)
    print(json.dumps(build(pathlib.Path(sys.argv[1]).read_bytes(), sys.argv[2], sys.argv[3]), indent=2))
