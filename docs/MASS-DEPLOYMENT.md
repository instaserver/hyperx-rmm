# Mass deployment of the Windows agent (MSI, Intune, Group Policy)

**Devices › Add a device › Many Windows computers** deploys the agent to many Windows computers at once. HyperX
RMM builds a Windows Installer package, `HyperX-Agent.msi`, for your server, and a four-step wizard walks you
through Microsoft Intune, Group Policy, or any other tool that runs `msiexec`.

| Step | What you do |
| --- | --- |
| 1 Method | Choose Microsoft Intune, Group Policy or Other tools |
| 2 Package | Download `HyperX-Agent.msi`, see its version, size, SHA-256 and product code |
| 3 Deploy | Follow the recipe for your tool, with this release's values and your names filled in, every value with a Copy button |
| 4 Track | Watch new Windows devices arrive, live, with what to check when one does not |

## What the MSI is

The MSI wraps the same installer that the one-line `irm … /deploy/windows | iex` command downloads: this server's
address, its SSH host keys, the signed agent and the **enrollment key**. It is built on the server by `wixl` (Debian
package `wixl`) every time the server publishes agents, so it always matches the current release.

- **Install** (`msiexec /i`, Intune, Group Policy). Runs as SYSTEM, without a window. It enrolls the computer, waits
  up to two minutes for the first heartbeat, and exits 0. A computer that already runs the agent is left as it is,
  and still exits 0, so you can target a whole OU or device group. If the first heartbeat is late, the install still
  succeeds; the *HyperX Agent Heartbeat* task keeps trying every minute.
- **Log.** Every run writes `C:\Windows\Temp\HyperX-Agent-Setup.log`. Exit code **1603** means the installer stopped:
  the log names the reason (most often OpenSSH Client is missing, or the computer cannot reach the server).
- **Secrets on disk.** The copy of the installer inside the MSI is deleted right after it runs. `C:\Program
  Files\HyperX RMM\Agent Setup` keeps only the small setup and removal scripts.
- **Updates.** The agent updates itself through its signed release channel, never through the MSI. A newer MSI (same
  upgrade code) replaces an older one without touching the agent. In Intune, set *Ignore app version* to *Yes*.
- **Uninstall** (`msiexec /x`, an Intune *Uninstall* assignment, Group Policy *Remove*). Removes the agent: its
  scheduled tasks, `C:\ProgramData\HyperXAgent`, the HyperX Help app and any HyperX Anti-Virus network isolation.
  The device then shows as offline in HyperX RMM. Replacing the MSI with a newer one never does this.

| Property | Value |
| --- | --- |
| Product name | HyperX RMM Agent |
| Publisher | HyperX RMM |
| Version | the agent's update number, for example `1.9.0` |
| Upgrade code | `{6B0E1F3A-6C55-4E0B-9C1D-2B8F5A3D7E41}` (never changes) |
| Product code | new with every agent publish; the wizard shows the current one |
| Architecture | x64, per-machine |

### Treat the MSI like a password

Anyone who runs it on a computer that can reach your server enrolls that computer, exactly like the one-line
command. Keep it in Intune, or on a share that only computers and administrators can read. The wizard downloads it
through HyperX RMM's own sign-in (it needs the *Settings* permission, and the download is in the audit log); on the
agent networks it is also at `https://<your HyperX RMM URL>/deploy/windows.msi` while enrollment is on, like the
other installers.

If a copy leaks, give the server a new enrollment key. This stops every older MSI and install command; agents that
are already enrolled are not affected. Then download the MSI again.

```
sudo hxsentinelctl rotate-enrollment
sudo hxagent-release refresh-installers
```

## Requirements on each computer

- Windows 10 1809 or later, Windows 11, or Windows Server 2019 or later, 64-bit.
- Windows OpenSSH Client (built in on those versions). Where it was removed:
  `Add-WindowsCapability -Online -Name 'OpenSSH.Client~~~~0.0.1.0'`.
- It reaches the HyperX RMM server the way every agent does (SSH). Off-site computers need a relay or a VPN.
- PowerShell may run local scripts (the agent's own scheduled tasks already need this). A Group Policy that sets the
  execution policy to *AllSigned* blocks the agent as well as the MSI.

## Microsoft Intune

**Line-of-business app** (the simplest): Apps › Windows › Create › *Line-of-business app*, upload
`HyperX-Agent.msi`, then:

| Field | Value |
| --- | --- |
| App install context | Device |
| Ignore app version | Yes |
| Command-line arguments | `/qn /norestart` |
| Assignments | Required, your device group (start with a pilot group) |

**Win32 app** (detection rules, dependencies, retries): wrap the MSI with the Microsoft Win32 Content Prep Tool
(`IntuneWinAppUtil.exe -c C:\HyperX -s HyperX-Agent.msi -o C:\HyperX\out -q`), add a *Windows app (Win32)*, upload the
`.intunewin`, and use install command `msiexec /i "HyperX-Agent.msi" /qn /norestart`, uninstall command
`msiexec /x {product code} /qn /norestart`, install behavior *System*, detection rule *MSI product code*.

## Group Policy

1. Put the MSI on a share that domain computers can read (the wizard writes the PowerShell for your server, share and
   folder names, for example `\\FS01\HyperX$`).
2. Create a GPO and link it to the computers' OU. The wizard's script also turns on *Always wait for the network at
   computer startup and logon*, so the install can reach the share and the server.
3. In Group Policy Management, edit the GPO: Computer Configuration › Policies › Software Settings › Software
   installation › New › Package, enter the UNC path (never a local path) and choose **Assigned**.
4. Restart the computers. The agent installs at startup. To try one computer first: `gpupdate /force`, then restart.

## Other tools

Any tool that runs a command as an administrator or SYSTEM (ConfigMgr, PDQ Deploy, a startup script, another RMM):

```
msiexec /i HyperX-Agent.msi /qn /norestart /l*v "%WINDIR%\Temp\HyperX-Agent-msi.log"
```

The wizard also gives a PowerShell remoting loop that copies the MSI to a list of computers and installs it.

## On the server

`wixl` is installed with HyperX RMM. On a server installed before this release, Update Center adds it during the
upgrade; if that was not possible the wizard says so and shows:

```
sudo apt install -y wixl
sudo hxagent-release refresh-installers
```

`sudo hxagent-release status` shows the MSI in the current release (`windows_msi`: version, size, SHA-256 and product
code). Building the MSI never blocks a release: without `wixl`, agents still update and the one-line command still
works.
