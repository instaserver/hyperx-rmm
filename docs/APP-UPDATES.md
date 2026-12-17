# Third-party application updates

To install or remove applications, or to keep applications you do not allow off your devices, use the Software
page ([SOFTWARE.md](SOFTWARE.md)). Their updates arrive here.

Patch Center lists updates for third-party applications next to the operating system updates, under the
classification **Applications**:

| Agent | Source | What is covered |
| --- | --- | --- |
| Windows | winget (the `winget` community source) | Applications that WinGet can match to the winget source |
| Linux | Flatpak | Applications and runtimes of the system-wide installation (`flatpak --system`) |
| Linux | Snap | Every installed snap |

## Nothing runs on its own

- The agent's patch scan (every 6 hours, or **Scan now**) only **lists** updates. It never installs one.
- Applications are **never auto-approved**, whatever the Auto-approval settings say. An administrator approves each
  update on the **Updates** tab, the same way as Windows and APT updates.
- An approved update installs only through Patch Center's usual paths: **Install approved…** on the Hosts tab, or a
  ring's maintenance window after its delay. Both send a signed install ticket that names the exact update IDs.
- The agent installs exactly what was approved: the winget **version**, the Flatpak **commit** or the Snap
  **revision**. If the source now offers something else, nothing is installed and the run says so. Scan again and
  approve the new one.

An update's ID is derived from the application and the target version (`sha256("<source>|<app>@<version>")`), so a
newer version is a new update that needs its own approval.

## Windows: install the WinGet PowerShell module once

Microsoft supports WinGet under the SYSTEM account (which the agent uses) only through the **Microsoft.WinGet.Client**
PowerShell module, not through `winget.exe`. The agent never downloads or installs the module itself. Until it is
installed, the device's row in Patch Center says "winget: the Microsoft.WinGet.Client PowerShell module is not
installed" and no applications are listed.

Run this once on each Windows device, in PowerShell **as Administrator**:

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force -Scope AllUsers
Install-Module -Name Microsoft.WinGet.Client -Repository PSGallery -Scope AllUsers -Force
Repair-WinGetPackageManager -AllUsers -Latest -Force
```

`Repair-WinGetPackageManager` also installs WinGet where it is missing, for example on Windows Server 2022.

Applications installed per user (in a user's profile) are not visible to the SYSTEM account and are not listed.

## Linux notes

- Flatpak: only the system-wide installation is covered. Per-user installations (`flatpak --user`) belong to their
  users and are not listed.
- Snap: snapd refreshes snaps on its own schedule, outside HyperX RMM. To make Patch Center the only way snaps are
  updated on a device, hold snapd's automatic refreshes there: `snap refresh --hold`.
- Applications never require a restart. Other updates in the same run follow the restart policy as before.

## Where things are on the device

| File (agent folder) | Contents |
| --- | --- |
| `app-inventory.json` | The last application scan: sources read, errors, the update list |
| `patch-install.json` | The last install run, OS updates and applications together |
| `patch-install.log` (Windows) | One line per winget upgrade with its result |
