# Software: deployment, package library and app policies

**Remote Management › Software** builds on the [software inventory](VULNERABILITIES.md#software-inventory) that every
agent already sends. It has five tabs:

| Tab | What it shows and does |
| --- | --- |
| Applications | Every application the inventory reports, across the fleet: platform, number of devices and versions. Choose a row for its devices |
| Package library | The applications you deploy, each with a Windows package (winget or Chocolatey) and/or a Linux package (APT) |
| Deployments | Installs and removals, with the state of every device |
| App policies | Applications that are not allowed and packages every device needs, with the violations and a Fix button |
| Changes | What was installed, removed or updated on each device between two inventories (kept 90 days) |

Updates of installed applications stay in Patch management (classification *Applications*, see
[APP-UPDATES.md](APP-UPDATES.md)), with their approvals and rings. Nothing here updates an application by itself: to keep
common applications up to date automatically, use Patch Center's
[App catalog](APP-UPDATES.md#app-catalog-update-common-apps-automatically).

![Deploying 7-Zip to three workstations](assets/screenshot-software-deploy.png)

## Package library

A library package has a name and, per platform:

| Field | Windows | Linux |
| --- | --- | --- |
| Source | `winget` (the `winget` community source) or `Chocolatey` | `APT` |
| Package ID | The winget ID (`Mozilla.Firefox`) or the Chocolatey ID (`googlechrome`) | The Debian/Ubuntu package name (`firefox-esr`) |
| Pinned version | Optional. Empty means the newest the source offers | Optional, for example `1:128.5.0esr-1~deb13u1` |
| Installed when | A pattern (`*` and `?`, any case) matched against the program names in the inventory; by default the package name followed by `*` | By default the package name |

**Start from a common application** fills the form for a few well-known applications. Check the IDs before you deploy
widely: `winget search <name>` or `choco search <name>` on a test device, `apt-cache policy <name>` on Linux.

## Deploying

**Deploy** (or **Remove from devices**) on a library row opens the device picker. Filter by client or device group,
tick devices and confirm. HyperX RMM then:

1. Gives each device one signed Command ticket that names the operation, the source and the package (and, for an
   install, the pinned version): `sw_install:<deployment>:<source>:<package>[=<version>]` or `sw_remove:...`. Nothing
   else from the server reaches the package manager, and never through a shell.
2. The agent checks the ticket against the same rules, starts the work in the background and answers at once. It then
   answers `sw_status` tickets every 30 seconds until the result is in: *Done*, *Nothing to do* (already installed or
   not installed), *Refused* (with the reason) or *Failed* (with the package manager's last line).
3. After a successful change the agent runs its patch scan, so the inventory, the Applications tab and the policies
   show the change within minutes.

A device that is offline gets its ticket when it is back, for up to 7 days. **Cancel** stops devices that did not get
their ticket yet; an installation that already started finishes and reports. A device takes one software change at a
time and none while Patch management installs updates on it.

### Windows

- **winget** runs through the **Microsoft.WinGet.Client** PowerShell module, the same one Patch management uses for
  application updates, because Microsoft supports WinGet under the SYSTEM account only through that module. Install
  it once per device, as described in [APP-UPDATES.md](APP-UPDATES.md#windows-install-the-winget-powershell-module-once).
  New applications install machine-wide where the installer allows it (`-Scope SystemOrUnknown`), silently.
- **Chocolatey** is used only where it is already installed (`C:\ProgramData\chocolatey\bin\choco.exe`). Exit codes
  1641 and 3010 count as success with a restart needed.
- HyperX RMM never installs winget or Chocolatey and never restarts a device for a deployment: a needed restart shows on
  the device's result, and Patch management's restart actions apply.

### Linux

- `apt-get update`, then a simulation: an install that would remove any package is refused, and so is a removal that
  would take any other package with it. Essential and *required* or *important* priority packages are never removed.
- Then `apt-get install --no-install-recommends` (or `apt-get remove`, which keeps configuration files), with the
  existing configuration files kept.
- Proxmox VE nodes refuse software tickets: change a node's packages on the node itself.

### What is never removed

On both platforms the agent refuses to remove the HyperX agent, OpenSSH and `sudo`, the package managers (`apt`,
`dpkg`, Chocolatey, WinGet and the App Installer), Python, systemd, the kernel and boot loader, core libraries and
network configuration, Proxmox, Ceph, ZFS and Docker packages, and Windows' own components (`Microsoft.Windows*`,
`Microsoft.VCLibs*`, `Microsoft.UI.Xaml*`, `Microsoft.PowerShell`, `Microsoft.DotNet*`, Defender). The server applies the
same list before it sends a ticket. Devices marked as infrastructure under Settings (`protected_hosts`) get no software
tickets at all.

To turn software deployment off on one device, create `software.disabled` in the agent folder
(`/opt/hyperx-agent` or `C:\ProgramData\HyperX Agent`). The device then refuses every ticket and says why.

## App policies

A policy applies to every device, to some clients or to some device groups, and lists:

- **Applications that are not allowed**: a pattern (for example `uTorrent*` or `*Toolbar*`) for Windows, Linux or both.
  Choose a library package to **remove it with**, or leave it as *Report only*.
- **Required packages**: library packages every covered device must have. A package is found when an inventory name
  matches its *Installed when* pattern.

Policies are checked against the newest inventory every 5 minutes and whenever a new inventory arrives. Each violation
shows the device, the application and the fix.

| Enforcement | What happens |
| --- | --- |
| Report only (default) | Violations are listed. **Remove** or **Install** on a row queues the fix as a deployment, with the same permission and four-eyes approval |
| Automatic | HyperX RMM queues the fixes itself, at most once a day per device and application, and records each one in the audit log (`software.policy_remove`, `software.policy_install`). Only an Administrator can save, change or turn on such a policy |

## Permissions, clients and audit

| Permission | Allows |
| --- | --- |
| Deploy software (device) | Deploy and remove library packages, fix violations, cancel deployments. Can need four-eyes approval |
| Edit software library (server-wide) | Add, change and delete library packages and report-only policies |
| Administrator | Policies with automatic enforcement |

People whose role is limited to clients see only their clients' devices, applications, deployments, violations and
changes, and can deploy only to those devices. Every change made on the page is in the audit log with the person and
the request; deployments name the person (or the policy) on each device's Command job.

## Where things are

| Where | What |
| --- | --- |
| `/var/lib/hyperx-rmm/command/software.sqlite3` (server) | Library, policies, deployments and their results, inventory snapshots and changes |
| `software-<deployment>.json` (agent folder) | The device's record of one deployment: operation, package, state, message, installed version. Kept 14 days |
| `patch-install.log` (Windows agent folder) | One line per software operation, next to the patch lines |
| `journalctl -u 'hx-software-*'` (Linux) | The output of each software operation |

## Requirements

Devices take software tickets once they run the agent of the HyperX RMM release that brings this page; agents update
themselves within a few minutes of the server update. Until then the device waits on the Deployments tab with
*Waiting for the agent to update*.
