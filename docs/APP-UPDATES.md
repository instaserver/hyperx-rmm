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

The **App catalog** tab decides, application by application, what happens to new versions: approve them by hand (the
default), **update automatically**, or **keep the installed version**. See [App catalog](#app-catalog-update-common-apps-automatically).

## Nothing runs outside Patch Center

- The agent's patch scan (every 6 hours, or **Scan now**) only **lists** updates. It never installs one.
- The classification Auto-approval settings never cover applications. An application update is approved by an
  administrator on the **Updates** tab, or by the application's rule in the [App catalog](#app-catalog-update-common-apps-automatically).
- An approved update installs only through Patch Center's usual paths: **Install approved…** on the Hosts tab, or a
  ring's maintenance window after its delay. Both send a signed install ticket that names the exact update IDs.
- The agent installs exactly what was approved: the winget **version**, the Flatpak **commit** or the Snap
  **revision**. If the source now offers something else, nothing is installed and the run says so. Scan again and
  approve the new one.

An update's ID is derived from the application and the target version (`sha256("<source>|<app>@<version>")`), so a
newer version is a new update that needs its own approval.

## App catalog: update common apps automatically

![The App catalog tab](assets/screenshot-app-catalog.png)

**Patch Center › App catalog** lists 46 well-known applications with their package IDs: browsers (Chrome,
Firefox, Brave, Opera), meetings and chat (Zoom, Slack, Webex, Teams, Discord), documents (Adobe Acrobat Reader, Foxit,
LibreOffice), tools (7-Zip, Notepad++, WinRAR, PowerToys), media (VLC, GIMP, Paint.NET), password managers, developer
tools, Java runtimes, cloud storage and remote access clients. Each has one rule:

| Rule | What happens to a new version |
| --- | --- |
| Approve by hand (default) | It waits on the Updates tab for an administrator, as before |
| Update automatically | It is approved once it has been out for the **wait** (0–30 days, default 2), counted from the first time any agent reported it. It then installs like any approved update: in each device's ring window, after the ring's delay |
| Keep the installed version | It is declined, so the application stays where it is |

**Other applications** at the bottom of the list is the rule for every application update the catalog does not list.

- **Add an application** for one the catalog does not know: a name and its winget IDs, Flatpak application IDs and/or
  Snap names (`winget list`, `flatpak list --app --columns=application`, `snap list`). An ID belongs to one application
  only. Up to 200 of your own.
- An update belongs to an application when the package ID the agent reports is one of the application's IDs (winget
  IDs in any case). Agents report the ID from the release that brings the App catalog on. Until an agent has updated
  itself, its application updates follow **Other applications**.
- **Nothing installs on a device that is in no ring with a schedule.** The tab counts the devices waiting for an
  automatically updated application that have no scheduled ring and names them. Rings stay the place to stage a
  rollout: Pilot with no delay, Broad a few days later.
- Approvals made by the catalog show "App catalog · <application>" as who approved them, on the Updates tab and in the
  Activity log. When a rule changes, the catalog takes its own approvals back: to *needs review* (Approve by hand) or
  *declined* (Keep the installed version). Decisions an administrator made by hand stay.
- Updates that a rule decides never send a "waiting for approval" push.
- Only an **Administrator** can save a rule that updates automatically, because it installs software by itself. The
  other rules and your own applications need *Approve patches*.

The rules and your own applications are in Patch Center's database (`/var/lib/hyperx-rmm/command/patches.sqlite3`,
tables `app_rules` and `app_custom`).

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
