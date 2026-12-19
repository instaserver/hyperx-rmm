# Remote tools: files, services, processes, event logs, registry and scheduled tasks

Every device page has a **Tools** tab. It lets you look at and fix a device without opening a terminal or a remote
desktop, and without disturbing the person who is signed in.

| Tool | Windows | Linux |
| --- | --- | --- |
| Files | Browse drives and folders, download (up to 2 MB), upload (up to 256 KB), new folder, rename, delete | Browse, download (up to 10 MB), upload (up to 8 MB), new folder, rename, delete |
| Services | Every Windows service: start, stop, restart, startup type (Automatic, Automatic (delayed), Manual, Disabled) | Every systemd service: start, stop, restart, enable, disable |
| Processes | Every process with its user, CPU, memory, start time and command line: end it, or end it with everything it started | Every process with its user, CPU, memory, start time and command line: end it (SIGTERM) or kill it (SIGKILL) |
| Event logs | Application, System, Security, Setup or any other log: level, time range, text, newest first | The systemd journal (all, the kernel, or one unit): priority, time range, text, newest first |
| Registry | Browse HKLM, HKU, HKCR and HKCC; add, edit and delete values (String, ExpandString, MultiString, DWord, QWord, Binary); add and delete keys | Not applicable |
| Scheduled tasks | Every task with its actions, triggers, last result and next run: run, stop, enable, disable, delete; add a task that runs as SYSTEM | systemd timers (run now, enable, disable) and cron entries (read-only) |

Bigger files: use the [remote desktop's file transfer](REMOTE-ACCESS.md) on Windows, or the terminal.

![Remote tools: the Files tab on a Windows device](assets/screenshot-remote-tools.png)

## How it reaches the device

Remote tools use the same two paths as the terminal and the [Script Library](REMOTE-ACCESS.md), so nothing new is
installed on devices and no agent update is needed:

- **Windows**: the agent's signed PowerShell channel, as SYSTEM. It needs the Windows terminal to be allowed for the
  device (`hxremote-winshell status`), like the Script Library. Each request opens a short PowerShell session, so an
  answer takes a few seconds.
- **Linux**: SSH as root with the short-lived key the agent grants to this server, run with the device's own
  `python3`. Turning off Linux scripts (`trust-policy.json`) turns these off too. On a device that refuses root SSH
  logins, the same program runs through the agent's script stream instead (agent 1.9.0 or later,
  `linux-agent.json`); see [Remote access](REMOTE-ACCESS.md).

The browser never sends code. It names a tool, an action and its arguments; the Remote service checks them against a
fixed list and hands them to a fixed program as data, which uses them only as literal paths, names and values.

The agent's own folders (`/opt/hyperx-agent`, `/etc/hxsentinel-agent` and `/var/lib/hyperx-help` on Linux,
`%ProgramData%\HyperXAgent`, `HyperXSentinel` and `HyperXHelp` on Windows) hold its SSH key, its signed code and help
requests, so the Files tool never lists, downloads or changes anything in them,
following links too. Other things are refused on purpose as well: deleting system folders (`/`, `/etc`, `/usr`, `C:\Windows`, `C:\Program Files`
and the like), ending Windows processes the system cannot live without (`lsass`, `csrss`, `wininit`, ...), deleting
top-level and core registry keys, reading or changing the `HKLM\SAM` and `HKLM\SECURITY` hives (password hashes and
LSA secrets), and deleting Windows' own tasks under `\Microsoft\` (they can be disabled). Ending
a process checks that the PID still belongs to the process you saw, so a reused PID is never ended by mistake.

## Who can do what

Two [permissions](ROLES.md), both device permissions (so device-group and client limits apply):

| Permission | Allows |
| --- | --- |
| Remote tools | Open the Tools tab and look: lists, logs and the registry |
| Change with remote tools | File downloads and every change above. Can require four-eyes approval |

A download reads any file as root or SYSTEM (`/etc/shadow`, SSH and TLS private keys, application secrets), so it
is not part of looking.

Administrators hold both. Read-only users do not see device contents through the Tools tab. A custom role with only
**Remote tools** sees everything but gets no change buttons, and the server refuses its changes.

With **Four-eyes approval** on *Change with remote tools*, the first try of a change files an approval request; once
someone else approves it under **Users & roles → Approvals**, the same change (same device, path, name or value)
runs once when you repeat it.

## Audit

Every request, looking included, is written to the [audit log](AUDIT.md) as service `remote`, action
`tools.<tool>.<action>` (for example `tools.files.delete`, `tools.services.restart`, `tools.registry.set`), with the
user, the workstation, the device and what it touched. An upload is recorded with the file name and its SHA-256, not
its contents.

## Turning it off

On the HyperX RMM server, as root:

```bash
sudo touch /etc/hyperx-rmm/remote/device-tools.disabled    # off for every device
sudo rm /etc/hyperx-rmm/remote/device-tools.disabled       # on again
```

Or take the permissions away from a role.
