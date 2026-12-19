# Remote access

After installation, every enrolled agent can be reached from **Devices → All devices → a device**. Nothing else needs to be
turned on.

| Tool | Windows | Linux |
| --- | --- | --- |
| Terminal | PowerShell as SYSTEM through the agent's command channel | SSH as root, with a short-lived key the agent grants to this server only. Where the device refuses root SSH logins, a root shell through the agent's command channel instead (agent 1.9.0 or later) |
| Remote desktop | Through the agent, with an on-screen banner for the signed-in user, optional consent prompt and recording | Not available |
| Terminal consent and recording | Optional | Optional (consent asks the person at the graphical desktop) |
| Wake-on-LAN | Through another agent on the same network | Through another agent on the same network |
| File transfer and clipboard | In the remote desktop window | Not available (use the terminal) |
| Script Library | PowerShell scripts | Bash scripts |
| Remote tools (device page → Tools) | Files, services, processes, event logs, registry, scheduled tasks | Files, services, processes, journal, timers and cron |

Remote tools work without opening a session; see [DEVICE-TOOLS.md](DEVICE-TOOLS.md).

Scripts can use passwords and keys from the [secrets vault](VAULT.md) (`$HX_SECRET_NAME` in Bash,
`$env:HX_SECRET_NAME` in PowerShell) without the values ever appearing in the script or its history.

Every session is logged with the operator, device and duration. Open **Administration → Users & roles → Remote
session audit** to see them, and **Security → Session recordings** for the recordings. Screen recording, a consent
prompt for the person at the device, and Wake-on-LAN are described below; recording and consent are off until you
turn them on.

Requirements:

- Windows: any current agent. The terminal needs Windows 10 1809 or Server 2019 or later; remote desktop needs
  64-bit Windows 8 or Server 2012 or later.
- Linux: either way works, and HyperX RMM picks it for you.
  - **SSH** when the device's SSH server allows root key logins (`PermitRootLogin prohibit-password`, the Debian and
    Ubuntu default). The agent renews the key every few minutes; it only works from this server's address.
  - **Through the agent** (agent 1.9.0 or later) when it does not, for example on a hardened server with
    `PermitRootLogin no`. The agent opens one more connection to this server over its own enrolled key, the same way
    it reports, after a signed, single-use ticket asks it to. Nothing listens on the device and this server never logs
    in to it. The terminal, Script Library runs and remote tools all work this way; the terminal shows
    "Bash (agent)". The session audit, recording and consent prompt work the same as over SSH.

  To turn the agent way off on one device, run `sudo touch /opt/hyperx-agent/remote-shell.disabled` (terminal) or
  `sudo touch /opt/hyperx-agent/scripts.disabled` (scripts and tools) on that device.

## Limiting or turning off remote access

Windows terminal, remote desktop, scripts and patching all need **Automation → Command Center → Enable private commands**, which setup turns on. Turning it off there stops them all.

Run these on the HyperX RMM server as root. Changes apply to open sessions within seconds.

```bash
# Windows terminal
sudo hxremote-winshell status
sudo hxremote-winshell only WS01 WS02     # only these devices
sudo hxremote-winshell all                # every enrolled Windows device (the default)
sudo hxremote-winshell disable            # off everywhere

# Windows remote desktop
sudo hxremote-windesk status
sudo hxremote-windesk files off           # no file transfer
sudo hxremote-windesk clipboard off       # no clipboard sync
sudo hxremote-windesk disable             # off everywhere

# Linux terminal and Linux scripts over SSH: set "enabled" to false
sudo sed -i 's/"enabled": true/"enabled": false/' /etc/hyperx-rmm/remote/trust-policy.json

# Linux terminal, scripts and tools through the agent: set "enabled" to false, or list hosts in "hosts"
sudo sed -i 's/"enabled": true/"enabled": false/' /etc/hyperx-rmm/remote/linux-agent.json

# macOS scripts (through the agent): set "enabled" to false, or list hosts in "hosts"
sudo sed -i 's/"enabled": true/"enabled": false/' /etc/hyperx-rmm/remote/macos-scripts.json
```

## Session recording

Off on a new installation. When it is on, HyperX RMM keeps what the operator saw in each new session:

- Windows remote desktop: the screen pictures, as sent to the browser.
- Linux SSH and Windows PowerShell: the terminal output.

Keystrokes, clipboard text and file contents are never recorded. The operator sees **● Recording** in the remote
desktop toolbar (and a line at the top of a terminal), and the Windows on-screen banner says the session is recorded.

Recordings are kept on the RMM server in `/var/lib/hyperx-rmm/remote/recordings` (readable only by the Remote
service), deleted after the retention period, and the oldest are deleted first when the total passes its limit. A
recording that reaches the per-session limit stops there; the session goes on. When recording is on and a recording
cannot be started (for example the disk is full), the session is refused rather than started unrecorded.

Administrators find every recording under **Security → Session recordings** (Read-only users and roles limited to
clients cannot open them). The page shows whether recording is on, how much storage the recordings use against the
limit, and each recording's device, client, operator, length and size, with filters for client, session type,
period and status. Each recording can also be played from **Remote session audit → Play**.

- **Play** opens the player in a new tab. Playback starts while the file downloads; you can pause, change speed,
  skip idle time, jump ahead or back, and download the file.
- **Keep** holds a recording for an audit or a dispute, with a reason other administrators see. Retention never
  deletes a kept recording and nobody can delete it until an administrator clicks **Release**. Kept recordings still
  count toward the total size limit, so the oldest other recordings go first.
- **Share** lets the people at the device's client play it in the [client portal](PORTAL.md) under **Recordings**,
  for 7, 30 or 90 days or a year, with an optional note. HyperX RMM copies the recording to
  `/var/lib/hyperx-rmm/shared-recordings` for the portal, which never reads the recordings folder itself.
  **Stop sharing** removes the copy at once. A share also ends when it expires, when the recording is deleted, and when the
  device moves to another client. Copies are left out of the server backup (the recording itself is not).
- **Delete** removes the recording (and its portal copy) now.

Opening, keeping, releasing, sharing and deleting a recording are written to the audit log, and so is every
playback in the client portal.

```bash
sudo hxremote-session status
sudo hxremote-session record on                 # record new sessions
sudo hxremote-session record desktop off        # only terminals
sudo hxremote-session record terminal off       # only remote desktop
sudo hxremote-session record retention 90       # keep 90 days (default 30)
sudo hxremote-session record max-session 4096   # stop one recording at 4096 MB (default 2048)
sudo hxremote-session record max-total 200      # keep at most 200 GB in total (default 50)
sudo hxremote-session recordings                # list what is kept
sudo hxremote-session prune                     # apply retention now (it also runs every hour)
sudo hxremote-session record off
```

## Asking the user first (consent)

Off on a new installation. When it is on, the person at the device must click **Allow** before the session starts:

- **Windows remote desktop**: a window on the signed-in user's screen names the operator and says whether the
  session is recorded. Nothing from the screen reaches the browser, and no mouse, keyboard, Ctrl+Alt+Del, clipboard
  or file transfer reaches the device, until they click Allow. Enter and Esc choose Deny. If the operator switches
  to another signed-in user's session, that user is asked too.
- **Linux terminal**: when someone is signed in at the computer's graphical desktop, the agent shows the same
  question with `zenity` (GNOME and most desktops) or `kdialog` (KDE). Servers without a desktop have nobody to ask.
- **Windows PowerShell**: the [HyperX Help app](HELP.md) asks the person signed in at the console (it must be turned
  on under Help requests > Settings). Enter and Esc choose Deny. Only an answer file owned by that person's account
  counts. Without the app running, the device "cannot show a prompt" and `unattended` decides.

No answer within the timeout refuses the session. When nobody is signed in, the screen is locked or the device
cannot show a prompt (Linux without a dialog tool, Windows without the HyperX Help app), the `unattended` setting decides: `allow` (the default) starts the session, `deny` refuses
it. The answer is shown to the operator and written to Remote session audit and the audit log.

```bash
sudo hxremote-session consent windows-desktop on
sudo hxremote-session consent linux-terminal on
sudo hxremote-session consent windows-terminal on   # PowerShell, through the HyperX Help app
sudo hxremote-session consent timeout 45          # seconds to answer, 10-90 (default 30)
sudo hxremote-session consent unattended deny     # refuse when nobody is there to answer
sudo hxremote-session consent windows-desktop off
```

The settings live in `/etc/hyperx-rmm/remote/sessions.json` (root-owned). If that file is damaged, recording is
off and consent is asked everywhere, with unattended sessions refused, until it is fixed.

## Wake-on-LAN

A device that is asleep or switched off shows **Wake up** next to Refresh on its device page. HyperX RMM picks
another online agent on the same IPv4 network as the sleeping device (Linux agents first) and has it send the
Wake-on-LAN packet to that network's broadcast address. The server itself does not need to be on that network.

- Every agent reports its network adapters (MAC address and IPv4 networks) with its heartbeat, so the device must
  have been online once with the current agent.
- The device's firmware (BIOS/UEFI) and network adapter must have Wake-on-LAN turned on. Wake from a full shutdown
  usually also needs Windows Fast Startup turned off.
- The agent that sends the packet only sends to the broadcast address of a network it is on itself.
- Each wake request is written to the audit log with the agent that sent it.

To turn Wake-on-LAN off on the server: `sudo touch /etc/hyperx-rmm/command/wake-on-lan.disabled`.

## Multiple monitors

The remote desktop toolbar shows a small map of the device's monitors as Windows arranges them. Click a monitor to
show it, or the dashed frame around them to show all monitors at once; the **Screen** list does the same. The choice
is remembered in your browser for each device and used the next time you connect.
