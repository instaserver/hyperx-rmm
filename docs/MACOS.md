# macOS agent

The macOS agent reports a Mac the same way the Linux agent reports a server: heartbeat, security posture, software
inventory and pending macOS updates. It is read only. It never installs updates, changes a setting or runs anything
the server sends; remote commands, scripts and Patch management stay Windows and Linux only for now.

Supported: macOS 11 Big Sur and later, on Apple silicon and Intel.

## Install

The agent needs Python 3.9 or later. The installer uses, in this order, python.org's framework build or Apple's
`/usr/bin/python3` when the Command Line Tools are installed. It never triggers the Command Line Tools install prompt
by itself. The agent runs as root, so the installer only uses a Python that root owns and that no other account can
change (python.org's admin-group folders are accepted). Homebrew's `python3` is never used: your own account owns it,
and anything running as that account could replace it and become root. On a Mac with none of them, install one first, for example:

```bash
xcode-select --install
```

Then open **Add an agent**, choose **macOS**, copy the command and run it in Terminal as an administrator. It looks
like this (your server's name and, if you use a self-signed certificate, its pin are filled in):

```bash
(set -o pipefail; curl -fsS --noproxy '*' --proto '=https' https://rmm.example.com/deploy/macos | sudo bash)
```

The installer:

- puts the agent in `/opt/hyperx-agent` (root only), with the same pinned SSH identity as the Linux agent;
- enrolls the Mac under its **LocalHostName** (System Settings → General → Sharing → Local hostname), in capitals;
- adds three LaunchDaemons: `com.hyperx.agent.heartbeat` (every minute), `com.hyperx.agent.patch` (every 6 hours)
  and `com.hyperx.agent.update` (checks for a signed agent update every minute).

Agent updates are signed and verified exactly like the Windows and Linux agents (see [Releases](RELEASES.md)).

## What it reports

| Report | Source |
| --- | --- |
| CPU | `top -l 2` (second sample) |
| Memory | `vm_stat`: used = total minus free, inactive, purgeable and speculative pages, as Activity Monitor counts it |
| Disks | Local APFS and HFS+ volumes (`mount`), never network shares or the sealed system snapshot |
| Network | Bytes in and out of the physical `en*` interfaces (`netstat -ibn`), and their MAC and IPv4 addresses |
| Operating system | `sw_vers`, shown as "macOS 15.2" in All Devices |
| Time sync | `systemsetup -getusingnetworktime` |
| Software inventory | Installed applications (`system_profiler SPApplicationsDataType`): name, version and where it came from |
| Hardware | Model, serial number, chip, cores and memory (`system_profiler SPHardwareDataType`) |
| Pending updates | `softwareupdate --list`; updates that need a restart are marked |

## Security posture

macOS rows on **Protection → Security posture** use the same columns as Windows and Linux:

| Column | macOS check |
| --- | --- |
| Antivirus | Gatekeeper (`spctl --status`). XProtect is part of macOS and cannot be turned off |
| Firewall | The application firewall (`socketfilterfw`): on, stealth mode, block all incoming |
| Disk encryption | FileVault (`fdesetup status`) |
| Secure Boot | System Integrity Protection (`csrutil status`) |
| Administrators | Members of the local `admin` group |
| Automatic updates | Automatic check and security responses in Software Update |

Some checks need the agent to run as root, which the LaunchDaemons do. Nothing is changed on the Mac.

## Remove

```bash
for d in heartbeat patch update; do sudo launchctl bootout system/com.hyperx.agent.$d; sudo rm -f /Library/LaunchDaemons/com.hyperx.agent.$d.plist; done
sudo rm -rf /opt/hyperx-agent
```

This removes the agent from the Mac. The device's enrollment and history stay on the server.
