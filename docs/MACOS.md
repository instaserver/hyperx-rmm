# macOS agent

The macOS agent reports a Mac the same way the Linux agent reports a server (heartbeat, security posture, software
inventory and pending macOS updates) and takes the same signed commands: Patch Center installs and restarts, Script
Library runs, launchd services, processes and diagnostics. It never runs anything else the server sends.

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

- puts the agent in `/opt/hxagent` (root only), with the same pinned SSH identity as the Linux agent;
- enrolls the Mac under its **LocalHostName** (System Settings → General → Sharing → Local hostname), in capitals;
- adds three LaunchDaemons: `app.hxrmm.agent.heartbeat` (every minute), `app.hxrmm.agent.patch` (every 6 hours)
  and `app.hxrmm.agent.update` (checks for a signed agent update every minute);
- the first heartbeat adds a fourth, `app.hxrmm.agent.command`, the command channel (always running). A Mac whose
  agent updates from an older release gets it the same way, within a minute of the update.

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

macOS rows on **Security → Security posture** use the same columns as Windows and Linux:

| Column | macOS check |
| --- | --- |
| Antivirus | Gatekeeper (`spctl --status`). XProtect is part of macOS and cannot be turned off |
| Firewall | The application firewall (`socketfilterfw`): on, stealth mode, block all incoming |
| Disk encryption | FileVault (`fdesetup status`) |
| Secure Boot | System Integrity Protection (`csrutil status`) |
| Administrators | Members of the local `admin` group |
| Automatic updates | Automatic check and security responses in Software Update |

Some checks need the agent to run as root, which the LaunchDaemons do. The posture checks change nothing on the Mac.

## Management

The command channel is the Linux agent's: one outbound SSH request waits on the server for a job (no port is opened on
the Mac). Every job is a manifest signed with this server's Command key that names the Mac and expires within two
minutes, and the agent only knows the actions below.

| Where | What it does on a Mac |
| --- | --- |
| **Patch Center** | Lists the updates `softwareupdate --list` finds, classified as *Security Updates* (security responses, XProtect and other security updates), *Updates* (macOS point releases, Safari, Command Line Tools) or *Upgrades* (a new major macOS, never auto-approved). Approvals, rings, maintenance windows and restarts work as for Windows and Linux. The agent installs exactly the approved labels with `softwareupdate --install`; updates that need a restart finish when the Mac restarts, which Patch Center does one minute later when the ring allows it |
| **Script Library** | Bash scripts run on Macs as well as Linux devices (**All macOS** is a built-in group). A Mac script runs as root with `/bin/bash` (bash 3.2), in its own session, with the run's time limit; stopping the run stops it and everything it started. `PATH` is `/usr/bin:/bin:/usr/sbin:/sbin` only: call anything else (Homebrew, for example) by its full path |
| **Command Center** | Diagnostics, fresh heartbeat, patch scan, agent status and logs, signed agent update, time settings, the launchd job list, the process list, and start, stop or restart of an approved launchd job or stop of an approved process (`/etc/hxrmm/command/service-policy.json` and `process-policy.json`, as for Linux) |

A Script Library run uses a signed, single-use `script_open` ticket: the agent opens one more connection over its own
enrolled SSH identity and the server hands that connection to the Remote broker, which sends the script with its
SHA-256. The agent refuses a script whose checksum differs, and nothing is installed or opened on the Mac for it.

Never changed by the agent: Apple's own launchd jobs (`com.apple.*`), the agent itself, SSH, and processes of root
or system accounts (only processes of people's accounts, uid 501 and up, can be stopped). A Mac marked as
infrastructure in **Settings › Protected hosts** gets no installs, restarts, service or process changes.

### Apple silicon and macOS updates

On a Mac with Apple silicon, Apple lets only a *volume owner* approve the install of a macOS update; root alone cannot.
Patch Center shows such an update as failed with that reason. Security responses, Safari, XProtect and the Command
Line Tools install normally. For macOS itself, let automatic updates install it (see **Automatic updates** in Security
posture), or install it from System Settings › General › Software Update. Intel Macs install every update.

### Turning management off

On the RMM server, as root:

```bash
# No scripts on any Mac (or put a list of host names in "hosts")
sudo sed -i 's/"enabled": true/"enabled": false/' /etc/hxrmm/remote/macos-scripts.json
```

On one Mac, in Terminal:

```bash
sudo touch /opt/hxagent/scripts.disabled    # no Script Library runs
sudo touch /opt/hxagent/patches.disabled    # no installs or restarts from Patch Center
sudo touch /opt/hxagent/commands.disabled   # no commands at all (reports continue)
```

## Remove

```bash
for d in heartbeat patch update command; do sudo launchctl bootout system/app.hxrmm.agent.$d; sudo rm -f /Library/LaunchDaemons/app.hxrmm.agent.$d.plist; done
sudo rm -rf /opt/hxagent /opt/hyperx-agent   # the second: a link left when a 1.x agent moved
```

This removes the agent from the Mac. The device's enrollment and history stay on the server.
