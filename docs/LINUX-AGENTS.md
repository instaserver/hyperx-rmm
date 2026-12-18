# Linux agents: supported distributions

Every Linux distribution runs the same signed agent and the same installer. **Add an agent** asks for the operating
system first; choosing **Linux** opens a distribution list (with search) that fills in the right prerequisites command
and shows what the agent manages on that distribution.

![Add an agent: Linux distribution picker](assets/screenshot-add-agent-linux.png)

## Requirements

- **systemd** as the init system (the agent runs from systemd timers). Gentoo needs a systemd profile; OpenRC and
  other init systems are not supported.
- **Python 3.8 or later** at `/usr/bin/python3`, the OpenSSH client (`ssh`, `ssh-keygen`), `curl`, `openssl` and
  `base64` (coreutils).
- A short host name made of letters, digits and dashes (it becomes the device name, in capitals).

The installer checks each of these and, when something is missing, prints what it is and the command for each
distribution family.

## Distributions

| Distribution | Versions | Prerequisites (as root) | Install route |
|---|---|---|---|
| Debian | 11, 12 and 13 | `apt-get update && apt-get install -y python3 openssh-client curl openssl` | `/deploy/debian` |
| Ubuntu | 20.04 LTS or later | same as Debian | `/deploy/ubuntu` |
| Linux Mint | 21 or later | same as Debian | `/deploy/linux` |
| Pop!_OS | 22.04 or later | same as Debian | `/deploy/linux` |
| Proxmox VE, Backup Server, Datacenter Manager | current | none | `/deploy/debian` |
| Red Hat Enterprise Linux, CentOS Stream, AlmaLinux, Rocky Linux | 9 or later | `dnf install -y python3 openssh-clients openssl` | `/deploy/linux` |
| Fedora | 40 or later | same as RHEL | `/deploy/linux` |
| openSUSE Tumbleweed, Leap 16, SLES 16 | | `zypper --non-interactive install python3 openssh-clients curl openssl` | `/deploy/linux` |
| Arch Linux, Manjaro | rolling | `pacman -S --needed --noconfirm python openssh curl openssl` | `/deploy/linux` |
| Gentoo (systemd profile) | rolling | `emerge --noreplace dev-lang/python net-misc/openssh net-misc/curl dev-libs/openssl` | `/deploy/linux` |
| Other Linux | systemd, Python 3.8+ | the packages above under your distribution's names | `/deploy/linux` |

Version 8 of RHEL and its rebuilds, and openSUSE Leap 15, ship Python 3.6 as `/usr/bin/python3`, which is too old.

All routes serve the same installer; `/deploy/debian` and `/deploy/ubuntu` stay for existing scripts and documents.

## What the agent manages

| | APT (Debian, Ubuntu, Mint, Pop!_OS, Proxmox) | DNF and Zypper (Red Hat family, SUSE) | pacman and Portage (Arch, Manjaro, Gentoo) |
|---|---|---|---|
| Health, services, alerts, Command Center, scripts, terminal | yes | yes | yes |
| Software inventory | yes | yes (RPM) | no |
| Vulnerability matching (OSV.dev) | Debian, Ubuntu | Rocky Linux, AlmaLinux | no |
| Operating system updates in Patch Center | yes | not yet | not yet |
| Flatpak and Snap app updates | yes | yes | yes |

On a distribution without APT the agent's patch scan records "this device has no APT" instead of an error, so Patch
Center shows why no operating system updates are listed.

## Test on a VM

On a clean AlmaLinux 9 VM in one of the agent networks, with agent enrollment turned on (replace the server name with
yours; if your server still uses its self-signed certificate, copy the command from **Add an agent** instead, because
it carries the certificate pin):

```bash
sudo -i
dnf install -y python3 openssh-clients openssl
(set -o pipefail; curl -fsS --noproxy '*' --proto '=https' https://rmm.example.com/deploy/linux | bash)
systemctl list-timers 'hxagent-*'
```

The device appears in **All devices** within a minute.
