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
| Operating system updates in Patch Center | yes | yes | pacman: yes (as one system upgrade); Portage: no |
| Flatpak and Snap app updates | yes | yes | yes |

### Operating system updates

Patch Center lists, approves and installs operating system updates the same way on every package manager: the scan
(every 6 hours, or **Scan now**) only reads, approvals and rings work as on Windows, and an install names the exact
versions that were approved.

| Package manager | Scan | Security classification | Install |
|---|---|---|---|
| APT | `apt-get update`, `apt list --upgradable` | the `-security` archive | `apt-get install --only-upgrade name=version`, simulated first |
| DNF (dnf 4 and dnf5) | `dnf makecache`, `dnf repoquery --upgrades` | applicable security advisories (`dnf updateinfo`) | `dnf upgrade name-[epoch:]version-release.arch`, simulated with `--assumeno` first; weak dependencies are not added |
| Zypper | `zypper refresh`, `zypper list-updates` | packages the needed security patches update | `zypper install --no-recommends name=version`, simulated with `--dry-run` first |
| pacman | `pacman -Sy` into the agent's own copy of the sync databases, `pacman -Qu` (as `checkupdates` does) | packages `arch-audit` reports, when it is installed | `pacman -Su` to exactly the scanned versions |

Every install is refused when it would remove a package (DNF retiring an old kernel under `installonly_limit` is fine).
After an install the agent reads the installed versions back, so each update shows succeeded or failed.

**Arch Linux and Manjaro:** Arch does not support partial upgrades, so a device's pending updates are one row, *System
upgrade, N packages*. Approving it approves exactly those versions. If the mirrors move on before the install, the agent
refuses and the next scan lists the new set for approval. The scan never changes the system's own package databases.

**Restarts:** APT and Zypper report a needed restart themselves (`/run/reboot-required`, `/run/reboot-needed`). On DNF
the agent asks `dnf needs-restarting -r`; on every package manager an installed kernel, C library, systemd, D-Bus,
OpenSSL or microcode update marks the device as needing a restart until it boots again.

Gentoo (Portage) and distributions without one of these package managers record "this device has none of them" instead
of an error, so Patch Center shows why no operating system updates are listed. Proxmox VE nodes are patched through
Node maintenance, never Patch Center.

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
