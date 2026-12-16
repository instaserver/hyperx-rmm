<p align="center">
  <img src="docs/assets/hyperx-rmm-banner.png" alt="HyperX RMM: self-hosted remote monitoring and management" width="100%">
</p>

<p align="center">
  <a href="https://github.com/instaserver/hyperx-rmm/releases/latest"><img alt="Release" src="https://img.shields.io/github/v/release/instaserver/hyperx-rmm?label=release&color=22b8d6&labelColor=0b1c2a&style=for-the-badge"></a>
  <a href="LICENSE"><img alt="PolyForm Noncommercial 1.0.0" src="https://img.shields.io/badge/license-PolyForm%20Noncommercial-67d9e7?labelColor=0b1c2a&style=for-the-badge"></a>
  <img alt="Debian 13" src="https://img.shields.io/badge/server-Debian%2013-a5ddec?labelColor=0b1c2a&style=for-the-badge&logo=debian&logoColor=white">
  <img alt="Windows and Linux agents" src="https://img.shields.io/badge/agents-Windows%20%7C%20Linux-8be8f5?labelColor=0b1c2a&style=for-the-badge">
  <img alt="Proxmox VE and PBS" src="https://img.shields.io/badge/Proxmox-VE%20%7C%20PBS-E57000?labelColor=0b1c2a&style=for-the-badge&logo=proxmox&logoColor=white">
</p>

# HyperX RMM

HyperX RMM is a self-hosted **remote monitoring and management** server for Windows and Linux
machines, with deep **Proxmox** integration. It installs on Debian 13 together with Nginx Proxy Manager, which
publishes it over HTTPS, and a browser wizard sets it up in a few minutes.

> **Current release: 1.0.0-Build001.** Releases are cumulative: Update Center installs each new one with every
> component in it. See [CHANGELOG.md](CHANGELOG.md) and [docs/RELEASES.md](docs/RELEASES.md).

## Install

On a fresh Debian 13 server, as root:

<!-- install-command -->
```
curl -fsSLO https://github.com/instaserver/hyperx-rmm/releases/download/v1.3.0-Build004/hyperx-rmm-1.3.0-Build004.tar.gz && tar xzf hyperx-rmm-1.3.0-Build004.tar.gz && ./hyperx-rmm-1.3.0-Build004/installer/install.sh
```
<!-- /install-command -->

Then open the setup link it prints. Details and requirements: [docs/INSTALL.md](docs/INSTALL.md).

## What it does

| | |
| --- | --- |
| 🖥️ **Dashboard** | Every enrolled device at a glance: online state, operating system, health, Sentinel alerts and notifications |
| 🧩 **Agents** | Signed Windows and Linux agents, one-line enrollment, automatic signed updates |
| 🏷️ **Groups & tags** | Tags, static and rule-based device groups (platform, operating system, name pattern, tag, custom field), custom fields per device |
| ⚙️ **Automation** | Workflows on incidents, metric thresholds, new group members, schedules and new vulnerability findings: notify, open incidents, tag, read-only checks and approval requests. Nothing changes a device until an administrator approves it ([details](docs/AUTOMATION.md)) |
| 🛠️ **Patch Center** | Windows Update and APT patching with rings, approvals and restarts; Custom Patching Actions around each restart (services, Portainer stacks, Docker containers, port and share checks, scripts) |
| 🔌 **Remote access** | Browser remote desktop (multi-monitor), PowerShell, SSH terminal and file transfer; Script Library; session audit; optional session recording and user consent; Wake-on-LAN |
| 🔔 **Notifications** | E-mail, Teams, ntfy, Gotify, Discord, Slack, a signed webhook and browser push to phones; per-channel severity, quiet hours, a daily digest and a test button ([details](docs/NOTIFICATIONS.md)) |
| ✅ **Approvals on your phone** | Push notifications from the installed web app; approve or decline waiting requests after a fresh two-factor code, every decision in the audit log ([details](docs/NOTIFICATIONS.md#browser-push-and-approvals)) |
| 🔒 **Security posture** | Read-only checks on every device: antivirus and signature age, firewall, disk encryption, Secure Boot, administrators and sudo rights, automatic updates |
| 🛡️ **Compliance** | Certificates, Windows Update and Linux patch state, backups |
| 🌐 **Network devices** | Switches, printers and UPS without an agent, read over SNMP v2c/v3 or ping: port, toner, battery and reachability alerts; read-only network scans from a Linux agent ([details](docs/NETWORK-DEVICES.md)) |
| 🧾 **Software inventory** | Installed packages and programs, OS update level and hardware of every device, with a fleet-wide "where is it installed?" search |
| 🚨 **Vulnerability Intelligence** | Optional: CVEs from OSV.dev, Microsoft, CISA KEV and EPSS matched against the inventory on the server, ranked by exploitation and severity, with alerts and a proposed fix for each. Also covers Proxmox VE/Backup Server and Synology DSM advisories, the images on Docker hosts, and air-gapped sites through signed offline bundles |
| 📊 **Reports** | Weekly or monthly PDF and CSV reports e-mailed to you: patch compliance, vulnerabilities (open, overdue, accepted, mean time to fix), inventory, backups, security posture and uptime, for every device or one device group ([details](docs/REPORTS.md)) |
| 🧩 **Enterprise integrations** | Optional: audit and security events to a SIEM (CEF or JSON over syslog), tickets in Jira, ServiceNow, Zendesk or a webhook from incidents and vulnerabilities, read-only Intune and Entra ID sync that flags unmanaged devices |
| 🧭 **Configuration checks** | 57 secure-configuration checks on Windows and Linux with drift alerts, CVE exposure and mitigation detection, and a compliance view for CIS Controls v8, NIST CSF 2.0, ISO/IEC 27001 and Cyber Essentials |
| 🛟 **High availability** | A warm standby server restores the nightly self-backup every hour and shows how far behind it is; failover is a deliberate, human-approved `promote`. Agents carry fallback server addresses, and a Linux agent can relay a remote site's agents over one outbound TLS link ([details](docs/HIGH-AVAILABILITY.md)) |
| 🔐 **Sign-in** | Two-factor sign-in, Administrator and Read-only roles, Active Directory and Entra ID |
| ⬆️ **Update Center** | One cumulative release: check, read the changes, install, roll back; pre-release builds for testing |
| 🧱 **Integrations** | Optional, each with its own wizard: Proxmox VE and PBS, Synology, Portainer, Docker hosts, package mirrors, UPS (NUT) |

<p align="center">
  <img src="docs/assets/hyperx-rmm-proxmox.png" alt="An RMM with deep integrations to Proxmox" width="100%">
</p>

## An RMM with deep integrations to Proxmox

<img align="right" width="96" alt="Proxmox" src="docs/assets/proxmox.svg">

Most RMMs stop at the guest operating system. HyperX RMM also knows the Proxmox VE cluster and the Proxmox Backup
Server underneath, so patching, backups and maintenance work from the same page as the machine you manage. Connect
it once from **Administration › Proxmox** with one API token for Proxmox VE and one read-only token for PBS. Each
token has exactly the privileges the features need.

| | |
| --- | --- |
| 🗂️ **Virtualization overview** | Nodes, cluster quorum, HA groups, replication, ZFS pools and live node graphs |
| 💽 **VM card on every device** | Every agent that runs as a Proxmox VM shows its VM: status, snapshots and recent backups |
| 📸 **Snapshots** | Take, delete or delete all; an automatic snapshot before patching, cleaned up afterwards; open-snapshot badges in All Devices |
| 💾 **Backups** | *Backup now* to Proxmox Backup Server, recent backups per VM, backup compliance for every VM and container |
| 🚀 **Install Agent** | Lists Proxmox VMs without the HyperX agent and installs it through the QEMU guest agent, no SSH needed |
| 🔄 **Rolling node maintenance** | Updates and restarts the nodes one at a time while live migration keeps the guests running, with HA maintenance mode, your own steps before and after each restart, a weekly schedule and notices |

See [docs/PROXMOX.md](docs/PROXMOX.md) for the setup, the token privileges and how node maintenance works. Proxmox
is optional: the core never needs it.

<sub>Proxmox is a trademark of Proxmox Server Solutions GmbH. HyperX RMM is an independent project, not affiliated
with or endorsed by Proxmox Server Solutions GmbH. The Proxmox logo comes from [Simple Icons](https://simpleicons.org) (CC0).</sub>

<p align="center">
  <img src="docs/assets/hyperx-rmm-directory.png" alt="HyperX RMM sign-in with Active Directory and Microsoft Entra ID accounts" width="100%">
</p>

## Sign in with Active Directory and Entra ID

People sign in to HyperX RMM with the account they already have: their on-premises Active Directory account, their
Microsoft Entra ID account, an account at any OpenID Connect provider (authentik, Keycloak, Okta and others), or a
local account. Their role comes from their directory groups at every sign-in, so
access follows the directory. Set it up on the **Active Directory**, **Entra ID** and **OpenID Connect** tabs of the **Users** page:
each is a step-by-step wizard with a GUI and a CLI way to do every step on the directory or provider side.

| | |
| --- | --- |
| 🏢 **Active Directory** | LDAPS or StartTLS only, one read-only service account, nested groups; `name`, `DOMAIN\name` or `name@domain`, then the HyperX RMM authenticator code |
| ☁️ **Entra ID** | *Sign in with Microsoft* through OpenID Connect with PKCE; roles from groups or app roles; multifactor stays with Entra ID Conditional Access |
| 🔑 **OpenID Connect** | *Sign in with authentik, Keycloak, Okta* or any other OpenID Connect provider; one group claim gives the role; signed tokens checked against the provider's keys |
| 👥 **Two roles** | **Administrator** can do everything; **Read-only** sees every page but cannot run commands, open remote sessions, install updates or change settings |
| 🧯 **Break-glass** | Local accounts always keep working, and the last local administrator can be neither disabled nor demoted |

<p align="center">
  <img src="docs/assets/directory-users.png" alt="The Users page with a local administrator and two Active Directory accounts, one Administrator and one Read-only" width="100%">
</p>

See [docs/DIRECTORY.md](docs/DIRECTORY.md) for both wizards, the group mapping and the break-glass commands.

<sub>Microsoft, Active Directory and Microsoft Entra are trademarks of the Microsoft group of companies. HyperX RMM is
an independent project, not affiliated with or endorsed by Microsoft. HyperX RMM works with these products; no
Microsoft logos are used.</sub>

## Layout

```
installer/           install.sh (Debian 13) and provision.py
src/common/          hxsettings.py: the one place that reads /etc/hyperx-rmm/rmm.json
src/setup/           first-run setup wizard and the Nginx Proxy Manager client
src/ops/             Ops API, collector, web UI, agent fleet, Sentinel, software inventory and vulnerabilities
src/identity/        sign-in service
src/command/         command service and Patch Center
src/remote/         remote access broker and Script Library
src/update-center/   self-update service
src/agent-release/   agent sources (with placeholders), payload renderer and release server
src/proxmox/         optional Proxmox integration
packaging/           systemd units, helper commands, Nginx Proxy Manager templates
tools/               repository checks (lab-data guard), release versions (release.py) and the release builder
tests/               unit tests
docs/                architecture, roadmap, porting rules
```

## Settings

Every service reads `/etc/hyperx-rmm/rmm.json` through `src/common/hxsettings.py`. The setup wizard writes it, for
example:

```json
{
  "ops_url": "https://ops.example.com",
  "server_ip": "192.0.2.10",
  "admin_networks": ["192.0.2.0/24"],
  "host_domain": "corp.example.com",
  "protected_hosts": ["DC*", "PVE*"]
}
```

Agents are rendered from `ops_url` and `server_ip`, so their download and report addresses always follow the URL
chosen at install time.

## Checks

```
python3 tools/check_lab_data.py          # no site-specific data
python3 tools/release.py check           # VERSION, RELEASE.json and CHANGELOG.md agree
python3 -m unittest discover -s tests    # unit tests
```

CI runs both, plus a compile check of every Python and JavaScript file.

## Docs

- [Install](docs/INSTALL.md)
- [Testing on a throwaway VM](docs/TESTING-VM.md)
- [Device groups, tags and custom fields](docs/GROUPS.md)
- [REST API and webhooks](docs/API.md)
- [Automation workflows](docs/AUTOMATION.md)
- [Device documentation: notes, runbooks, links and attachments](docs/DEVICE-DOCS.md)
- [Secrets vault for scripts](docs/VAULT.md)
- [Roles, permissions and four-eyes approval](docs/ROLES.md)
- [Remote access: terminal, desktop, files, scripts, recording, consent and Wake-on-LAN](docs/REMOTE-ACCESS.md)
- [Protection & compliance: certificates and patch state](docs/COMPLIANCE.md)
- [Uptime probes and metric history](docs/UPTIME-PROBES.md)
- [Network devices: SNMP monitoring and network scans](docs/NETWORK-DEVICES.md)
- [Security posture: antivirus, firewall, encryption, Secure Boot and administrators](docs/POSTURE.md)
- [Custom Patching Actions: steps before and after a restart](docs/PATCHING-ACTIONS.md)
- [Software inventory and Vulnerability Intelligence](docs/VULNERABILITIES.md)
- [Configuration checks and compliance view](docs/CONFIG-CHECKS.md)
- [High availability: warm standby, fallback servers and agent relays](docs/HIGH-AVAILABILITY.md)
- [Scheduled PDF and CSV reports](docs/REPORTS.md)
- [Integrations: Portainer, Docker hosts, Synology, package mirror and UPS wizards, templates](docs/INTEGRATIONS.md)
- [Application directory: editor, icon library and logo licensing](docs/APP-DIRECTORY.md)
- [Third-party application updates: winget, Flatpak and Snap](docs/APP-UPDATES.md)
- [Use a trusted certificate (Let's Encrypt with HTTP or Cloudflare DNS, or your own)](docs/CERTIFICATES.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Roadmap](docs/ROADMAP.md)
- [Releases and updates](docs/RELEASES.md)

## Licence

HyperX RMM is source-available under the [PolyForm Noncommercial License 1.0.0](LICENSE). It is free to use, copy,
modify and share for any **non-commercial** purpose: personal use, home labs, study and research, charities,
schools and public bodies. Commercial use (for example running it for paying customers or inside a business) needs
a separate licence from the authors; open an issue to ask. Product logos in the application directory belong to
their owners; see [docs/APP-DIRECTORY.md](docs/APP-DIRECTORY.md).
