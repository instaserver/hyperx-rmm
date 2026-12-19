<p align="center">
  <img src="docs/assets/hxrmm-banner.png" alt="HX RMM: self-hosted remote monitoring and management" width="100%">
</p>

<p align="center">
  <a href="https://hxrmm.app/download.html"><img alt="Download from releases.hxrmm.app" src="https://img.shields.io/badge/download-releases.hxrmm.app-22b8d6?labelColor=0b1c2a&style=for-the-badge"></a>
  <a href="https://docs.hxrmm.app/"><img alt="Documentation at docs.hxrmm.app" src="https://img.shields.io/badge/docs-docs.hxrmm.app-22b8d6?labelColor=0b1c2a&style=for-the-badge"></a>
  <a href="LICENSE"><img alt="PolyForm Noncommercial 1.0.0" src="https://img.shields.io/badge/license-PolyForm%20Noncommercial-67d9e7?labelColor=0b1c2a&style=for-the-badge"></a>
  <img alt="Debian 13" src="https://img.shields.io/badge/server-Debian%2013-a5ddec?labelColor=0b1c2a&style=for-the-badge&logo=debian&logoColor=white">
  <img alt="Windows, Linux and macOS agents" src="https://img.shields.io/badge/agents-Windows%20%7C%20Linux%20%7C%20macOS-8be8f5?labelColor=0b1c2a&style=for-the-badge">
  <img alt="Proxmox VE and PBS" src="https://img.shields.io/badge/Proxmox-VE%20%7C%20PBS-E57000?labelColor=0b1c2a&style=for-the-badge&logo=proxmox&logoColor=white">
</p>

# HX RMM

HX RMM is a self-hosted **remote monitoring and management** server for Windows, Linux and macOS
machines, with deep **Proxmox** integration. It installs on Debian 13 together with Nginx Proxy Manager, which
publishes it over HTTPS, and a browser wizard sets it up in a few minutes.

> **Current release: 2.1.0-Build020.** Releases are cumulative: Update Center installs each new one with every
> component in it. See [CHANGELOG.md](CHANGELOG.md) and [docs/RELEASES.md](docs/RELEASES.md).

## Install

On a fresh Debian 13 server, as root:

```
apt-get update && apt-get install -y curl && curl -fsSL https://releases.hxrmm.app/install.sh | sh
```

It installs the newest general release after checking its signature and SHA-256 against the signed release feed.
To install this exact release by hand instead:

<!-- install-command -->
```
curl -fsSLO https://releases.hxrmm.app/v1/files/hxrmm-2.1.0-Build020.tar.gz && tar xzf hxrmm-2.1.0-Build020.tar.gz && ./hxrmm-2.1.0-Build020/installer/install.sh
```
<!-- /install-command -->

Then open the setup link it prints. The install guide also shows how to check a hand-downloaded archive against its
SHA-256 first. Details, requirements and server sizing: [docs/INSTALL.md](docs/INSTALL.md),
also at [docs.hxrmm.app](https://docs.hxrmm.app/).

A new server runs a 30-day trial for up to 100 devices, then the free tier: up to 50 devices with every feature. Paid
licenses cover more ([pricing](https://hxrmm.app/pricing.html), [docs/LICENSING.md](docs/LICENSING.md)).

## New in 2.0

**HyperX RMM is now HX RMM.** Version 2.0 brings the new name everywhere, licensing, a release server of its own and
room for 2,000 devices on one server. It also carries everything from 1.11 and 1.12. Upgrading moves a 1.x server and
its agents in place; nothing needs to be redeployed ([upgrading from 1.x](docs/INSTALL.md#upgrading-from-1x)).

<table>
<tr>
<td width="50%" valign="top">

**🏷️ HX names everywhere**<br>
The server lives in `/opt/hxrmm`, `/etc/hxrmm` and `/var/lib/hxrmm`, with `hxrmm-*` services and commands (the old
paths and command names stay as links). Agents move to `/opt/hxagent`, `C:\ProgramData\HXAgent` and
`app.hxrmm.agent.*` by themselves at their next update.

**🔑 [Licensing](docs/LICENSING.md)** · *Administration › License*<br>
Free up to 50 devices with every feature, a 30-day trial for up to 100 that starts on its own, and paid licenses
from your account at [account.hxrmm.app](https://account.hxrmm.app/). Offline license files for servers without
internet. Devices already enrolled are never cut off.

**📦 [Signed releases from releases.hxrmm.app](docs/RELEASES.md#hx-rmm-release-feed)**<br>
Install and update from the HX RMM release server. Update Center installs only releases whose manifest carries the
publisher's Ed25519 signature.

**📈 [2,000 devices on one server](docs/INSTALL.md#server-size)**<br>
The command channel has a slot for every agent, with a sizing table by device count.

**🔔 [X-HX-* webhook headers](docs/API.md)**<br>
Webhooks send `X-HX-Event`, `X-HX-Delivery`, `X-HX-Timestamp` and `X-HX-Signature`, plus the old `X-HyperX-*` copies
so existing receivers keep working.

</td>
<td width="50%" valign="top">

**🌗 A light theme** · *Administration › Settings › Appearance* (1.12)<br>
Every console page in dark or light, or following your operating system, with a sun/moon switch in the header.

**☁️ [Cloudflare Tunnel](docs/CLOUDFLARE-TUNNEL.md)** · *Integrations › Cloudflare Tunnel* (1.12)<br>
Open the dashboard and the client portal to the internet without opening a port, for everyone or only behind
Cloudflare Access. A wizard installs cloudflared and updates Nginx Proxy Manager.

**🔐 [More certificate authorities](docs/SSL-AUTOMATION.md)** (1.12)<br>
About 20 ACME CAs (free, commercial, your own server and testing), with External Account Binding where needed, and
your Windows Server CA (Active Directory Certificate Services) with your own templates.

**💾 [Restore files to another device](docs/FILE-BACKUP.md)** (1.12)<br>
Restore files or folders from one device's backup onto another enrolled agent with the same operating system, even
when the original computer is broken or gone.

**🪟 [Windows MSI and mass deployment](docs/MASS-DEPLOYMENT.md)** · *Add agent › Many Windows computers* (1.11)<br>
Your server builds `HX-Agent.msi`; a wizard walks you through Microsoft Intune, Group Policy or any msiexec tool
and shows the computers as they enroll.

</td>
</tr>
</table>

## New in 1.10.0-Build013

**Passkeys, Linux without root SSH, and a lot more.** Passkeys (WebAuthn) as the second sign-in factor
([docs/SIGN-IN.md](docs/SIGN-IN.md)); the Linux terminal, scripts and tools through the agent, so `PermitRootLogin no`
servers work; Gentoo patching and CVE matching for RHEL, SLES and openSUSE; bulk actions and saved views on All
devices; a report builder; an on-call rota with Pushover and Matrix channels; an optional SNMP trap receiver; Docker
container restart, start and stop; Hetzner, deSEC, Azure DNS and RFC 2136 for certificates; DNS uptime probes;
canned replies and ticket merges; and an OpenAPI description of the REST API. The full list is in
[CHANGELOG.md](CHANGELOG.md).

## New in 1.9.0-Build011

**HX Anti-Virus.** Malware protection built into the Windows and Linux agents: real-time file checks against
known-bad hashes, hash feeds and content rules, exec blocking on Linux, behaviour rules mapped to MITRE ATT&CK,
ransomware canaries, quarantine, scans, and one-click network isolation of a compromised device. Every response is a
signed command in the audit log. It is off until you turn it on under **Security › HX Anti-Virus**. Details:
[docs/ANTIVIRUS.md](docs/ANTIVIRUS.md).

## New in 1.8.0-Build010

**OS patching for every major Linux family.** Patch Center now installs operating system updates on RHEL,
CentOS Stream, AlmaLinux, Rocky Linux and Fedora (DNF), openSUSE and SLES (Zypper) and Arch Linux and Manjaro
(pacman), with the same approvals, rings and exact-version installs as Debian and Ubuntu. Arch updates are approved as
one system upgrade. Details: [docs/LINUX-AGENTS.md](docs/LINUX-AGENTS.md#operating-system-updates). This release also
carries the security review fixes for Certificate Management and a Reports save fix.

## New in 1.7.0-Build009

Seven new features, all in one cumulative update from 1.6.1-Build008: certificates that renew and install
themselves, a unique local admin password on every device, the whole network on a map, session recordings you can
keep and share, branded client reports, a first-run checklist and Linux agents for every major
distribution.

<table>
<tr>
<td width="50%" valign="top">

**🔐 [SSL certificate management](docs/SSL-AUTOMATION.md)** · *Certificate Management*<br>
Let's Encrypt and any ACME authority (DNS or HTTP validation, wildcards), an internal CA, CSRs and imports.
Renewed 30 days ahead and installed on nginx, Apache, HAProxy, Postfix, Proxmox, IIS, Remote Desktop and
certificate stores, rolled back if the test fails. Discovery and SSL scans find the certificates you did not know
about.

**🛡️ [HX Anti-Virus](docs/ANTIVIRUS.md)** · *Security › HX Anti-Virus*<br>
Malware protection built into the Windows and Linux agents: real-time file checks against hashes and content rules,
exec blocking on Linux, behaviour rules mapped to MITRE ATT&CK, ransomware canaries, quarantine and
one-click network isolation, with every response a signed command in the audit log.

**🔑 [Local admin passwords](docs/LOCAL-ADMIN-PASSWORDS.md)** · *Security › Local admin passwords*<br>
A unique, random administrator password for every Windows and Linux device, changed on a schedule and stored
encrypted. Each one is shown only with its own permission, and every reveal is written to the audit log first.

**🗺️ [Network discovery and map](docs/NETWORK-DISCOVERY.md)** · *Devices › Network discovery*<br>
Discovery sites scan their subnets on a schedule from a local Linux agent. Every host without an agent or
monitoring is listed as unmanaged, and the map shows gateways, switches and the switch port each device is on.

**🎬 [Session recordings](docs/REMOTE-ACCESS.md#session-recording)** · *Security › Session recordings*<br>
Play remote desktop and terminal recordings, keep one for an audit so retention never deletes it, or share it with
the client in the portal for as many days as you choose.

</td>
<td width="50%" valign="top">

**📊 [Client reports](docs/REPORTS.md#client-reports)** · *Reports*<br>
A branded monthly PDF for each client, with your logo and colours: a health score, patching, backups and tickets,
sent to each client's own contacts on a schedule.

**✅ [Getting started](docs/ONBOARDING.md)** · *Getting started*<br>
A first-run checklist (clients, agents, alerts and backups) that ticks itself off as HX RMM sees each step
done, with a reminder on the dashboard until you finish or hide it.

**📦 [Windows MSI, Intune and Group Policy](docs/MASS-DEPLOYMENT.md)** · *Add agent › Many Windows computers*<br>
Your server builds a Windows Installer package of the agent. A wizard walks you through Microsoft Intune, Group
Policy or any msiexec tool, with every value ready to copy, and shows the computers as they arrive.

**🐧 [Linux agents for every distribution](docs/LINUX-AGENTS.md)** · *Add agent*<br>
Add agent has a distribution picker with logos: Debian, Ubuntu, RHEL, AlmaLinux, Rocky, Fedora, SUSE, Arch, Gentoo
and more, each with the right install command.

</td>
</tr>
</table>

<p align="center">
  <img src="docs/assets/screenshot-certificates.png" alt="Certificate Management: managed certificates from ACME, the internal CA, a CSR and an import, with expiry, renewal and install status" width="100%">
</p>

<table>
<tr>
<td width="50%" align="center"><img src="docs/assets/screenshot-local-admin-passwords.png" alt="Local admin passwords: managed devices, the rotation policy and each device's account, state and next change"><br><sub><b>Local admin passwords.</b> One per device, rotated on schedule, every reveal audited.</sub></td>
<td width="50%" align="center"><img src="docs/assets/screenshot-network-discovery.png" alt="Network discovery: unmanaged hosts and a network map with a gateway, a switch and the switch port of each device"><br><sub><b>Network discovery.</b> Unmanaged devices and the map, down to the switch port.</sub></td>
</tr>
<tr>
<td width="50%" align="center"><img src="docs/assets/screenshot-session-recordings.png" alt="Session recordings: remote desktop and terminal recordings with keep and share actions"><br><sub><b>Session recordings.</b> Keep for audits, share with the client portal.</sub></td>
<td width="50%" align="center"><img src="docs/assets/screenshot-client-reports.png" alt="Reports: a monthly client report schedule and the report branding settings"><br><sub><b>Client reports.</b> Branded monthly PDFs, sent to each client.</sub></td>
</tr>
<tr>
<td width="50%" align="center"><img src="docs/assets/screenshot-onboarding.png" alt="Getting started: five of ten first-run steps done for clients, agents, alerts and backups"><br><sub><b>Getting started.</b> A checklist that ticks itself off.</sub></td>
<td width="50%" align="center"><img src="docs/assets/screenshot-add-agent-linux.png" alt="Add agent: the Linux distribution picker with OS logos" width="60%"><br><sub><b>Add agent.</b> Pick the distribution and get its install command.</sub></td>
</tr>
</table>

## New in 1.6.0-Build007

Seven new features that make HX RMM a full MSP toolkit: your clients get a portal, your technicians get a phone
app, Macs are fully managed, and every machine can be imaged and put back on bare metal. Everything since
1.5.0-Build006 in one cumulative update:

<table>
<tr>
<td width="50%" valign="top">

**🪟 [Client portal](docs/PORTAL.md)**<br>
The people at each client sign in with a password and an authenticator app to see their own devices, open tickets
and reply. You choose which ticket notes they see. Nothing else of the console is reachable from the portal.

**📱 [Mobile app for technicians](docs/PORTAL.md#hx-rmm-mobile)**<br>
HX RMM on your phone's Home Screen: devices with quick actions, alerts, approvals with a fresh two-factor code,
help requests and tickets, with push.

**📚 [IT documentation and password vault](docs/IT-DOCS.md)**<br>
A shared knowledge base, documents per client, checklists that save every tick, and passwords per client, encrypted
and shown only on request after the reveal is written to the audit log.

**💽 [Full-machine image backup](docs/IMAGE-BACKUP.md)**<br>
Image every partition of Windows and Linux devices to S3 storage, encrypted on the device, and put it back on bare
metal or into a virtual machine with a recovery kit that runs from any Linux live USB.

</td>
<td width="50%" valign="top">

**📦 [App catalog in Patch Center](docs/APP-UPDATES.md)**<br>
Keep Chrome, Zoom, Adobe Reader and 43 more apps up to date automatically after a waiting period you choose, or pin
the installed version. Updates still install only in each ring's window.

**🍎 [macOS management](docs/MACOS.md)**<br>
Macs are no longer read only: Patch Center updates and restarts, Bash scripts from the Script Library, launchd
services and processes, all over the same signed command channel as Linux.

**🦠 [Antivirus and disk encryption](docs/ENDPOINT-SECURITY.md)**<br>
Defender, ClamAV and Defender for Endpoint scans and signature updates from the device page. BitLocker recovery keys
are collected and stored encrypted automatically, with FileVault and LUKS keys typed in. Every key shown is audited.

**🏷️ [Custom fields for clients, scripts and reports](docs/GROUPS.md)**<br>
Fields per client as well as per device. Scripts read them as variables and can write them back, rule-based groups
match on them, and a new report lists them all.

</td>
</tr>
</table>

<p align="center">
  <img src="docs/assets/screenshot-app-catalog.png" alt="Patch Center App catalog: Chrome, Zoom and VLC updated automatically, Java kept at the installed version" width="100%">
</p>

<table>
<tr>
<td width="34%" valign="top" align="center">
  <img src="docs/assets/screenshot-client-portal.png" alt="Client portal on a phone: devices, devices that need attention and recent tickets for an example client" width="100%"><br>
  <sub>The client portal, at phone width</sub>
</td>
<td width="66%" valign="top" align="center">
  <img src="docs/assets/screenshot-it-docs-passwords.png" alt="IT documentation: the password vault with one password revealed and one due for rotation" width="100%"><br>
  <sub>IT documentation: passwords per client, each reveal audited</sub><br><br>
  <img src="docs/assets/screenshot-antivirus-encryption.png" alt="Antivirus and encryption card on a Windows device: Microsoft Defender status, scans and BitLocker volumes" width="100%"><br>
  <sub>Antivirus and encryption on the device page</sub>
</td>
</tr>
</table>

<p align="center">
  <img src="docs/assets/screenshot-recovery-keys.png" alt="Recovery keys: stored BitLocker keys per device and devices without a stored key" width="100%">
</p>

## New in 1.5.0-Build006

The biggest release yet: a device-centric layout, hands-on tools for every device, tickets and SLAs, software
deployment, file backup, a macOS agent and Proxmox management. Everything since 1.4.0-Build005 in one cumulative
update:

<table>
<tr>
<td width="50%" valign="top">

**🧭 [A device-centric layout](#everything-on-every-device-from-one-page)**<br>
New navigation built around devices: a device hub with tabs, one Alerts page and a dashboard per client.

**🧰 [Remote tools](#everything-on-every-device-from-one-page)**<br>
Files, services, processes, event logs, the registry and scheduled tasks on the device page, without opening a
session. Looking and changing are separate permissions, and changes can need a second person.

**📦 [Software deployment](#everything-on-every-device-from-one-page)**<br>
A package library, installs and removals with winget, Chocolatey or APT, and app policies for the applications a
device must have or must not have.

**📜 [Script Library 1.1](docs/SCRIPTS.md)**<br>
Versioned scripts you can roll back, typed parameters, results across devices and starter scripts.

**🎫 [Tickets, time and SLAs](#everything-on-every-device-from-one-page)**<br>
Built-in tickets per client with time entries, SLA timers that pause while waiting on the customer, and a monthly
billing summary.

**🛡️ [Policies and smart alerting](#everything-on-every-device-from-one-page)**<br>
Policies per client, site or group with maintenance windows; learned baselines, alert grouping and auto-fix
playbooks ([details](docs/SMART-ALERTING.md)).

</td>
<td width="50%" valign="top">

**🏗️ [Proxmox management](#an-rmm-with-deep-integrations-to-proxmox)**<br>
Create and destroy ZFS pools, add VLAN networks and prepare cluster changes, with a separate management token and
four-eyes approval. Plus health checks, recommendations, ZFS monitoring and Networks & VLANs.

**💾 [Endpoint file backup](docs/FILE-BACKUP.md)**<br>
Back up folders on Windows and Linux devices to S3-compatible storage or Proxmox Backup Server, encrypted, and
restore from the device page.

**🍎 [macOS agent](docs/MACOS.md)**<br>
Heartbeat, security posture, inventory and update scan for Macs, with a signed installer.

**🖥️ [Hyper-V, vSphere and Microsoft 365](docs/HYPERV.md)**<br>
VMs of every Hyper-V host through the Windows agent, VMware vCenter ([details](docs/VMWARE.md)) and Microsoft 365
tenant health: licences, MFA and risky sign-ins ([details](docs/M365.md)). All read-only.

**🙋 [HX Help](docs/HELP.md) and [asset lifecycle](docs/LIFECYCLE.md)**<br>
An end-user help app with a portal and session consent; warranties, licences, hardware age and refresh planning.

**🔐 Security review fixes**<br>
Every feature was security reviewed before release. File restores never follow planted links. The macOS agent only
trusts a root-owned Python. Remote tools keeps password hives, the agent's key and file downloads behind the change
permission.

</td>
</tr>
</table>

## New in 1.4.0-Build005

Built for MSPs and for sites that cannot go down. Everything since 1.3.0-Build004 in one cumulative update:

<table>
<tr>
<td width="50%" valign="top">

**🏢 [Clients and sites](#many-clients-one-rmm-that-stays-up)**<br>
Multi-tenancy: put devices under clients and sites, limit a role to its clients (the server enforces it on every
page and API), switch clients from the header, and scope API tokens, webhooks, reports and SIEM events per client.

**🛟 [High availability](#many-clients-one-rmm-that-stays-up)**<br>
A warm standby restored every hour from the encrypted self-backup, with lag alerts and a promote that a person runs.
Agents carry fallback addresses and switch on their own, checking the same pinned host key.

**🛰️ [Agent relays](#many-clients-one-rmm-that-stays-up)**<br>
One Linux agent at a remote site carries the other agents over a single outbound HTTPS link. The relay never sees
inside, and it can reach the server only as the agent account.

**🔐 Security review fixes**<br>
Every feature in this release was security reviewed before it shipped. A relay reaches the server's SSH only as the
agent account, with a key, and its service runs with one capability and no access to host keys or backups.

</td>
<td width="50%" valign="top">

**🏠 [Home Assistant, OPNsense, pfSense, UniFi and TrueNAS](#firewalls-wi-fi-and-nas-watched-like-your-servers)**<br>
Read-only integrations: versions and pending updates, gateways, devices and clients, pools and alerts, each with a
setup wizard and alerts.

**✅ [Verify Backup Now](#firewalls-wi-fi-and-nas-watched-like-your-servers)**<br>
Verify a VM's newest Proxmox Backup Server backup from the device page when it was never verified.

**📊 [Disk performance charts](#firewalls-wi-fi-and-nas-watched-like-your-servers)**<br>
The device page's Performance tab: CPU and memory history, and throughput, IOPS and latency for every disk, from
24 hours to five years.

**📚 [Documentation site](https://docs.hxrmm.app/)**<br>
Every guide in `docs/`, published as a site with a sidebar and a table of contents on every page (now at docs.hxrmm.app).

</td>
</tr>
</table>

## New in 1.3.0-Build004

The biggest HX RMM release yet. Everything since 1.1.0-Build002 in one cumulative update:

<table>
<tr>
<td width="50%" valign="top">

**🚨 [Vulnerability Intelligence](#vulnerability-intelligence-every-cve-on-every-device)**<br>
CVE scanning of every device, ranked by CISA KEV, EPSS and severity, with fix-by dates, accepted risks, detection
checks for well-known CVEs, Proxmox, Synology and Docker image coverage, and signed offline feeds.

**🧭 [Configuration checks](#vulnerability-intelligence-every-cve-on-every-device)**<br>
57 secure-configuration checks with drift alerts and a compliance view for CIS Controls v8, NIST CSF 2.0,
ISO/IEC 27001 and Cyber Essentials.

**🔒 [Security posture](#vulnerability-intelligence-every-cve-on-every-device)**<br>
Antivirus, firewall, disk encryption, Secure Boot, administrators and automatic updates on every device.

**📦 [Third-party app patching](docs/APP-UPDATES.md)**<br>
winget, Flatpak and Snap updates in Patch Center, with an app catalog that keeps Chrome, Zoom, Adobe Reader and 40
more up to date automatically, in your rings' windows.

**⚙️ [Automation workflows](#automation-that-asks-before-it-acts)**<br>
Triggers, conditions and actions that notify, tag, check and ask. They never change a device on their own.

**🔔 [Notifications and phone approvals](#automation-that-asks-before-it-acts)**<br>
E-mail, Teams, Slack, Discord, ntfy, Gotify, webhooks and browser push, with approvals from your phone.

**🧩 [REST API, webhooks and integrations](#automation-that-asks-before-it-acts)**<br>
Scoped API tokens, signed webhooks, SIEM export, Jira, ServiceNow and Zendesk tickets, Intune and Entra ID sync.

</td>
<td width="50%" valign="top">

**📈 [Uptime probes and 5-year history](#see-the-whole-network-not-just-the-agents)**<br>
Websites, ports, ping and certificates checked by the server, and metric history kept for up to five years.

**🌐 [Network discovery, SNMP and UPS](#see-the-whole-network-not-just-the-agents)**<br>
Scheduled site scans that find unmanaged devices, a network map down to the switch port, switches and printers over
SNMP v2c/v3, and UPS batteries through Network UPS Tools.

**🏷️ [Groups, tags and custom fields](docs/GROUPS.md)**<br>
Static and rule-based device groups that drive roles, reports, API tokens and automation.

**📚 [Device docs and secrets vault](#an-rmm-you-can-prove-you-can-trust)**<br>
Notes, runbooks, links and attachments per device, and an encrypted vault for script secrets.

**🧾 [Tamper-evident audit log and self-backup](#an-rmm-you-can-prove-you-can-trust)**<br>
A hash-chained record of every change, and nightly encrypted backups of the server to S3 or Synology.

**👥 [Custom roles and four-eyes approval](#an-rmm-you-can-prove-you-can-trust)**<br>
Roles scoped to device groups, a second person for risky actions, and Read-only enforced on the server.

**🖥️ [Remote access extras](docs/REMOTE-ACCESS.md)**<br>
Session recording, a consent prompt, Wake-on-LAN, multi-monitor remote desktop, OpenID Connect sign-in, and the fix
for web remote desktop with an RDP session open.

</td>
</tr>
</table>

## What it does

| | |
| --- | --- |
| 🖥️ **Dashboard** | Every enrolled device at a glance: online state, operating system, health, Sentinel alerts and notifications |
| 📊 **Performance** | CPU and memory history and per-disk throughput, IOPS and latency charts on every device page, from 24 hours to five years |
| 🧩 **Agents** | Signed Windows, Linux and macOS agents, a Windows MSI for Intune and Group Policy ([details](docs/MASS-DEPLOYMENT.md)), one-line enrollment with a Linux distribution picker (Debian, Ubuntu, RHEL, Alma, Rocky, Fedora, SUSE, Arch, Gentoo and more, [details](docs/LINUX-AGENTS.md)), automatic signed updates; Macs get the same Patch Center, Script Library and Command Center actions ([details](docs/MACOS.md)) |
| 🏷️ **Groups & tags** | Tags, static and rule-based device groups (platform, operating system, name pattern, tag, custom field), custom fields per device |
| ⚙️ **Automation** | Workflows on incidents, metric thresholds, new group members, schedules and new vulnerability findings: notify, open incidents, tag, read-only checks, approval requests and auto-fix playbooks. Nothing changes a device until an administrator approves it, or turned on auto-fix for an automatic playbook ([details](docs/AUTOMATION.md)) |
| 🛠️ **Patch Center** | Windows Update and Linux patching (APT, DNF, Zypper and pacman, [details](docs/LINUX-AGENTS.md#operating-system-updates)), plus winget, Flatpak and Snap applications (an app catalog updates common apps automatically), with rings, approvals and restarts; Custom Patching Actions around each restart (services, Portainer stacks, Docker containers, port and share checks, scripts) |
| 🔌 **Remote access** | Browser remote desktop (multi-monitor), PowerShell, SSH terminal and file transfer; Script Library (versioned scripts with typed parameters, results across devices, starter scripts); session audit; optional session recording and user consent; Wake-on-LAN |
| 🔔 **Notifications** | E-mail, Teams, ntfy, Gotify, Discord, Slack, a signed webhook and browser push to phones; per-channel severity, quiet hours, a daily digest and a test button ([details](docs/NOTIFICATIONS.md)) |
| ✅ **Approvals on your phone** | Push notifications from the installed web app; approve or decline waiting requests after a fresh two-factor code, every decision in the audit log ([details](docs/NOTIFICATIONS.md#browser-push-and-approvals)) |
| 🔒 **Security posture** | Read-only checks on every device: antivirus and signature age, firewall, disk encryption, Secure Boot, administrators and sudo rights, automatic updates |
| 🛡️ **Compliance** | Certificates, Windows Update and Linux patch state, backups |
| 🌐 **Network devices** | Switches, printers and UPS without an agent, read over SNMP v2c/v3 or ping: port, toner, battery and reachability alerts; read-only network scans from a Linux agent ([details](docs/NETWORK-DEVICES.md)) |
| 🧾 **Software inventory** | Installed packages and programs, OS update level and hardware of every device, with a fleet-wide "where is it installed?" search |
| 📦 **Software deployment & app policies** | A package library to install and remove applications with winget, Chocolatey or APT on chosen devices, policies for applications you do not allow and packages every device needs (report only, or fixed automatically), and a history of what changed between inventories ([details](docs/SOFTWARE.md)) |
| ⏳ **Asset lifecycle** | Warranty and license expiry with reminders, hardware age (from the purchase date or the firmware date), seats in use, and a yearly refresh plan with costs ([details](docs/LIFECYCLE.md)) |
| 🚨 **Vulnerability Intelligence** | Optional: CVEs from OSV.dev, Microsoft, CISA KEV and EPSS matched against the inventory on the server, ranked by exploitation and severity, with alerts and a proposed fix for each. Also covers Proxmox VE/Backup Server and Synology DSM advisories, the images on Docker hosts, and air-gapped sites through signed offline bundles |
| 📊 **Reports** | Weekly or monthly PDF and CSV reports e-mailed to you: patch compliance, vulnerabilities (open, overdue, accepted, mean time to fix), inventory, backups, security posture, uptime, warranties and licenses, and a hardware refresh plan, for every device or one device group ([details](docs/REPORTS.md)) |
| 🧩 **Enterprise integrations** | Optional: audit and security events to a SIEM (CEF or JSON over syslog), tickets in Jira, ServiceNow, Zendesk or a webhook from incidents and vulnerabilities, read-only Intune and Entra ID sync that flags unmanaged devices |
| 🧭 **Configuration checks** | 57 secure-configuration checks on Windows and Linux with drift alerts, CVE exposure and mitigation detection, and a compliance view for CIS Controls v8, NIST CSF 2.0, ISO/IEC 27001 and Cyber Essentials |
| 📋 **Policies & maintenance windows** | One policy per client, site or device group bundles alert thresholds, the patch ring and alert routing, inherited from all devices down to the group; maintenance windows (one-off, weekly or "mute now") silence alerts during planned work ([details](docs/POLICIES.md)) |
| 💾 **Endpoint file backup** | Folders and files of Windows and Linux devices on a schedule, encrypted on the device, to S3-compatible storage or a Proxmox Backup Server; keys in the secrets vault, retention, restore from the device page into a new folder or over the original ([details](docs/FILE-BACKUP.md)) |
| 💽 **Full-machine image backup** | Every partition of Windows (NTFS from a shadow copy, used clusters only) and Linux devices (LVM snapshots when there is room), encrypted on the device, to S3-compatible storage on a schedule; bare-metal restore onto the same or a new disk, or into a virtual machine disk file, with a recovery kit that also works without the server ([details](docs/IMAGE-BACKUP.md)) |
| 🚀 **Getting started checklist** | A first-run guide under Workspace › Getting started walks a new install through clients, agents, alert channels and thresholds, server and device backups, a second administrator and a trusted certificate; steps tick themselves as they are set up ([details](docs/ONBOARDING.md)) |
| 🏢 **Clients & sites** | Multi-tenancy for one server and many customers: clients and sites, roles that see only their own clients' devices on every page, a client switcher, and per-client API tokens, webhooks, reports and SIEM routing ([details](docs/CLIENTS.md)) |
| 📚 **IT documentation** | A shared knowledge base, documents per client, checklists that save every tick, and a password vault per client: encrypted passwords shown only on request, every reveal audited first, rotation reminders ([details](docs/IT-DOCS.md)) |
| 🎫 **Tickets and time** | A light service desk: tickets per client, time entries, SLA timers and a monthly billing summary per client (informational, no invoicing) ([details](docs/PSA.md)) |
| 🪟 **Client portal** | The people at each client sign in (password and authenticator app) to see their own devices and tickets, open tickets and reply; you share notes with them from the ticket ([details](docs/PORTAL.md)) |
| 📱 **Mobile app** | HX RMM on a technician's phone: devices with quick actions, alerts with acknowledge, approvals, help requests and tickets, with push; installs to the Home Screen ([details](docs/PORTAL.md#hx-rmm-mobile)) |
| 🔐 **Sign-in and roles** | Two-factor sign-in; Active Directory, Entra ID and OpenID Connect; Administrator, Read-only and custom roles scoped to device groups, with four-eyes approval ([details](docs/ROLES.md)) |
| 📈 **Uptime and history** | Website, TCP port, ping and certificate probes run by the server; metric history for up to five years ([details](docs/UPTIME-PROBES.md)) |
| 🧾 **Audit and recovery** | Tamper-evident audit log of every change, nightly encrypted self-backups with one-command restore ([audit](docs/AUDIT.md), [backups](docs/BACKUP.md)) |
| 🛟 **High availability** | A warm standby restores the nightly self-backup every hour and shows its lag; failover is a human-approved `promote`. Agents carry fallback server addresses, and a Linux agent can relay a remote site over one outbound TLS link ([details](docs/HIGH-AVAILABILITY.md)) |
| 🧰 **Remote tools** | Files, services, processes, event logs, registry and scheduled tasks on any device, from its page, without opening a session; changes can need four-eyes approval ([details](docs/DEVICE-TOOLS.md)) |
| 🔒 **Certificate Management** | Its own sidebar section: free certificates from Let's Encrypt, ZeroSSL, Google Trust Services or any ACME CA (DNS-01 with Cloudflare, Route 53, DigitalOcean or acme-dns, or HTTP-01), an internal CA for private names, CSRs for commercial CAs and imports; renewed by itself and installed on nginx, Apache, HAProxy, Postfix, Proxmox, IIS, Remote Desktop and more, with discovery, SSL scans and expiry alerts ([details](docs/SSL-AUTOMATION.md)) |
| 🦠 **Antivirus and encryption** | Microsoft Defender, ClamAV and Defender for Endpoint scans, signature updates and real-time protection from the device page; BitLocker recovery keys stored automatically and encrypted, FileVault and LUKS keys typed in, every key shown audited ([details](docs/ENDPOINT-SECURITY.md)) |
| 🙋 **HX Help for end users** | A tray app on Windows and a "Request IT help" launcher on Linux: people describe the problem, add a screenshot if they choose, and read your answers; requests land on the Help requests page with notifications, webhooks and optional tickets ([details](docs/HELP.md)) |
| 📚 **Device docs and vault** | Notes, runbooks, links and attachments on every device; an encrypted secrets vault for scripts ([docs](docs/DEVICE-DOCS.md), [vault](docs/VAULT.md)) |
| 🔗 **REST API and webhooks** | Scoped, expiring tokens that read and ask for approval; signed outbound webhooks ([details](docs/API.md)) |
| 🎚️ **Warnings & thresholds** | One settings page decides what is critical, a warning or not worth a warning, from replication and backups to disks and certificates ([details](docs/WARNINGS.md)) |
| 🧠 **Smart alerting** | Each device's learned normal per hour of the day, disk-full forecasts, one notice per problem (flapping, outage storms, related incidents, acknowledge) and auto-fix playbooks that check their own result ([details](docs/SMART-ALERTING.md)) |
| ⬆️ **Update Center** | One cumulative release: check, read the changes, install, roll back; pre-release builds for testing |
| 🧱 **Integrations** | Optional, each with its own wizard: Proxmox VE and PBS, Synology, Portainer, Docker hosts, package mirrors, UPS (NUT), and read-only Home Assistant, OPNsense, pfSense, UniFi Network and TrueNAS ([details](docs/APPLIANCES.md)) |

<p align="center">
  <img src="docs/assets/hxrmm-vulnerabilities.png" alt="Vulnerability Intelligence: every CVE on every device, ranked and ready to fix" width="100%">
</p>

## Vulnerability Intelligence: every CVE on every device

HX RMM knows every package and program on every device, and with the vulnerability feeds turned on it tells you
which CVEs affect which devices, how urgent each one is and exactly how to fix it. Matching happens **on your
server**: device names and package lists never leave it. Nothing is ever changed on a device by this feature: fixes
are proposed, and an administrator approves them in Patch Center.

<p align="center">
  <img src="docs/assets/screenshot-vulnerabilities.png" alt="The Vulnerabilities page: critical and known-exploited CVEs ranked first, with overdue and exposed badges" width="100%">
</p>

| | |
| --- | --- |
| 🧾 **Software inventory** | Every `dpkg` and `rpm` package and every Windows program, the OS update level and hardware of each device, and a fleet-wide *"where is it installed?"* search |
| 🎯 **CVE matching** | OSV.dev for Debian, Ubuntu, Alpine and Rocky/Alma, Microsoft's security updates for Windows, matched against the exact installed version |
| 🔥 **Ranked by real-world risk** | CISA Known Exploited Vulnerabilities (with ransomware use) and FIRST EPSS exploit probability push what attackers actually use to the top |
| 🛡️ **Exposed or mitigated?** | Detection checks for well-known CVEs (regreSSHion, Terrapin, CUPS, PrintNightmare, SMBGhost, the IPv6 RCE) read the device's settings and say whether the flaw is reachable or the published mitigation is in place |
| ⏱️ **Fix-by dates** | A target per level (7 days for critical by default), or CISA's due date when it is sooner; overdue findings are flagged, counted and sent in a daily reminder |
| ✍️ **Accepted risks** | Not patching yet? Record why and until when. The finding stays listed, stops alerting, and comes back when the date passes |
| 🛠️ **A proposed fix for each** | The package version or update that fixes it, the command to run, and a button to review it in Patch Center |
| 🐳 **Beyond the agents** | Proxmox VE and Backup Server, Synology DSM advisories, and the operating system packages inside every image on your Docker hosts |
| ✈️ **Air-gapped sites** | Signed offline feed bundles (Ed25519) carry the feeds on a USB drive; the server checks every file before it uses one |
| 🧭 **Configuration checks** | 57 secure-configuration checks on Windows and Linux, drift alerts when a passing check starts failing, and a compliance view for CIS Controls v8, NIST CSF 2.0, ISO/IEC 27001 and Cyber Essentials |
| 🔒 **Security posture** | Antivirus and signature age, firewall, disk encryption, Secure Boot, administrators and sudo rights, automatic updates |
| 🛡️ **HX Anti-Virus** | Real-time malware protection in the agent: known-bad hashes and hash feeds, content and behaviour rules, ransomware canaries, quarantine, scans and network isolation of a compromised device ([details](docs/ANTIVIRUS.md)) |
| 🗝️ **Local admin passwords** | A unique local administrator password on every Windows and Linux device, changed on a schedule and after it was shown, stored encrypted before the device uses it; each one shown is in the audit log first ([details](docs/LOCAL-ADMIN-PASSWORDS.md)) |
| 🔑 **Recovery keys** | BitLocker recovery passwords read from every encrypted Windows device and kept encrypted on the server, FileVault and LUKS keys typed in, a new recovery password on request; each key shown is in the audit log first ([details](docs/ENDPOINT-SECURITY.md)) |

Findings feed everything else: alerts on every notification channel, automation workflows, webhooks, SIEM export,
tickets and the scheduled vulnerability report (open, overdue, accepted, mean time to fix). See
[docs/VULNERABILITIES.md](docs/VULNERABILITIES.md), [docs/CONFIG-CHECKS.md](docs/CONFIG-CHECKS.md) and
[docs/POSTURE.md](docs/POSTURE.md).

## Certificates that renew and install themselves

Certificate Management is a section of its own in the sidebar, next to Patching. It takes a certificate from
request to every server that uses it, and keeps it there:

- **Issue from anywhere.** Let's Encrypt, ZeroSSL, Google Trust Services, SSL.com or any ACME server, validated by
  DNS (Cloudflare, Route 53, DigitalOcean, acme-dns, or by hand) for wildcards and servers that are not on the
  internet, or by HTTP on a managed web server. An internal CA covers short names and IP addresses; CSRs cover
  commercial EV and OV certificates; existing certificates are imported from PEM or PFX.
- **Install everywhere, safely.** nginx, Apache, HAProxy, lighttpd, Postfix, Dovecot, Proxmox VE and Cockpit on
  Linux are tested and reloaded, and the old files come back if the test fails. On Windows, IIS bindings, the
  Remote Desktop listener, certificate stores and PFX files.
- **Never miss a renewal.** Renewed 30 days before expiry, retried with backoff, installed again everywhere; alerts
  and webhooks when something expires, renews, installs or fails.
- **Find what you did not know about.** Discovery reads the certificates already in use on every device, and SSL
  scans check host names and ranges for trust, name, TLS versions and ciphers. One click takes a found certificate
  under management.
- **Keys stay put.** Private keys are sealed with the vault key, exported only with their own permission and
  audited before they are shown.

<p align="center">
  <img src="docs/assets/screenshot-certificates.png" alt="Certificate Management: eight managed certificates from ACME, the internal CA, a CSR and an import, with expiry, renewal and install status" width="100%">
</p>

<table>
<tr>
<td width="50%" align="center"><img src="docs/assets/screenshot-cert-detail.png" alt="One certificate opened: installed on nginx and IIS, and where it was seen"><br><sub><b>One certificate, every place it lives.</b> Installed on nginx and IIS, seen by discovery and scans.</sub></td>
<td width="50%" align="center"><img src="docs/assets/screenshot-cert-discovery.png" alt="Discovery: certificates found on Linux and Windows devices with self-signed and expiring ones flagged"><br><sub><b>Discovery.</b> Certificates in use on every device, unmanaged ones one click from managed.</sub></td>
</tr>
<tr>
<td width="50%" align="center"><img src="docs/assets/screenshot-ssl-scans.png" alt="SSL scans of a range and a host name with TLS versions, trust and problems"><br><sub><b>SSL scans.</b> Trust, name, TLS 1.0 to 1.3 and ciphers for names, addresses and ranges.</sub></td>
<td width="50%" align="center"><img src="docs/assets/screenshot-cert-setup.png" alt="Setup: an ACME account, a Cloudflare DNS provider and the internal CA"><br><sub><b>Setup.</b> ACME accounts, DNS providers and the internal CA.</sub></td>
</tr>
</table>

See [docs/SSL-AUTOMATION.md](docs/SSL-AUTOMATION.md).

<p align="center">
  <img src="docs/assets/hxrmm-clients-ha.png" alt="Many clients. One RMM that stays up: clients and sites, warm standby and agent relays" width="100%">
</p>

## Everything on every device, from one page

The device page is the centre of HX RMM now, and every list of devices leads to it. From there you can work on the
machine, deploy software, back it up and open a ticket.

<p align="center">
  <img src="docs/assets/screenshot-remote-tools.png" alt="Remote tools on a Windows device: the Files tab listing a folder with download, rename and delete buttons" width="100%">
</p>

| | |
| --- | --- |
| 🧰 **Remote tools** | Browse and change files, services, processes, event logs, the registry and scheduled tasks without opening a session. *Remote tools* looks; *Change with remote tools* downloads and changes, and can require four-eyes approval ([details](docs/DEVICE-TOOLS.md)) |
| 📦 **Software** | Every application your agents report, a package library, installs and removals with winget, Chocolatey and APT, and app policies that flag or fix devices ([details](docs/SOFTWARE.md)) |
| 📜 **Script Library 1.1** | Versions with restore, typed parameters, results across devices and starter scripts ([details](docs/SCRIPTS.md)) |
| 🛡️ **Policies and maintenance windows** | Alert thresholds, the patch ring and notifications per client, site or device group, and windows that mute alerts during planned work ([details](docs/POLICIES.md)) |
| 🧠 **Smart alerting** | Learned baselines, related alerts grouped into one incident, and auto-fix playbooks that only Administrators can turn on ([details](docs/SMART-ALERTING.md)) |
| 🎫 **Tickets, time and SLAs** | Tickets per client, time entries, response and resolution timers, and a monthly billing summary with CSV export ([details](docs/PSA.md)) |
| 💾 **File backup** | Encrypted folder backups to S3-compatible storage or Proxmox Backup Server, restored from the device page ([details](docs/FILE-BACKUP.md)) |
| 💽 **Image backup** | Full-machine images to S3 storage and bare-metal restore from a Linux live USB ([details](docs/IMAGE-BACKUP.md)) |
| 🙋 **HX Help** | An end-user help app for Windows and Linux: people ask IT for help, add a picture of their screen if they choose and read the answers; remote sessions ask for their consent ([details](docs/HELP.md)) |
| 🏷️ **Asset lifecycle** | Warranties, licences, hardware age and a refresh plan ([details](docs/LIFECYCLE.md)) |
| 🍎 **macOS agent** | Heartbeat, posture, inventory, Patch Center updates and restarts, Bash scripts as root, launchd services and processes ([details](docs/MACOS.md)) |

<p align="center">
  <img src="docs/assets/screenshot-software-deploy.png" alt="Software: deploying 7-Zip from the package library to three workstations with winget" width="100%">
</p>

<p align="center">
  <img src="docs/assets/screenshot-tickets.png" alt="Tickets & time: five tickets for two example clients with priorities, assignees and SLA timers" width="100%">
</p>

## Many clients. One RMM that stays up.

One HX RMM server can look after many customers, each seeing only its own devices, and a second server stands by
to take over if the first one is lost.

<p align="center">
  <img src="docs/assets/screenshot-clients.png" alt="The Clients & sites page with four clients, their sites and device counts, and the client switcher in the header" width="100%">
</p>

| | |
| --- | --- |
| 🏢 **Clients and sites** | Every device belongs to a client and one of its sites. Move devices one by one or a whole device group at once; new devices start in Default ([details](docs/CLIENTS.md)) |
| 🔒 **Isolation enforced by the server** | A role limited to clients sees and acts on only those clients' devices on every page, with totals and scores counted from them alone; whole-server pages are refused by the server, not just hidden |
| 🔀 **Client switcher** | Pick a client in the header and every page narrows to its devices |
| 🔗 **Per-client everything** | API tokens, webhooks, scheduled reports and SIEM routing scoped to one client |
| 🎫 **Tickets, time and SLAs** | Built-in tickets per client with time entries, response and resolution timers (round the clock or business hours, paused while waiting on the customer), and a monthly billing summary per client with contract hours and CSV export ([details](docs/PSA.md)) |
| 📚 **IT documentation per client** | Client documents, checklist runs and passwords follow the client limit of each role; shared knowledge base articles and checklists serve every client ([details](docs/IT-DOCS.md)) |
| 🛟 **Warm standby** | A second server restores the encrypted self-backup every hour, shows how far behind it is and alerts when it falls behind. Failover is a `promote` that a person runs, never automatic ([details](docs/HIGH-AVAILABILITY.md)) |
| 📇 **Fallback server addresses** | Agents carry a list of addresses and move to the standby on their own, accepting only a server with the same pinned host key |
| 🛰️ **Agent relays** | One Linux agent at a remote site carries the site's agents over a single outbound TLS link. It never sees inside the connections and reaches the server only as the agent account |

<p align="center">
  <img src="docs/assets/screenshot-high-availability.png" alt="High availability page: a healthy warm standby 41 minutes behind, two agent addresses and two agent relays" width="100%">
</p>

<p align="center">
  <img src="docs/assets/hxrmm-appliances.png" alt="Firewalls, Wi-Fi and NAS, watched like your servers: Home Assistant, OPNsense, pfSense, UniFi and TrueNAS" width="100%">
</p>

## Firewalls, Wi-Fi and NAS, watched like your servers

The boxes around your servers get the same alerts as the servers themselves. Every integration is **read-only**:
HX RMM never changes a setting, starts an update or restarts anything on them.

<p align="center">
  <img src="docs/assets/screenshot-appliances.png" alt="Integration cards for Home Assistant, OPNsense and pfSense, UniFi Network and TrueNAS with their health and alerts" width="100%">
</p>

| | |
| --- | --- |
| 🏠 **Home Assistant** | Version, pending updates, unavailable entities and low batteries, through a non-administrator user's token |
| 🧱 **OPNsense and pfSense** | Firmware version and available updates, gateway status (online, packet loss, down), and disk and memory use on pfSense |
| 📶 **UniFi Network** | Every UniFi device of every site: online or not, firmware and available updates, devices waiting for adoption, client counts |
| 🗄️ **TrueNAS** | Pool status and capacity and the active TrueNAS alerts, with a Read-only Administrator key |
| 🔐 **Safe by design** | HTTPS only, pinned self-signed certificates, least-privilege accounts and keys kept on the server, with a GUI and CLI wizard for each ([details](docs/APPLIANCES.md)) |
| 📊 **Disk performance charts** | The device page's Performance tab: CPU and memory history and throughput, IOPS and latency for every disk or all disks together |
| ✅ **Verify Backup Now** | When Proxmox Backup Server never verified a VM's newest backup, verify it from the device page ([details](docs/PROXMOX.md)) |

<p align="center">
  <img src="docs/assets/screenshot-disk-performance.png" alt="Performance tab of a device: CPU and memory over seven days, and disk throughput, IOPS and latency charts" width="100%">
</p>

<sub>Home Assistant, OPNsense, pfSense, UniFi and TrueNAS are trademarks of their respective owners. HX RMM is an
independent project, not affiliated with or endorsed by them.</sub>

<p align="center">
  <img src="docs/assets/hxrmm-automation.png" alt="Automation that asks before it acts: workflows, notifications, approvals and an API" width="100%">
</p>

## Automation that asks before it acts

Let HX RMM do the watching and the paperwork, and keep a person on every change. Workflows, the API and phone
approvals all end in the same place: a request that an administrator approves.

| | |
| --- | --- |
| ⚙️ **Workflows** | Triggers on incidents, metric thresholds, new group members, schedules and new vulnerability findings; conditions; actions that notify, open incidents, tag devices, run read-only checks and ask for approval ([details](docs/AUTOMATION.md)) |
| 🔔 **Every channel** | E-mail, Microsoft Teams, Slack, Discord, ntfy, Gotify, a signed webhook and browser push, each with its own severity, quiet hours and a daily digest ([details](docs/NOTIFICATIONS.md)) |
| 📱 **Approve from your phone** | Install the web app, get a push, and approve or decline after a fresh two-factor code. One Approvals page holds Patch Center updates, four-eyes requests and API requests |
| 👀 **Four-eyes approval** | Scripts, commands, patch installs and restarts can need a second person, per custom role and device group ([details](docs/ROLES.md)) |
| 🔗 **REST API and webhooks** | `/api/v1` with scoped, expiring tokens that can read and ask, never change; signed outbound webhooks for incidents, findings and patch runs ([details](docs/API.md)) |
| 🏢 **Enterprise integrations** | SIEM export over syslog (CEF or JSON) with the audit chain hash, tickets in Jira, ServiceNow, Zendesk or a webhook, and read-only Intune and Entra ID sync that flags unmanaged devices ([details](docs/ENTERPRISE-INTEGRATIONS.md)) |
| 📊 **Client reports** | A branded monthly PDF for every client (your logo, colours and cover page) on health, patching, backups and tickets, e-mailed to each client's contacts; and weekly or monthly PDF and CSV reports on vulnerabilities, inventory, posture, uptime, warranties and licenses, and hardware refresh planning ([details](docs/REPORTS.md)) |

<p align="center">
  <img src="docs/assets/hxrmm-monitoring.png" alt="See the whole network, not just the agents: uptime probes, SNMP, UPS and five years of history" width="100%">
</p>

## See the whole network, not just the agents

| | |
| --- | --- |
| 📡 **Uptime probes** | Websites (status code, text and certificate), TCP ports, ping and TLS certificates, checked by the server every 30 seconds, no agent needed ([details](docs/UPTIME-PROBES.md)) |
| 📈 **Five years of history** | Every sample at 1-minute resolution, folded into hourly and daily averages and kept for up to five years, all adjustable |
| 🔍 **Network discovery** | Scheduled, read-only scans of each site's subnets from one of its Linux agents list the devices without an agent, and a network map shows gateways, subnets, switches (LLDP) and the switch port each device is on ([details](docs/NETWORK-DISCOVERY.md)) |
| 🖧 **SNMP v2c and v3** | Switch ports, printer toner and faults, and reachability for devices that cannot run an agent |
| 🔋 **UPS through NUT** | Power and battery status, runtime and load from any Network UPS Tools server, notifications, and an ordered shutdown plan when the power stays out ([details](docs/INTEGRATIONS.md#ups-network-ups-tools)) |
| 🗂️ **Groups, tags and custom fields** | Static and rule-based device groups (platform, OS, name, tag, custom field) that scope roles, reports, API tokens and workflows ([details](docs/GROUPS.md)) |
| 🎚️ **Cluster & replication warnings** | Choose what is critical, a warning or not worth a warning: replication age, HA guests without a job, backups, certificates, disks and more ([details](docs/WARNINGS.md)) |

<p align="center">
  <img src="docs/assets/hxrmm-trust.png" alt="An RMM you can prove you can trust: audit log, roles, vault and self-backup" width="100%">
</p>

## An RMM you can prove you can trust

An RMM can reach every machine you own, so HX RMM records everything it does and lets you check that record.

| | |
| --- | --- |
| 🧾 **Tamper-evident audit log** | Every change by every service in one place: who, from which workstation, what, on which device, with what result. Each record carries the SHA-256 of the one before it, and **Check integrity** proves nothing was changed or removed ([details](docs/AUDIT.md)) |
| 👥 **Custom roles** | Tick the permissions, limit them to device groups, and add four-eyes approval. Read-only is enforced on the server by every service, not just hidden in the browser ([details](docs/ROLES.md)) |
| 🔐 **Secrets vault** | Passwords and keys for scripts, encrypted on the server, handed only to the run that names them and masked in the output ([details](docs/VAULT.md)) |
| 📚 **Device documentation** | Notes, runbooks with checklists, links and attachments next to each device's health and remote access ([details](docs/DEVICE-DOCS.md)) |
| 💾 **Self-backup and restore** | One encrypted archive every night with everything a replacement server needs, copied to S3 or a Synology share; agents keep working after a restore ([details](docs/BACKUP.md)) |
| 🎥 **Accountable remote access** | Session recording with a built-in player, a consent prompt for the person at the device, Wake-on-LAN through a neighbouring agent, and multi-monitor remote desktop ([details](docs/REMOTE-ACCESS.md)) |

<p align="center">
  <img src="docs/assets/hxrmm-proxmox.png" alt="An RMM with deep integrations to Proxmox" width="100%">
</p>

## An RMM with deep integrations to Proxmox

<img align="right" width="96" alt="Proxmox" src="docs/assets/proxmox.svg">

Most RMMs stop at the guest operating system. HX RMM also knows the Proxmox VE cluster and the Proxmox Backup
Server underneath, so patching, backups and maintenance work from the same page as the machine you manage. Connect
it once from **Administration › Proxmox** with one API token for Proxmox VE and one read-only token for PBS. Each
token has exactly the privileges the features need.

| | |
| --- | --- |
| 🗂️ **Virtualization overview** | Nodes, cluster quorum, HA groups, replication, ZFS pools and live node graphs |
| 💽 **VM card on every device** | Every agent that runs as a Proxmox VM shows its VM: status, snapshots and recent backups |
| 📸 **Snapshots** | Take, delete or delete all; an automatic snapshot before patching, cleaned up afterwards; open-snapshot badges in All Devices |
| 💾 **Backups** | *Backup now* to Proxmox Backup Server, recent backups per VM, *Verify Backup Now* for a backup PBS never verified, backup compliance for every VM and container |
| 🚀 **Install Agent** | Lists Proxmox VMs without the HX agent and installs it through the QEMU guest agent, no SSH needed |
| 🩺 **Health & recommendations** | Checks every node's addresses, DNS, /etc/hosts, quorum and corosync links, time, certificates, repositories, failover capacity, HA, ZFS and backup coverage, and says how to fix each finding |
| 🌐 **Networks & VLANs** | Every bridge and VLAN with labels, which guest NIC is on which network, and a UniFi cross-check |
| 🏗️ **Proxmox management** | Create and destroy ZFS pools, create and delete VLAN networks (SDN), and cluster wizards with pre-flight checks. A separate management token, typed confirmations and optional four-eyes approval |
| 🔄 **Rolling node maintenance** | Updates and restarts the nodes one at a time while live migration keeps the guests running, with HA maintenance mode, your own steps before and after each restart, a weekly schedule and notices |

<p align="center">
  <img src="docs/assets/screenshot-proxmox-health.png" alt="Proxmox Health & recommendations: a health score, three nodes and checks grouped by area" width="100%">
</p>

See [docs/PROXMOX.md](docs/PROXMOX.md) for the setup, the token privileges and how node maintenance works. Proxmox
is optional: the core never needs it.

<sub>Proxmox is a trademark of Proxmox Server Solutions GmbH. HX RMM is an independent project, not affiliated
with or endorsed by Proxmox Server Solutions GmbH. The Proxmox logo comes from [Simple Icons](https://simpleicons.org) (CC0).</sub>

<p align="center">
  <img src="docs/assets/hxrmm-directory.png" alt="HX RMM sign-in with Active Directory and Microsoft Entra ID accounts" width="100%">
</p>

## Sign in with Active Directory and Entra ID

People sign in to HX RMM with the account they already have: their on-premises Active Directory account, their
Microsoft Entra ID account, an account at any OpenID Connect provider (authentik, Keycloak, Okta and others), or a
local account. Their role comes from their directory groups at every sign-in, so
access follows the directory. Set it up on the **Active Directory**, **Entra ID** and **OpenID Connect** tabs of the **Users** page:
each is a step-by-step wizard with a GUI and a CLI way to do every step on the directory or provider side.

| | |
| --- | --- |
| 🏢 **Active Directory** | LDAPS or StartTLS only, one read-only service account, nested groups; `name`, `DOMAIN\name` or `name@domain`, then the HX RMM authenticator code |
| ☁️ **Entra ID** | *Sign in with Microsoft* through OpenID Connect with PKCE; roles from groups or app roles; multifactor stays with Entra ID Conditional Access |
| 🔑 **OpenID Connect** | *Sign in with authentik, Keycloak, Okta* or any other OpenID Connect provider; one group claim gives the role; signed tokens checked against the provider's keys |
| 👥 **Roles from groups** | **Administrator** can do everything; **Read-only** sees every page but cannot run commands, open remote sessions, install updates or change settings; **custom roles** allow exactly what you tick, on the device groups you choose |
| 🧯 **Break-glass** | Local accounts always keep working, and the last local administrator can be neither disabled nor demoted |

<p align="center">
  <img src="docs/assets/directory-users.png" alt="The Users page with a local administrator and two Active Directory accounts, one Administrator and one Read-only" width="100%">
</p>

See [docs/DIRECTORY.md](docs/DIRECTORY.md) for both wizards, the group mapping and the break-glass commands.

<sub>Microsoft, Active Directory and Microsoft Entra are trademarks of the Microsoft group of companies. HX RMM is
an independent project, not affiliated with or endorsed by Microsoft. HX RMM works with these products; no
Microsoft logos are used.</sub>

## Screenshots

<p align="center">
  <img src="docs/assets/screenshot-vulnerabilities.png" alt="Vulnerabilities: CVEs ranked by known exploitation, EPSS and severity" width="100%"><br>
  <sub><b>Vulnerabilities.</b> Every CVE on every device, known-exploited and overdue findings first.</sub>
</p>

<table>
<tr>
<td width="50%" align="center"><img src="docs/assets/screenshot-cve-details.png" alt="One CVE opened: CISA KEV facts, proposed fix and the affected devices with exposure and fix-by date"><br><sub><b>CVE details.</b> CISA KEV and EPSS facts, the proposed fix, exposure and fix-by date per device.</sub></td>
<td width="50%" align="center"><img src="docs/assets/screenshot-containers-nas.png" alt="Container images on Docker hosts and a Synology NAS checked for vulnerabilities, with accepted risks"><br><sub><b>Beyond the agents.</b> Docker images, Synology DSM, accepted risks and resolved findings.</sub></td>
</tr>
<tr>
<td width="50%" align="center"><img src="docs/assets/screenshot-software-inventory.png" alt="Software inventory with a fleet-wide search for openssl"><br><sub><b>Software inventory.</b> "Where is it installed?" across every device.</sub></td>
<td width="50%" align="center"><img src="docs/assets/screenshot-config-checks.png" alt="Configuration checks with a failing SSH check opened"><br><sub><b>Configuration checks.</b> 57 checks, how to fix each one, drift alerts.</sub></td>
</tr>
<tr>
<td width="50%" align="center"><img src="docs/assets/screenshot-security-posture.png" alt="Security posture of every device: antivirus, firewall, disk encryption, Secure Boot, administrators and automatic updates"><br><sub><b>Security posture.</b> What protects each device, and what to fix.</sub></td>
<td width="50%" align="center"><img src="docs/assets/screenshot-clients.png" alt="Clients & sites page with four clients and their sites"><br><sub><b>New: Clients &amp; sites.</b> Many customers on one server, each seeing only its own devices.</sub></td>
</tr>
<tr>
<td width="50%" align="center"><img src="docs/assets/screenshot-high-availability.png" alt="High availability page with a healthy warm standby and two agent relays"><br><sub><b>New: High availability.</b> A warm standby, fallback addresses and relays for remote sites.</sub></td>
<td width="50%" align="center"><img src="docs/assets/screenshot-appliances.png" alt="Home Assistant, OPNsense, UniFi and TrueNAS integration cards"><br><sub><b>New: Appliances.</b> Home Assistant, OPNsense, pfSense, UniFi and TrueNAS, read-only.</sub></td>
</tr>
</table>

<p align="center">
  <img src="docs/assets/screenshot-disk-performance.png" alt="Performance tab with CPU, memory and disk performance charts" width="100%"><br>
  <sub><b>New: Performance tab.</b> CPU and memory history, and throughput, IOPS and latency for every disk.</sub>
</p>

<sub>Screenshots use sample data with example names (FS01, WEB01, 192.0.2.0/24). More screenshots of automation,
reports and the audit log are in the guides.</sub>

## Layout

```
installer/           install.sh (Debian 13) and provision.py
src/common/          hxsettings.py: the one place that reads /etc/hxrmm/rmm.json
src/setup/           first-run setup wizard and the Nginx Proxy Manager client
src/ops/             dashboard API, collector, web UI, agent fleet, Sentinel, software inventory and vulnerabilities
src/identity/        sign-in service
src/command/         command service and Patch Center
src/remote/         remote access broker and Script Library
src/update-center/   self-update service
src/agent-release/   agent sources (with placeholders), payload renderer and release server
src/licensing/       the license module (hxrmm-license) and Administration › License
src/proxmox/         optional Proxmox integration
src/mirror-status/   optional package mirror status service
packaging/           systemd units, helper commands, Nginx Proxy Manager templates
tools/               repository checks (lab-data guard), release versions (release.py) and the release builder
tests/               unit tests
docs/                architecture, roadmap, porting rules
```

## Settings

Every service reads `/etc/hxrmm/rmm.json` through `src/common/hxsettings.py`. The setup wizard writes it, for
example:

```json
{
  "ops_url": "https://rmm.example.com",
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
- [Getting started: the first-run checklist](docs/ONBOARDING.md)
- [Licensing: device limits, trial, offline license, what is sent](docs/LICENSING.md)
- [Linux agents: supported distributions](docs/LINUX-AGENTS.md)
- [Mass deployment of the Windows agent: MSI, Intune and Group Policy](docs/MASS-DEPLOYMENT.md)
- [Testing on a throwaway VM](docs/TESTING-VM.md)
- [Device groups, tags and custom fields](docs/GROUPS.md)
- [REST API and webhooks](docs/API.md)
- [Automation workflows](docs/AUTOMATION.md)
- [Policies and maintenance windows](docs/POLICIES.md)
- [Remote tools: files, services, processes, event logs, registry and scheduled tasks](docs/DEVICE-TOOLS.md)
- [Smart alerting](docs/SMART-ALERTING.md)
- [Device documentation: notes, runbooks, links and attachments](docs/DEVICE-DOCS.md)
- [HX Help: the end-user app, help requests and the self-service portal](docs/HELP.md)
- [Secrets vault for scripts](docs/VAULT.md)
- [Endpoint file backup](docs/FILE-BACKUP.md)
- [Full-machine image backup and bare-metal restore](docs/IMAGE-BACKUP.md)
- [Roles, permissions and four-eyes approval](docs/ROLES.md)
- [Remote access: terminal, desktop, files, scripts, recording, consent and Wake-on-LAN](docs/REMOTE-ACCESS.md)
- [Protection & compliance: certificates and patch state](docs/COMPLIANCE.md)
- [Uptime probes and metric history](docs/UPTIME-PROBES.md)
- [Network devices: SNMP monitoring and network scans](docs/NETWORK-DEVICES.md)
- [Network discovery: unmanaged devices and the network map](docs/NETWORK-DISCOVERY.md)
- [Security posture: antivirus, firewall, encryption, Secure Boot and administrators](docs/POSTURE.md)
- [Antivirus and disk encryption: scans, signatures and recovery keys](docs/ENDPOINT-SECURITY.md)
- [HX Anti-Virus: real-time protection, quarantine and isolation in the agent](docs/ANTIVIRUS.md)
- [Local admin passwords: a unique, rotated administrator password per device](docs/LOCAL-ADMIN-PASSWORDS.md)
- [Custom Patching Actions: steps before and after a restart](docs/PATCHING-ACTIONS.md)
- [Software inventory and Vulnerability Intelligence](docs/VULNERABILITIES.md)
- [Software deployment, package library and app policies](docs/SOFTWARE.md)
- [Asset lifecycle: warranties, licenses, hardware age and refresh planning](docs/LIFECYCLE.md)
- [Configuration checks and compliance view](docs/CONFIG-CHECKS.md)
- [Clients and sites (multi-tenancy)](docs/CLIENTS.md)
- [Tickets, time and SLAs](docs/PSA.md)
- [Client portal and mobile app](docs/PORTAL.md)
- [IT documentation: knowledge base, client documents, checklists and passwords](docs/IT-DOCS.md)
- [High availability: warm standby, fallback servers and agent relays](docs/HIGH-AVAILABILITY.md)
- [Scheduled PDF and CSV reports](docs/REPORTS.md)
- [Integrations: Portainer, Docker hosts, Synology, package mirror and UPS wizards, templates](docs/INTEGRATIONS.md)
- [Home Assistant, OPNsense and pfSense, UniFi Network and TrueNAS](docs/APPLIANCES.md)
- [VMware vSphere (vCenter)](docs/VMWARE.md)
- [Microsoft Hyper-V](docs/HYPERV.md)
- [Microsoft 365 tenant health](docs/M365.md)
- [Proxmox VE and Proxmox Backup Server](docs/PROXMOX.md)
- [Application directory: editor, icon library and logo licensing](docs/APP-DIRECTORY.md)
- [Third-party application updates: winget, Flatpak and Snap](docs/APP-UPDATES.md)
- [Certificate Management: SSL/TLS issuing, renewal, installation, discovery and scans](docs/SSL-AUTOMATION.md)
- [Use a trusted certificate (Let's Encrypt with HTTP or Cloudflare DNS, or your own)](docs/CERTIFICATES.md)
- [Cloudflare Tunnel: reach HX RMM from the internet without opening a port](docs/CLOUDFLARE-TUNNEL.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Roadmap](docs/ROADMAP.md)
- [Releases and updates](docs/RELEASES.md)

## Licence

HX RMM is source-available under the [PolyForm Noncommercial License 1.0.0](LICENSE). It is free to use, copy,
modify and share for any **non-commercial** purpose: personal use, home labs, study and research, charities,
schools and public bodies. Commercial use (for example running it for paying customers or inside a business) needs
a separate licence from the authors: see [hxrmm.app/pricing](https://hxrmm.app/pricing.html) or [contact
sales](https://hxrmm.app/support.html#sales). Product logos in the application directory belong to their owners; see [docs/APP-DIRECTORY.md](docs/APP-DIRECTORY.md).
