# HyperX RMM changelog

Every release is cumulative: it carries every component, and installing it brings all of them up to date. Each
entry lists what changed since the release before it. Component versions are in RELEASE.json and in Update Center.

## 1.6.0-Build007 — 2026-12-17

- Antivirus and disk encryption on the device page's Security tab: Microsoft Defender details and detections, quick
  and full scans, signature updates, real-time protection and threat removal on Windows; ClamAV and Microsoft
  Defender for Endpoint scans and updates on Linux. No agent update needed.
- Recovery keys: BitLocker recovery passwords read from every encrypted Windows device and stored encrypted with the
  vault key, checked again weekly; a new recovery password on request (stored before the old one is removed);
  FileVault, LUKS and other keys typed in. Security > Recovery keys lists them across devices. Each key shown is
  written to the audit log first. New permissions: Antivirus and encryption, Antivirus and encryption actions and Show
  recovery keys (the last two can need four-eyes approval); only Administrators delete keys.

## 1.5.0-Build006 — 2026-12-17

- RMM layout: device-centric navigation, a device hub with tabs, one Alerts page and a dashboard by client.
- Remote tools on the device page: files, services, processes, event logs, the registry and scheduled tasks, without
  opening a session, with separate look and change permissions and optional four-eyes approval.
- Script Library 1.1: versioned scripts with restore, typed parameters, results across devices and starter scripts.
- Software: a package library, app deployment with winget, Chocolatey and APT, and app policies.
- Policies and maintenance windows; smart alerting with learned baselines, alert grouping and auto-fix playbooks.
- Tickets, time and SLAs: built-in tickets per client, SLA timers and a billing summary.
- Asset lifecycle: warranties, licences, hardware age and refresh planning.
- HyperX Help: an end-user help app on Windows and Linux, a help portal and session consent.
- Endpoint file backup to S3-compatible storage or Proxmox Backup Server, with restore from the device page.
- Proxmox: health checks, cluster recommendations and ZFS monitoring; Networks & VLANs with labels, guest NIC
  identification and a UniFi cross-check; management of ZFS pools, VLAN networks (SDN) and cluster wizards with a
  separate management token and four-eyes approval.
- Read-only integrations: VMware vSphere (vCenter), Hyper-V hosts through the Windows agent, and Microsoft 365
  tenant health (licences, MFA, risky sign-ins).
- macOS agent (read only): heartbeat, posture, inventory and update scan, with a signed installer and LaunchDaemons.
- Security review fixes: file restore never writes through a link planted in the destination (Linux and Windows);
  only Administrators save auto-fix playbooks or turn auto-fix on; the macOS agent runs only a root-owned Python
  (python.org or Apple's), never Homebrew's; Remote tools file downloads need Change with remote tools, the SAM and
  SECURITY registry hives are refused, and the help app's folder is fenced off like the agent's.
- Agents: update number 1.4.0 (Hyper-V, macOS, asset lifecycle and the help app). Agents on 1.0.0 to 1.3.0 keep
  working until they update themselves, within a few minutes of the install.

## 1.4.0-Build005 — 2026-12-16

- Clients and sites (multi-tenancy): roles limited to clients with isolation enforced by the server, a client
  switcher, and client-scoped API tokens, webhooks, reports and SIEM routing.
- High availability: a warm standby restored hourly from the self-backup with lag alerts and a promote command run
  by a person, fallback server addresses for agents, and agent relays for remote sites.
- Read-only integrations with alerts: Home Assistant, OPNsense, pfSense, UniFi Network and TrueNAS.
- Proxmox: Verify Backup Now for a VM's newest backup that Proxmox Backup Server never verified.
- Device page Performance tab: CPU and memory history and disk throughput, IOPS and latency charts.
- Documentation site on GitHub Pages, built from docs/.
- Security review fixes: an agent relay now reaches the server's SSH only as the agent account, with a key (the
  installer adds an sshd drop-in for 127.0.0.2, and the relay hub refuses links without it); hxrelay.service runs
  with one capability and no access to host keys, the broker key or backups.
- Agents: update number 1.3.0 (fallback server list, site relay). Agents on 1.0.0 to 1.2.0 keep working until they
  update themselves, within a few minutes of the install.

## 1.3.0-Build004 — 2026-12-16

- Carries everything from the 1.2.0-Build003 pre-release: web remote desktop fix with an RDP session open, software
  inventory and Vulnerability Intelligence, third-party application patching, Cluster & replication and warning
  thresholds, uptime probes and longer metric history, OpenID Connect sign-in, security posture, notification
  channels, self-backup and restore, audit log, device groups/tags/custom fields, Read-only view, UPS monitoring.
- REST API (/api/v1) with scoped, expiring tokens that read and ask for approval; signed outbound webhooks.
- Custom roles scoped to device groups, and four-eyes approval for scripts, commands, patch installs and restarts.
- Automation workflows (triggers, conditions, notify, tag, checks, approval requests; never change a device alone).
- Scheduled PDF and CSV reports by e-mail.
- Browser push alerts and phone approvals with a two-factor step-up; one Approvals page for Patch Center updates,
  four-eyes requests and REST API requests.
- Device documentation (notes, runbooks, links, attachments) and an encrypted secrets vault for scripts.
- Remote access extras: session recording and player, consent prompt for the signed-in user, Wake-on-LAN,
  multi-monitor remote desktop.
- Enterprise integrations: SIEM export, ticketing (Jira, ServiceNow, Zendesk, webhook), read-only Intune and Entra ID.
- Network devices: SNMP v2c/v3 monitoring and read-only network scans from a Linux agent.
- Vulnerability coverage for Proxmox VE, Synology DSM and Docker images; signed offline feed bundles.
- Configuration checks: CVE detection templates, 57 baseline checks with drift alerts, compliance view.
- Security review fixes: only Administrators save scripts that read vault secrets; patching actions need Edit
  scripts; a saved password, token or SNMP community is no longer kept when its server address or account changes;
  browser CSV exports escape spreadsheet formulas.
- Agents: update number 1.2.0 (configuration facts, network scans, Wake-on-LAN, consent prompt). Agents on 1.0.0
  and 1.1.0 keep working until they update themselves, within a few minutes of the install.

## 1.1.0-Build002 — 2026-12-16

- Settings → Networks: change the administrator and agent networks from the dashboard. Saving updates every
  settings file and the Nginx Proxy Manager proxy rules together and restarts the services. A change that would lock
  out the browser making it is refused.
- `hyperx-rmm-networks show|set` on the server does the same from the console and fixes a lockout.
- Setup wizard: the network of the computer running the wizard is filled in as an administrator network, and setup
  refuses administrator networks that would shut that computer out.

## 1.0.0-Build001 — 2026-12-16

First HyperX RMM release. Every component starts at 1.0.0-Build001.

- Dashboard, Sentinel health checks and notifications, All Devices with operating system, compliance page.
- Sign-in with two-factor codes, Administrator and Read-only roles, Active Directory and Entra ID sign-in.
- Windows and Linux agents: shell, remote desktop, file transfer, SSH terminal, patching, enrollment wizard.
- Patch Center with rings, Custom Patching Actions with Portainer and Docker steps, Script Library, session audit.
- Optional integrations, each with its own wizard: Proxmox VE and Proxmox Backup Server (snapshots, backups,
  rolling node maintenance), Synology, Portainer, Docker hosts, package mirror.
- Update Center installs one cumulative HyperX RMM release: check for updates, read the changes, install, roll back.
  Pre-release builds can be installed from a small pre-release section for testing.
