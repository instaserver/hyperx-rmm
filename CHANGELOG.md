# HX RMM changelog

Every release is cumulative: it carries every component, and installing it brings all of them up to date. Each
entry lists what changed since the release before it. Component versions are in RELEASE.json and in Update Center.

## 2.1.0-Build020 — 2026-12-19

- **Sign in with a passkey alone.** The sign-in page has a Sign in with a passkey button, and the Username box offers
  saved passkeys where the browser supports it. The passkey must verify you (fingerprint, face or PIN), so it is still
  two factors. Local accounts only; Active Directory accounts enter their password first. Passkeys added before this
  release may need to be added again to sign in without the password (see the Without password column).
- **Account security page.** Your name at the top right › Security: up to five authenticator apps, passkeys and
  security keys (YubiKey and similar), recovery codes, your password, and sign out everywhere else. Sign out moved into
  the same menu.
- **Faster starts.** The collector reuses its Nginx Proxy Manager sign-in instead of signing in twice every 15 seconds,
  Python is precompiled at install, and the dashboard fills in sooner after a reboot.
- Certificate Management: with no DNS provider set up, the New certificate form now shows that DNS-01 validation is
  available once you add one on the Setup page. The roadmap has an After 2.0 section.
- New one-line installer: `curl -fsSL https://releases.hxrmm.app/install.sh | sh` installs the newest signed release.

## 2.0.3-Build019 — 2026-12-19

- The console header says HX RMM; it still read "HYPERX RMM". The Windows deployment wizard's example share and
  folders are now `HXRMM$`, `D:\Deploy\HXRMM` and `C:\HXRMM`.

## 2.0.2-Build018 — 2026-12-19

- Fix: a Windows agent that moved from HyperX RMM 1.x kept the old "HyperX Agent Heartbeat" task and the
  C:\ProgramData\HyperXAgent folder. The move stopped its own task before removing it, which ended the move early.
  The new heartbeat now removes the old task and then the old folder, which also cleans up agents that already moved.
- Agent update 2.0.2.

## 2.0.1-Build017 — 2026-12-19

- Fix: agent enrollment and agent updates through Nginx Proxy Manager failed ("Enrollment could not be turned on",
  curl "Unsupported response code"). Since 1.11, the agent download service sent its HTTP headers only for the Windows
  MSI, so release.json and the install scripts went out without any. Every file now has a complete response. Servers
  on 1.11 or 1.12 get the fix when they upgrade, and their agents then update as usual.
- Fix: on Debian 13 the REST API (hxapi) did not start, so a fresh install stopped at "Start the services" with "Not
  running: API". Its service runs as a user named hxapi, and systemd refused that name because only a group had it.
  The installer now creates the hxapi system user, so upgrading also fixes a server where the API was not running.
- Agent update 2.0.1.

## 2.0.0-Build016 — 2026-12-19

- HyperX RMM is now HX RMM. The console, documents, server and agents all use the new name. Upgrading from 1.12
  moves the server in place: `/opt|/etc|/var/lib/hyperx-rmm` become `hxrmm`, services and commands are `hxrmm-*`
  (for example `hxrmm-upgrade`), and the old paths stay as links. Settings, devices, users and keys are kept.
- Agents move themselves at their next update (agent update 2.0.0): Linux to `/opt/hxagent`, macOS labels
  `app.hxrmm.agent.*`, Windows to `C:\ProgramData\HXAgent` with tasks named "HX Agent …" and `HX-Agent.msi` (the
  same MSI upgrade code, so Intune and Group Policy deployments carry on). Nothing needs to be redeployed.
- Licensing: HX RMM runs under a license from license.hxrmm.app. A new server starts a 30-day trial for 100
  devices, then the free tier (50 devices) applies unless a key is entered under Administration › License. The
  daily check-in sends only the key, instance id, version and device count. Enrolled devices are never cut off.
- Releases come from the signed HX RMM release feed at releases.hxrmm.app; the install command downloads from there.
- Webhooks send `X-HX-Event`, `X-HX-Delivery`, `X-HX-Timestamp` and `X-HX-Signature`, plus the old `X-HyperX-*`
  copies so existing receivers keep working.
- One server holds up to 2,000 agents: the command channel has a slot for every agent, and waiting agents share
  one queue read. docs/INSTALL.md lists the server size by device count.

## 1.12.0-Build015 — 2026-12-19

- File backup: restore files or folders from one device's backup onto another enrolled agent with the same operating
  system. On the device page › Backup › Restore…, pick the device under **Restore onto**. The device the backup came
  from does not have to be online, so files can be recovered from a computer that is broken or already replaced. It
  needs the File backup permission on both devices; the run shows on the receiving device as "(backup of NAME)" and
  the audit log records `filebackup.restore_to` (docs/FILE-BACKUP.md).
- Console look 4.0: a light theme for every console page, next to the dark one (still the default). A sun/moon
  button in the header and a Theme choice under Settings › Appearance pick Dark, Light or System; the choice is kept
  in the browser. The light stylesheets are generated from the dark ones by tools/build_theme.py. Shared polish in
  both themes: one header card per page, consistent buttons, fields, tables, empty states and wizard step bars.
- Cloudflare Tunnel (Integrations › Cloudflare Tunnel): open the dashboard and the client portal to the internet
  without opening a port, for everyone or only for people Cloudflare Access lets in. A wizard installs cloudflared,
  keeps the tunnel token on the server (root only) and updates Nginx Proxy Manager. Cloudflare requests are accepted
  only from cloudflared on the server; behind Cloudflare Access every service checks the Access token on every
  request. Agent downloads, updates and relays never use the tunnel. Off until turned on; `hyperx-rmm-tunnel` on the
  server does the same (docs/CLOUDFLARE-TUNNEL.md).
- Certificates: about 20 ACME certificate authorities to choose from, grouped as free, commercial, your own server
  and testing: Let's Encrypt, Google Trust Services (and its staging), ZeroSSL, SSL.com (RSA and ECDSA), Actalis,
  LiteSSL, FreeSSL.cn, DigiCert (US, EU, Japan or your own URL), Sectigo DV, OV and EV, InCommon, GlobalSign Atlas,
  Telia, HARICA, SwissSign, Amazon Trust Services (AWS Certificate Manager), step-ca, HashiCorp Vault or OpenBao,
  EJBCA and Caddy, or any other ACME server. The form says which CAs need External Account Binding and where to find
  it, and checks that a per-customer URL belongs to the CA chosen.
- Certificates: Windows Server CA (Active Directory Certificate Services) as a certificate source. A domain-joined
  Windows device with the HyperX agent sends the request with your template (the key stays on the server); requests
  that need a CA manager's approval wait and are picked up when issued; Find lists the CAs of the domain. Details:
  docs/SSL-AUTOMATION.md.
- Certificates: a certificate valid for less time than its renew days renews when a third of its life is left
  instead of right away.
- Update Center also checks the signed HX RMM release feed at releases.hxrmm.app, so servers can update after GitHub
  releases end. The upgrade accepts hxrmm-<version> archives as well.

## 1.11.0-Build014 — 2026-12-19

- Agents: a Windows MSI for mass deployment. The server builds `HyperX-Agent.msi` (with `wixl`) every time it
  publishes agents. It installs silently as SYSTEM, leaves computers that already run the agent as they are, logs to
  `C:\Windows\Temp\HyperX-Agent-Setup.log`, and removes the agent when it is uninstalled (never when a newer MSI
  replaces it). Details: docs/MASS-DEPLOYMENT.md.
- Add a device: a second mode, Many Windows computers, with a four-step wizard for Microsoft Intune (line-of-business
  or Win32 app), Group Policy (share, GPO and package, with your names filled in) or any msiexec tool, and a live view
  of the computers as they enroll. The MSI downloads through sign-in (Settings permission, audited) and its SHA-256 is
  checked in the browser.
- Server: installs the `wixl` package; Update Center adds it on upgrade.
- Agent update 1.9.1 (no behavior change; the release carries the MSI).

## 1.10.0-Build013 — 2026-12-19

- Sign-in: passkeys (WebAuthn) as the second factor, next to authenticator codes. Users add and remove their own
  passkeys on Administration › Users; resetting a user's two-factor sign-in removes them too. Details: docs/SIGN-IN.md.
- Linux devices: the terminal, scripts and device tools now run through the agent, so servers with
  `PermitRootLogin no` work without root SSH logins. Agents update on their own (agent update 1.9.0).
- Patching and vulnerabilities: Gentoo patching, pacman and Portage software inventory, and CVE matching for RHEL,
  SLES and openSUSE. A device that vulnerability matching cannot check now says so instead of showing zero CVEs. Each
  vulnerability feed keeps its last good read and warns once when it is a day out of date.
- All devices: select devices to tag them, add them to a group, run a script, hand them to Patch management or export
  CSV; saved views.
- Automation: server events start workflows, a workflow can open a ticket, and workflows can start from a template.
- Approvals: approve or decline several requests at once after one code.
- Alerts: acknowledge with a note and an optional snooze that ends by itself.
- Notifications: Pushover and Matrix channels, a test message of each severity through the routing, and an on-call
  rota that pages the person on call (docs/NOTIFICATIONS.md).
- Network devices: an optional SNMP trap receiver (v1 and v2c, informs acknowledged), off until turned on
  (docs/NETWORK-DEVICES.md).
- Reports: a report builder for custom device reports, which can be scheduled and downloaded like the built-in ones
  (docs/REPORTS.md).
- Tickets: canned replies and merging a duplicate into another ticket. Help requests open a ticket on Workspace ›
  Tickets without a ticketing integration.
- Certificates: Hetzner (Console DNS), deSEC, Azure DNS and RFC 2136 (TSIG) as ACME DNS providers.
- Integrations: restart, start or stop a Docker container, with four-eyes approval (docs/INTEGRATIONS.md).
- Uptime probes: DNS name probes, optionally with the addresses the name must resolve to.
- Audit log: a daily hash chain check with a critical notice when the chain is broken.
- Webhooks: retry a failed delivery, or every failed delivery of a receiver.
- REST API: an OpenAPI 3.1 description at /api/v1/openapi.json (also docs/openapi.json) and a small read-only Python
  client, tools/hxrmm_api.py.
- Settings: Ctrl K finds settings as well as pages; Administration › Settings lists them, and a new Data kept on this
  server page shows disk used per kind, how long it is kept and where to change it.
- Dashboard: every page has one header card (a test now enforces it), and pages and docs use the sidebar's menu
  names.

## 1.9.1-Build012 — 2026-12-18

- Security: on Windows, secrets no longer appear in PowerShell script text, where Script Block Logging (event 4104)
  would copy them into the event log. That covered new local admin passwords, secrets-vault values used by scripts,
  endpoint file and image backup keys, and certificate installs (the PFX and its password). Each run now has the
  device make a one-time RSA key; the server sends the values encrypted to it (RSA-OAEP and AES-256) as input lines,
  and they reach only the script's own process as environment variables, cleared from the runner at once. Every
  Windows device tool (files, registry, services and the rest) takes its arguments the same way. Agents need no
  update. Linux and macOS were not affected: their scripts arrive as input, which no log records. If Script Block
  Logging was on for your Windows devices, change the local admin passwords (Security › Local admin passwords,
  **Change now**) and the vault secrets your Windows scripts use, and clear or restrict the old
  Microsoft-Windows-PowerShell/Operational logs.

## 1.9.0-Build011 — 2026-12-18

- HyperX Anti-Virus, a new page under Security: malware protection built into the Windows and Linux agents, off
  until an Administrator turns it on. Real-time file checks against known-bad SHA-256 hashes (custom and HTTPS hash
  feeds) and content rules, exec blocking of known-bad programs on Linux (fanotify), behaviour rules on new processes
  mapped to MITRE ATT&CK, ransomware canary files, quarantine with restore, quick and full scans on demand or on a
  schedule, and network isolation of a compromised device (nftables on Linux, Windows Firewall on Windows) with a
  fail-safe release. Detections have states, a history, notifications and the `av.detection` webhook. Every response
  is a signed command; new permissions HyperX Anti-Virus, Anti-Virus response and Manage HyperX Anti-Virus (both
  four-eyes approvable). The engine never blocks, ends or moves system files, the agent or the programs remote access
  needs, refuses custom rules that match ordinary command lines or files, and moves, deletes and restores files only
  through handles that a swapped folder link cannot redirect. Details: docs/ANTIVIRUS.md.
- Windows agent: a consent prompt for a remote PowerShell session asked by a command now works (the HyperX Help
  functions were defined after the command worker started).
- Agent update number 1.8.0: HyperX Anti-Virus.

## 1.8.0-Build010 — 2026-12-18

- Patch Center: operating system updates beyond APT. Linux agents scan, approve and install OS updates on RHEL,
  CentOS Stream, AlmaLinux, Rocky Linux and Fedora (DNF, dnf 4 and dnf5), openSUSE and SLES (Zypper) and Arch Linux
  and Manjaro (pacman), with the same approvals, rings and signed install tickets as APT. Installs name exact
  versions, are simulated first and are refused when they would remove a package. On Arch, a scan's pending updates
  are one "System upgrade" row, because Arch does not support partial upgrades. Security updates are classified from
  DNF advisories, Zypper security patches and arch-audit; restarts are detected on every package manager.
- Security review of 1.7.0-Build009: a Linux certificate install place can no longer write over system, sign-in or
  agent files, and replaces an existing file only when it already holds a certificate, key or PFX; the reload
  service must be a service (never reboot or poweroff); HTTP-01 answers never follow a link in the web root. On
  Windows, old and new private key files are locked to Administrators and SYSTEM before the key is written, and the
  agent's folder, Program Files and start-up folders are refused.
- Reports: saving a schedule, contacts or branding showed "The change was not saved" although it was saved.
- Agent update number 1.7.0: DNF, Zypper and pacman OS updates.

## 1.7.0-Build009 — 2026-12-18

- Certificate Management, a new sidebar section: SSL/TLS certificates from Let's Encrypt and any ACME authority
  (DNS-01 at Cloudflare, Route 53, DigitalOcean or acme-dns, or HTTP-01), an internal CA, CSRs and imports; renewed
  30 days before expiry and installed on Linux web and mail servers, Proxmox VE, Cockpit, IIS, the Remote Desktop
  listener and Windows certificate stores, with rollback when the test fails; discovery of certificates on devices,
  SSL scans, expiry alerts and webhooks; private keys sealed with the vault key and every export audited.
- Local admin passwords (Security): a unique, rotated local administrator password per Windows and Linux device,
  stored encrypted, shown only with its own permission and audited before it is shown.
- Network discovery (Devices): discovery sites with schedules, unmanaged devices (no agent, not monitored) with
  Add an agent, Monitor and Mark as known, and a network map with gateways, switches (LLDP, MAC and ARP tables over
  SNMP) and switch ports. A new Router or firewall device type.
- Session recordings (Security): play, keep for an audit and share with the client portal for a set number of days.
- Reports: branded client reports (logo, colour, cover page, health score, patching, backups and tickets) sent to
  each client's contacts.
- Accounting export: billable time to QuickBooks Online, QuickBooks Desktop and Xero.
- Getting started: a first-run checklist for clients, agents, alerts and backups.
- Add agent: a Linux distribution picker with logos (RHEL, AlmaLinux, Rocky, Fedora, SUSE, Arch, Gentoo and more).
  Agents on distributions without APT report health and inventory and run scripts; OS updates stay APT-only.
- Agent update number 1.6.0: agents report their gateways with network scans.
- The High availability page no longer shows under every page.

## 1.6.1-Build008 — 2026-12-18

- Alerts: Acknowledge works again. It failed with "Incident store unavailable" because the automation database was
  created read-only for the dashboard (SQLite makes new files 0640). Every store shared by two services is now kept
  group-writable, and installing this release repairs the databases already on the server.
- A "... store unavailable; see the hyperx-rmm-ops journal" message now writes the reason to that journal.
- Tickets: the page no longer stays on Loading, and a getting-started wizard sets up tickets (ITSM).
- Vulnerabilities: a risk score from 0 to 100 per device, shown as Devices by risk, on the device page and in the
  Vulnerabilities report.
- Integrations: the Microsoft 365 card's "Add a tenant" button works again.
- REST API 1.1: alerts, clients and groups endpoints; webhooks for acknowledged alerts and devices going offline,
  coming online, enrolling and being removed; approval.requested webhooks are sent again.
- Navigation: a Backups section (device, VM and container, and server backups); Virtualization lists every
  hypervisor host (Proxmox VE, vCenter ESXi and Hyper-V) with an Add host wizard; one page heading.

## 1.6.0-Build007 — 2026-12-18

- Client portal: client accounts (password and authenticator app, one-time invitations) see their own devices and
  tickets, open tickets and reply, and read the ticket notes you share. A separate service on its own path, which
  can be opened to the internet on its own (`hyperx-rmm-networks portal`), with lockout and a full audit log.
- HyperX RMM Mobile: an installable phone app for technicians with devices and quick actions, alerts, approvals with
  a fresh two-factor code, help requests, tickets and push.
- IT documentation: a shared knowledge base, documents per client, checklists that save every tick, and a password
  vault per client, encrypted under its own key; every reveal is audited before the password is shown.
- Full-machine image backup to S3-compatible storage (Windows from a shadow copy, Linux with LVM snapshots), with a
  recovery kit for bare-metal restore onto the same or a new disk, or into a virtual machine disk file.
- Patch Center 1.7.0: an App catalog of 46 common third-party apps (and your own) with a rule per app: approve by
  hand, update automatically after a wait, or keep the installed version. Only Administrators save automatic rules.
- macOS management: a signed command channel for Macs, Patch Center updates and restarts, Bash scripts from the
  Script Library (All macOS target), launchd services and processes in Command Center.
- Antivirus and disk encryption: Defender, ClamAV and Defender for Endpoint status, scans and signature updates;
  BitLocker recovery keys stored encrypted automatically, FileVault and LUKS keys typed in, a Recovery keys page;
  every key shown is audited first.
- Custom fields per client as well as per device: rule-based groups match on them, scripts read them as variables
  and can write fields marked for it, a Custom fields report, and client fields in the REST API.
- Agents: update number 1.5.0 (App catalog fields on Windows and Linux, the macOS command channel). Agents on 1.0.0
  to 1.4.0 keep working until they update themselves, within a few minutes of the install. Macs become manageable
  once they run 1.5.0.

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
