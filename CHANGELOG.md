# HyperX RMM changelog

Every release is cumulative: it carries every component, and installing it brings all of them up to date. Each
entry lists what changed since the release before it. Component versions are in RELEASE.json and in Update Center.

## 1.2.0-Build003 — 2026-12-16

- Remote desktop: no more frozen picture when someone is signed in over RDP. The web session shows the console, or
  the signed-in Remote Desktop session while the console sits at the sign-in screen, and recovers on its own when
  the display moves between them.
- Read-only users no longer see buttons and settings they cannot change.
- Device groups (static and dynamic), tags and custom fields, with filters on All Devices.
- Administration → Audit log: a tamper-evident, hash-chained record of every administrator action.
- Notifications: ntfy, Gotify, Discord, Slack and signed webhooks, with per-channel routing, quiet hours and a daily
  digest.
- Self-backup and restore: a nightly encrypted archive of settings and data, optional copies, a Backups page and a
  Sentinel alert when backups stop.
- Proxmox: clickable VMs under Cluster & replication with a per-VM replication interval; Settings → Warnings &
  thresholds.
- Software inventory and vulnerability intelligence for Windows and Linux devices.
- Patch Center: third-party application updates through winget, Flatpak and Snap, approved by hand.
- Uptime probes (HTTP, TCP, ping, certificate expiry) and longer metric history with rollups.
- Sign in with any OpenID Connect provider (authentik, Keycloak, Okta, Entra ID).
- Endpoint security posture: read-only antivirus, firewall, disk encryption, Secure Boot and local administrator
  checks.
- Integrations: UPS monitoring through Network UPS Tools, with an approved shutdown plan.
- Agents: update number 1.1.0 (label 1.1.0-Build003). Enrolled agents update on their own after the install and then
  send inventory and posture and take application updates. The server still accepts 1.0.0 agents until they update.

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
