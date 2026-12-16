# HyperX RMM changelog

Every release is cumulative: it carries every component, and installing it brings all of them up to date. Each
entry lists what changed since the release before it. Component versions are in RELEASE.json and in Update Center.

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
