# Architecture

The full plan, with diagrams, is the "HX RMM: architecture and phased plan" document shared with the owner.
This is the short version.

## Server (Debian 13)

```
            Internet / LAN
                  |
     Nginx Proxy Manager (Docker, host network, ports 80/443/81)
                  |  rmm.example.com
   +--------------+---------------------------------------------+
   | 127.0.0.1                                                   |
   |  Dashboard 61211 Identity 8449   Command 8447   API 8450      |
   |  Relay hub 8451 (agent relays, /agents/relay/link)           |
   |  Client portal 8452 (/portal/, its own accounts)            |
   |  Remote 8448     Update Center 8446   Agent release 8445    |
   |  Proxmox (optional)                                         |
   +-------------------------------------------------------------+
   SQLite state in /var/lib/hxrmm, settings in /etc/hxrmm
```

- Services bind to 127.0.0.1 and check the `X-HX-Client` and `X-HX-Transport` headers that Nginx Proxy Manager sets.
- Identity issues the session that every other service checks (`identity_session.py`).
- Administrator pages are limited to `admin_networks`; agent endpoints follow their own allow list.
- Every administrator action goes to the tamper-evident audit log: services send records to `hxaudit.service`, the
  only writer of its SHA-256 hash-chained database. See [AUDIT.md](AUDIT.md).
- The REST API (`/api/v1`, API 8450) takes scoped, expiring tokens instead of the session. It reads and asks;
  actions it asks for wait for an administrator. Signed webhooks push incidents, findings and patch runs. See
  [API.md](API.md).

## Agents

- Windows (PowerShell) and Linux (Python) agents, installed from a one-line command shown in HX RMM. The command uses
  the HX RMM URL chosen at install time.
- Agents report and receive work over SSH to `hxsentinel@<server_address>` with a pinned host key. The command channel
  also hands each agent an ordered address list (its site relay, the primary, fallback servers); every address must
  present the same pinned host key. See [HIGH-AVAILABILITY.md](HIGH-AVAILABILITY.md).
- Command payloads are signed with an RSA 3072 key; agents refuse anything unsigned.
- Agent sources carry `__HX_*__` placeholders that `prepare_payload.py` fills from settings before signing.
- Besides the heartbeat (every minute) and patch scan (every 6 hours), agents send a read-only security posture
  report at most once an hour. The Sentinel collector evaluates it for Security → Security posture
  (see [POSTURE.md](POSTURE.md)).

## Settings

`/etc/hxrmm/rmm.json`, read only through `src/common/hxsettings.py`. Module settings sit next to it, for example
`notify.json` for notification channels and routing and `webpush/vapid.json` for the browser push key (see [NOTIFICATIONS.md](NOTIFICATIONS.md)) and `integrations/` (Portainer and Docker hosts, see
[INTEGRATIONS.md](INTEGRATIONS.md)).

## Policies and maintenance windows

Policies (alert thresholds, Patch Center ring and alert routing per client, site or device group) and maintenance
windows live in the device groups database (`hxpolicies`). The dashboard writes them; Sentinel reads them for
per-device thresholds, muting and routing, Patch Center for rings, and the automation engine for its "policy"
condition. See [POLICIES.md](POLICIES.md).

## Client portal and mobile app

`hxportal.service` (127.0.0.1:8452) serves `/portal/` to the portal networks (`portal_networks` in `rmm.json`; the
administrator networks unless changed with `hxrmm-networks portal`). Its accounts, sessions and settings are in
`/var/lib/hxrmm/portal` (group `hxops-portal`, written by the portal and the dashboard); it reads the device
files the dashboard reads and writes tickets and replies through `hxpsa`. Its cookie is accepted nowhere else. The
technicians' phone app (`/m/`) is a page of the dashboard over the existing routes. See [PORTAL.md](PORTAL.md).

## License

`src/licensing/hxlicense.py` keeps the instance id, license key and the Ed25519-signed lease from `license.hxrmm.app`
in `/etc/hxrmm/license` (root, 0600) and checks the lease offline against the public keys shipped in the release.
`hxrmm-license.timer` (root, every 15 minutes) checks in once a day, counts devices from the Agent Fleet snapshot and
writes the enrollment decision to `/var/lib/hxsentinel/license.json`, which the Sentinel receiver reads before it
registers a new agent. Update Center serves Administration › License (`/updates/api/license`) and sends the lease to the
release feed. Existing devices are never cut off. See [LICENSING.md](LICENSING.md).

## Optional Cloudflare Tunnel

`hxrmm-tunnel.service` runs cloudflared with a token in `/etc/hxrmm/tunnel/token.env` (root only), set up at
Integrations › Cloudflare Tunnel through Update Center. Nginx Proxy Manager then accepts Cloudflare requests only from
cloudflared on the server (127.0.0.1) and passes the visitor's address as `X-HX-Client`; every web service asks
`hxtunnel.edge_client()` before its own network check, which (when chosen) also verifies the Cloudflare Access token.
Agent downloads, updates and relays never accept Cloudflare requests. Off, nothing changes. See
[CLOUDFLARE-TUNNEL.md](CLOUDFLARE-TUNNEL.md).

## Optional Proxmox

Proxmox VE, HA and Proxmox Backup Server endpoints are stored by the Proxmox connector (`hxproxmox`), added through
the wizard at Integrations › Proxmox VE & Backup Server (Administration › Proxmox status shows it read-only). With none configured, HX RMM shows "Not configured" and everything else
works. See [PROXMOX.md](PROXMOX.md).

## Self-backup

`hxrmm-backup.timer` writes a nightly encrypted archive of `/etc/hxrmm`, `/var/lib/hxrmm`, the agent
SSH keys and the SSH host keys to `/var/backups/hxrmm`, optionally copied to S3, Synology or Proxmox Backup
Server. Sentinel raises an incident when it fails or gets old. See [BACKUP.md](BACKUP.md).

## Endpoint file backup

hxcommand keeps file backup storage targets (`/etc/hxrmm/file-backup`, vault names only) and per-device plans,
and every 30 seconds starts the backups that are due through the Remote broker's action socket, like Patch Center's
patching actions. The broker runs a generated script on the device (the device program in `hxfilebackup_device.py` or
`.ps1`) with the storage secret and encryption key from the vault. S3 archives are encrypted and uploaded by the
device; Linux devices can use Proxmox Backup Server instead. See [FILE-BACKUP.md](FILE-BACKUP.md). Full-machine images
use the same storage targets and run queue, and are put back on bare metal by a recovery kit; see
[IMAGE-BACKUP.md](IMAGE-BACKUP.md).

## Software inventory and vulnerabilities

Agents send a software inventory after each patch scan. `hxrmm-vuln.timer` (every 15 minutes, `ops/vuln/hxvuln.py`)
collects it into `/var/lib/hxrmm/ops/inventory.db` and, when the Vulnerability feeds integration is on, downloads
the public feeds, matches them on the server and writes `vulnerabilities.json` for the dashboard. Vendor advisories
for Proxmox and Synology are read by `hxadvisories.py`; container images on Docker hosts are read through the Remote
broker's action socket (`hxcontainers.py`, the Script Library path); `hxbundle.py` signs and checks offline feed bundles.
See [VULNERABILITIES.md](VULNERABILITIES.md).

## Software deployment and app policies

Patching › Software (`command/software.py`, served by hxcommand) reads the inventory in `inventory.db`, keeps
a package library, deployments and app policies in `/var/lib/hxrmm/command/software.sqlite3`, and sends each
device one signed `sw_install` or `sw_remove` ticket through the Command job table. The agent runs it in the background
(winget, Chocolatey or APT) and answers `sw_status` tickets. See [SOFTWARE.md](SOFTWARE.md).

## Network devices

Sentinel polls agentless devices (switches, printers, UPS) over SNMP v2c/v3 or ping with the standard-library client
`hxsnmp`, and raises incidents by the rules of Settings → Warnings & thresholds. Network scans run on a Linux agent as a
signed, read-only `net_scan` ticket through hxcommand. Discovery sites (`hxnetmap`) queue one scan per block of 256
addresses on a schedule from hxcommand's network thread, match the hosts found against the agents' adapters, and
build the network map from the agents' gateways and the LLDP, MAC and ARP tables Sentinel reads from switches. See
[NETWORK-DEVICES.md](NETWORK-DEVICES.md) and [NETWORK-DISCOVERY.md](NETWORK-DISCOVERY.md).

## Reports

Administration › Reports keeps weekly and monthly report schedules in `/var/lib/hxrmm/reports` (written by the
dashboard). `hxrmm-reports.timer` (root, every minute) builds the PDF and CSV reports that are due from the
dashboard's data files and e-mails them through the E-mail notification channel. See [REPORTS.md](REPORTS.md).

## Asset lifecycle

Devices › Asset lifecycle keeps purchase and warranty records, licenses and lifecycle settings in
`/var/lib/hxrmm/docs/lifecycle.sqlite3` (written by the dashboard, group `hxops-docs`). Hardware age falls back
to the firmware date agents report in their inventory. The reports timer also sends at most one expiry reminder a
day. See [LIFECYCLE.md](LIFECYCLE.md).

## High availability

A warm standby (a second install that never finishes setup) pulls the newest self-backup every hour as `hxstandby`
over SSH and restores it with HX RMM stopped and agent logins closed; it reports what it restored, so
Administration › High availability and Sentinel show its lag. `hxrmm-standby promote` on the standby is the only
way it starts. Agent relays are Linux agents at remote sites that carry their site's SSH connections over one upgraded
TLS link to `hxrelay` (127.0.0.1:8451), which connects them to the local SSH server. See
[HIGH-AVAILABILITY.md](HIGH-AVAILABILITY.md).

## Antivirus and disk encryption

The Remote broker runs fixed programs for antivirus and BitLocker actions on the Remote tools paths
(`remote/endpoint_security.py`) and keeps disk encryption recovery keys in `hxrecovery`, encrypted with the secrets
vault's key. Every 10 minutes it reads the BitLocker recovery passwords of devices Security posture reports as
encrypted. See [ENDPOINT-SECURITY.md](ENDPOINT-SECURITY.md).

## Certificate Management

The Remote broker serves `/updates/remote/certs/api/` (`remote/certificates.py`) and keeps certificates, versions,
install targets, ACME accounts, Windows Server CAs, DNS providers, the internal CA, the inventory and SSL scan targets in
`vault/certs.sqlite3` (`hxcerts`), private keys and credentials sealed with the secrets vault's key. `hxacme` is
an RFC 8555 ACME client (ES256 account keys, External Account Binding), `hxdns` sets DNS-01 records at Cloudflare,
Route 53, DigitalOcean or acme-dns, and `hxsslscan` scans TLS endpoints from the server. A loop in the broker renews,
installs, discovers and scans every five minutes; installs and discovery run fixed programs on devices over the
Remote tools paths (`certificates_linux.py`, `certificates_windows.ps1`). A Windows Server CA is reached the same way:
a domain-joined Windows device submits the server's CSR with `CertificateAuthority.Request` as its computer account,
and asks again each round for a request a CA manager has to approve. Expiry alerts are sent by the root
`hxrmm-certs.timer` (`hxcerts alerts`) through notifications and webhooks. See
[SSL-AUTOMATION.md](SSL-AUTOMATION.md).

## Local admin passwords

The Remote broker also changes local administrator passwords (`remote/local_admin.py`) on the same paths, and keeps
them in `hxlaps`, encrypted with the secrets vault's key. Each password is made on the server and stored before the
device is asked to use it; every 10 minutes the broker changes the ones the policy says are due. See
[LOCAL-ADMIN-PASSWORDS.md](LOCAL-ADMIN-PASSWORDS.md).
