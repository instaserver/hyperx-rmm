# Home Assistant, OPNsense and pfSense, UniFi Network and TrueNAS

Four optional, **read-only** integrations for the appliances around your devices. Each has a card on
**Integrations** and its own page in the Integrations menu, and is added with a five-step wizard (before you start,
create the account, name and address, credentials, test and save) with a **GUI** tab and, where the product allows it,
a **CLI** tab. None is needed for HyperX RMM to install or run.

| Integration | What HyperX RMM reads | Account it asks for | API |
| --- | --- | --- | --- |
| Home Assistant | Version, entities, unavailable entities, pending updates (`update.*` entities), batteries at 20 % or less, safe or recovery mode | A user that is **not** an administrator, and a long-lived access token of that user | REST: `GET /api/config`, `GET /api/states` |
| OPNsense | Version, firmware update status, gateway status (online, delay, loss, down), host name | A user with only *Lobby: Dashboard*, *System: Gateways* and (optional) *System: Firmware*, and an API key | `GET /api/diagnostics/system/system_information`, `/api/core/firmware/status`, `/api/routes/gateway/status` |
| pfSense | Version, disk and memory use, gateway status | A user with only the GET privileges of three endpoints (plus *Deny Config Write*), and a REST API key | REST API package v2: `GET /api/v2/system/version`, `/api/v2/status/system`, `/api/v2/status/gateways` |
| UniFi Network | Every device of every site: state, model, IP address, firmware and available update; devices waiting for adoption; client count | An API key, ideally created by an admin whose Network role is *View Only* | UniFi Network API (9.0 and later): `GET …/integration/v1/info`, `sites`, `sites/{id}/devices`, `sites/{id}/clients` |
| TrueNAS | Version, host name, uptime, pools (status, capacity), active alerts | A user in `truenas_readonly_administrators` (*Read-only Administrator*), and an API key of that user | JSON-RPC 2.0 over WebSocket (`/api/current`, TrueNAS 25.04 and later): `auth.login_ex`, `system.info`, `pool.query`, `alert.list` |

HyperX RMM never calls anything that changes these systems: no service calls in Home Assistant, no firmware checks or
updates on the firewalls, no adoption or restart in UniFi, no changes in TrueNAS. TrueNAS 26 removed the old REST API,
so HyperX RMM uses the WebSocket API that TrueNAS 25.04 and later have.

![Integration cards for Home Assistant, OPNsense and pfSense, UniFi Network and TrueNAS](assets/screenshot-appliances.png)

## Security

- **HTTPS only.** Plain `http://` is refused for all four, so a token never crosses the network readable. Home
  Assistant usually needs a reverse proxy such as Nginx Proxy Manager, or its own certificate. TrueNAS revokes a key
  that was ever sent over plain HTTP anyway.
- **Pinned certificates.** A self-signed certificate (UniFi consoles, OPNsense, pfSense and TrueNAS use one by
  default) is shown in the wizard with its subject, issuer, expiry and SHA-256 fingerprint and the commands to compare
  it. Once trusted, RMM accepts only that certificate; a changed certificate stops the readings until someone runs the
  wizard again.
- **Stored secrets stay with their server.** Tokens and keys are kept only in
  `/etc/hyperx-rmm/integrations/appliances.json` (root only, 0600) and are never sent to the browser. *Sign in again*
  may leave the fields empty to keep them, but only while the kind, the address and the account (TrueNAS user name)
  are unchanged; change any of them and the wizard asks for every secret again, and the old certificate pin is dropped.
- **Roles and audit log.** Adding, checking, changing alerts and removing need the **Settings** permission (custom
  roles without it, and Read-only users, see the cards but no buttons). Every change is in the Activity log and the
  audit log, with who made it.

## Readings and alerts

A monitor inside `hxcommand` reads every system every five minutes (and at once with **Check now**) and keeps the last
readings, without credentials, in `/var/lib/hyperx-rmm/command/appliances.json`. Each system shows a level:

| Level | When |
| --- | --- |
| Critical | A gateway down, a TrueNAS pool degraded or faulted or 90 % full, a TrueNAS error or critical alert, a pfSense disk 90 % full, Home Assistant in safe or recovery mode |
| Warning | Gateway packet loss or delay, a pool or disk 80 % full, a TrueNAS warning alert, a low battery in Home Assistant, a UniFi device offline, a restart pending on OPNsense |
| Healthy | Nothing above. Notes such as available updates, unavailable entities or devices waiting for adoption are listed but do not raise the level |
| Not read | The last reading failed; the card shows why |

A notification (from **Administration › Notifications**) is sent when a new warning or critical problem appears, when
a system cannot be read twice in a row (about ten minutes) and when it can be read again or is healthy again. Each
system has **Alerts on / off**; with alerts off, changes are still logged and shown.
