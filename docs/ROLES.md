# Roles, permissions and four-eyes approval

Every person in HyperX RMM has one role. Two are built in, and Administrators can add custom roles at
**Administration › Users & roles › Roles**.

| Role | Can |
| --- | --- |
| Administrator | Everything, on every device. Only Administrators manage users, roles and sign-in (Active Directory, Entra ID, OpenID Connect). |
| Read-only | See every page. Changes nothing. |
| Custom | The permissions you tick, on all devices or only on the devices in chosen device groups, optionally with four-eyes approval. |

Local accounts get their role on the **Users** tab. Directory accounts get it from the group mapping on the Active
Directory, Entra ID and OpenID Connect tabs, which offer custom roles too.

## Permissions

| Permission | Kind | Allows |
| --- | --- | --- |
| Remote access | device | Remote desktop, PowerShell and SSH sessions, file transfer |
| Run scripts | device | Script Library runs, and patching steps tested or retried from Patch Center |
| Remote tools | device | The device page's Tools tab: browse files, services, processes, event logs, the registry and scheduled tasks ([details](DEVICE-TOOLS.md)) |
| Change with remote tools | device | Download, upload, rename and delete files, start and stop services, end processes, edit the registry, run, switch and add scheduled tasks |
| Antivirus and encryption | device | The Antivirus & encryption card on the device page's Security tab, and which recovery keys are stored ([details](ENDPOINT-SECURITY.md)) |
| Antivirus and encryption actions | device | Antivirus scans, signature updates, real-time protection, threat removal, storing and replacing recovery keys. Can need four-eyes approval |
| Show recovery keys | device | Show a stored BitLocker, FileVault or LUKS recovery key; each one is written to the audit log first. Can need four-eyes approval. Only Administrators delete keys |
| Local admin passwords | device | The Local admin passwords page and the device card: which devices have a managed local administrator password, for which account, and when it changes ([details](LOCAL-ADMIN-PASSWORDS.md)) |
| Change local admin passwords | device | Give a device a new local administrator password now. Can need four-eyes approval |
| Show local admin passwords | device | Show a stored local administrator password; each one is written to the audit log first. Can need four-eyes approval. Only Administrators change the policy and delete earlier passwords |
| HyperX Anti-Virus | device | The HyperX Anti-Virus page and device card: detections, quarantine and device protection; ask a device for its live engine state ([details](ANTIVIRUS.md)) |
| Anti-Virus response | device | Scan devices, quarantine, restore and delete detected files, end processes, isolate devices and release them, work detections. Can need four-eyes approval |
| Device commands | device | Command actions (diagnostics, inventories, service and process control, agent updates), patch scans |
| Install patches | device | Start and cancel patch installations |
| Restart devices | device | Restart from Patch Center |
| Tickets and time | device | Open and work tickets, change their status and log time, on the clients (and devices) the role covers ([details](PSA.md)) |
| IT documentation | device | Write knowledge base articles, client documents and checklists, start checklist runs and tick their steps ([details](IT-DOCS.md)) |
| Reveal passwords | device | Show and copy passwords kept in IT documentation; every reveal is audited first. Can need four-eyes approval |
| Manage passwords | device | Add, change and delete passwords kept in IT documentation |
| Help requests | device | Reply to, take, close and open tickets for [help requests](HELP.md) from the devices' users |
| Install certificates | device | Install certificates on devices (web servers, IIS, Remote Desktop, certificate stores), discover certificates on them and trust the internal CA there ([details](SSL-AUTOMATION.md)). Can need four-eyes approval |
| Deploy software | device | Install and remove library packages from the Software page, and fix app policy violations there |
| Approve patches | server-wide | Approve or decline updates, rings, ring membership, App catalog rules and your own catalog applications. Only an Administrator can save a rule that updates an application automatically ([details](APP-UPDATES.md#app-catalog-update-common-apps-automatically)) |
| Edit scripts | server-wide | Add, change, restore and delete Script Library scripts, add starter scripts, device lists and patching actions (they run scripts). Only an Administrator can save or restore a script that uses a vault secret (`HX_SECRET_...`), because the script receives the value on the device |
| Edit software library | server-wide | The Software page's package library and report-only app policies. Only an Administrator can save a policy with automatic enforcement, because it removes and installs software by itself |
| Certificates | server-wide | See the Certificate Management pages: managed certificates, expiry, discovered certificates and SSL scans |
| Manage certificates | server-wide | Request, renew, import and revoke certificates; ACME accounts, Windows Server CAs, DNS providers, the internal CA, SSL scans and settings. Can need four-eyes approval |
| Export private keys | server-wide | Download certificates with their private keys (PEM or PFX); each export is written to the audit log first. Can need four-eyes approval |
| Manage HyperX Anti-Virus | server-wide | The HyperX Anti-Virus policy, custom rules, blocked hashes and the allow list. Can need four-eyes approval. Only Administrators change hash feeds (they can carry API keys) and save behaviour rules that end processes |
| Device groups and docs | server-wide | Device groups, tags, custom fields, device documentation |
| Proxmox | server-wide | Proxmox snapshots, backups, guest agents, node maintenance |
| Proxmox changes | server-wide | Create and destroy ZFS pools, create and delete VLAN networks (SDN), set up the Proxmox management token. Can need four-eyes approval |
| File backup | per device | Back up now, restore files to the device, test storage from it, stop a run ([file backup](FILE-BACKUP.md)); make an image now and download a recovery kit ([image backup](IMAGE-BACKUP.md)) |
| Settings | server-wide | Integrations, notifications, probes, alerts, backups, enrollment, networks, automation workflows, policies and maintenance windows, file backup storage and plans, HyperX RMM updates |

Seeing pages needs no permission: every role sees every page.

## Device scope

A custom role can be limited to one or more device groups (see [GROUPS.md](GROUPS.md)). Its people can then act only
on devices that are in those groups at that moment (dynamic groups are evaluated on every check), and every device of
a request must be in scope: a script run on `FS01` and `DC01` is refused when `DC01` is outside. A scoped role holds
device permissions only, because a server-wide permission such as Settings or Device groups would reach past its scope
(adding a device to its own group, for example). Cancelling a run that is already going needs the permission only.

## Four-eyes approval

Tick **Four-eyes approval** for Run scripts, Device commands, Change with remote tools, Install patches, Restart devices, Deploy software or Reveal passwords on a role, and those
actions wait for a second person. For Administrators the same choice is on the Roles tab (keep at least two
Administrators if you turn it on).

1. The person starts the action as usual. Instead of running it, HyperX RMM files an approval request and says so:
   *Needs a second person's approval: request #12 was sent.*
2. Someone else whose role holds the same permission on the same devices opens **Users & roles › Approvals**, checks
   what the request does (devices, script, options) and approves or declines it. Nobody can decide their own request.
3. The person repeats the action within 4 hours. It runs once. A different device, script or option is a different
   request and needs its own approval.

Requests nobody decides expire after 24 hours. Nothing runs by itself when it is approved. Every request, decision and
use is in the audit log (`approval.request`, `approval.approve`, `approval.decline`, `approval.use`), next to the action.

## How it is enforced

- Every service checks every change on the server with `hxrbac.gate()` (`src/common/hxrbac.py`): the dashboard,
  Command and Patch Center, Remote (including remote sessions and the Script Library) and Update Center. The browser
  pages only hide buttons; the servers decide.
- Role definitions live in `/var/lib/hyperx-rmm/identity/roles.json` and are read on every check, so a change takes
  effect at once. Changing what a role allows also ends its people's sessions. An unknown or deleted role, an
  unreadable roles file, an unknown permission and an unknown route all fail closed.
- Approval requests are in `/var/lib/hyperx-rmm/approvals/approvals.sqlite3` (group `hxapprovals`). Each is bound to the
  requester, the route and the SHA-256 of the exact request body.
- Role changes are in the audit log as `role.create`, `role.update` and `role.delete` (with the permissions, device
  groups and four-eyes settings); a person's role change stays `user.role`.

For other features, one call checks a permission:

```python
import hxrbac
hxrbac.can(session, 'scripts', ['FS01'])                      # True or False, no approval involved
refusal = hxrbac.gate(session, 'command', path, body)          # None, or Refusal(status, message)
```

On the server, `hxapprovals list` prints the newest approval requests.
